#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>
#include <thread>

#include "flowsentinel/action/alert_manager.hpp"
#include "flowsentinel/action/dns_whitelist_resolver.hpp"
#include "flowsentinel/action/nftables_controller.hpp"
#include "flowsentinel/action/webhook_notifier.hpp"
#include "flowsentinel/capture/capture_pool.hpp"
#include "flowsentinel/capture/packet_capture.hpp"
#include "flowsentinel/control/rest_server.hpp"
#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/core/log.hpp"
#include "flowsentinel/core/logger.hpp"
#include "flowsentinel/core/types.hpp"
#include "flowsentinel/decoder/protocol_decoder.hpp"
#include "flowsentinel/detection/icmp_flood.hpp"
#include "flowsentinel/detection/sctp_flood.hpp"
#include "flowsentinel/detection/syn_flood.hpp"
#include "flowsentinel/detection/traffic_anomaly.hpp"
#include "flowsentinel/detection/udp_flood.hpp"
#include "flowsentinel/engine/threshold_manager.hpp"
#include "flowsentinel/enrich/geoip_enricher.hpp"
#include "flowsentinel/forensics/forensics_manager.hpp"
#include "flowsentinel/health/health_endpoint.hpp"
#include "flowsentinel/intel/threat_intel_loader.hpp"
#include "flowsentinel/observability/prometheus_exporter.hpp"
#include "flowsentinel/xdp/xdp_program.hpp"

namespace {

// Set when the capture loop is live so the signal handler can break it.
// Plain pointer (not atomic shared_ptr) — we set it after construction
// and clear it before destruction.
std::atomic<flowsentinel::capture::CapturePool*> g_pool{nullptr};
std::atomic<flowsentinel::engine::ThresholdManager*> g_threshold_manager{nullptr};

extern "C" void handle_signal(int /*sig*/) {
    auto* pool = g_pool.load(std::memory_order_relaxed);
    if (pool != nullptr) {
        pool->stop();
    }
}

// SIGHUP: nudge the ThresholdManager to reload its config. The handler
// performs one atomic store — that's it. All non-async-signal-safe work
// happens on the manager's own watcher thread.
extern "C" void handle_sighup(int /*sig*/) {
    auto* mgr = g_threshold_manager.load(std::memory_order_relaxed);
    if (mgr != nullptr) {
        mgr->request_reload();
    }
}

// Handler wired to the protocol decoder and the enabled detectors.
// Every captured frame is decoded into PacketInfo, counted by protocol,
// and routed through any detector that cares about that protocol.
// Alerts are logged as they fire; periodic and final summary lines
// include detector counters.
//
// Two parallel counter sets are maintained:
//   - Local non-atomic uint64_t for per-protocol breakdowns in the log.
//   - Atomic counters in `stats_` (shared with the health thread) for
//     the small subset of fields the health endpoint exposes.
// The dual-write cost (~5 ns / packet for one relaxed atomic) is
// acceptable at the rates we currently target.
class DetectingHandler : public flowsentinel::capture::PacketHandler {
  public:
    DetectingHandler(flowsentinel::detection::IcmpFloodDetector* icmp_detector,
                     flowsentinel::detection::SynFloodDetector* syn_detector,
                     flowsentinel::detection::UdpFloodDetector* udp_detector,
                     flowsentinel::detection::SctpFloodDetector* sctp_detector,
                     flowsentinel::detection::TrafficAnomalyDetector* traffic_anomaly,
                     flowsentinel::action::AlertManager& alert_manager,
                     flowsentinel::action::NftablesController& controller,
                     flowsentinel::health::Stats& stats,
                     flowsentinel::forensics::ForensicsManager* forensics, std::size_t worker_idx,
                     flowsentinel::forensics::RollingPcapBuffer* forensic_buffer) noexcept
        : icmp_detector_(icmp_detector),
          syn_detector_(syn_detector),
          udp_detector_(udp_detector),
          sctp_detector_(sctp_detector),
          traffic_anomaly_(traffic_anomaly),
          alert_manager_(alert_manager),
          controller_(controller),
          stats_(stats),
          forensics_(forensics),
          worker_idx_(worker_idx),
          forensic_buffer_(forensic_buffer) {}

    void on_packet(const flowsentinel::core::Timestamp& ts, const std::uint8_t* data,
                   std::size_t cap_len) noexcept override {
        ++packet_count_;
        total_bytes_ += cap_len;
        stats_.packets.fetch_add(1, std::memory_order_relaxed);

        // Push every packet into the worker's forensic ring before
        // decoding — we want the dump to include malformed packets too,
        // since "exactly what arrived at the moment of detection" is
        // the whole point of the buffer. No-op when forensics disabled.
        if (forensic_buffer_ != nullptr) {
            const auto secs =
                std::chrono::duration_cast<std::chrono::seconds>(ts.time_since_epoch()).count();
            const auto usecs =
                std::chrono::duration_cast<std::chrono::microseconds>(ts.time_since_epoch())
                    .count() %
                1000000;
            forensic_buffer_->push(static_cast<std::int64_t>(secs),
                                   static_cast<std::int32_t>(usecs), data, cap_len, cap_len);
        }

        flowsentinel::core::PacketInfo pi;
        if (!flowsentinel::decoder::decode(ts, data, cap_len, pi)) {
            ++malformed_count_;
            stats_.malformed.fetch_add(1, std::memory_order_relaxed);
        } else {
            switch (pi.protocol) {
                case flowsentinel::core::Protocol::kIcmp:
                    ++icmp_count_;
                    if (icmp_detector_ != nullptr) {
                        flowsentinel::core::Alert alert;
                        if (icmp_detector_->on_packet(pi, alert)) {
                            const auto outcome = controller_.try_block(alert.source_ip);
                            alert_manager_.emit("icmp_flood", "ICMP_FLOOD",
                                                flowsentinel::action::to_string(outcome), alert);
                            stats_.alerts.fetch_add(1, std::memory_order_relaxed);
                            if (forensics_ != nullptr) {
                                forensics_->request_dump(worker_idx_, "icmp_flood",
                                                         alert.source_ip);
                            }
                        }
                    }
                    break;
                case flowsentinel::core::Protocol::kTcp:
                    ++tcp_count_;
                    // Track TCP RSTs for traffic_anomaly conn-failure detection.
                    if (traffic_anomaly_ != nullptr &&
                        (pi.tcp_flags & flowsentinel::core::TcpFlag::kRst) != 0) {
                        traffic_anomaly_->note_tcp_rst();
                    }
                    if (syn_detector_ != nullptr) {
                        flowsentinel::core::Alert alert;
                        if (syn_detector_->on_packet(pi, alert)) {
                            const auto outcome = controller_.try_block(alert.source_ip);
                            alert_manager_.emit("syn_flood", "SYN_FLOOD",
                                                flowsentinel::action::to_string(outcome), alert);
                            stats_.alerts.fetch_add(1, std::memory_order_relaxed);
                            if (forensics_ != nullptr) {
                                forensics_->request_dump(worker_idx_, "syn_flood", alert.source_ip);
                            }
                        }
                    }
                    break;
                case flowsentinel::core::Protocol::kUdp:
                    ++udp_count_;
                    if (udp_detector_ != nullptr) {
                        flowsentinel::core::Alert alert;
                        if (udp_detector_->on_packet(pi, alert)) {
                            const auto outcome = controller_.try_block(alert.source_ip);
                            alert_manager_.emit("udp_flood", "UDP_FLOOD",
                                                flowsentinel::action::to_string(outcome), alert);
                            stats_.alerts.fetch_add(1, std::memory_order_relaxed);
                            if (forensics_ != nullptr) {
                                forensics_->request_dump(worker_idx_, "udp_flood", alert.source_ip);
                            }
                        }
                    }
                    break;
                case flowsentinel::core::Protocol::kSctp:
                    ++sctp_count_;
                    if (sctp_detector_ != nullptr) {
                        flowsentinel::core::Alert alert;
                        if (sctp_detector_->on_packet(pi, alert)) {
                            const auto outcome = controller_.try_block(alert.source_ip);
                            alert_manager_.emit("sctp_flood", "SCTP_FLOOD",
                                                flowsentinel::action::to_string(outcome), alert);
                            stats_.alerts.fetch_add(1, std::memory_order_relaxed);
                            if (forensics_ != nullptr) {
                                forensics_->request_dump(worker_idx_, "sctp_flood",
                                                         alert.source_ip);
                            }
                        }
                    }
                    break;
                case flowsentinel::core::Protocol::kUnknown:
                    ++unknown_count_;
                    break;
            }
        }
        if (packet_count_ % 100 == 0) {
            flowsentinel::log::info(
                "packets={} bytes={} icmp={} tcp={} udp={} sctp={} unknown={} malformed={} "
                "alerts={}",
                packet_count_, total_bytes_, icmp_count_, tcp_count_, udp_count_, sctp_count_,
                unknown_count_, malformed_count_, total_alerts());
        }
    }

    std::uint64_t packet_count() const noexcept {
        return packet_count_;
    }
    std::uint64_t total_bytes() const noexcept {
        return total_bytes_;
    }
    std::uint64_t icmp_count() const noexcept {
        return icmp_count_;
    }
    std::uint64_t tcp_count() const noexcept {
        return tcp_count_;
    }
    std::uint64_t udp_count() const noexcept {
        return udp_count_;
    }
    std::uint64_t sctp_count() const noexcept {
        return sctp_count_;
    }
    std::uint64_t unknown_count() const noexcept {
        return unknown_count_;
    }
    std::uint64_t malformed_count() const noexcept {
        return malformed_count_;
    }
    std::uint64_t total_alerts() const noexcept {
        std::uint64_t total = 0;
        if (icmp_detector_ != nullptr) {
            total += icmp_detector_->alert_count();
        }
        if (syn_detector_ != nullptr) {
            total += syn_detector_->alert_count();
        }
        if (udp_detector_ != nullptr) {
            total += udp_detector_->alert_count();
        }
        if (sctp_detector_ != nullptr) {
            total += sctp_detector_->alert_count();
        }
        return total;
    }

  private:
    flowsentinel::detection::IcmpFloodDetector* icmp_detector_;
    flowsentinel::detection::SynFloodDetector* syn_detector_;
    flowsentinel::detection::UdpFloodDetector* udp_detector_;
    flowsentinel::detection::SctpFloodDetector* sctp_detector_;
    flowsentinel::detection::TrafficAnomalyDetector* traffic_anomaly_;
    flowsentinel::action::AlertManager& alert_manager_;
    flowsentinel::action::NftablesController& controller_;
    flowsentinel::health::Stats& stats_;
    flowsentinel::forensics::ForensicsManager* forensics_;
    std::size_t worker_idx_;
    flowsentinel::forensics::RollingPcapBuffer* forensic_buffer_;
    std::uint64_t packet_count_ = 0;
    std::uint64_t total_bytes_ = 0;
    std::uint64_t icmp_count_ = 0;
    std::uint64_t tcp_count_ = 0;
    std::uint64_t udp_count_ = 0;
    std::uint64_t sctp_count_ = 0;
    std::uint64_t unknown_count_ = 0;
    std::uint64_t malformed_count_ = 0;
};

void print_usage(const char* prog) {
    std::cerr << "Usage: " << prog << " --config <path> [--pcap-file <path>]\n"
              << "       " << prog << " --help\n"
              << "\n"
              << "  --config      Path to JSON config (required).\n"
              << "  --pcap-file   Read packets from an offline pcap file instead of the\n"
              << "                live interface. No CAP_NET_RAW required. Mainly for\n"
              << "                system tests and incident replay.\n";
}

}  // namespace

int main(int argc, char* argv[]) {
    std::string config_path;
    std::string pcap_file;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if ((arg == "--config" || arg == "-c") && i + 1 < argc) {
            config_path = argv[++i];
        } else if (arg == "--pcap-file" && i + 1 < argc) {
            pcap_file = argv[++i];
        } else if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        } else {
            std::cerr << "unknown argument: " << arg << "\n";
            print_usage(argv[0]);
            return 2;
        }
    }

    if (config_path.empty()) {
        std::cerr << "error: --config <path> is required\n";
        print_usage(argv[0]);
        return 2;
    }

    flowsentinel::core::Config cfg;
    try {
        cfg = flowsentinel::core::load_config(config_path);
    } catch (const flowsentinel::core::ConfigError& e) {
        std::cerr << "config error: " << e.what() << "\n";
        return 1;
    }

    try {
        flowsentinel::core::init_logger(cfg.logging);
    } catch (const flowsentinel::core::ConfigError& e) {
        std::cerr << "logger init failed: " << e.what() << "\n";
        return 1;
    }

    flowsentinel::log::info("flowsentinel v0.1.0 starting");
    if (pcap_file.empty()) {
        flowsentinel::log::info("mode=live interface={} snaplen={} promiscuous={} bpf='{}'",
                                cfg.capture.interface, cfg.capture.snaplen, cfg.capture.promiscuous,
                                cfg.capture.bpf_filter);
    } else {
        flowsentinel::log::info("mode=offline pcap_file={}", pcap_file);
    }

    // Worker count: live mode obeys cfg.capture.worker_threads (each
    // worker gets its own pcap handle + AF_PACKET PACKET_FANOUT slot).
    // Offline mode forces 1 worker because pcap files are sequential.
    const std::size_t worker_count =
        pcap_file.empty() ? static_cast<std::size_t>(cfg.capture.worker_threads) : 1u;

    // Per-worker detector instances. Each worker has its own copy so the
    // hot path is lock-free; aggregation for telemetry comes from
    // walking the vector for totals.
    struct WorkerState {
        std::unique_ptr<flowsentinel::detection::IcmpFloodDetector> icmp;
        std::unique_ptr<flowsentinel::detection::SynFloodDetector> syn;
        std::unique_ptr<flowsentinel::detection::UdpFloodDetector> udp;
        std::unique_ptr<flowsentinel::detection::SctpFloodDetector> sctp;
        DetectingHandler* handler = nullptr;
    };
    std::vector<WorkerState> worker_states(worker_count);

    // Log detector config once.
    if (cfg.detection.icmp_flood.enabled) {
        flowsentinel::log::info("icmp_flood detector: threshold={} pps window={} s (x{} workers)",
                                cfg.detection.icmp_flood.threshold_pps,
                                cfg.detection.icmp_flood.window_seconds, worker_count);
    }
    if (cfg.detection.syn_flood.enabled) {
        flowsentinel::log::info("syn_flood detector: threshold={} pps window={} s (x{} workers)",
                                cfg.detection.syn_flood.threshold_pps,
                                cfg.detection.syn_flood.window_seconds, worker_count);
    }
    if (cfg.detection.udp_flood.enabled) {
        flowsentinel::log::info("udp_flood detector: threshold={} pps window={} s (x{} workers)",
                                cfg.detection.udp_flood.threshold_pps,
                                cfg.detection.udp_flood.window_seconds, worker_count);
    }
    if (cfg.detection.sctp_flood.enabled) {
        flowsentinel::log::info("sctp_flood detector: threshold={} pps window={} s (x{} workers)",
                                cfg.detection.sctp_flood.threshold_pps,
                                cfg.detection.sctp_flood.window_seconds, worker_count);
    }

    std::unique_ptr<flowsentinel::action::AlertManager> alert_manager;
    try {
        alert_manager.reset(new flowsentinel::action::AlertManager(cfg.alerting));
        if (!alert_manager->jsonl_path().empty()) {
            flowsentinel::log::info("alert sink: {}", alert_manager->jsonl_path());
        }
    } catch (const flowsentinel::action::AlertError& e) {
        flowsentinel::log::error("alert manager failed to start: {}", e.what());
        flowsentinel::core::shutdown_logger();
        return 1;
    }

    flowsentinel::enrich::GeoIpEnricher enricher;
    if (cfg.enrichment.enabled) {
        try {
            if (!cfg.enrichment.country_db_path.empty()) {
                enricher.load_country(cfg.enrichment.country_db_path);
            }
            if (!cfg.enrichment.asn_db_path.empty()) {
                enricher.load_asn(cfg.enrichment.asn_db_path);
            }
            alert_manager->set_enricher(&enricher);
        } catch (const flowsentinel::enrich::GeoIpError& e) {
            // Non-fatal: log and continue without enrichment. Alerts
            // still ship via JSONL/syslog without country/ASN fields.
            flowsentinel::log::warn("geoip enrichment disabled: {}", e.what());
        }
    }

    // Optional webhook fan-out: alerts are POSTed asynchronously to the
    // configured HTTP endpoints on a worker thread (DD-039).
    std::unique_ptr<flowsentinel::action::WebhookNotifier> webhook_notifier;
    if (cfg.alerting.webhooks.enabled) {
        webhook_notifier.reset(new flowsentinel::action::WebhookNotifier(cfg.alerting.webhooks));
        webhook_notifier->start();
        alert_manager->set_webhook_notifier(webhook_notifier.get());
    }

    flowsentinel::health::Stats stats;
    std::unique_ptr<flowsentinel::detection::TrafficAnomalyDetector> traffic_anomaly;
    if (cfg.detection.traffic_anomaly.enabled) {
        traffic_anomaly.reset(new flowsentinel::detection::TrafficAnomalyDetector(
            cfg.detection.traffic_anomaly, cfg.capture.interface, stats, *alert_manager));
        traffic_anomaly->start();
    }

    std::unique_ptr<flowsentinel::xdp::XdpProgram> xdp_program;
    if (cfg.mitigation.backend == "xdp") {
        try {
            xdp_program.reset(new flowsentinel::xdp::XdpProgram());
            xdp_program->load(cfg.mitigation.xdp_object_path);
            // Attach to NIC is intentionally deferred — DD-029 covers the
            // live-attach system test separately. The control plane
            // (detector -> XdpBackend -> map) is exercised regardless.
            flowsentinel::log::warn(
                "xdp backend selected: program loaded but NOT attached to any interface — "
                "detections will populate the blacklist map but packets will not actually be "
                "dropped at the NIC until attach is wired (DD-029 deferred)");
        } catch (const flowsentinel::xdp::XdpError& e) {
            flowsentinel::log::error("xdp program load failed: {}", e.what());
            alert_manager->shutdown();
            flowsentinel::core::shutdown_logger();
            return 1;
        }
    }

    std::unique_ptr<flowsentinel::action::NftablesController> controller;
    try {
        if (xdp_program) {
            controller.reset(
                new flowsentinel::action::NftablesController(cfg.mitigation, *xdp_program));
        } else {
            controller.reset(new flowsentinel::action::NftablesController(cfg.mitigation));
        }
        controller->bootstrap();
    } catch (const flowsentinel::action::NftablesError& e) {
        flowsentinel::log::error("nftables controller failed: {}", e.what());
        alert_manager->shutdown();
        flowsentinel::core::shutdown_logger();
        return 1;
    }

    flowsentinel::forensics::ForensicsManager forensics(cfg.forensics, worker_count);
    forensics.start();

    std::unique_ptr<flowsentinel::health::HealthEndpoint> health;
    if (cfg.health.enabled) {
        health.reset(new flowsentinel::health::HealthEndpoint(cfg.health.socket_path, stats));
        try {
            health->start();
            flowsentinel::log::info("health endpoint listening at unix://{}",
                                    cfg.health.socket_path);
        } catch (const flowsentinel::health::HealthError& e) {
            flowsentinel::log::error("health endpoint failed to start: {}", e.what());
            // Non-fatal — daemon keeps running without health. Operator
            // sees the failure in the log and can fix path/permissions.
            health.reset();
        }
    }

    // HandlerFactory: called once per worker. Constructs that worker's
    // detector instances inside its WorkerState slot, then a
    // DetectingHandler holding non-owning pointers to them. The handler
    // is owned by CapturePool; we keep a non-owning handler_ pointer in
    // WorkerState for telemetry walks.
    auto handler_factory =
        [&](std::size_t i) -> std::unique_ptr<flowsentinel::capture::PacketHandler> {
        auto& ws = worker_states[i];
        if (cfg.detection.icmp_flood.enabled) {
            ws.icmp.reset(new flowsentinel::detection::IcmpFloodDetector(
                static_cast<std::uint32_t>(cfg.detection.icmp_flood.threshold_pps),
                std::chrono::seconds(cfg.detection.icmp_flood.window_seconds)));
        }
        if (cfg.detection.syn_flood.enabled) {
            ws.syn.reset(new flowsentinel::detection::SynFloodDetector(
                static_cast<std::uint32_t>(cfg.detection.syn_flood.threshold_pps),
                std::chrono::seconds(cfg.detection.syn_flood.window_seconds)));
        }
        if (cfg.detection.udp_flood.enabled) {
            ws.udp.reset(new flowsentinel::detection::UdpFloodDetector(
                static_cast<std::uint32_t>(cfg.detection.udp_flood.threshold_pps),
                std::chrono::seconds(cfg.detection.udp_flood.window_seconds)));
        }
        if (cfg.detection.sctp_flood.enabled) {
            ws.sctp.reset(new flowsentinel::detection::SctpFloodDetector(
                static_cast<std::uint32_t>(cfg.detection.sctp_flood.threshold_pps),
                std::chrono::seconds(cfg.detection.sctp_flood.window_seconds)));
        }
        std::unique_ptr<DetectingHandler> handler(new DetectingHandler(
            ws.icmp.get(), ws.syn.get(), ws.udp.get(), ws.sctp.get(), traffic_anomaly.get(),
            *alert_manager, *controller, stats, &forensics, i, forensics.buffer_for(i)));
        ws.handler = handler.get();
        return std::unique_ptr<flowsentinel::capture::PacketHandler>(handler.release());
    };

    std::unique_ptr<flowsentinel::capture::CapturePool> pool;
    try {
        if (pcap_file.empty()) {
            pool = flowsentinel::capture::CapturePool::open_live(cfg.capture, handler_factory);
        } else {
            pool = flowsentinel::capture::CapturePool::open_offline(pcap_file, cfg.capture,
                                                                    handler_factory);
        }
    } catch (const flowsentinel::capture::CaptureError& e) {
        flowsentinel::log::error("capture open failed: {}", e.what());
        if (health) {
            health->stop();
        }
        if (alert_manager) {
            alert_manager->shutdown();
        }
        flowsentinel::core::shutdown_logger();
        return 1;
    }

    flowsentinel::engine::ThresholdManager threshold_manager(config_path);
    for (auto& ws : worker_states) {
        threshold_manager.register_icmp_detector(ws.icmp.get());
        threshold_manager.register_syn_detector(ws.syn.get());
        threshold_manager.register_udp_detector(ws.udp.get());
        threshold_manager.register_sctp_detector(ws.sctp.get());
    }
    threshold_manager.register_traffic_anomaly(traffic_anomaly.get());
    threshold_manager.register_controller(controller.get());
    threshold_manager.start();
    g_threshold_manager.store(&threshold_manager, std::memory_order_relaxed);

    // Prometheus exporter — pull-model HTTP /metrics endpoint. Source
    // callback synthesises a MetricsSnapshot by walking the per-worker
    // detector pointers, the controller, and the threshold_manager. No
    // per-component pointers in the exporter; just one callback.
    std::unique_ptr<flowsentinel::observability::PrometheusExporter> exporter;
    if (cfg.prometheus.enabled) {
        auto source = [&]() -> flowsentinel::observability::MetricsSnapshot {
            flowsentinel::observability::MetricsSnapshot s{};
            for (const auto& ws : worker_states) {
                if (ws.handler != nullptr) {
                    s.packets_total += ws.handler->packet_count();
                    s.bytes_total += ws.handler->total_bytes();
                    s.malformed_total += ws.handler->malformed_count();
                    s.icmp_packets += ws.handler->icmp_count();
                    s.tcp_packets += ws.handler->tcp_count();
                    s.udp_packets += ws.handler->udp_count();
                    s.sctp_packets += ws.handler->sctp_count();
                    s.unknown_packets += ws.handler->unknown_count();
                }
                if (ws.icmp != nullptr) {
                    s.icmp_flood_alerts += ws.icmp->alert_count();
                    s.icmp_tracked_sources += ws.icmp->tracked_sources();
                    s.icmp_untracked_overflow += ws.icmp->untracked_count();
                }
                if (ws.syn != nullptr) {
                    s.syn_flood_alerts += ws.syn->alert_count();
                    s.syn_tracked_sources += ws.syn->tracked_sources();
                    s.syn_untracked_overflow += ws.syn->untracked_count();
                }
                if (ws.udp != nullptr) {
                    s.udp_flood_alerts += ws.udp->alert_count();
                    s.udp_tracked_sources += ws.udp->tracked_sources();
                    s.udp_untracked_overflow += ws.udp->untracked_count();
                }
                if (ws.sctp != nullptr) {
                    s.sctp_flood_alerts += ws.sctp->alert_count();
                    s.sctp_tracked_sources += ws.sctp->tracked_sources();
                    s.sctp_untracked_overflow += ws.sctp->untracked_count();
                }
            }
            if (traffic_anomaly) {
                s.traffic_anomaly_alerts = traffic_anomaly->alert_count();
                s.tcp_rsts_seen = traffic_anomaly->tcp_rst_count();
            }
            if (controller) {
                s.mitigation_dry_run = controller->dry_run_count();
                s.mitigation_enforced = controller->enforced_count();
                s.mitigation_whitelisted = controller->whitelisted_count();
                s.mitigation_failed = controller->failed_count();
            }
            s.reload_count = threshold_manager.reload_count();
            s.reload_failures = threshold_manager.reload_failure_count();
            return s;
        };
        exporter.reset(new flowsentinel::observability::PrometheusExporter(
            cfg.prometheus.bind_address, cfg.prometheus.port, source));
        try {
            exporter->start();
            flowsentinel::log::info("prometheus exporter listening at http://{}:{}/metrics",
                                    cfg.prometheus.bind_address, cfg.prometheus.port);
        } catch (const flowsentinel::observability::PrometheusError& e) {
            flowsentinel::log::error("prometheus exporter failed to start: {}", e.what());
            // Non-fatal — daemon keeps running without the exporter.
            exporter.reset();
        }
    }

    // REST control API — same shape as the Prometheus exporter but a
    // smaller, JSON-oriented surface meant for human / deploy-script
    // use (curl, dashboards). Bind defaults to 127.0.0.1.
    std::unique_ptr<flowsentinel::control::RestServer> rest;
    if (cfg.control.enabled) {
        auto status_source = [&]() -> flowsentinel::control::StatusSnapshot {
            flowsentinel::control::StatusSnapshot s{};
            for (const auto& ws : worker_states) {
                if (ws.handler != nullptr) {
                    s.packets_total += ws.handler->packet_count();
                    s.bytes_total += ws.handler->total_bytes();
                    s.alerts_total += ws.handler->total_alerts();
                }
            }
            if (controller) {
                s.mitigation_dry_run = controller->dry_run_count();
                s.mitigation_enforced = controller->enforced_count();
                s.mitigation_whitelisted = controller->whitelisted_count();
                s.mitigation_failed = controller->failed_count();
            }
            return s;
        };
        rest.reset(new flowsentinel::control::RestServer(cfg.control.bind_address, cfg.control.port,
                                                         status_source, controller.get(),
                                                         &threshold_manager));
        try {
            rest->start();
        } catch (const flowsentinel::control::RestError& e) {
            flowsentinel::log::error("rest control api failed to start: {}", e.what());
            rest.reset();
        }
    }

    g_pool.store(pool.get(), std::memory_order_relaxed);
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);
    std::signal(SIGHUP, handle_sighup);

    // Proactive threat-intel blocklist ingestion: load configured feeds
    // and re-load on a timer, pushing each address through the mitigation
    // pipeline (DD-040).
    std::unique_ptr<flowsentinel::intel::ThreatIntelLoader> threat_intel;
    if (cfg.threat_intel.enabled && controller) {
        threat_intel.reset(new flowsentinel::intel::ThreatIntelLoader(
            cfg.threat_intel,
            [&controller](flowsentinel::core::IpV4Addr ip) { controller->try_block(ip); }));
        threat_intel->start();
    }

    // Opt-in DNS-based whitelist resolver (DD-042). A security footgun, so
    // it only runs when hostnames are configured.
    std::unique_ptr<flowsentinel::action::DnsWhitelistResolver> dns_whitelist;
    if (controller && !cfg.mitigation.whitelist_dns.empty()) {
        dns_whitelist.reset(new flowsentinel::action::DnsWhitelistResolver(
            cfg.mitigation.whitelist_dns, cfg.mitigation.whitelist_dns_refresh_seconds,
            *controller));
        dns_whitelist->start();
    }

    // Periodic ban-state flush: persist the active ban set every few
    // seconds so a crash loses at most a few seconds of bans (DD-037).
    // Only runs when a state_file is configured; clean shutdown does a
    // final flush below.
    std::atomic<bool> ban_flusher_stop(false);
    std::thread ban_flusher;
    if (controller && !cfg.mitigation.state_file.empty()) {
        ban_flusher = std::thread([&controller, &ban_flusher_stop]() {
            while (!ban_flusher_stop.load(std::memory_order_relaxed)) {
                for (int k = 0; k < 50 && !ban_flusher_stop.load(std::memory_order_relaxed); ++k) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                }
                if (ban_flusher_stop.load(std::memory_order_relaxed)) {
                    break;
                }
                controller->flush_ban_state();
            }
        });
    }

    flowsentinel::log::info("entering capture loop ({} worker thread(s))", worker_count);
    int exit_code = 0;
    try {
        pool->run();
    } catch (const flowsentinel::capture::CaptureError& e) {
        flowsentinel::log::error("capture loop failed: {}", e.what());
        exit_code = 1;
    }

    g_pool.store(nullptr, std::memory_order_relaxed);
    g_threshold_manager.store(nullptr, std::memory_order_relaxed);
    ban_flusher_stop.store(true, std::memory_order_relaxed);
    if (ban_flusher.joinable()) {
        ban_flusher.join();
    }
    if (controller && !cfg.mitigation.state_file.empty()) {
        controller->flush_ban_state();  // final persist of the active ban set
    }
    if (exporter) {
        exporter->stop();
    }
    threshold_manager.stop();
    if (health) {
        health->stop();
    }
    if (traffic_anomaly) {
        traffic_anomaly->stop();
    }
    if (rest) {
        rest->stop();
    }
    if (dns_whitelist) {
        dns_whitelist->stop();
    }
    if (threat_intel) {
        threat_intel->stop();
    }
    if (webhook_notifier) {
        webhook_notifier->stop();
    }
    forensics.stop();
    if (alert_manager) {
        alert_manager->shutdown();
    }
    // Aggregate per-worker counters into one summary line.
    std::uint64_t agg_packets = 0, agg_bytes = 0, agg_icmp = 0, agg_tcp = 0, agg_udp = 0;
    std::uint64_t agg_sctp = 0, agg_unknown = 0, agg_malformed = 0, agg_alerts = 0;
    for (const auto& ws : worker_states) {
        if (ws.handler == nullptr) {
            continue;
        }
        agg_packets += ws.handler->packet_count();
        agg_bytes += ws.handler->total_bytes();
        agg_icmp += ws.handler->icmp_count();
        agg_tcp += ws.handler->tcp_count();
        agg_udp += ws.handler->udp_count();
        agg_sctp += ws.handler->sctp_count();
        agg_unknown += ws.handler->unknown_count();
        agg_malformed += ws.handler->malformed_count();
        agg_alerts += ws.handler->total_alerts();
    }
    flowsentinel::log::info(
        "captured {} packets ({} bytes) icmp={} tcp={} udp={} sctp={} unknown={} malformed={} "
        "alerts={} mitigation[dry_run={} enforced={} whitelisted={} failed={}]",
        agg_packets, agg_bytes, agg_icmp, agg_tcp, agg_udp, agg_sctp, agg_unknown, agg_malformed,
        agg_alerts, controller->dry_run_count(), controller->enforced_count(),
        controller->whitelisted_count(), controller->failed_count());
    flowsentinel::log::info("flowsentinel shutting down");
    flowsentinel::core::shutdown_logger();
    return exit_code;
}
