#include "flowsentinel/detection/traffic_anomaly.hpp"

#include <fstream>
#include <sstream>
#include <utility>

#include "flowsentinel/core/log.hpp"

namespace flowsentinel {
namespace detection {

namespace {

// Default /proc/net/dev reader. Format (one line per interface):
//   "    eth0: rx_bytes rx_packets rx_errs rx_drop rx_fifo rx_frame rx_compressed rx_multicast
//          tx_bytes tx_packets tx_errs tx_drop tx_fifo tx_colls tx_carrier tx_compressed"
// We only care about rx_errs, rx_drop, tx_errs, tx_drop.
bool read_proc_net_dev(const std::string& interface, InterfaceCounters& out) {
    std::ifstream stream("/proc/net/dev");
    if (!stream.is_open()) {
        return false;
    }
    std::string line;
    // Skip two header lines.
    std::getline(stream, line);
    std::getline(stream, line);
    while (std::getline(stream, line)) {
        const auto colon = line.find(':');
        if (colon == std::string::npos) {
            continue;
        }
        std::string ifname = line.substr(0, colon);
        const auto first = ifname.find_first_not_of(" \t");
        if (first == std::string::npos) {
            continue;
        }
        ifname = ifname.substr(first);
        if (ifname != interface) {
            continue;
        }
        std::istringstream iss(line.substr(colon + 1));
        std::uint64_t rx_bytes = 0, rx_packets = 0, rx_errs = 0, rx_drop = 0, rx_fifo = 0,
                      rx_frame = 0, rx_compr = 0, rx_mcast = 0;
        std::uint64_t tx_bytes = 0, tx_packets = 0, tx_errs = 0, tx_drop = 0, tx_fifo = 0,
                      tx_colls = 0, tx_carrier = 0, tx_compr = 0;
        iss >> rx_bytes >> rx_packets >> rx_errs >> rx_drop >> rx_fifo >> rx_frame >> rx_compr >>
            rx_mcast >> tx_bytes >> tx_packets >> tx_errs >> tx_drop >> tx_fifo >> tx_colls >>
            tx_carrier >> tx_compr;
        if (!iss) {
            return false;
        }
        out.rx_drops = rx_drop;
        out.tx_drops = tx_drop;
        out.rx_errors = rx_errs;
        out.tx_errors = tx_errs;
        return true;
    }
    return false;
}

constexpr std::size_t kBaselineWindowCount = 10;
constexpr std::size_t kSpikeMinSamples = 3;

}  // namespace

TrafficAnomalyDetector::TrafficAnomalyDetector(const core::TrafficAnomalyConfig& cfg,
                                               std::string interface_name,
                                               const health::Stats& shared_stats,
                                               action::AlertManager& alert_manager)
    : TrafficAnomalyDetector(cfg, std::move(interface_name), shared_stats, alert_manager,
                             &read_proc_net_dev) {}

TrafficAnomalyDetector::TrafficAnomalyDetector(const core::TrafficAnomalyConfig& cfg,
                                               std::string interface_name,
                                               const health::Stats& shared_stats,
                                               action::AlertManager& alert_manager,
                                               ProcReader proc_reader)
    : cfg_(cfg),
      interface_(std::move(interface_name)),
      shared_stats_(shared_stats),
      alert_manager_(alert_manager),
      proc_reader_(std::move(proc_reader)) {
    packet_rate_history_.reserve(kBaselineWindowCount);
}

TrafficAnomalyDetector::~TrafficAnomalyDetector() {
    stop();
}

void TrafficAnomalyDetector::start() {
    core::TrafficAnomalyConfig snap;
    {
        std::lock_guard<std::mutex> lk(cfg_mutex_);
        if (!cfg_.enabled) {
            return;
        }
        snap = cfg_;
    }
    if (running_.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    log::info(
        "traffic_anomaly detector: interface={} window={}s drop_threshold={} "
        "error_threshold={} spike_x={} conn_failure_threshold={}",
        interface_, snap.window_seconds, snap.packet_drop_threshold, snap.packet_error_threshold,
        snap.traffic_spike_multiplier, snap.conn_failure_threshold);
    thread_ = std::thread(&TrafficAnomalyDetector::thread_main, this);
}

void TrafficAnomalyDetector::stop() noexcept {
    if (!running_.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    {
        std::lock_guard<std::mutex> lk(stop_mutex_);
        // Just need to wake the cv; flag already flipped.
    }
    stop_cv_.notify_all();
    if (thread_.joinable()) {
        thread_.join();
    }
}

void TrafficAnomalyDetector::emit_alert(const char* detector_name, const char* display_label,
                                        std::uint64_t observed, std::uint64_t threshold) noexcept {
    core::Alert alert{};
    alert.timestamp = std::chrono::system_clock::now();
    alert.source_ip = 0;
    alert.dest_ip = 0;
    alert.observed_rate_pps = static_cast<std::uint32_t>(observed);
    alert.threshold_pps = static_cast<std::uint32_t>(threshold);
    alert.detector_protocol = core::Protocol::kUnknown;
    // Bypass the controller — there's no per-source IP to blacklist for
    // interface-level anomalies. The "alert-only" action string is what
    // SIEM rules pivot on to distinguish observation from mitigation.
    alert_manager_.emit(detector_name, display_label, "alert-only", alert);
    alerts_fired_.fetch_add(1, std::memory_order_relaxed);
}

void TrafficAnomalyDetector::reconfigure(const core::TrafficAnomalyConfig& new_cfg) noexcept {
    std::lock_guard<std::mutex> lk(cfg_mutex_);
    // Preserve enabled flag from constructor — operators can't flip the
    // detector on/off mid-run via reload. window_seconds is also frozen
    // because the polling thread's wait interval was captured at start().
    const bool was_enabled = cfg_.enabled;
    const int orig_window = cfg_.window_seconds;
    cfg_ = new_cfg;
    cfg_.enabled = was_enabled;
    cfg_.window_seconds = orig_window;
}

int TrafficAnomalyDetector::poll_once() {
    // Snapshot of config under lock so we don't tear during the poll
    // even if reconfigure() fires concurrently.
    core::TrafficAnomalyConfig cfg_snapshot;
    {
        std::lock_guard<std::mutex> lk(cfg_mutex_);
        cfg_snapshot = cfg_;
    }
    int fired = 0;
    InterfaceCounters cur{};
    if (!proc_reader_(interface_, cur)) {
        // Reader failed — interface gone, /proc not readable, etc. We
        // don't want to spam the log every window; the first time it
        // happens after a successful read would have us reset baseline.
        have_baseline_ = false;
        return 0;
    }

    const std::uint64_t cur_packets = shared_stats_.packets.load(std::memory_order_relaxed);
    const std::uint64_t cur_rsts = tcp_rsts_.load(std::memory_order_relaxed);

    if (!have_baseline_) {
        last_counters_ = cur;
        last_packets_ = cur_packets;
        last_rsts_ = cur_rsts;
        have_baseline_ = true;
        return 0;
    }

    const std::uint64_t drop_delta = cur.total_drops() - last_counters_.total_drops();
    const std::uint64_t err_delta = cur.total_errors() - last_counters_.total_errors();
    const std::uint64_t pkt_delta = cur_packets - last_packets_;
    const std::uint64_t rst_delta = cur_rsts - last_rsts_;

    if (cfg_snapshot.packet_drop_threshold > 0 &&
        drop_delta > static_cast<std::uint64_t>(cfg_snapshot.packet_drop_threshold)) {
        emit_alert("traffic_anomaly_drops", "TRAFFIC_DROPS", drop_delta,
                   static_cast<std::uint64_t>(cfg_snapshot.packet_drop_threshold));
        ++fired;
    }
    if (cfg_snapshot.packet_error_threshold > 0 &&
        err_delta > static_cast<std::uint64_t>(cfg_snapshot.packet_error_threshold)) {
        emit_alert("traffic_anomaly_errors", "TRAFFIC_ERRORS", err_delta,
                   static_cast<std::uint64_t>(cfg_snapshot.packet_error_threshold));
        ++fired;
    }
    if (cfg_snapshot.conn_failure_threshold > 0 &&
        rst_delta > static_cast<std::uint64_t>(cfg_snapshot.conn_failure_threshold)) {
        emit_alert("traffic_anomaly_conn_failures", "CONN_FAILURES", rst_delta,
                   static_cast<std::uint64_t>(cfg_snapshot.conn_failure_threshold));
        ++fired;
    }

    if (cfg_snapshot.traffic_spike_multiplier > 0.0) {
        if (packet_rate_history_.size() >= kSpikeMinSamples) {
            std::uint64_t sum = 0;
            for (std::uint64_t v : packet_rate_history_) {
                sum += v;
            }
            const double baseline =
                static_cast<double>(sum) / static_cast<double>(packet_rate_history_.size());
            if (baseline > 0.0 &&
                static_cast<double>(pkt_delta) > baseline * cfg_snapshot.traffic_spike_multiplier) {
                emit_alert(
                    "traffic_anomaly_spike", "TRAFFIC_SPIKE", pkt_delta,
                    static_cast<std::uint64_t>(baseline * cfg_snapshot.traffic_spike_multiplier));
                ++fired;
            }
        }
        packet_rate_history_.push_back(pkt_delta);
        if (packet_rate_history_.size() > kBaselineWindowCount) {
            packet_rate_history_.erase(packet_rate_history_.begin());
        }
    }

    last_counters_ = cur;
    last_packets_ = cur_packets;
    last_rsts_ = cur_rsts;
    return fired;
}

void TrafficAnomalyDetector::thread_main() noexcept {
    int window_secs = 10;
    {
        std::lock_guard<std::mutex> lk(cfg_mutex_);
        window_secs = cfg_.window_seconds > 0 ? cfg_.window_seconds : 10;
    }
    const auto window = std::chrono::seconds(window_secs);
    while (running_.load(std::memory_order_acquire)) {
        try {
            poll_once();
        } catch (...) {
            // Hot-path-adjacent: a parser exception must not take down
            // the polling thread. Operator sees alerts stop firing.
        }
        std::unique_lock<std::mutex> lk(stop_mutex_);
        stop_cv_.wait_for(lk, window, [this] { return !running_.load(std::memory_order_acquire); });
    }
}

}  // namespace detection
}  // namespace flowsentinel
