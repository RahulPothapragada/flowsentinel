#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>

#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/core/types.hpp"

namespace spdlog {
class logger;
}

namespace flowsentinel {
namespace enrich {
class GeoIpEnricher;
}
namespace action {

class WebhookNotifier;

class AlertError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

// Persists Alerts to a JSON-lines file (for SIEM ingest) and emits a
// human-readable warn-level log line via the main logger (which already
// forwards to stdout, the rotating file, and syslog — DD-007).
//
// JSON line schema (one object per line, newline-terminated):
//   timestamp           ISO-8601 UTC, millisecond precision
//   detector            predicate name ("icmp_flood", "syn_flood", ...)
//   detector_protocol   one of "ICMP" | "TCP" | "UDP" | "SCTP"
//   source_ip           dotted-quad
//   dest_ip             dotted-quad
//   observed_rate_pps   uint
//   threshold_pps       uint
//   action              "dry-run" (will become "block" once nftables_controller
//                       lands, see DD-008's mitigation dry-run policy)
//
// Hot-path / cold-path:
//   - Construction is cold: opens the file, throws AlertError on failure.
//   - emit() is hot-path-safe: noexcept, allocation-free formatting
//     into fixed buffers (snprintf into stack arrays). Edge-triggered
//     alerts mean call frequency is low (≤1/s/source typical), so the
//     one disk write per call is acceptable; if measurements show
//     pressure we'd wrap the jsonl sink in spdlog's async_logger.
//   - shutdown() flushes and closes. Called from main before
//     shutdown_logger().
//
// Reuses the main logger only for the human warn-level line — the JSON
// sink is a dedicated spdlog logger with a message-only pattern so the
// raw JSON object lands in the file with no prefix.
class AlertManager {
  public:
    explicit AlertManager(const core::AlertingConfig& cfg);
    ~AlertManager();

    AlertManager(const AlertManager&) = delete;
    AlertManager& operator=(const AlertManager&) = delete;

    // Persist one alert. `detector_name` is the static name from the
    // detector's predicate (e.g. "icmp_flood"). `display_label` is the
    // upper-case label shown in the human log line (e.g. "ICMP_FLOOD").
    // `action` is the mitigation outcome string (e.g. "dry-run",
    // "block", "whitelisted", "block-failed") supplied by the caller
    // after consulting the nftables controller.
    void emit(const char* detector_name, const char* display_label, const char* action,
              const core::Alert& alert) noexcept;

    // Inject an optional GeoIP enricher. When set, every emit() will
    // look up the source IP and append source_country / source_asn /
    // source_asn_org fields to the JSON line (and the human warn-level
    // log). Non-owning; caller keeps the enricher alive for the lifetime
    // of this AlertManager. Pass nullptr to disable.
    void set_enricher(const enrich::GeoIpEnricher* enricher) noexcept {
        enricher_ = enricher;
    }

    // Inject an optional webhook notifier. When set, every emit() forwards
    // the alert JSON to it for asynchronous HTTP delivery (DD-039).
    // Non-owning; caller keeps it alive for this AlertManager's lifetime.
    void set_webhook_notifier(WebhookNotifier* notifier) noexcept {
        webhook_notifier_ = notifier;
    }

    // Drain the dedicated JSON-lines logger. Idempotent.
    void shutdown() noexcept;

    std::uint64_t emitted_count() const noexcept {
        return emitted_.load(std::memory_order_relaxed);
    }

    const std::string& jsonl_path() const noexcept {
        return jsonl_path_;
    }

  private:
    std::shared_ptr<spdlog::logger> jsonl_logger_;
    std::string jsonl_path_;
    std::atomic<std::uint64_t> emitted_{0};
    bool active_ = false;
    const enrich::GeoIpEnricher* enricher_ = nullptr;
    WebhookNotifier* webhook_notifier_ = nullptr;
};

}  // namespace action
}  // namespace flowsentinel
