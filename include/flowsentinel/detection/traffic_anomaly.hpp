#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "flowsentinel/action/alert_manager.hpp"
#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/core/types.hpp"
#include "flowsentinel/health/health_endpoint.hpp"

namespace flowsentinel {
namespace detection {

// Counters parsed from /proc/net/dev for one interface. Drops and errors
// come from the rx and tx columns combined — a NIC dropping packets on
// receive and a daemon dropping on send are both legitimate signals.
struct InterfaceCounters {
    std::uint64_t rx_drops = 0;
    std::uint64_t tx_drops = 0;
    std::uint64_t rx_errors = 0;
    std::uint64_t tx_errors = 0;

    std::uint64_t total_drops() const noexcept {
        return rx_drops + tx_drops;
    }
    std::uint64_t total_errors() const noexcept {
        return rx_errors + tx_errors;
    }
};

class TrafficAnomalyError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

// Poll-based detector for interface-level anomalies. Unlike the per-source
// flood detectors, this one observes aggregate state — NIC counters from
// /proc/net/dev and atomic counters from the capture path — and emits an
// alert when any of four thresholds trip in a window:
//
//   1. packet_drop_threshold     — delta of rx+tx drops between polls
//   2. packet_error_threshold    — delta of rx+tx errors between polls
//   3. conn_failure_threshold    — delta of TCP RSTs (hot-path counter)
//   4. traffic_spike_multiplier  — current-window packet count exceeds
//                                  rolling baseline by the configured factor
//
// Design notes (DD-023):
//   - Runs on its own thread. Wakes every window_seconds, snapshots
//     /proc/net/dev + atomics, computes deltas, fires alerts.
//   - Bypasses the nftables controller. Interface-level anomalies have no
//     per-source target to blacklist; the action string in the JSON alert
//     is "alert-only" so operators see the signal without any mitigation
//     attempt.
//   - Test-injectable proc reader so unit tests don't depend on the host's
//     /proc/net/dev contents.
//   - First poll establishes baseline (no alerts fire). Subsequent polls
//     compare against the previous snapshot.
class TrafficAnomalyDetector {
  public:
    // Callback signature: read counters for `interface_name` into `out`,
    // return true on success. Default implementation parses /proc/net/dev.
    using ProcReader = std::function<bool(const std::string&, InterfaceCounters&)>;

    // Production constructor: uses the default /proc/net/dev reader.
    TrafficAnomalyDetector(const core::TrafficAnomalyConfig& cfg, std::string interface_name,
                           const health::Stats& shared_stats, action::AlertManager& alert_manager);

    // Test constructor: caller supplies the proc reader.
    TrafficAnomalyDetector(const core::TrafficAnomalyConfig& cfg, std::string interface_name,
                           const health::Stats& shared_stats, action::AlertManager& alert_manager,
                           ProcReader proc_reader);

    ~TrafficAnomalyDetector();

    TrafficAnomalyDetector(const TrafficAnomalyDetector&) = delete;
    TrafficAnomalyDetector& operator=(const TrafficAnomalyDetector&) = delete;

    // Spawn the polling thread. No-op if config has enabled=false. Safe
    // to call once. Subsequent calls are ignored.
    void start();

    // Stop the polling thread and join. Idempotent.
    void stop() noexcept;

    // Hot-path: called by the decoder/handler when a TCP RST is observed.
    // One atomic increment.
    void note_tcp_rst() noexcept {
        tcp_rsts_.fetch_add(1, std::memory_order_relaxed);
    }

    // For tests + the system test driver: do one poll cycle synchronously.
    // Returns the number of alerts emitted by this call.
    int poll_once();

    // Live update of thresholds without restarting the daemon. Called by
    // ThresholdManager on SIGHUP. Polling-thread reads cfg_ under a mutex
    // so the swap is atomic from its perspective. Baseline state (last
    // counters, packet history) is preserved across reload.
    void reconfigure(const core::TrafficAnomalyConfig& new_cfg) noexcept;

    std::uint64_t alert_count() const noexcept {
        return alerts_fired_.load(std::memory_order_relaxed);
    }
    std::uint64_t tcp_rst_count() const noexcept {
        return tcp_rsts_.load(std::memory_order_relaxed);
    }

  private:
    void thread_main() noexcept;
    void emit_alert(const char* detector_name, const char* display_label, std::uint64_t observed,
                    std::uint64_t threshold) noexcept;

    mutable std::mutex cfg_mutex_;
    core::TrafficAnomalyConfig cfg_;
    std::string interface_;
    const health::Stats& shared_stats_;
    action::AlertManager& alert_manager_;
    ProcReader proc_reader_;

    std::atomic<std::uint64_t> tcp_rsts_{0};
    std::atomic<std::uint64_t> alerts_fired_{0};
    std::atomic<bool> running_{false};

    // State accessed only from the polling thread (or single-threaded
    // test driver). No synchronisation required.
    bool have_baseline_ = false;
    InterfaceCounters last_counters_{};
    std::uint64_t last_packets_ = 0;
    std::uint64_t last_rsts_ = 0;
    std::vector<std::uint64_t> packet_rate_history_;

    std::thread thread_;
    std::mutex stop_mutex_;
    std::condition_variable stop_cv_;
};

}  // namespace detection
}  // namespace flowsentinel
