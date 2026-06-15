#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "flowsentinel/action/nftables_controller.hpp"
#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/detection/icmp_flood.hpp"
#include "flowsentinel/detection/sctp_flood.hpp"
#include "flowsentinel/detection/syn_flood.hpp"
#include "flowsentinel/detection/traffic_anomaly.hpp"
#include "flowsentinel/detection/udp_flood.hpp"

namespace flowsentinel {
namespace engine {

class ThresholdError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

// Live-reload manager. Owns a small background thread that watches an
// atomic flag. When the flag flips (set by the SIGHUP signal handler via
// `request_reload`), the thread re-parses the config file and applies
// only the fields that are safe to change at runtime:
//
//   - per-detector threshold_pps (RateBasedFloodDetector via atomic store)
//   - traffic_anomaly thresholds (mutex-guarded swap)
//   - mitigation whitelist        (mutex-guarded swap)
//
// Fields that are NOT live-reloadable (and silently ignored by reload):
//   capture.* (interface, snaplen, bpf_filter), logging.*, health.*,
//   mitigation.enforce/nft_table/nft_set, alerting.*. These require
//   tearing down the relevant subsystem and can't be done safely while
//   the capture loop is live. A full restart is the documented path.
//
// Per-source tracking state (sliding windows, blacklist set in the
// kernel) is preserved across reload. Future packets re-evaluate
// naturally against the new thresholds.
//
// Design notes (DD-024):
//   - Signal handler does the minimum amount of work: one atomic store.
//     All actual reload happens on the manager's thread, where calling
//     anything non-async-signal-safe is fine.
//   - If reparse fails (malformed JSON, invalid type, etc.) we keep the
//     current state and increment a failure counter. Loud log line. The
//     daemon does not stop.
//   - Synchronous `reload_now()` exists for unit tests and for the
//     daemon's initial startup validation (we can prove the config is
//     reloadable before the first SIGHUP arrives).
class ThresholdManager {
  public:
    explicit ThresholdManager(std::string config_path);
    ~ThresholdManager();

    ThresholdManager(const ThresholdManager&) = delete;
    ThresholdManager& operator=(const ThresholdManager&) = delete;

    // Component registration — all done at startup, before start(). The
    // pointers are non-owning; callers must keep the components alive
    // for at least as long as the manager.
    //
    // Detectors are registered as a vector because multi-worker capture
    // (DD-026) creates one detector instance per worker thread. A
    // reload must update ALL of them. Single-worker deployments append
    // exactly one pointer per detector type.
    void register_icmp_detector(detection::IcmpFloodDetector* d) {
        if (d != nullptr) {
            icmp_.push_back(d);
        }
    }
    void register_syn_detector(detection::SynFloodDetector* d) {
        if (d != nullptr) {
            syn_.push_back(d);
        }
    }
    void register_udp_detector(detection::UdpFloodDetector* d) {
        if (d != nullptr) {
            udp_.push_back(d);
        }
    }
    void register_sctp_detector(detection::SctpFloodDetector* d) {
        if (d != nullptr) {
            sctp_.push_back(d);
        }
    }
    void register_traffic_anomaly(detection::TrafficAnomalyDetector* d) noexcept {
        traffic_ = d;
    }
    void register_controller(action::NftablesController* c) noexcept {
        controller_ = c;
    }

    // Spawn the watcher thread. Subsequent calls are no-ops.
    void start();

    // Stop the watcher and join. Idempotent.
    void stop() noexcept;

    // Async-signal-safe — just one atomic store. Called from the SIGHUP
    // handler. The actual reload happens on the watcher thread.
    void request_reload() noexcept {
        reload_requested_.store(true, std::memory_order_relaxed);
        // Notify is not async-signal-safe; the watcher thread polls the
        // flag every poll_interval_, which is sufficient for SIGHUP
        // operational cadence.
    }

    // Synchronous reload — used for tests and for startup validation.
    // Returns true on success, false on parse/apply failure.
    bool reload_now();

    std::uint64_t reload_count() const noexcept {
        return reload_count_.load(std::memory_order_relaxed);
    }
    std::uint64_t reload_failure_count() const noexcept {
        return reload_failure_count_.load(std::memory_order_relaxed);
    }

  private:
    void thread_main() noexcept;
    void apply(const core::Config& cfg);

    std::string config_path_;

    std::vector<detection::IcmpFloodDetector*> icmp_;
    std::vector<detection::SynFloodDetector*> syn_;
    std::vector<detection::UdpFloodDetector*> udp_;
    std::vector<detection::SctpFloodDetector*> sctp_;
    detection::TrafficAnomalyDetector* traffic_ = nullptr;
    action::NftablesController* controller_ = nullptr;

    std::atomic<bool> reload_requested_{false};
    std::atomic<std::uint64_t> reload_count_{0};
    std::atomic<std::uint64_t> reload_failure_count_{0};

    std::atomic<bool> running_{false};
    std::thread thread_;
    std::mutex stop_mutex_;
    std::condition_variable stop_cv_;
};

}  // namespace engine
}  // namespace flowsentinel
