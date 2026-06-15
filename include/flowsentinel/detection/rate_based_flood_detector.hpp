#pragma once

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <unordered_map>
#include <utility>

#include "flowsentinel/core/types.hpp"
#include "flowsentinel/detection/base_detector.hpp"
#include "flowsentinel/utils/sliding_window.hpp"

namespace flowsentinel {
namespace detection {

// Common implementation for every per-source rate-based flood detector
// (ICMP, SYN, UDP, SCTP-INIT). Behaviour is identical across all four —
// the only thing that varies is:
//
//   1. The per-packet gate (which packets count toward the source's rate).
//   2. The protocol stamped on emitted Alerts.
//   3. The human-readable detector name for logs and metrics.
//
// All three are supplied by the `Predicate` template parameter, which is
// a stateless type exposing:
//
//   - static bool matches(const core::PacketInfo& pi) noexcept
//   - static constexpr core::Protocol kProtocol      (alert.detector_protocol)
//   - static constexpr const char*    kName          (e.g. "icmp_flood")
//
// Because the predicate type is stateless and its methods are static, the
// compiler inlines the call into `on_packet` — no virtual indirection
// past the one already incurred by the Detector base, no allocation, no
// runtime branch for protocol selection.
//
// Hot-path properties (DD-008):
//   - noexcept end-to-end
//   - zero allocation in steady state (allocs only when a new source
//     first appears, capped at max_tracked_sources)
//   - bounded state: refuse-new policy at the cap (DD-014); the
//     `untracked_count` counter is the operator's signal to raise it
//
// Alert semantics: edge-triggered. One Alert per source per upward
// crossing of the threshold. The source re-arms once its rate drops back
// below threshold (DD-014).
template <typename Predicate>
class RateBasedFloodDetector : public Detector {
  public:
    static constexpr std::size_t kDefaultMaxSources = 100;

    RateBasedFloodDetector(std::uint32_t threshold_pps, std::chrono::milliseconds window,
                           std::size_t window_buckets = 10,
                           std::size_t max_tracked_sources = kDefaultMaxSources)
        : threshold_pps_(threshold_pps),
          window_(window),
          window_buckets_(window_buckets),
          max_tracked_sources_(max_tracked_sources) {
        sources_.reserve(max_tracked_sources_);
    }

    bool on_packet(const core::PacketInfo& pi, core::Alert& out_alert) noexcept override {
        if (!Predicate::matches(pi)) {
            return false;
        }

        auto it = sources_.find(pi.source_ip);
        if (it == sources_.end()) {
            if (sources_.size() >= max_tracked_sources_) {
                ++untracked_count_;
                return false;
            }
            it = sources_
                     .emplace(std::piecewise_construct, std::forward_as_tuple(pi.source_ip),
                              std::forward_as_tuple(window_, window_buckets_))
                     .first;
        }
        SourceState& state = it->second;
        state.window.record(pi.timestamp);

        const double rate = state.window.rate_per_second(pi.timestamp);
        // One atomic relaxed load per packet — threshold can be updated
        // by ThresholdManager via reconfigure() without restarting the
        // daemon. The load is essentially free; the reload write happens
        // at most once per SIGHUP.
        const std::uint32_t threshold = threshold_pps_.load(std::memory_order_relaxed);
        const bool over_threshold = rate >= static_cast<double>(threshold);

        if (!over_threshold) {
            state.is_alerting = false;
            return false;
        }

        if (state.is_alerting) {
            return false;
        }

        state.is_alerting = true;
        ++alert_count_;
        out_alert = core::Alert{};
        out_alert.timestamp = pi.timestamp;
        out_alert.source_ip = pi.source_ip;
        out_alert.dest_ip = pi.dest_ip;
        out_alert.observed_rate_pps = static_cast<std::uint32_t>(rate);
        out_alert.threshold_pps = threshold;
        out_alert.detector_protocol = Predicate::kProtocol;
        return true;
    }

    // Live update of the threshold without restarting the daemon. Called
    // by ThresholdManager on SIGHUP reload. Per-source tracking state is
    // preserved; the next packet from each source naturally re-evaluates
    // against the new threshold via the atomic load in on_packet.
    void reconfigure(std::uint32_t new_threshold_pps) noexcept {
        threshold_pps_.store(new_threshold_pps, std::memory_order_relaxed);
    }

    std::uint32_t threshold_pps() const noexcept {
        return threshold_pps_.load(std::memory_order_relaxed);
    }

    const char* name() const noexcept override {
        return Predicate::kName;
    }

    std::uint64_t alert_count() const noexcept {
        return alert_count_;
    }
    std::uint64_t untracked_count() const noexcept {
        return untracked_count_;
    }
    std::size_t tracked_sources() const noexcept {
        return sources_.size();
    }

  private:
    struct SourceState {
        utils::SlidingWindow window;
        bool is_alerting;

        SourceState(std::chrono::milliseconds w, std::size_t buckets)
            : window(w, buckets), is_alerting(false) {}
    };

    std::atomic<std::uint32_t> threshold_pps_;
    std::chrono::milliseconds window_;
    std::size_t window_buckets_;
    std::size_t max_tracked_sources_;
    std::unordered_map<core::IpV4Addr, SourceState> sources_;
    std::uint64_t alert_count_ = 0;
    std::uint64_t untracked_count_ = 0;
};

// C++11 ODR-use definition for the static constexpr member. Required so
// taking the address (or default-argument resolution in some contexts)
// is well-formed; the compiler still treats reads as constant. C++17
// would let us drop this with inline-variable semantics; see DD-015.
template <typename Predicate>
constexpr std::size_t RateBasedFloodDetector<Predicate>::kDefaultMaxSources;

}  // namespace detection
}  // namespace flowsentinel
