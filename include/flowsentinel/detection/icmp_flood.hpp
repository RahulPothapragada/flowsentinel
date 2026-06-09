#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <unordered_map>

#include "flowsentinel/core/types.hpp"
#include "flowsentinel/detection/base_detector.hpp"
#include "flowsentinel/utils/sliding_window.hpp"

namespace flowsentinel {
namespace detection {

// ICMP flood detector. Tracks ICMP packet rate per source IP using a
// SlidingWindow per source. When rate over the configured window
// exceeds threshold_pps, emits an Alert.
//
// State is bounded by max_tracked_sources (DD-008). When the map is at
// capacity and a new source arrives, the new source is ignored and the
// untracked_count counter increments — the operator can see this in
// metrics and either raise the cap or accept it. This is the v1
// strategy; the full LRU upgrade is in DD-014.
//
// Allocation profile:
//   - Lookups for known sources: zero allocation, ~O(1) hash.
//   - Inserts for new sources: one allocation per source (until the cap
//     is reached). Sustained at steady state.
//   - Non-ICMP packets: zero allocation, immediate false return.
class IcmpFloodDetector : public Detector {
  public:
    // Mentor's spec for the Jio deployment: fewer than 100 concurrent
    // distinct source IPs in the active blacklist set. The detector
    // tracking map is sized to match (DD-016). If a future deployment
    // sees more sources, this cap should rise — and the operator will
    // see untracked_count climbing in metrics, which is the signal.
    static constexpr std::size_t kDefaultMaxSources = 100;

    IcmpFloodDetector(std::uint32_t threshold_pps, std::chrono::milliseconds window,
                      std::size_t window_buckets = 10,
                      std::size_t max_tracked_sources = kDefaultMaxSources);

    bool on_packet(const core::PacketInfo& pi, core::Alert& out_alert) noexcept override;

    const char* name() const noexcept override {
        return "icmp_flood";
    }

    // Telemetry — useful for tests and for periodic operational logging.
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
    // Per-source state: sliding-window counter plus an edge-trigger flag
    // so we alert once when the rate first crosses up through threshold,
    // not on every subsequent packet while we're already above it.
    struct SourceState {
        utils::SlidingWindow window;
        bool is_alerting;

        SourceState(std::chrono::milliseconds w, std::size_t buckets)
            : window(w, buckets), is_alerting(false) {}
    };

    std::uint32_t threshold_pps_;
    std::chrono::milliseconds window_;
    std::size_t window_buckets_;
    std::size_t max_tracked_sources_;
    std::unordered_map<core::IpV4Addr, SourceState> sources_;
    std::uint64_t alert_count_ = 0;
    std::uint64_t untracked_count_ = 0;
};

}  // namespace detection
}  // namespace flowsentinel
