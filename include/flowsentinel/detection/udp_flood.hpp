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

// UDP flood detector. Tracks UDP packet rate per source IP using a
// SlidingWindow per source. When the rate over the configured window
// exceeds threshold_pps, emits an Alert.
//
// Unlike SYN flood there is no flag-based gate — every UDP packet from a
// source counts toward that source's rate. The threshold should be set
// well above legitimate DNS / VoIP / game traffic for the deployment.
//
// State bounding, allocation profile, and edge-trigger semantics are
// identical to IcmpFloodDetector / SynFloodDetector (DD-014, DD-016, DD-017).
class UdpFloodDetector : public Detector {
  public:
    static constexpr std::size_t kDefaultMaxSources = 100;

    UdpFloodDetector(std::uint32_t threshold_pps, std::chrono::milliseconds window,
                     std::size_t window_buckets = 10,
                     std::size_t max_tracked_sources = kDefaultMaxSources);

    bool on_packet(const core::PacketInfo& pi, core::Alert& out_alert) noexcept override;

    const char* name() const noexcept override {
        return "udp_flood";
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
