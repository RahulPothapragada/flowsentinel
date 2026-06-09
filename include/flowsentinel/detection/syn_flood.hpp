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

// SYN flood detector. Tracks the rate of TCP SYN-only segments per source
// IP using a SlidingWindow per source. When the rate over the configured
// window exceeds threshold_pps, emits an Alert.
//
// What counts as a "SYN-only" segment: SYN flag set, ACK flag NOT set.
// That distinguishes the initial half-open SYN (the abuse vector) from
// SYN+ACK (the server response) and from established-flow segments.
// Every other TCP packet — and every non-TCP packet — is ignored at zero
// cost.
//
// State bounding, allocation profile, and edge-trigger semantics are
// identical to IcmpFloodDetector (see DD-014, DD-016).
class SynFloodDetector : public Detector {
  public:
    static constexpr std::size_t kDefaultMaxSources = 100;

    SynFloodDetector(std::uint32_t threshold_pps, std::chrono::milliseconds window,
                     std::size_t window_buckets = 10,
                     std::size_t max_tracked_sources = kDefaultMaxSources);

    bool on_packet(const core::PacketInfo& pi, core::Alert& out_alert) noexcept override;

    const char* name() const noexcept override {
        return "syn_flood";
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
