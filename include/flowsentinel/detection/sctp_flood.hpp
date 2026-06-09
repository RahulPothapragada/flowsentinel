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

// SCTP INIT flood detector. Tracks the rate of SCTP packets whose first
// chunk is an INIT (the analogue of a TCP SYN — connection setup) per
// source IP. When the per-source rate exceeds threshold_pps, emits an
// Alert.
//
// SCTP carries telecom signalling (Diameter, SIGTRAN). An INIT flood
// exhausts association-setup state on signalling gateways the same way a
// SYN flood exhausts socket state on a server. Subsequent SCTP chunks
// (DATA, SACK, HEARTBEAT, etc.) belong to established associations and
// must NOT count toward this detector — they are the legitimate traffic
// shape, not the attack.
//
// The decoder sets `pi.sctp_has_init = true` when the first chunk in the
// SCTP packet is INIT (DD-013); this detector trusts that flag.
//
// State bounding, allocation profile, and edge-trigger semantics are
// identical to the other flood detectors (DD-014, DD-017, DD-018).
class SctpFloodDetector : public Detector {
  public:
    static constexpr std::size_t kDefaultMaxSources = 100;

    SctpFloodDetector(std::uint32_t threshold_pps, std::chrono::milliseconds window,
                      std::size_t window_buckets = 10,
                      std::size_t max_tracked_sources = kDefaultMaxSources);

    bool on_packet(const core::PacketInfo& pi, core::Alert& out_alert) noexcept override;

    const char* name() const noexcept override {
        return "sctp_flood";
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
