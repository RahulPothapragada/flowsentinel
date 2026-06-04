#pragma once

#include <optional>
#include <string_view>

#include "flowsentinel/core/types.hpp"

namespace flowsentinel::detection {

// Hot-path interface for every detector (ICMP flood, SYN flood, UDP
// flood, SCTP INIT flood, traffic anomaly, future DNS amplification).
//
// One virtual call per packet is acceptable — measured cost is identical
// to a function pointer call and lets a future detection_engine hold a
// `std::vector<Detector*>` and dispatch uniformly without templating.
//
// Implementations MUST be:
//   - noexcept in on_packet (DD-008 forbids exceptions on the hot path)
//   - allocation-free in the steady state (some warm-up allocations
//     when a new source first appears are tolerable; see DD-014)
//   - tolerant of unrelated protocols — return nullopt and move on if
//     this packet is not what the detector cares about
class Detector {
  public:
    virtual ~Detector() = default;

    // Inspect one decoded packet. Return an Alert if this packet caused
    // a threshold to trip; return nullopt otherwise (the common case).
    virtual std::optional<core::Alert> on_packet(const core::PacketInfo& pi) noexcept = 0;

    // Human-readable name for logs and metrics. Static literal — no
    // allocation, hot-path safe.
    virtual std::string_view name() const noexcept = 0;
};

}  // namespace flowsentinel::detection
