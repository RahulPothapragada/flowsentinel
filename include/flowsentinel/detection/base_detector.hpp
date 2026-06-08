#pragma once

#include "flowsentinel/core/types.hpp"

namespace flowsentinel {
namespace detection {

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
//   - tolerant of unrelated protocols — return false and move on if
//     this packet is not what the detector cares about
class Detector {
  public:
    virtual ~Detector() = default;

    // Inspect one decoded packet. If the packet caused a threshold to
    // trip, fill `out_alert` and return true. Otherwise return false
    // (the common case) — `out_alert` is then untouched.
    //
    // bool + out-param style instead of std::optional because C++11
    // doesn't have std::optional. Same call-site semantics, slightly
    // more verbose at the use site.
    virtual bool on_packet(const core::PacketInfo& pi, core::Alert& out_alert) noexcept = 0;

    // Human-readable name for logs and metrics. Static literal — no
    // allocation, hot-path safe.
    virtual const char* name() const noexcept = 0;
};

}  // namespace detection
}  // namespace flowsentinel
