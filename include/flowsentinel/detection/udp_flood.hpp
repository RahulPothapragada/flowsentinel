#pragma once

#include "flowsentinel/core/types.hpp"
#include "flowsentinel/detection/rate_based_flood_detector.hpp"

namespace flowsentinel {
namespace detection {

// UDP flood gate: every UDP packet counts. No flag-based discrimination —
// UDP has no equivalent of TCP SYN, and SCTP's INIT-vs-DATA distinction
// doesn't apply.
struct UdpFloodPredicate {
    static constexpr core::Protocol kProtocol = core::Protocol::kUdp;
    static constexpr const char* kName = "udp_flood";

    static bool matches(const core::PacketInfo& pi) noexcept {
        return pi.protocol == core::Protocol::kUdp;
    }
};

using UdpFloodDetector = RateBasedFloodDetector<UdpFloodPredicate>;

}  // namespace detection
}  // namespace flowsentinel
