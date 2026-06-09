#pragma once

#include "flowsentinel/core/types.hpp"
#include "flowsentinel/detection/rate_based_flood_detector.hpp"

namespace flowsentinel {
namespace detection {

// SCTP-INIT flood gate: only SCTP packets whose first chunk is INIT
// (connection setup, the abuse vector — DD-019). DATA / SACK / HEARTBEAT
// chunks on established associations are legitimate signalling and must
// not count.
struct SctpFloodPredicate {
    static constexpr core::Protocol kProtocol = core::Protocol::kSctp;
    static constexpr const char* kName = "sctp_flood";

    static bool matches(const core::PacketInfo& pi) noexcept {
        return pi.protocol == core::Protocol::kSctp && pi.sctp_has_init;
    }
};

using SctpFloodDetector = RateBasedFloodDetector<SctpFloodPredicate>;

}  // namespace detection
}  // namespace flowsentinel
