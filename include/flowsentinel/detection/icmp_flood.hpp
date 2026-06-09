#pragma once

#include "flowsentinel/core/types.hpp"
#include "flowsentinel/detection/rate_based_flood_detector.hpp"

namespace flowsentinel {
namespace detection {

// ICMP flood gate: every ICMP packet counts toward the source's rate.
struct IcmpFloodPredicate {
    static constexpr core::Protocol kProtocol = core::Protocol::kIcmp;
    static constexpr const char* kName = "icmp_flood";

    static bool matches(const core::PacketInfo& pi) noexcept {
        return pi.protocol == core::Protocol::kIcmp;
    }
};

using IcmpFloodDetector = RateBasedFloodDetector<IcmpFloodPredicate>;

}  // namespace detection
}  // namespace flowsentinel
