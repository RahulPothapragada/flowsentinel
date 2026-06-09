#pragma once

#include <cstdint>

#include "flowsentinel/core/types.hpp"
#include "flowsentinel/detection/rate_based_flood_detector.hpp"

namespace flowsentinel {
namespace detection {

// SYN flood gate: TCP segments with SYN set and ACK clear. SYN+ACK is
// the server's reply (DD-017) and must not count; ACK-only and data
// segments belong to established flows.
struct SynFloodPredicate {
    static constexpr core::Protocol kProtocol = core::Protocol::kTcp;
    static constexpr const char* kName = "syn_flood";

    static bool matches(const core::PacketInfo& pi) noexcept {
        if (pi.protocol != core::Protocol::kTcp) {
            return false;
        }
        const std::uint8_t syn_ack = core::TcpFlag::kSyn | core::TcpFlag::kAck;
        return (pi.tcp_flags & syn_ack) == core::TcpFlag::kSyn;
    }
};

using SynFloodDetector = RateBasedFloodDetector<SynFloodPredicate>;

}  // namespace detection
}  // namespace flowsentinel
