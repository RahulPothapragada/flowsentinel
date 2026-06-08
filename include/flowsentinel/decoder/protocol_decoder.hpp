#pragma once

#include <cstddef>
#include <cstdint>

#include "flowsentinel/core/types.hpp"

namespace flowsentinel {
namespace decoder {

// Decode a captured Ethernet frame into a PacketInfo.
//
// On success, fills `out` and returns true. On any failure returns false
// (the caller should treat the packet as malformed and drop it). `out`
// is only touched on success. Failure modes include:
//   - frame too short for an Ethernet header
//   - non-IPv4 ethertype (IPv6, ARP, VLAN — not yet handled)
//   - IPv4 header malformed, wrong version, or shorter than declared
//   - transport header truncated below its minimum size
//
// Hot-path safe per DD-008: noexcept, no allocations, no exceptions
// thrown. Every read is preceded by a bounds check against `cap_len`.
//
// `cap_len` is the number of bytes actually captured (as reported by
// libpcap), not the wire length — buffer access never goes past it.
//
// bool + out-param style instead of std::optional because C++11
// doesn't have std::optional, and we already use this pattern for
// parse_ipv4 / parse_tcp / etc.
bool decode(const core::Timestamp& ts, const std::uint8_t* data, std::size_t cap_len,
            core::PacketInfo& out) noexcept;

}  // namespace decoder
}  // namespace flowsentinel
