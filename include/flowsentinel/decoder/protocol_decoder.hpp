#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>

#include "flowsentinel/core/types.hpp"

namespace flowsentinel::decoder {

// Decode a captured Ethernet frame into a PacketInfo.
//
// Returns std::nullopt on any failure — the caller should treat that as
// "malformed packet, drop it". Failures include:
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
std::optional<core::PacketInfo> decode(const core::Timestamp& ts, const std::uint8_t* data,
                                       std::size_t cap_len) noexcept;

}  // namespace flowsentinel::decoder
