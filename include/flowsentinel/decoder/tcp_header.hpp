#pragma once

#include <cstddef>
#include <cstdint>

#include "flowsentinel/decoder/byteorder.hpp"

namespace flowsentinel {
namespace decoder {

constexpr std::size_t kTcpMinHeaderLen = 20;

struct TcpHeaderView {
    std::uint16_t source_port;
    std::uint16_t dest_port;
    std::uint8_t flags;  // FIN/SYN/RST/PSH/ACK/URG/ECE/CWR bitmask
};

// Parse a TCP header. Returns false if fewer than kTcpMinHeaderLen bytes
// are available. We deliberately do not validate data offset against
// `available` — the data offset bounds matter only for payload parsing,
// which is not on this path.
inline bool parse_tcp(const std::uint8_t* data, std::size_t available,
                      TcpHeaderView& out) noexcept {
    if (available < kTcpMinHeaderLen) {
        return false;
    }
    out.source_port = detail::read_u16_be(data + 0);
    out.dest_port = detail::read_u16_be(data + 2);
    out.flags = data[13];
    return true;
}

}  // namespace decoder
}  // namespace flowsentinel
