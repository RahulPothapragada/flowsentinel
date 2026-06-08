#pragma once

#include <cstddef>
#include <cstdint>

#include "flowsentinel/decoder/byteorder.hpp"

namespace flowsentinel {
namespace decoder {

constexpr std::size_t kUdpHeaderLen = 8;

struct UdpHeaderView {
    std::uint16_t source_port;
    std::uint16_t dest_port;
};

inline bool parse_udp(const std::uint8_t* data, std::size_t available,
                      UdpHeaderView& out) noexcept {
    if (available < kUdpHeaderLen) {
        return false;
    }
    out.source_port = detail::read_u16_be(data + 0);
    out.dest_port = detail::read_u16_be(data + 2);
    return true;
}

}  // namespace decoder
}  // namespace flowsentinel
