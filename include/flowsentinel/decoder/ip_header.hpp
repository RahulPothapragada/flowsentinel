#pragma once

#include <cstddef>
#include <cstdint>

#include "flowsentinel/decoder/byteorder.hpp"

namespace flowsentinel {
namespace decoder {

constexpr std::size_t kIpv4MinHeaderLen = 20;

struct IpHeaderView {
    std::size_t header_length;  // bytes; from the IHL field
    std::uint16_t total_length;
    std::uint8_t protocol;
    std::uint32_t source_ip;  // host byte order
    std::uint32_t dest_ip;    // host byte order
};

// Parse an IPv4 header into `out`. Returns false if:
//   - fewer than 20 bytes available
//   - version != 4
//   - IHL < 5 (impossible)
//   - declared header length exceeds available bytes
// noexcept, hot-path safe.
inline bool parse_ipv4(const std::uint8_t* data, std::size_t available,
                       IpHeaderView& out) noexcept {
    if (available < kIpv4MinHeaderLen) {
        return false;
    }
    const std::uint8_t version_ihl = data[0];
    const std::uint8_t version = version_ihl >> 4;
    const std::uint8_t ihl = version_ihl & 0x0F;
    if (version != 4 || ihl < 5) {
        return false;
    }
    const std::size_t header_length = static_cast<std::size_t>(ihl) * 4;
    if (available < header_length) {
        return false;
    }

    out.header_length = header_length;
    out.total_length = detail::read_u16_be(data + 2);
    out.protocol = data[9];
    out.source_ip = detail::read_u32_be(data + 12);
    out.dest_ip = detail::read_u32_be(data + 16);
    return true;
}

}  // namespace decoder
}  // namespace flowsentinel
