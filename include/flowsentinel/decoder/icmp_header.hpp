#pragma once

#include <cstddef>
#include <cstdint>

namespace flowsentinel {
namespace decoder {

// Minimum ICMP header is 4 bytes (type, code, 16-bit checksum). Beyond
// that the layout varies per ICMP type; we don't need it for flood
// detection — we only need to know it's ICMP and that the source/dest
// IPs (which live in the IP header) are real.
constexpr std::size_t kIcmpMinHeaderLen = 4;

struct IcmpHeaderView {
    std::uint8_t type;
    std::uint8_t code;
};

inline bool parse_icmp(const std::uint8_t* data, std::size_t available,
                       IcmpHeaderView& out) noexcept {
    if (available < kIcmpMinHeaderLen) {
        return false;
    }
    out.type = data[0];
    out.code = data[1];
    return true;
}

}  // namespace decoder
}  // namespace flowsentinel
