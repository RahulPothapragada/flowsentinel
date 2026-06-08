#pragma once

#include <cstdint>

// Inline big-endian byte readers used by every protocol header parser in
// this directory. Network byte order is big-endian; hosts vary. Doing the
// shift explicitly avoids both endian.h portability quirks and the
// type-punning issues of memcpy + ntohl.
//
// Hot-path safe: `constexpr` so the compiler eliminates the calls; no
// branches; no allocations.
namespace flowsentinel {
namespace decoder {
namespace detail {

constexpr std::uint16_t read_u16_be(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8) | p[1]);
}

constexpr std::uint32_t read_u32_be(const std::uint8_t* p) noexcept {
    return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]);
}

}  // namespace detail
}  // namespace decoder
}  // namespace flowsentinel
