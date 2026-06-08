#pragma once

#include <cstddef>
#include <cstdint>

#include "flowsentinel/decoder/byteorder.hpp"

namespace flowsentinel {
namespace decoder {

// SCTP common header: src_port (2) + dst_port (2) + verification_tag (4)
// + checksum (4) = 12 bytes. After the common header come one or more
// chunks; each chunk begins with type (1) + flags (1) + length (2).
constexpr std::size_t kSctpCommonHeaderLen = 12;
constexpr std::size_t kSctpChunkHeaderLen = 4;

// IANA SCTP chunk type for INIT — telecom signalling (Diameter/SIGTRAN)
// flood detection specifically watches for INIT chunks (analogue of
// TCP SYN — connection setup).
constexpr std::uint8_t kSctpChunkInit = 1;

struct SctpHeaderView {
    std::uint16_t source_port;
    std::uint16_t dest_port;
    bool has_init_chunk;  // first chunk is an INIT
};

inline bool parse_sctp(const std::uint8_t* data, std::size_t available,
                       SctpHeaderView& out) noexcept {
    if (available < kSctpCommonHeaderLen) {
        return false;
    }
    out.source_port = detail::read_u16_be(data + 0);
    out.dest_port = detail::read_u16_be(data + 2);
    out.has_init_chunk = false;
    if (available >= kSctpCommonHeaderLen + kSctpChunkHeaderLen) {
        const std::uint8_t first_chunk_type = data[kSctpCommonHeaderLen];
        if (first_chunk_type == kSctpChunkInit) {
            out.has_init_chunk = true;
        }
    }
    return true;
}

}  // namespace decoder
}  // namespace flowsentinel
