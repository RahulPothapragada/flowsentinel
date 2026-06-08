#pragma once

#include <chrono>
#include <cstdint>

namespace flowsentinel {
namespace core {

// IPv4 address in HOST byte order.
// Decoders are responsible for converting from network byte order at the
// boundary; everything from PacketInfo onward sees host order so that
// comparison against parsed-from-config addresses is direct.
// IPv6 support is deferred (see DD-009); will become a tagged variant.
using IpV4Addr = std::uint32_t;

// Wall-clock timestamp. libpcap supplies one per packet via gettimeofday().
// Stored as system_clock::time_point so it survives directly into alert
// JSON output without further conversion.
using Timestamp = std::chrono::system_clock::time_point;

// IANA protocol numbers from the IPv4 header `protocol` field.
enum class Protocol : std::uint8_t {
    kUnknown = 0,
    kIcmp = 1,
    kTcp = 6,
    kUdp = 17,
    kSctp = 132,
};

// TCP flag bits. Combine with bitwise OR; test with bitwise AND.
// Hot-path code uses these constants directly, e.g.
//   if ((pi.tcp_flags & (TcpFlag::kSyn | TcpFlag::kAck)) == TcpFlag::kSyn) { ... }
namespace TcpFlag {
constexpr std::uint8_t kFin = 0x01;
constexpr std::uint8_t kSyn = 0x02;
constexpr std::uint8_t kRst = 0x04;
constexpr std::uint8_t kPsh = 0x08;
constexpr std::uint8_t kAck = 0x10;
constexpr std::uint8_t kUrg = 0x20;
constexpr std::uint8_t kEce = 0x40;
constexpr std::uint8_t kCwr = 0x80;
}  // namespace TcpFlag

// Hot-path packet metadata. Decoders fill this from raw bytes; detectors
// consume it. Designed to be trivially copyable so it can travel through
// an SPSC ring buffer (planned escape hatch from DD-008) without invoking
// any constructor or allocator.
//
// Field byte order: source_ip and dest_ip are host order. source_port and
// dest_port are host order. length is host order (bytes captured).
//
// Layout note: ordered largest-to-smallest to keep natural alignment and
// minimise padding. Current size fits inside a single 64-byte cache line.
struct PacketInfo {
    Timestamp timestamp;
    IpV4Addr source_ip = 0;
    IpV4Addr dest_ip = 0;
    std::uint16_t source_port = 0;
    std::uint16_t dest_port = 0;
    std::uint16_t length = 0;
    Protocol protocol = Protocol::kUnknown;
    std::uint8_t tcp_flags = 0;
    bool sctp_has_init = false;
};

// What a detector produces when a threshold is exceeded. Trivially
// copyable so it can travel through a future ring buffer / SPSC queue
// from detection to alert_manager (DD-008 escape hatch).
//
// v1 is deliberately minimal; severity, action, and block_duration are
// added when action/alert_manager and action/nftables_controller land.
struct Alert {
    Timestamp timestamp;
    IpV4Addr source_ip = 0;
    IpV4Addr dest_ip = 0;
    std::uint32_t observed_rate_pps = 0;
    std::uint32_t threshold_pps = 0;
    Protocol detector_protocol = Protocol::kUnknown;
};

// Returns a static, allocation-free string for the protocol.
// Hot-path safe. (C++11 constexpr functions can only contain a single
// return statement, so this is `inline` instead of `constexpr` —
// behaviour is identical at the call site for string-literal returns.)
inline const char* to_string(Protocol p) noexcept {
    switch (p) {
        case Protocol::kIcmp:
            return "ICMP";
        case Protocol::kTcp:
            return "TCP";
        case Protocol::kUdp:
            return "UDP";
        case Protocol::kSctp:
            return "SCTP";
        case Protocol::kUnknown:
            return "UNKNOWN";
    }
    return "UNKNOWN";
}

}  // namespace core
}  // namespace flowsentinel
