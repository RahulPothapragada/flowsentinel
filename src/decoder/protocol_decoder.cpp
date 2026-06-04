#include "flowsentinel/decoder/protocol_decoder.hpp"

#include "flowsentinel/decoder/byteorder.hpp"
#include "flowsentinel/decoder/icmp_header.hpp"
#include "flowsentinel/decoder/ip_header.hpp"
#include "flowsentinel/decoder/sctp_header.hpp"
#include "flowsentinel/decoder/tcp_header.hpp"
#include "flowsentinel/decoder/udp_header.hpp"

namespace flowsentinel::decoder {

namespace {

constexpr std::size_t kEthernetHeaderLen = 14;
constexpr std::uint16_t kEtherTypeIPv4 = 0x0800;

// IANA assigned IP protocol numbers, matching core::Protocol enum values.
constexpr std::uint8_t kIpProtoIcmp = 1;
constexpr std::uint8_t kIpProtoTcp = 6;
constexpr std::uint8_t kIpProtoUdp = 17;
constexpr std::uint8_t kIpProtoSctp = 132;

}  // namespace

std::optional<core::PacketInfo> decode(const core::Timestamp& ts, const std::uint8_t* data,
                                       std::size_t cap_len) noexcept {
    // Ethernet
    if (cap_len < kEthernetHeaderLen) {
        return std::nullopt;
    }
    const std::uint16_t ethertype = detail::read_u16_be(data + 12);
    if (ethertype != kEtherTypeIPv4) {
        // IPv6, ARP, VLAN-tagged, etc. Not handled in v1 (DD-009).
        return std::nullopt;
    }

    // IPv4
    const std::uint8_t* ip_data = data + kEthernetHeaderLen;
    const std::size_t ip_available = cap_len - kEthernetHeaderLen;
    IpHeaderView ip{};
    if (!parse_ipv4(ip_data, ip_available, ip)) {
        return std::nullopt;
    }

    core::PacketInfo pi;
    pi.timestamp = ts;
    pi.source_ip = ip.source_ip;
    pi.dest_ip = ip.dest_ip;
    pi.length = ip.total_length;

    // Transport
    const std::uint8_t* tx_data = ip_data + ip.header_length;
    const std::size_t tx_available = ip_available - ip.header_length;

    switch (ip.protocol) {
        case kIpProtoIcmp: {
            IcmpHeaderView icmp{};
            if (!parse_icmp(tx_data, tx_available, icmp)) {
                return std::nullopt;
            }
            pi.protocol = core::Protocol::kIcmp;
            break;
        }
        case kIpProtoTcp: {
            TcpHeaderView tcp{};
            if (!parse_tcp(tx_data, tx_available, tcp)) {
                return std::nullopt;
            }
            pi.protocol = core::Protocol::kTcp;
            pi.source_port = tcp.source_port;
            pi.dest_port = tcp.dest_port;
            pi.tcp_flags = tcp.flags;
            break;
        }
        case kIpProtoUdp: {
            UdpHeaderView udp{};
            if (!parse_udp(tx_data, tx_available, udp)) {
                return std::nullopt;
            }
            pi.protocol = core::Protocol::kUdp;
            pi.source_port = udp.source_port;
            pi.dest_port = udp.dest_port;
            break;
        }
        case kIpProtoSctp: {
            SctpHeaderView sctp{};
            if (!parse_sctp(tx_data, tx_available, sctp)) {
                return std::nullopt;
            }
            pi.protocol = core::Protocol::kSctp;
            pi.source_port = sctp.source_port;
            pi.dest_port = sctp.dest_port;
            pi.sctp_has_init = sctp.has_init_chunk;
            break;
        }
        default:
            // Other IP protocols (GRE, ESP, etc.) — recognized as IPv4
            // but not classified for detection. Still emit PacketInfo so
            // total counters track them.
            pi.protocol = core::Protocol::kUnknown;
            break;
    }
    return pi;
}

}  // namespace flowsentinel::decoder
