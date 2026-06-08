#include "flowsentinel/decoder/protocol_decoder.hpp"

#include "flowsentinel/decoder/byteorder.hpp"
#include "flowsentinel/decoder/icmp_header.hpp"
#include "flowsentinel/decoder/ip_header.hpp"
#include "flowsentinel/decoder/sctp_header.hpp"
#include "flowsentinel/decoder/tcp_header.hpp"
#include "flowsentinel/decoder/udp_header.hpp"

namespace flowsentinel {
namespace decoder {

namespace {

constexpr std::size_t kEthernetHeaderLen = 14;
constexpr std::uint16_t kEtherTypeIPv4 = 0x0800;

// IANA assigned IP protocol numbers, matching core::Protocol enum values.
constexpr std::uint8_t kIpProtoIcmp = 1;
constexpr std::uint8_t kIpProtoTcp = 6;
constexpr std::uint8_t kIpProtoUdp = 17;
constexpr std::uint8_t kIpProtoSctp = 132;

}  // namespace

bool decode(const core::Timestamp& ts, const std::uint8_t* data, std::size_t cap_len,
            core::PacketInfo& out) noexcept {
    // Ethernet
    if (cap_len < kEthernetHeaderLen) {
        return false;
    }
    const std::uint16_t ethertype = detail::read_u16_be(data + 12);
    if (ethertype != kEtherTypeIPv4) {
        // IPv6, ARP, VLAN-tagged, etc. Not handled in v1 (DD-009).
        return false;
    }

    // IPv4
    const std::uint8_t* ip_data = data + kEthernetHeaderLen;
    const std::size_t ip_available = cap_len - kEthernetHeaderLen;
    IpHeaderView ip{};
    if (!parse_ipv4(ip_data, ip_available, ip)) {
        return false;
    }

    out = core::PacketInfo{};
    out.timestamp = ts;
    out.source_ip = ip.source_ip;
    out.dest_ip = ip.dest_ip;
    out.length = ip.total_length;

    // Transport
    const std::uint8_t* tx_data = ip_data + ip.header_length;
    const std::size_t tx_available = ip_available - ip.header_length;

    switch (ip.protocol) {
        case kIpProtoIcmp: {
            IcmpHeaderView icmp{};
            if (!parse_icmp(tx_data, tx_available, icmp)) {
                return false;
            }
            out.protocol = core::Protocol::kIcmp;
            break;
        }
        case kIpProtoTcp: {
            TcpHeaderView tcp{};
            if (!parse_tcp(tx_data, tx_available, tcp)) {
                return false;
            }
            out.protocol = core::Protocol::kTcp;
            out.source_port = tcp.source_port;
            out.dest_port = tcp.dest_port;
            out.tcp_flags = tcp.flags;
            break;
        }
        case kIpProtoUdp: {
            UdpHeaderView udp{};
            if (!parse_udp(tx_data, tx_available, udp)) {
                return false;
            }
            out.protocol = core::Protocol::kUdp;
            out.source_port = udp.source_port;
            out.dest_port = udp.dest_port;
            break;
        }
        case kIpProtoSctp: {
            SctpHeaderView sctp{};
            if (!parse_sctp(tx_data, tx_available, sctp)) {
                return false;
            }
            out.protocol = core::Protocol::kSctp;
            out.source_port = sctp.source_port;
            out.dest_port = sctp.dest_port;
            out.sctp_has_init = sctp.has_init_chunk;
            break;
        }
        default:
            // Other IP protocols (GRE, ESP, etc.) — recognized as IPv4
            // but not classified for detection. Still emit PacketInfo so
            // total counters track them.
            out.protocol = core::Protocol::kUnknown;
            break;
    }
    return true;
}

}  // namespace decoder
}  // namespace flowsentinel
