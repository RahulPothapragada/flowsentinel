#include <gtest/gtest.h>

#include <cstdint>
#include <vector>

#include "flowsentinel/core/types.hpp"
#include "flowsentinel/decoder/protocol_decoder.hpp"

using flowsentinel::core::PacketInfo;
using flowsentinel::core::Protocol;
using flowsentinel::core::Timestamp;
using flowsentinel::decoder::decode;
namespace TcpFlag = flowsentinel::core::TcpFlag;

namespace {

constexpr Timestamp kTs = Timestamp{};

// Build an Ethernet + IPv4 frame wrapping the given transport payload.
// version=4, IHL=5, protocol=`ip_proto`, src=192.168.1.50, dst=192.168.1.10.
std::vector<std::uint8_t> build_eth_ipv4(std::uint8_t ip_proto,
                                         const std::vector<std::uint8_t>& payload) {
    std::vector<std::uint8_t> p{
        // Ethernet
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,  // dst mac
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,  // src mac
        0x08, 0x00,                          // ethertype = IPv4
        // IPv4
        0x45, 0x00,              // version=4, ihl=5, dscp=0
        0x00, 0x00,              // total length (filled in below)
        0x00, 0x01, 0x00, 0x00,  // ident, flags+offset
        0x40, ip_proto,          // ttl=64, protocol
        0x00, 0x00,              // checksum (ignored)
        0xc0, 0xa8, 0x01, 0x32,  // src = 192.168.1.50
        0xc0, 0xa8, 0x01, 0x0a,  // dst = 192.168.1.10
    };
    const std::uint16_t total = static_cast<std::uint16_t>(20 + payload.size());
    p[16] = static_cast<std::uint8_t>(total >> 8);
    p[17] = static_cast<std::uint8_t>(total & 0xff);
    p.insert(p.end(), payload.begin(), payload.end());
    return p;
}

constexpr std::uint8_t kProtoIcmp = 1;
constexpr std::uint8_t kProtoTcp = 6;
constexpr std::uint8_t kProtoUdp = 17;
constexpr std::uint8_t kProtoSctp = 132;
constexpr std::uint8_t kProtoGre = 47;

}  // namespace

// ---------- Happy paths ----------

TEST(Decoder, DecodesIcmpEchoRequest) {
    const std::vector<std::uint8_t> icmp_payload{
        0x08, 0x00,              // type=8 (echo request), code=0
        0xf7, 0xff,              // checksum
        0x00, 0x01, 0x00, 0x01,  // ident, sequence
    };
    auto frame = build_eth_ipv4(kProtoIcmp, icmp_payload);
    auto result = decode(kTs, frame.data(), frame.size());

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->protocol, Protocol::kIcmp);
    EXPECT_EQ(result->source_ip, 0xC0A80132u);
    EXPECT_EQ(result->dest_ip, 0xC0A8010Au);
    EXPECT_EQ(result->length, 28u);  // IP total length = 20 IP + 8 ICMP
    EXPECT_EQ(result->tcp_flags, 0u);
}

TEST(Decoder, DecodesTcpSynPacket) {
    std::vector<std::uint8_t> tcp_payload(20, 0);
    tcp_payload[0] = 0x12;
    tcp_payload[1] = 0x34;  // source port = 0x1234
    tcp_payload[2] = 0x00;
    tcp_payload[3] = 0x50;   // dest port = 80
    tcp_payload[13] = 0x02;  // SYN only
    auto frame = build_eth_ipv4(kProtoTcp, tcp_payload);
    auto result = decode(kTs, frame.data(), frame.size());

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->protocol, Protocol::kTcp);
    EXPECT_EQ(result->source_port, 0x1234u);
    EXPECT_EQ(result->dest_port, 80u);
    EXPECT_EQ(result->tcp_flags & TcpFlag::kSyn, TcpFlag::kSyn);
    EXPECT_EQ(result->tcp_flags & TcpFlag::kAck, 0);
}

TEST(Decoder, DecodesUdpPacket) {
    std::vector<std::uint8_t> udp_payload{
        0xab, 0xcd,  // source port
        0x00, 0x35,  // dest port = 53 (DNS)
        0x00, 0x10,  // length
        0x00, 0x00,  // checksum
    };
    auto frame = build_eth_ipv4(kProtoUdp, udp_payload);
    auto result = decode(kTs, frame.data(), frame.size());

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->protocol, Protocol::kUdp);
    EXPECT_EQ(result->source_port, 0xABCDu);
    EXPECT_EQ(result->dest_port, 53u);
}

TEST(Decoder, DecodesSctpWithInitChunk) {
    std::vector<std::uint8_t> sctp_payload{
        // Common header (12 bytes)
        0x10,
        0x00,
        0x00,
        0x50,  // src/dst ports
        0x00,
        0x00,
        0x00,
        0x01,  // verification tag
        0x00,
        0x00,
        0x00,
        0x00,  // checksum
        // First chunk header (4 bytes) — type = 1 (INIT)
        0x01,
        0x00,
        0x00,
        0x14,
        // INIT chunk body (placeholder)
        0xde,
        0xad,
        0xbe,
        0xef,
    };
    auto frame = build_eth_ipv4(kProtoSctp, sctp_payload);
    auto result = decode(kTs, frame.data(), frame.size());

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->protocol, Protocol::kSctp);
    EXPECT_EQ(result->source_port, 0x1000u);
    EXPECT_EQ(result->dest_port, 0x0050u);
    EXPECT_TRUE(result->sctp_has_init);
}

TEST(Decoder, DecodesSctpWithDataChunkNotInit) {
    std::vector<std::uint8_t> sctp_payload{
        0x10,
        0x00,
        0x00,
        0x50,
        0x00,
        0x00,
        0x00,
        0x01,
        0x00,
        0x00,
        0x00,
        0x00,
        // First chunk type = 0 (DATA), not INIT
        0x00,
        0x00,
        0x00,
        0x10,
    };
    auto frame = build_eth_ipv4(kProtoSctp, sctp_payload);
    auto result = decode(kTs, frame.data(), frame.size());

    ASSERT_TRUE(result.has_value());
    EXPECT_FALSE(result->sctp_has_init);
}

TEST(Decoder, UnknownIpProtocolStillProducesPacketInfo) {
    // GRE (47) — we recognise the IP layer and emit kUnknown.
    std::vector<std::uint8_t> gre_payload(20, 0);
    auto frame = build_eth_ipv4(kProtoGre, gre_payload);
    auto result = decode(kTs, frame.data(), frame.size());

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->protocol, Protocol::kUnknown);
    EXPECT_EQ(result->source_ip, 0xC0A80132u);
}

// ---------- Bounds-fail paths ----------

TEST(Decoder, RejectsEmptyBuffer) {
    auto result = decode(kTs, nullptr, 0);
    EXPECT_FALSE(result.has_value());
}

TEST(Decoder, RejectsTooShortForEthernet) {
    std::vector<std::uint8_t> frame(13, 0);
    EXPECT_FALSE(decode(kTs, frame.data(), frame.size()).has_value());
}

TEST(Decoder, RejectsNonIPv4Ethertype) {
    std::vector<std::uint8_t> frame{
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x86, 0xdd,  // IPv6
    };
    frame.resize(60, 0);
    EXPECT_FALSE(decode(kTs, frame.data(), frame.size()).has_value());
}

TEST(Decoder, RejectsTruncatedIpv4Header) {
    // Ethernet + only 15 bytes of IP (< 20).
    std::vector<std::uint8_t>
        frame{
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x11,
            0x22, 0x33, 0x44, 0x55, 0x08, 0x00,  // ethertype
            0x45, 0x00, 0x00, 0x20, 0x00, 0x01, 0x00, 0x00,
            0x40, 0x01, 0x00, 0x00, 0xc0, 0xa8, 0x01,
        };
    EXPECT_FALSE(decode(kTs, frame.data(), frame.size()).has_value());
}

TEST(Decoder, RejectsBadIpVersion) {
    auto frame = build_eth_ipv4(kProtoIcmp, std::vector<std::uint8_t>(8, 0));
    frame[14] = 0x65;  // version=6, ihl=5
    EXPECT_FALSE(decode(kTs, frame.data(), frame.size()).has_value());
}

TEST(Decoder, RejectsImpossibleIhl) {
    auto frame = build_eth_ipv4(kProtoIcmp, std::vector<std::uint8_t>(8, 0));
    frame[14] = 0x44;  // version=4, ihl=4 (less than minimum 5)
    EXPECT_FALSE(decode(kTs, frame.data(), frame.size()).has_value());
}

TEST(Decoder, RejectsTruncatedTcp) {
    // Build with 19 bytes of TCP — minimum is 20.
    auto frame = build_eth_ipv4(kProtoTcp, std::vector<std::uint8_t>(19, 0));
    EXPECT_FALSE(decode(kTs, frame.data(), frame.size()).has_value());
}

TEST(Decoder, RejectsTruncatedUdp) {
    auto frame = build_eth_ipv4(kProtoUdp, std::vector<std::uint8_t>(7, 0));
    EXPECT_FALSE(decode(kTs, frame.data(), frame.size()).has_value());
}

TEST(Decoder, RejectsTruncatedIcmp) {
    auto frame = build_eth_ipv4(kProtoIcmp, std::vector<std::uint8_t>(3, 0));
    EXPECT_FALSE(decode(kTs, frame.data(), frame.size()).has_value());
}

TEST(Decoder, RejectsTruncatedSctp) {
    auto frame = build_eth_ipv4(kProtoSctp, std::vector<std::uint8_t>(11, 0));
    EXPECT_FALSE(decode(kTs, frame.data(), frame.size()).has_value());
}

TEST(Decoder, SctpCommonHeaderOnlyHasNoInit) {
    // Exactly the 12-byte common header with no chunk — must not falsely
    // report has_init_chunk; just no chunk visible.
    auto frame = build_eth_ipv4(kProtoSctp, std::vector<std::uint8_t>(12, 0));
    auto result = decode(kTs, frame.data(), frame.size());
    ASSERT_TRUE(result.has_value());
    EXPECT_FALSE(result->sctp_has_init);
}

TEST(Decoder, Ipv4WithOptionsParsesCorrectTransport) {
    // IHL = 7 (28-byte IP header: 20 base + 8 bytes of options).
    std::vector<std::uint8_t> tcp_payload(20, 0);
    tcp_payload[0] = 0xde;
    tcp_payload[1] = 0xad;
    tcp_payload[2] = 0xbe;
    tcp_payload[3] = 0xef;
    tcp_payload[13] = TcpFlag::kSyn;
    auto frame = build_eth_ipv4(kProtoTcp, tcp_payload);
    // Insert 8 bytes of zeroed options before the TCP payload.
    frame[14] = 0x47;  // version=4, ihl=7
    // Bump the total_length by 8.
    const std::uint16_t total = 28 + 20;
    frame[16] = static_cast<std::uint8_t>(total >> 8);
    frame[17] = static_cast<std::uint8_t>(total & 0xff);
    // Insert 8 zeroed bytes at position 34 (end of base IP header).
    frame.insert(frame.begin() + 34, 8, 0);

    auto result = decode(kTs, frame.data(), frame.size());
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->protocol, Protocol::kTcp);
    EXPECT_EQ(result->source_port, 0xDEADu);
    EXPECT_EQ(result->dest_port, 0xBEEFu);
    EXPECT_EQ(result->tcp_flags & TcpFlag::kSyn, TcpFlag::kSyn);
}
