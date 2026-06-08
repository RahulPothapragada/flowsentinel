#include <gtest/gtest.h>

#include <type_traits>

#include "flowsentinel/core/types.hpp"

using flowsentinel::core::PacketInfo;
using flowsentinel::core::Protocol;
using flowsentinel::core::to_string;
namespace TcpFlag = flowsentinel::core::TcpFlag;

// PacketInfo must be trivially copyable so it can travel through an SPSC
// ring buffer without invoking constructors. This is a hard requirement
// of DD-008 (no heap, no exceptions in the hot path).
static_assert(std::is_trivially_copyable<PacketInfo>::value,
              "PacketInfo must stay trivially copyable for ring-buffer transit");

// Must fit inside a single 64-byte cache line. If this fails, somebody
// added a field — re-examine the layout before merging.
static_assert(sizeof(PacketInfo) <= 64, "PacketInfo overflowed a cache line");

TEST(Types, DefaultPacketInfoIsZeroInitialized) {
    PacketInfo pi{};
    EXPECT_EQ(pi.source_ip, 0u);
    EXPECT_EQ(pi.dest_ip, 0u);
    EXPECT_EQ(pi.source_port, 0u);
    EXPECT_EQ(pi.dest_port, 0u);
    EXPECT_EQ(pi.length, 0u);
    EXPECT_EQ(pi.protocol, Protocol::kUnknown);
    EXPECT_EQ(pi.tcp_flags, 0u);
    EXPECT_FALSE(pi.sctp_has_init);
}

TEST(Types, ProtocolToStringCoversAllKnownValues) {
    EXPECT_EQ(to_string(Protocol::kIcmp), "ICMP");
    EXPECT_EQ(to_string(Protocol::kTcp), "TCP");
    EXPECT_EQ(to_string(Protocol::kUdp), "UDP");
    EXPECT_EQ(to_string(Protocol::kSctp), "SCTP");
    EXPECT_EQ(to_string(Protocol::kUnknown), "UNKNOWN");
}

TEST(Types, ProtocolToStringHandlesUnmappedValueAsUnknown) {
    auto bogus = static_cast<Protocol>(255);
    EXPECT_EQ(to_string(bogus), "UNKNOWN");
}

TEST(Types, TcpFlagConstantsHaveIanaValues) {
    EXPECT_EQ(TcpFlag::kFin, 0x01);
    EXPECT_EQ(TcpFlag::kSyn, 0x02);
    EXPECT_EQ(TcpFlag::kRst, 0x04);
    EXPECT_EQ(TcpFlag::kPsh, 0x08);
    EXPECT_EQ(TcpFlag::kAck, 0x10);
    EXPECT_EQ(TcpFlag::kUrg, 0x20);
    EXPECT_EQ(TcpFlag::kEce, 0x40);
    EXPECT_EQ(TcpFlag::kCwr, 0x80);
}

TEST(Types, TcpFlagsCombineAndTestAsBitmask) {
    std::uint8_t flags = TcpFlag::kSyn | TcpFlag::kAck;
    EXPECT_TRUE((flags & TcpFlag::kSyn) != 0);
    EXPECT_TRUE((flags & TcpFlag::kAck) != 0);
    EXPECT_FALSE((flags & TcpFlag::kFin) != 0);

    // The classic SYN-only test (used by SYN flood detection).
    flags = TcpFlag::kSyn;
    EXPECT_EQ(flags & (TcpFlag::kSyn | TcpFlag::kAck), TcpFlag::kSyn);
}
