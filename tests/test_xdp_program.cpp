#include <arpa/inet.h>
#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <vector>

#include "flowsentinel/core/logger.hpp"
#include "flowsentinel/xdp/xdp_program.hpp"

using flowsentinel::core::LoggingConfig;
using flowsentinel::xdp::Counters;
using flowsentinel::xdp::Verdict;
using flowsentinel::xdp::XdpError;
using flowsentinel::xdp::XdpProgram;

namespace {

// Path to the compiled BPF object, set by CMake via target compile def
// so we don't have to hardcode build-tree layout.
#ifndef FLOWSENTINEL_BPF_OBJECT_PATH
#error "FLOWSENTINEL_BPF_OBJECT_PATH must be defined by CMake"
#endif
constexpr const char* kBpfObject = FLOWSENTINEL_BPF_OBJECT_PATH;

std::vector<std::uint8_t> make_ipv4_packet(std::uint32_t src_ip_be, std::uint8_t protocol) {
    // Ethernet (14) + IPv4 (20) header + 8 byte payload.
    std::vector<std::uint8_t> p = {
        // Ethernet
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,  // dst mac
        0x00,
        0x11,
        0x22,
        0x33,
        0x44,
        0x55,  // src mac
        0x08,
        0x00,  // ethertype = IPv4
        // IPv4
        0x45,
        0x00,  // version=4, ihl=5, dscp=0
        0x00,
        0x1c,  // total length = 28
        0x00,
        0x01,
        0x00,
        0x00,  // ident, flags+offset
        0x40,
        protocol,
        0x00,
        0x00,  // ttl, proto, checksum=0
        0x00,
        0x00,
        0x00,
        0x00,  // src ip (filled below)
        0xc0,
        0xa8,
        0x01,
        0x0a,  // dst = 192.168.1.10
        // 8 bytes of payload
        0xde,
        0xad,
        0xbe,
        0xef,
        0xca,
        0xfe,
        0xba,
        0xbe,
    };
    std::memcpy(p.data() + 26, &src_ip_be, 4);
    return p;
}

std::vector<std::uint8_t> make_arp_packet() {
    // Minimum Ethernet header with non-IPv4 ethertype.
    std::vector<std::uint8_t> p = {
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,  // dst mac
        0x00,
        0x11,
        0x22,
        0x33,
        0x44,
        0x55,  // src mac
        0x08,
        0x06,  // ethertype = ARP
        // tiny payload
        0x00,
        0x01,
        0x08,
        0x00,
        0x06,
        0x04,
        0x00,
        0x01,
    };
    return p;
}

class XdpProgramTest : public ::testing::Test {
  protected:
    void SetUp() override {
        LoggingConfig lcfg;
        lcfg.level = "error";
        lcfg.file = "";
        lcfg.syslog = false;
        flowsentinel::core::init_logger(lcfg);
    }
    void TearDown() override {
        flowsentinel::core::shutdown_logger();
    }
};

// Try-load the program. Returns true if the kernel accepted it; false
// (with GTEST_SKIP-equivalent log) if the environment lacks the needed
// capabilities. We don't want CI to fail on hosts without CAP_BPF.
bool maybe_load(XdpProgram& prog) {
    try {
        prog.load(kBpfObject);
        return true;
    } catch (const XdpError& e) {
        std::fprintf(stderr,
                     "SKIP: BPF load failed (likely missing CAP_BPF/CAP_SYS_ADMIN or kernel "
                     "support): %s\n",
                     e.what());
        return false;
    }
}

}  // namespace

TEST_F(XdpProgramTest, TestRunPassesNonBlacklistedIPv4Packet) {
    XdpProgram prog;
    if (!maybe_load(prog)) {
        GTEST_SKIP();
    }
    const std::uint32_t src = ::htonl(0xAC100001);  // 172.16.0.1
    const auto pkt = make_ipv4_packet(src, /*protocol=*/1 /*ICMP*/);
    const Verdict v = prog.test_run(pkt.data(), pkt.size());
    EXPECT_EQ(v, Verdict::kPass);

    const Counters c = prog.read_counters();
    EXPECT_GE(c.packets_passed, 1u);
    EXPECT_EQ(c.packets_dropped, 0u);
}

TEST_F(XdpProgramTest, TestRunDropsBlacklistedIPv4Source) {
    XdpProgram prog;
    if (!maybe_load(prog)) {
        GTEST_SKIP();
    }
    const std::uint32_t src = ::htonl(0xAC100002);
    prog.blacklist_add(src, /*ttl_seconds=*/60);
    EXPECT_TRUE(prog.blacklist_contains(src));

    const auto pkt = make_ipv4_packet(src, /*protocol=*/6 /*TCP*/);
    const Verdict v = prog.test_run(pkt.data(), pkt.size());
    EXPECT_EQ(v, Verdict::kDrop);

    const Counters c = prog.read_counters();
    EXPECT_GE(c.packets_dropped, 1u);
}

TEST_F(XdpProgramTest, TestRunPassesNonIpv4Packet) {
    XdpProgram prog;
    if (!maybe_load(prog)) {
        GTEST_SKIP();
    }
    const auto arp = make_arp_packet();
    const Verdict v = prog.test_run(arp.data(), arp.size());
    EXPECT_EQ(v, Verdict::kPass);

    const Counters c = prog.read_counters();
    EXPECT_GE(c.packets_non_ipv4, 1u);
}

TEST_F(XdpProgramTest, BlacklistRemoveStopsDropping) {
    XdpProgram prog;
    if (!maybe_load(prog)) {
        GTEST_SKIP();
    }
    const std::uint32_t src = ::htonl(0xAC100003);
    prog.blacklist_add(src, 60);
    EXPECT_TRUE(prog.blacklist_contains(src));

    const auto pkt = make_ipv4_packet(src, 17 /*UDP*/);
    EXPECT_EQ(prog.test_run(pkt.data(), pkt.size()), Verdict::kDrop);

    EXPECT_TRUE(prog.blacklist_remove(src));
    EXPECT_FALSE(prog.blacklist_contains(src));
    EXPECT_EQ(prog.test_run(pkt.data(), pkt.size()), Verdict::kPass);
}

TEST_F(XdpProgramTest, ShortPacketIncrementsShortCounter) {
    XdpProgram prog;
    if (!maybe_load(prog)) {
        GTEST_SKIP();
    }
    // Only 10 bytes — shorter than Ethernet header. BPF program must
    // bounds-check and return PASS with the short counter ticking.
    std::vector<std::uint8_t> tiny(10, 0);
    const Verdict v = prog.test_run(tiny.data(), tiny.size());
    EXPECT_EQ(v, Verdict::kPass);

    const Counters c = prog.read_counters();
    EXPECT_GE(c.packets_short, 1u);
}

TEST_F(XdpProgramTest, ToStringCoversAllVerdicts) {
    EXPECT_STREQ(flowsentinel::xdp::to_string(Verdict::kPass), "pass");
    EXPECT_STREQ(flowsentinel::xdp::to_string(Verdict::kDrop), "drop");
    EXPECT_STREQ(flowsentinel::xdp::to_string(Verdict::kAborted), "aborted");
    EXPECT_STREQ(flowsentinel::xdp::to_string(Verdict::kRedirect), "redirect");
}
