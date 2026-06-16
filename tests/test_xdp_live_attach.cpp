// Live-attach system test: load the BPF program, attach it to the
// loopback interface in generic (skb-mode) XDP, then inject ethernet
// frames via AF_PACKET so the kernel delivers them on lo's RX path
// where XDP runs. Verifies the full enforcement loop end-to-end:
//
//   userspace daemon writes blacklist entry
//      -> kernel BPF map
//          -> XDP program drops packets with matching source IP
//
// Skips itself when CAP_BPF / CAP_NET_ADMIN / CAP_NET_RAW are missing
// (typical of Docker-on-Mac LinuxKit, GitHub Actions runners). On a
// privileged Linux host this exercises the path that synthetic
// BPF_PROG_TEST_RUN tests cannot reach: kernel SKB receive → XDP hook.

#include <arpa/inet.h>
#include <gtest/gtest.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstring>

#include "flowsentinel/core/logger.hpp"
#include "flowsentinel/xdp/xdp_program.hpp"

using flowsentinel::core::LoggingConfig;
using flowsentinel::xdp::Counters;
using flowsentinel::xdp::XdpError;
using flowsentinel::xdp::XdpProgram;

namespace {

#ifndef FLOWSENTINEL_BPF_OBJECT_PATH
#error "FLOWSENTINEL_BPF_OBJECT_PATH must be defined by CMake"
#endif
constexpr const char* kBpfObject = FLOWSENTINEL_BPF_OBJECT_PATH;

constexpr std::size_t kFrameLen =
    sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct icmphdr);

void build_frame(std::uint8_t* out, std::uint32_t src_be, std::uint32_t dst_be) {
    std::memset(out, 0, kFrameLen);

    // Ethernet. dst/src MACs left as zeros; ethertype = IPv4 so the
    // BPF program treats this as IPv4 instead of incrementing the
    // packets_non_ipv4 counter.
    struct ethhdr eth {};
    eth.h_proto = ::htons(ETH_P_IP);
    std::memcpy(out, &eth, sizeof(eth));

    // IPv4. ihl=5, tot_len = 28 (20 + 8 ICMP). Checksum left at 0 —
    // XDP runs before any L3 validation in generic mode, so a zero
    // checksum is fine for our purposes.
    struct iphdr ip {};
    ip.version = 4;
    ip.ihl = 5;
    ip.tos = 0;
    ip.tot_len = ::htons(static_cast<std::uint16_t>(sizeof(struct iphdr) + sizeof(struct icmphdr)));
    ip.id = ::htons(1);
    ip.frag_off = 0;
    ip.ttl = 64;
    ip.protocol = IPPROTO_ICMP;
    ip.check = 0;
    ip.saddr = src_be;
    ip.daddr = dst_be;
    std::memcpy(out + sizeof(struct ethhdr), &ip, sizeof(ip));

    // ICMP echo request payload (so the frame is well-formed L4).
    struct icmphdr icmp {};
    icmp.type = ICMP_ECHO;
    icmp.code = 0;
    icmp.checksum = 0;
    icmp.un.echo.id = ::htons(0x4321);
    icmp.un.echo.sequence = ::htons(1);
    std::memcpy(out + sizeof(struct ethhdr) + sizeof(struct iphdr), &icmp, sizeof(icmp));
}

bool send_frame_on(int sock, int ifindex, const std::uint8_t* frame) {
    struct sockaddr_ll addr {};
    addr.sll_family = AF_PACKET;
    addr.sll_protocol = ::htons(ETH_P_IP);
    addr.sll_ifindex = ifindex;
    addr.sll_halen = 6;
    const ssize_t n = ::sendto(sock, frame, kFrameLen, 0, reinterpret_cast<struct sockaddr*>(&addr),
                               sizeof(addr));
    return n == static_cast<ssize_t>(kFrameLen);
}

class XdpLiveAttachTest : public ::testing::Test {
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

}  // namespace

TEST_F(XdpLiveAttachTest, BlacklistedSourceDropsAtXdpHook) {
    XdpProgram prog;
    try {
        prog.load(kBpfObject);
    } catch (const XdpError& e) {
        std::fprintf(stderr, "SKIP: BPF load failed (CAP_BPF/CAP_SYS_ADMIN?): %s\n", e.what());
        GTEST_SKIP();
    }

    const int lo_idx = static_cast<int>(::if_nametoindex("lo"));
    ASSERT_GT(lo_idx, 0) << "loopback interface not found";

    try {
        prog.attach(lo_idx, /*use_native=*/false);
    } catch (const XdpError& e) {
        std::fprintf(stderr, "SKIP: XDP attach to lo failed (CAP_NET_ADMIN? kernel support?): %s\n",
                     e.what());
        GTEST_SKIP();
    }

    const int sock = ::socket(AF_PACKET, SOCK_RAW, ::htons(ETH_P_ALL));
    if (sock < 0) {
        std::fprintf(stderr, "SKIP: AF_PACKET socket open failed (CAP_NET_RAW?): %s\n",
                     std::strerror(errno));
        GTEST_SKIP();
    }

    // Addresses are in network byte order to match the BPF program's
    // expectation (saddr from iphdr is already net-order; the daemon
    // and this test both write keys in net-order).
    const std::uint32_t blacklisted = ::htonl(0xAC100201);  // 172.16.2.1
    const std::uint32_t allowed = ::htonl(0xAC100202);      // 172.16.2.2
    const std::uint32_t dst = ::htonl(0x7F000001);          // 127.0.0.1

    prog.blacklist_add(blacklisted, /*ttl_seconds=*/60);

    const Counters before = prog.read_counters();
    constexpr int kPacketsPerSource = 10;

    std::uint8_t frame[kFrameLen];

    int sent_blacklisted = 0;
    int sent_allowed = 0;
    for (int i = 0; i < kPacketsPerSource; ++i) {
        build_frame(frame, blacklisted, dst);
        if (send_frame_on(sock, lo_idx, frame)) {
            ++sent_blacklisted;
        }
    }
    for (int i = 0; i < kPacketsPerSource; ++i) {
        build_frame(frame, allowed, dst);
        if (send_frame_on(sock, lo_idx, frame)) {
            ++sent_allowed;
        }
    }
    ::close(sock);

    // Loopback delivery happens inline with the sendto, but XDP counter
    // updates from PERCPU_ARRAY take a moment to propagate. A short
    // sleep is the standard way to let them settle before reading.
    ::usleep(100 * 1000);

    const Counters after = prog.read_counters();
    const std::uint64_t dropped_delta = after.packets_dropped - before.packets_dropped;
    const std::uint64_t passed_delta = after.packets_passed - before.packets_passed;
    const std::uint64_t non_ipv4_delta = after.packets_non_ipv4 - before.packets_non_ipv4;
    const std::uint64_t short_delta = after.packets_short - before.packets_short;

    std::fprintf(stderr,
                 "deltas: dropped=%llu passed=%llu non_ipv4=%llu short=%llu (sent bl=%d ok=%d)\n",
                 static_cast<unsigned long long>(dropped_delta),
                 static_cast<unsigned long long>(passed_delta),
                 static_cast<unsigned long long>(non_ipv4_delta),
                 static_cast<unsigned long long>(short_delta), sent_blacklisted, sent_allowed);

    ASSERT_EQ(sent_blacklisted, kPacketsPerSource)
        << "sendto failed for blacklisted frames; cannot evaluate XDP behaviour";
    ASSERT_EQ(sent_allowed, kPacketsPerSource)
        << "sendto failed for allowed frames; cannot evaluate XDP behaviour";

    EXPECT_GE(dropped_delta, static_cast<std::uint64_t>(kPacketsPerSource))
        << "expected ≥" << kPacketsPerSource
        << " XDP_DROP hits for the blacklisted source — XDP enforcement broken";
    EXPECT_GE(passed_delta, static_cast<std::uint64_t>(kPacketsPerSource))
        << "expected ≥" << kPacketsPerSource
        << " XDP_PASS hits for the allowed source — BPF program rejecting all packets";
}
