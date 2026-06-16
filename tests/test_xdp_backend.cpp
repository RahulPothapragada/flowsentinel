#include <arpa/inet.h>
#include <gtest/gtest.h>

#include <cstdint>

#include "flowsentinel/action/xdp_nft_backend.hpp"
#include "flowsentinel/core/logger.hpp"
#include "flowsentinel/xdp/xdp_program.hpp"

using flowsentinel::action::XdpBackend;
using flowsentinel::core::LoggingConfig;
using flowsentinel::xdp::XdpError;
using flowsentinel::xdp::XdpProgram;

namespace {

#ifndef FLOWSENTINEL_BPF_OBJECT_PATH
#error "FLOWSENTINEL_BPF_OBJECT_PATH must be defined by CMake"
#endif
constexpr const char* kBpfObject = FLOWSENTINEL_BPF_OBJECT_PATH;

class XdpBackendTest : public ::testing::Test {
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

bool maybe_load(XdpProgram& prog) {
    try {
        prog.load(kBpfObject);
        return true;
    } catch (const XdpError& e) {
        std::fprintf(stderr, "SKIP: BPF load failed (likely missing CAP_BPF): %s\n", e.what());
        return false;
    }
}

}  // namespace

TEST_F(XdpBackendTest, AddElementWithoutLoadReturnsFalse) {
    XdpProgram prog;  // not loaded
    XdpBackend be(prog);
    // Host-order 192.0.2.10
    const std::uint32_t host_ip = (192u << 24) | (0u << 16) | (2u << 8) | 10u;
    EXPECT_FALSE(be.add_element("flowsentinel", "blacklist_v4", host_ip, 60));
}

TEST_F(XdpBackendTest, BootstrapWithoutLoadReturnsFalse) {
    XdpProgram prog;
    XdpBackend be(prog);
    EXPECT_FALSE(be.bootstrap("flowsentinel", "blacklist_v4"));
}

TEST_F(XdpBackendTest, NameIsXdp) {
    XdpProgram prog;
    XdpBackend be(prog);
    EXPECT_STREQ(be.name(), "xdp");
}

TEST_F(XdpBackendTest, AddElementPushesIntoBlacklistMap) {
    XdpProgram prog;
    if (!maybe_load(prog)) {
        GTEST_SKIP();
    }
    XdpBackend be(prog);
    EXPECT_TRUE(be.bootstrap("flowsentinel", "blacklist_v4"));

    // Host-order 203.0.113.42
    const std::uint32_t host_ip = (203u << 24) | (0u << 16) | (113u << 8) | 42u;
    EXPECT_TRUE(be.add_element("flowsentinel", "blacklist_v4", host_ip, 30));

    // The BPF program stores keys in network byte order (matches
    // iphdr->saddr layout); the backend must do the host->net conversion.
    const std::uint32_t net_ip = ::htonl(host_ip);
    EXPECT_TRUE(prog.blacklist_contains(net_ip));
    // And it must NOT have been stored under host-order bytes.
    EXPECT_FALSE(prog.blacklist_contains(host_ip));
}

TEST_F(XdpBackendTest, AddElementIsIdempotentRefresh) {
    XdpProgram prog;
    if (!maybe_load(prog)) {
        GTEST_SKIP();
    }
    XdpBackend be(prog);

    const std::uint32_t host_ip = (198u << 24) | (51u << 16) | (100u << 8) | 7u;
    EXPECT_TRUE(be.add_element("flowsentinel", "blacklist_v4", host_ip, 10));
    EXPECT_TRUE(be.add_element("flowsentinel", "blacklist_v4", host_ip, 60));

    EXPECT_TRUE(prog.blacklist_contains(::htonl(host_ip)));
}
