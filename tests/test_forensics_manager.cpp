#include <gtest/gtest.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <thread>

#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/core/logger.hpp"
#include "flowsentinel/forensics/forensics_manager.hpp"

using flowsentinel::core::ForensicsConfig;
using flowsentinel::core::LoggingConfig;
using flowsentinel::forensics::ForensicsManager;

namespace {

std::string make_temp_dir() {
    char tmpl[] = "/tmp/flowsentinel_forensics_XXXXXX";
    char* p = ::mkdtemp(tmpl);
    return p ? std::string(p) : std::string();
}

void rm_rf(const std::string& dir) {
    const std::string cmd = "rm -rf '" + dir + "'";
    int rc = std::system(cmd.c_str());
    (void)rc;
}

class ForensicsManagerTest : public ::testing::Test {
  protected:
    void SetUp() override {
        LoggingConfig lcfg;
        lcfg.level = "error";
        lcfg.file = "";
        lcfg.syslog = false;
        flowsentinel::core::init_logger(lcfg);
        out_dir_ = make_temp_dir();
        ASSERT_FALSE(out_dir_.empty());
    }
    void TearDown() override {
        rm_rf(out_dir_);
        flowsentinel::core::shutdown_logger();
    }
    std::string out_dir_;
};

}  // namespace

TEST_F(ForensicsManagerTest, DisabledManagerReturnsNullBufferAndNoopDump) {
    ForensicsConfig cfg;
    cfg.enabled = false;
    ForensicsManager m(cfg, /*num_workers=*/2);
    m.start();
    EXPECT_FALSE(m.enabled());
    EXPECT_EQ(m.buffer_for(0), nullptr);
    EXPECT_FALSE(m.request_dump(0, "icmp_flood", 0x01020304));
    EXPECT_EQ(m.dumps_written(), 0u);
}

TEST_F(ForensicsManagerTest, EnabledManagerWritesPcapOnDump) {
    ForensicsConfig cfg;
    cfg.enabled = true;
    cfg.output_dir = out_dir_;
    cfg.buffer_bytes_per_worker = 32 * 1024;
    cfg.snaplen = 256;
    cfg.max_files = 5;
    cfg.max_queue = 4;

    ForensicsManager m(cfg, /*num_workers=*/2);
    m.start();
    ASSERT_TRUE(m.enabled());

    auto* buf = m.buffer_for(0);
    ASSERT_NE(buf, nullptr);
    std::uint8_t packet[64];
    for (int i = 0; i < 64; ++i) {
        packet[i] = static_cast<std::uint8_t>(i);
    }
    // Push 5 packets.
    for (int i = 0; i < 5; ++i) {
        buf->push(1700000000 + i, 0, packet, sizeof(packet), sizeof(packet));
    }

    ASSERT_TRUE(m.request_dump(0, "icmp_flood", 0xC0A80101));

    // Wait for the writer to flush.
    for (int i = 0; i < 200 && m.dumps_written() == 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    EXPECT_EQ(m.dumps_written(), 1u);

    // Output file should exist with the expected name pattern.
    const std::string cmd = "ls '" + out_dir_ + "' | grep -c .pcap";
    std::FILE* fp = ::popen(cmd.c_str(), "r");
    ASSERT_NE(fp, nullptr);
    char buf2[32] = {};
    const std::size_t n = std::fread(buf2, 1, sizeof(buf2) - 1, fp);
    buf2[n] = '\0';
    ::pclose(fp);
    EXPECT_GT(std::atoi(buf2), 0);

    m.stop();
}

TEST_F(ForensicsManagerTest, RotationKeepsOnlyMaxFiles) {
    ForensicsConfig cfg;
    cfg.enabled = true;
    cfg.output_dir = out_dir_;
    cfg.buffer_bytes_per_worker = 16 * 1024;
    cfg.snaplen = 128;
    cfg.max_files = 3;
    cfg.max_queue = 16;

    ForensicsManager m(cfg, /*num_workers=*/1);
    m.start();
    auto* buf = m.buffer_for(0);
    ASSERT_NE(buf, nullptr);
    std::uint8_t packet[32] = {};
    buf->push(1, 0, packet, sizeof(packet), sizeof(packet));

    // Fire 8 dumps. With max_files=3, only 3 should remain. Each dump
    // request makes a snapshot first, so even rapid calls are valid.
    for (int i = 0; i < 8; ++i) {
        // Vary source IP so filenames don't collide on the same second.
        m.request_dump(0, "icmp_flood", static_cast<std::uint32_t>(0x01010101 + i));
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }

    // Give the writer thread time to drain + rotate.
    for (int i = 0; i < 200 && m.dumps_written() < 8; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    const std::string cmd = "ls '" + out_dir_ + "' | grep -c .pcap";
    std::FILE* fp = ::popen(cmd.c_str(), "r");
    ASSERT_NE(fp, nullptr);
    char buf2[32] = {};
    const std::size_t n = std::fread(buf2, 1, sizeof(buf2) - 1, fp);
    buf2[n] = '\0';
    ::pclose(fp);
    EXPECT_LE(std::atoi(buf2), 3);

    m.stop();
}
