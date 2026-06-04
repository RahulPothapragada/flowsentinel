#include <gtest/gtest.h>
#include <pcap/pcap.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "flowsentinel/capture/packet_capture.hpp"
#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/core/types.hpp"

namespace fs = std::filesystem;
using flowsentinel::capture::CaptureError;
using flowsentinel::capture::PacketCapture;
using flowsentinel::capture::PacketHandler;
using flowsentinel::core::CaptureConfig;
using flowsentinel::core::Timestamp;

namespace {

// Records every delivered packet so tests can assert on what capture
// produced. Pure cold-path test code — no hot-path constraints.
class RecordingHandler : public PacketHandler {
  public:
    void on_packet(const Timestamp& ts, const std::uint8_t* data,
                   std::size_t cap_len) noexcept override {
        timestamps.push_back(ts);
        bytes.emplace_back(data, data + cap_len);
    }

    std::vector<Timestamp> timestamps;
    std::vector<std::vector<std::uint8_t>> bytes;
};

// A minimal Ethernet+IPv4+ICMP echo-request: 14 + 20 + 8 = 42 bytes.
// Hand-rolled so the test has no dependency on packet libraries.
std::vector<std::uint8_t> make_icmp_echo_packet() {
    std::vector<std::uint8_t> p = {
        // Ethernet header
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,  // dst mac (broadcast)
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,  // src mac
        0x08, 0x00,                          // ethertype = IPv4
        // IPv4 header (no options)
        0x45, 0x00,              // version=4, ihl=5, dscp=0
        0x00, 0x1c,              // total length = 28 (IP + ICMP)
        0x00, 0x01, 0x00, 0x00,  // ident, flags+offset
        0x40, 0x01,              // ttl=64, protocol=1 (ICMP)
        0x00, 0x00,              // checksum (zeroed; libpcap doesn't care)
        0xc0, 0xa8, 0x01, 0x32,  // src ip = 192.168.1.50
        0xc0, 0xa8, 0x01, 0x0a,  // dst ip = 192.168.1.10
        // ICMP header
        0x08, 0x00,              // type=8 (echo request), code=0
        0xf7, 0xff,              // checksum (placeholder)
        0x00, 0x01, 0x00, 0x01,  // ident, sequence
    };
    return p;
}

fs::path tmp_pcap_path() {
    auto stamp = std::to_string(
        ::testing::UnitTest::GetInstance()->current_test_info()->result()->start_timestamp());
    return fs::temp_directory_path() / ("flowsentinel_test_" + stamp + ".pcap");
}

// Write a savefile with `count` copies of the given packet, each at the
// given microsecond stride apart.
void write_pcap_file(const fs::path& path, const std::vector<std::uint8_t>& packet,
                     std::size_t count, std::int64_t stride_us = 1000) {
    pcap_t* dead = pcap_open_dead(DLT_EN10MB, 65535);
    ASSERT_NE(dead, nullptr);
    pcap_dumper_t* dumper = pcap_dump_open(dead, path.string().c_str());
    ASSERT_NE(dumper, nullptr) << "pcap_dump_open: " << pcap_geterr(dead);

    for (std::size_t i = 0; i < count; ++i) {
        struct pcap_pkthdr hdr {};
        const std::int64_t us = static_cast<std::int64_t>(i) * stride_us;
        hdr.ts.tv_sec = static_cast<time_t>(us / 1'000'000);
        hdr.ts.tv_usec = static_cast<suseconds_t>(us % 1'000'000);
        hdr.caplen = static_cast<bpf_u_int32>(packet.size());
        hdr.len = static_cast<bpf_u_int32>(packet.size());
        pcap_dump(reinterpret_cast<u_char*>(dumper), &hdr, packet.data());
    }
    pcap_dump_close(dumper);
    pcap_close(dead);
}

class OfflineCapture : public ::testing::Test {
  protected:
    fs::path path;

    void SetUp() override {
        path = tmp_pcap_path();
        std::error_code ec;
        fs::remove(path, ec);
    }

    void TearDown() override {
        std::error_code ec;
        fs::remove(path, ec);
    }
};

}  // namespace

TEST_F(OfflineCapture, DeliversAllPacketsToHandler) {
    auto packet = make_icmp_echo_packet();
    write_pcap_file(path, packet, /*count=*/3);

    RecordingHandler handler;
    auto capture = PacketCapture::open_offline(path.string(), handler);
    capture->run();

    ASSERT_EQ(handler.bytes.size(), 3u);
    EXPECT_EQ(handler.timestamps.size(), 3u);
    for (const auto& delivered : handler.bytes) {
        EXPECT_EQ(delivered, packet);
    }
}

TEST_F(OfflineCapture, EmptyFileDeliversZeroPackets) {
    auto packet = make_icmp_echo_packet();
    write_pcap_file(path, packet, /*count=*/0);

    RecordingHandler handler;
    auto capture = PacketCapture::open_offline(path.string(), handler);
    capture->run();

    EXPECT_TRUE(handler.bytes.empty());
}

TEST_F(OfflineCapture, TimestampsMatchSavefileTimes) {
    auto packet = make_icmp_echo_packet();
    write_pcap_file(path, packet, /*count=*/3, /*stride_us=*/500'000);

    RecordingHandler handler;
    auto capture = PacketCapture::open_offline(path.string(), handler);
    capture->run();

    ASSERT_EQ(handler.timestamps.size(), 3u);
    const auto t0 = handler.timestamps[0];
    EXPECT_EQ(handler.timestamps[1] - t0, std::chrono::microseconds(500'000));
    EXPECT_EQ(handler.timestamps[2] - t0, std::chrono::microseconds(1'000'000));
}

TEST(PacketCapture, OpenOfflineThrowsOnMissingFile) {
    RecordingHandler handler;
    EXPECT_THROW(PacketCapture::open_offline("/nonexistent/file.pcap", handler), CaptureError);
}

TEST(PacketCapture, OpenLiveThrowsOnUnknownInterface) {
    CaptureConfig cfg;
    cfg.interface = "definitely_not_a_real_interface_xyzzy";
    RecordingHandler handler;
    EXPECT_THROW(PacketCapture::open_live(cfg, handler), CaptureError);
}

TEST_F(OfflineCapture, StopAfterRunIsSafe) {
    auto packet = make_icmp_echo_packet();
    write_pcap_file(path, packet, /*count=*/1);
    RecordingHandler handler;
    auto capture = PacketCapture::open_offline(path.string(), handler);
    capture->run();
    // After EOF, calling stop() should be a no-op (signal-safe semantics).
    EXPECT_NO_THROW(capture->stop());
}
