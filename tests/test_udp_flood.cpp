#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>

#include "flowsentinel/core/types.hpp"
#include "flowsentinel/detection/udp_flood.hpp"

using flowsentinel::core::Alert;
using flowsentinel::core::IpV4Addr;
using flowsentinel::core::PacketInfo;
using flowsentinel::core::Protocol;
using flowsentinel::core::Timestamp;
using flowsentinel::detection::UdpFloodDetector;

namespace {

PacketInfo udp_packet(IpV4Addr src, std::chrono::milliseconds since_epoch) {
    PacketInfo pi{};
    pi.protocol = Protocol::kUdp;
    pi.source_ip = src;
    pi.dest_ip = 0x0A000001;
    pi.source_port = 53;
    pi.dest_port = 53;
    pi.length = 64;
    pi.timestamp = Timestamp(since_epoch);
    return pi;
}

}  // namespace

TEST(UdpFloodDetector, BelowThresholdEmitsNoAlert) {
    UdpFloodDetector det(100, std::chrono::milliseconds(1000), 10);
    for (int i = 0; i < 50; ++i) {
        PacketInfo pi = udp_packet(0xAC100001, std::chrono::milliseconds(i * 20));
        Alert a;
        EXPECT_FALSE(det.on_packet(pi, a)) << "unexpected alert at i=" << i;
    }
    EXPECT_EQ(det.alert_count(), 0u);
}

TEST(UdpFloodDetector, AboveThresholdEmitsAlertWithCorrectFields) {
    UdpFloodDetector det(100, std::chrono::milliseconds(1000), 10);
    Alert last;
    bool got_alert = false;
    for (int i = 0; i < 200; ++i) {
        PacketInfo pi = udp_packet(0xAC100001, std::chrono::milliseconds(i / 2));
        Alert a;
        if (det.on_packet(pi, a)) {
            last = a;
            got_alert = true;
        }
    }
    ASSERT_TRUE(got_alert);
    EXPECT_EQ(last.source_ip, 0xAC100001u);
    EXPECT_EQ(last.dest_ip, 0x0A000001u);
    EXPECT_EQ(last.detector_protocol, Protocol::kUdp);
    EXPECT_EQ(last.threshold_pps, 100u);
    EXPECT_GE(last.observed_rate_pps, 100u);
    EXPECT_GT(det.alert_count(), 0u);
}

TEST(UdpFloodDetector, IgnoresNonUdpPackets) {
    UdpFloodDetector det(100, std::chrono::milliseconds(1000), 10);
    PacketInfo pi{};
    pi.protocol = Protocol::kTcp;
    pi.source_ip = 0xAC100001;
    for (int i = 0; i < 1000; ++i) {
        pi.timestamp = Timestamp(std::chrono::milliseconds(i));
        Alert a;
        EXPECT_FALSE(det.on_packet(pi, a));
    }
    EXPECT_EQ(det.alert_count(), 0u);
    EXPECT_EQ(det.tracked_sources(), 0u);
}

TEST(UdpFloodDetector, SourcesAreIndependent) {
    UdpFloodDetector det(100, std::chrono::milliseconds(1000), 10);
    bool a_alerted = false;
    bool b_alerted = false;
    for (int i = 0; i < 200; ++i) {
        PacketInfo pa = udp_packet(0xAC100001, std::chrono::milliseconds(i / 2));
        Alert ax;
        if (det.on_packet(pa, ax)) {
            a_alerted = true;
        }
    }
    for (int i = 0; i < 10; ++i) {
        PacketInfo pb = udp_packet(0xAC100002, std::chrono::milliseconds(100 + i * 100));
        Alert bx;
        if (det.on_packet(pb, bx)) {
            b_alerted = true;
        }
    }
    EXPECT_TRUE(a_alerted);
    EXPECT_FALSE(b_alerted);
    EXPECT_EQ(det.tracked_sources(), 2u);
}

TEST(UdpFloodDetector, EdgeTriggeredSuppressesDuplicateAlerts) {
    UdpFloodDetector det(100, std::chrono::milliseconds(1000), 10);
    int alert_count = 0;
    for (int i = 0; i < 500; ++i) {
        PacketInfo pi = udp_packet(0xAC100001, std::chrono::milliseconds(i / 2));
        Alert a;
        if (det.on_packet(pi, a)) {
            ++alert_count;
        }
    }
    EXPECT_EQ(alert_count, 1);
    EXPECT_EQ(det.alert_count(), 1u);
}

TEST(UdpFloodDetector, ReArmsAfterRateDropsBelowThreshold) {
    UdpFloodDetector det(100, std::chrono::milliseconds(1000), 10);
    int alert_count = 0;
    for (int i = 0; i < 200; ++i) {
        PacketInfo pi = udp_packet(0xAC100001, std::chrono::milliseconds(i / 2));
        Alert a;
        if (det.on_packet(pi, a)) {
            ++alert_count;
        }
    }
    EXPECT_EQ(alert_count, 1);

    for (int i = 0; i < 200; ++i) {
        PacketInfo pi = udp_packet(0xAC100001, std::chrono::milliseconds(3000 + i / 2));
        Alert a;
        if (det.on_packet(pi, a)) {
            ++alert_count;
        }
    }
    EXPECT_EQ(alert_count, 2);
    EXPECT_EQ(det.alert_count(), 2u);
}

TEST(UdpFloodDetector, BoundedStateRefusesNewSourcesAtCap) {
    UdpFloodDetector det(100, std::chrono::milliseconds(1000), 10, /*max_tracked_sources=*/3);
    for (std::uint32_t s = 0; s < 5; ++s) {
        PacketInfo pi = udp_packet(0xC0A80100u + s, std::chrono::milliseconds(10));
        Alert a;
        det.on_packet(pi, a);
    }
    EXPECT_EQ(det.tracked_sources(), 3u);
    EXPECT_EQ(det.untracked_count(), 2u);
}
