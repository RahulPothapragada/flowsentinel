#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>

#include "flowsentinel/core/types.hpp"
#include "flowsentinel/detection/icmp_flood.hpp"

using flowsentinel::core::Alert;
using flowsentinel::core::IpV4Addr;
using flowsentinel::core::PacketInfo;
using flowsentinel::core::Protocol;
using flowsentinel::core::Timestamp;
using flowsentinel::detection::IcmpFloodDetector;

namespace {

PacketInfo icmp_packet(IpV4Addr src, std::chrono::milliseconds since_epoch) {
    PacketInfo pi{};
    pi.protocol = Protocol::kIcmp;
    pi.source_ip = src;
    pi.dest_ip = 0x0A000001;  // 10.0.0.1
    pi.length = 84;
    pi.timestamp = Timestamp(since_epoch);
    return pi;
}

}  // namespace

TEST(IcmpFloodDetector, BelowThresholdEmitsNoAlert) {
    // 100 pps threshold over 1s. Send 50 packets evenly across 1s -> 50 pps.
    IcmpFloodDetector det(100, std::chrono::milliseconds(1000), 10);
    for (int i = 0; i < 50; ++i) {
        PacketInfo pi = icmp_packet(0xAC100001, std::chrono::milliseconds(i * 20));
        Alert a;
        EXPECT_FALSE(det.on_packet(pi, a)) << "unexpected alert at i=" << i;
    }
    EXPECT_EQ(det.alert_count(), 0u);
}

TEST(IcmpFloodDetector, AboveThresholdEmitsAlertWithCorrectFields) {
    // 100 pps threshold over 1s. Burst 200 packets in std::chrono::milliseconds(100) -> 2000 pps.
    IcmpFloodDetector det(100, std::chrono::milliseconds(1000), 10);
    Alert last;
    bool got_alert = false;
    for (int i = 0; i < 200; ++i) {
        PacketInfo pi = icmp_packet(0xAC100001, std::chrono::milliseconds(i / 2));
        Alert a;
        if (det.on_packet(pi, a)) {
            last = a;
            got_alert = true;
        }
    }
    ASSERT_TRUE(got_alert);
    EXPECT_EQ(last.source_ip, 0xAC100001u);
    EXPECT_EQ(last.dest_ip, 0x0A000001u);
    EXPECT_EQ(last.detector_protocol, Protocol::kIcmp);
    EXPECT_EQ(last.threshold_pps, 100u);
    EXPECT_GE(last.observed_rate_pps, 100u);
    EXPECT_GT(det.alert_count(), 0u);
}

TEST(IcmpFloodDetector, IgnoresNonIcmpPackets) {
    IcmpFloodDetector det(100, std::chrono::milliseconds(1000), 10);
    PacketInfo tcp_pi{};
    tcp_pi.protocol = Protocol::kTcp;
    tcp_pi.source_ip = 0xAC100001;
    tcp_pi.timestamp = Timestamp(std::chrono::milliseconds(100));
    for (int i = 0; i < 1000; ++i) {
        tcp_pi.timestamp = Timestamp(std::chrono::milliseconds(i));
        Alert a;
        EXPECT_FALSE(det.on_packet(tcp_pi, a));
    }
    EXPECT_EQ(det.alert_count(), 0u);
    EXPECT_EQ(det.tracked_sources(), 0u);  // No state allocated for non-ICMP
}

TEST(IcmpFloodDetector, SourcesAreIndependent) {
    // 100 pps threshold. Source A floods, source B is quiet — only A
    // should alert.
    IcmpFloodDetector det(100, std::chrono::milliseconds(1000), 10);
    bool a_alerted = false;
    bool b_alerted = false;
    for (int i = 0; i < 200; ++i) {
        // A bursts
        PacketInfo pa = icmp_packet(0xAC100001, std::chrono::milliseconds(i / 2));
        Alert ax;
        if (det.on_packet(pa, ax)) {
            a_alerted = true;
        }
    }
    // B sends 10 packets across 1s (well below threshold).
    for (int i = 0; i < 10; ++i) {
        PacketInfo pb = icmp_packet(0xAC100002, std::chrono::milliseconds(100 + i * 100));
        Alert bx;
        if (det.on_packet(pb, bx)) {
            b_alerted = true;
        }
    }
    EXPECT_TRUE(a_alerted);
    EXPECT_FALSE(b_alerted);
    EXPECT_EQ(det.tracked_sources(), 2u);
}

TEST(IcmpFloodDetector, EdgeTriggeredSuppressesDuplicateAlerts) {
    // Sustained burst above threshold should produce exactly ONE alert
    // until the rate drops below threshold. Otherwise the operator gets
    // 1 alert per packet — useless.
    IcmpFloodDetector det(100, std::chrono::milliseconds(1000), 10);
    int alert_count = 0;
    for (int i = 0; i < 500; ++i) {
        PacketInfo pi = icmp_packet(0xAC100001, std::chrono::milliseconds(i / 2));
        Alert a;
        if (det.on_packet(pi, a)) {
            ++alert_count;
        }
    }
    // We should see exactly one alert for the sustained burst.
    EXPECT_EQ(alert_count, 1);
    EXPECT_EQ(det.alert_count(), 1u);
}

TEST(IcmpFloodDetector, ReArmsAfterRateDropsBelowThreshold) {
    // Burst -> 1 alert. Quiet period -> rate drops below threshold.
    // Burst again -> another alert.
    IcmpFloodDetector det(100, std::chrono::milliseconds(1000), 10);
    int alert_count = 0;

    // Burst 1: 200 packets in std::chrono::milliseconds(100) = 2000 pps.
    for (int i = 0; i < 200; ++i) {
        PacketInfo pi = icmp_packet(0xAC100001, std::chrono::milliseconds(i / 2));
        Alert a;
        if (det.on_packet(pi, a)) {
            ++alert_count;
        }
    }
    EXPECT_EQ(alert_count, 1);

    // Wait long enough for the window to expire (>1s past last packet).
    // Burst 2.
    for (int i = 0; i < 200; ++i) {
        PacketInfo pi = icmp_packet(0xAC100001, std::chrono::milliseconds(3000 + i / 2));
        Alert a;
        if (det.on_packet(pi, a)) {
            ++alert_count;
        }
    }
    EXPECT_EQ(alert_count, 2);
    EXPECT_EQ(det.alert_count(), 2u);
}

TEST(IcmpFloodDetector, BoundedStateRefusesNewSourcesAtCap) {
    // Cap of 3 sources. Send packets from 5 distinct sources; only 3
    // should be tracked, the other 2 should be counted as untracked.
    IcmpFloodDetector det(100, std::chrono::milliseconds(1000), 10, /*max_tracked_sources=*/3);
    for (std::uint32_t s = 0; s < 5; ++s) {
        PacketInfo pi = icmp_packet(0xC0A80100u + s, std::chrono::milliseconds(10));
        Alert a;
        det.on_packet(pi, a);
    }
    EXPECT_EQ(det.tracked_sources(), 3u);
    EXPECT_EQ(det.untracked_count(), 2u);
}
