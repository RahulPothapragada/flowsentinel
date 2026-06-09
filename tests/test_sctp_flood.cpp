#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>

#include "flowsentinel/core/types.hpp"
#include "flowsentinel/detection/sctp_flood.hpp"

using flowsentinel::core::Alert;
using flowsentinel::core::IpV4Addr;
using flowsentinel::core::PacketInfo;
using flowsentinel::core::Protocol;
using flowsentinel::core::Timestamp;
using flowsentinel::detection::SctpFloodDetector;

namespace {

PacketInfo sctp_init(IpV4Addr src, std::chrono::milliseconds since_epoch) {
    PacketInfo pi{};
    pi.protocol = Protocol::kSctp;
    pi.source_ip = src;
    pi.dest_ip = 0x0A000001;
    pi.source_port = 2905;  // Diameter
    pi.dest_port = 2905;
    pi.length = 80;
    pi.sctp_has_init = true;
    pi.timestamp = Timestamp(since_epoch);
    return pi;
}

}  // namespace

TEST(SctpFloodDetector, BelowThresholdEmitsNoAlert) {
    SctpFloodDetector det(100, std::chrono::milliseconds(1000), 10);
    for (int i = 0; i < 50; ++i) {
        PacketInfo pi = sctp_init(0xAC100001, std::chrono::milliseconds(i * 20));
        Alert a;
        EXPECT_FALSE(det.on_packet(pi, a)) << "unexpected alert at i=" << i;
    }
    EXPECT_EQ(det.alert_count(), 0u);
}

TEST(SctpFloodDetector, AboveThresholdEmitsAlertWithCorrectFields) {
    SctpFloodDetector det(100, std::chrono::milliseconds(1000), 10);
    Alert last;
    bool got_alert = false;
    for (int i = 0; i < 200; ++i) {
        PacketInfo pi = sctp_init(0xAC100001, std::chrono::milliseconds(i / 2));
        Alert a;
        if (det.on_packet(pi, a)) {
            last = a;
            got_alert = true;
        }
    }
    ASSERT_TRUE(got_alert);
    EXPECT_EQ(last.source_ip, 0xAC100001u);
    EXPECT_EQ(last.dest_ip, 0x0A000001u);
    EXPECT_EQ(last.detector_protocol, Protocol::kSctp);
    EXPECT_EQ(last.threshold_pps, 100u);
    EXPECT_GE(last.observed_rate_pps, 100u);
    EXPECT_GT(det.alert_count(), 0u);
}

TEST(SctpFloodDetector, IgnoresNonSctpPackets) {
    SctpFloodDetector det(100, std::chrono::milliseconds(1000), 10);
    PacketInfo pi{};
    pi.protocol = Protocol::kUdp;
    pi.source_ip = 0xAC100001;
    for (int i = 0; i < 1000; ++i) {
        pi.timestamp = Timestamp(std::chrono::milliseconds(i));
        Alert a;
        EXPECT_FALSE(det.on_packet(pi, a));
    }
    EXPECT_EQ(det.alert_count(), 0u);
    EXPECT_EQ(det.tracked_sources(), 0u);
}

TEST(SctpFloodDetector, IgnoresSctpWithoutInitChunk) {
    // A flood of SCTP DATA chunks from one source is NOT a SCTP INIT
    // flood — it's just heavy traffic on an established association. The
    // detector must not state-track or alert on these.
    SctpFloodDetector det(100, std::chrono::milliseconds(1000), 10);
    for (int i = 0; i < 500; ++i) {
        PacketInfo pi = sctp_init(0xAC100001, std::chrono::milliseconds(i / 2));
        pi.sctp_has_init = false;
        Alert a;
        EXPECT_FALSE(det.on_packet(pi, a));
    }
    EXPECT_EQ(det.alert_count(), 0u);
    EXPECT_EQ(det.tracked_sources(), 0u);
}

TEST(SctpFloodDetector, SourcesAreIndependent) {
    SctpFloodDetector det(100, std::chrono::milliseconds(1000), 10);
    bool a_alerted = false;
    bool b_alerted = false;
    for (int i = 0; i < 200; ++i) {
        PacketInfo pa = sctp_init(0xAC100001, std::chrono::milliseconds(i / 2));
        Alert ax;
        if (det.on_packet(pa, ax)) {
            a_alerted = true;
        }
    }
    for (int i = 0; i < 10; ++i) {
        PacketInfo pb = sctp_init(0xAC100002, std::chrono::milliseconds(100 + i * 100));
        Alert bx;
        if (det.on_packet(pb, bx)) {
            b_alerted = true;
        }
    }
    EXPECT_TRUE(a_alerted);
    EXPECT_FALSE(b_alerted);
    EXPECT_EQ(det.tracked_sources(), 2u);
}

TEST(SctpFloodDetector, EdgeTriggeredSuppressesDuplicateAlerts) {
    SctpFloodDetector det(100, std::chrono::milliseconds(1000), 10);
    int alert_count = 0;
    for (int i = 0; i < 500; ++i) {
        PacketInfo pi = sctp_init(0xAC100001, std::chrono::milliseconds(i / 2));
        Alert a;
        if (det.on_packet(pi, a)) {
            ++alert_count;
        }
    }
    EXPECT_EQ(alert_count, 1);
    EXPECT_EQ(det.alert_count(), 1u);
}

TEST(SctpFloodDetector, ReArmsAfterRateDropsBelowThreshold) {
    SctpFloodDetector det(100, std::chrono::milliseconds(1000), 10);
    int alert_count = 0;
    for (int i = 0; i < 200; ++i) {
        PacketInfo pi = sctp_init(0xAC100001, std::chrono::milliseconds(i / 2));
        Alert a;
        if (det.on_packet(pi, a)) {
            ++alert_count;
        }
    }
    EXPECT_EQ(alert_count, 1);

    for (int i = 0; i < 200; ++i) {
        PacketInfo pi = sctp_init(0xAC100001, std::chrono::milliseconds(3000 + i / 2));
        Alert a;
        if (det.on_packet(pi, a)) {
            ++alert_count;
        }
    }
    EXPECT_EQ(alert_count, 2);
    EXPECT_EQ(det.alert_count(), 2u);
}

TEST(SctpFloodDetector, BoundedStateRefusesNewSourcesAtCap) {
    SctpFloodDetector det(100, std::chrono::milliseconds(1000), 10, /*max_tracked_sources=*/3);
    for (std::uint32_t s = 0; s < 5; ++s) {
        PacketInfo pi = sctp_init(0xC0A80100u + s, std::chrono::milliseconds(10));
        Alert a;
        det.on_packet(pi, a);
    }
    EXPECT_EQ(det.tracked_sources(), 3u);
    EXPECT_EQ(det.untracked_count(), 2u);
}
