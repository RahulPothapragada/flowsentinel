#include <gtest/gtest.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <vector>

#include "flowsentinel/forensics/rolling_pcap_buffer.hpp"

using flowsentinel::forensics::RollingPcapBuffer;

namespace {

std::vector<std::uint8_t> make_blob(std::size_t n, std::uint8_t seed) {
    std::vector<std::uint8_t> b(n);
    for (std::size_t i = 0; i < n; ++i) {
        b[i] = static_cast<std::uint8_t>(seed + i);
    }
    return b;
}

}  // namespace

TEST(RollingPcapBufferTest, PushBelowCapacityKeepsAllRecords) {
    // Room for ~5 records of 64 bytes plus headers.
    const std::size_t snaplen = 64;
    const std::size_t slot_stride = sizeof(RollingPcapBuffer::SlotHeader) + snaplen;
    RollingPcapBuffer buf(slot_stride * 5, snaplen);

    for (int i = 0; i < 3; ++i) {
        auto blob = make_blob(32, static_cast<std::uint8_t>(i));
        buf.push(100 + i, i * 1000, blob.data(), blob.size(), blob.size());
    }
    EXPECT_EQ(buf.record_count(), 3u);

    auto snap = buf.snapshot();
    ASSERT_EQ(snap.headers.size(), 3u);
    EXPECT_EQ(snap.headers[0].ts_sec, 100);
    EXPECT_EQ(snap.headers[2].ts_sec, 102);
    EXPECT_EQ(snap.payloads.size(), 96u);
    // Payload of record 0 should start at offset 0 and have value seed=0.
    EXPECT_EQ(snap.payloads[0], 0u);
    EXPECT_EQ(snap.payloads[31], 31u);
    // Record 2 starts at offset 64; seed=2 so first byte is 2.
    EXPECT_EQ(snap.payloads[64], 2u);
}

TEST(RollingPcapBufferTest, OverflowOverwritesOldest) {
    const std::size_t snaplen = 32;
    const std::size_t slot_stride = sizeof(RollingPcapBuffer::SlotHeader) + snaplen;
    RollingPcapBuffer buf(slot_stride * 3, snaplen);

    // Push 5 records into a 3-slot ring. Records 0 and 1 are
    // overwritten; the snapshot should show 2, 3, 4 in order.
    for (int i = 0; i < 5; ++i) {
        auto blob = make_blob(16, static_cast<std::uint8_t>(0x10 + i));
        buf.push(200 + i, 0, blob.data(), blob.size(), blob.size());
    }
    EXPECT_EQ(buf.record_count(), 3u);

    auto snap = buf.snapshot();
    ASSERT_EQ(snap.headers.size(), 3u);
    EXPECT_EQ(snap.headers[0].ts_sec, 202);
    EXPECT_EQ(snap.headers[1].ts_sec, 203);
    EXPECT_EQ(snap.headers[2].ts_sec, 204);
    EXPECT_EQ(snap.payloads.size(), 48u);
    EXPECT_EQ(snap.payloads[0], 0x12u);   // first byte of record-2 blob
    EXPECT_EQ(snap.payloads[16], 0x13u);  // first byte of record-3 blob
    EXPECT_EQ(snap.payloads[32], 0x14u);  // first byte of record-4 blob
}

TEST(RollingPcapBufferTest, PayloadLargerThanSnaplenIsTruncated) {
    const std::size_t snaplen = 8;
    RollingPcapBuffer buf(1024, snaplen);

    auto blob = make_blob(20, 0xA0);
    buf.push(42, 0, blob.data(), blob.size(), blob.size());

    auto snap = buf.snapshot();
    ASSERT_EQ(snap.headers.size(), 1u);
    EXPECT_EQ(snap.headers[0].caplen, snaplen);
    EXPECT_EQ(snap.headers[0].origlen, 20u);
    EXPECT_EQ(snap.payloads.size(), snaplen);
    EXPECT_EQ(snap.payloads[7], 0xA7u);
}

TEST(RollingPcapBufferTest, WritePcapFileRoundTripsHeader) {
    const std::size_t snaplen = 64;
    RollingPcapBuffer buf(8192, snaplen);

    auto blob = make_blob(40, 0xC0);
    buf.push(1700000000, 123456, blob.data(), blob.size(), blob.size());
    buf.push(1700000001, 654321, blob.data(), blob.size(), blob.size());

    char tmpl[] = "/tmp/flowsentinel_test_XXXXXX.pcap";
    int fd = ::mkstemps(tmpl, 5);
    ASSERT_GE(fd, 0);
    ::close(fd);

    auto snap = buf.snapshot();
    ASSERT_TRUE(
        RollingPcapBuffer::write_pcap_file(tmpl, snap, static_cast<std::uint32_t>(snaplen)));

    // Re-read and check the global header magic + first record bytes.
    std::ifstream f(tmpl, std::ios::binary);
    ASSERT_TRUE(f.is_open());
    std::uint32_t magic = 0;
    f.read(reinterpret_cast<char*>(&magic), sizeof(magic));
    EXPECT_EQ(magic, 0xa1b2c3d4u);
    // Global header fields (per libpcap on-disk format):
    //   magic @0, ver_major @4, ver_minor @6, thiszone @8, sigfigs @12,
    //   snaplen @16, linktype @20. Record headers begin at offset 24.
    f.seekg(16, std::ios::beg);
    std::uint32_t snaplen_in_file = 0;
    f.read(reinterpret_cast<char*>(&snaplen_in_file), sizeof(snaplen_in_file));
    EXPECT_EQ(snaplen_in_file, snaplen);
    std::uint32_t linktype = 0;
    f.read(reinterpret_cast<char*>(&linktype), sizeof(linktype));
    EXPECT_EQ(linktype, 1u);  // Ethernet

    // First record's ts_sec at offset 24.
    std::uint32_t ts_sec = 0;
    f.read(reinterpret_cast<char*>(&ts_sec), sizeof(ts_sec));
    EXPECT_EQ(ts_sec, 1700000000u);

    f.close();
    ::unlink(tmpl);
}

TEST(RollingPcapBufferTest, TinyCapacityStillUsable) {
    // Even if capacity_bytes is too small for a full slot, the buffer
    // should produce at least one slot rather than crash on div-by-zero.
    RollingPcapBuffer buf(1, 1500);
    auto blob = make_blob(10, 0xEE);
    buf.push(1, 2, blob.data(), blob.size(), blob.size());
    EXPECT_EQ(buf.record_count(), 1u);
    auto snap = buf.snapshot();
    EXPECT_EQ(snap.headers.size(), 1u);
}
