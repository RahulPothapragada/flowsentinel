#include <gtest/gtest.h>

#include <cstdio>
#include <fstream>
#include <string>

#include "flowsentinel/action/ban_registry.hpp"

using flowsentinel::action::BanRegistry;
using flowsentinel::action::BanStoreError;
using flowsentinel::core::IpV4Addr;

namespace {

std::string tmp_path() {
    return std::string("/tmp/flowsentinel_ban_") +
           ::testing::UnitTest::GetInstance()->current_test_info()->name() + ".json";
}

void write_file(const std::string& path, const std::string& content) {
    std::ofstream out(path.c_str(), std::ios::trunc);
    out << content;
}

bool file_exists(const std::string& path) {
    std::ifstream in(path.c_str());
    return in.good();
}

const IpV4Addr kIpA = 0x0A010203u;  // 10.1.2.3
const IpV4Addr kIpB = 0xC0A80105u;  // 192.168.1.5
const IpV4Addr kIpC = 0x08080808u;  // 8.8.8.8

}  // namespace

TEST(BanRegistry, RecordAndListReturnsActiveSortedByIp) {
    BanRegistry reg;
    reg.record(kIpB, 2000);
    reg.record(kIpA, 3000);
    const auto v = reg.list(1000);
    ASSERT_EQ(v.size(), 2u);
    EXPECT_EQ(v[0].ip, kIpA);  // ascending: 10.x < 192.x
    EXPECT_EQ(v[1].ip, kIpB);
    EXPECT_EQ(v[0].expiry_epoch, 3000);
}

TEST(BanRegistry, ListFiltersExpired) {
    BanRegistry reg;
    reg.record(kIpA, 500);   // expired at now=1000
    reg.record(kIpB, 2000);  // active
    const auto v = reg.list(1000);
    ASSERT_EQ(v.size(), 1u);
    EXPECT_EQ(v[0].ip, kIpB);
}

TEST(BanRegistry, PruneDropsExpired) {
    BanRegistry reg;
    reg.record(kIpA, 500);
    reg.record(kIpB, 2000);
    EXPECT_EQ(reg.size(), 2u);
    EXPECT_EQ(reg.prune(1000), 1u);
    EXPECT_EQ(reg.size(), 1u);
    EXPECT_EQ(reg.prune(1000), 0u);  // idempotent
}

TEST(BanRegistry, RemoveDeletesEntry) {
    BanRegistry reg;
    reg.record(kIpA, 2000);
    EXPECT_TRUE(reg.remove(kIpA));
    EXPECT_FALSE(reg.remove(kIpA));
    EXPECT_EQ(reg.size(), 0u);
}

TEST(BanRegistry, SaveLoadRoundTrip) {
    const std::string path = tmp_path();
    std::remove(path.c_str());
    {
        BanRegistry reg(path);
        reg.record(kIpA, 111111);
        reg.record(kIpB, 222222);
        reg.record(kIpC, 333333);
        reg.save();
    }
    BanRegistry loaded(path);
    EXPECT_EQ(loaded.load(), 3u);
    const auto v = loaded.list(0);
    ASSERT_EQ(v.size(), 3u);
    EXPECT_EQ(v[0].ip, kIpC);  // 8.8.8.8 < 10.1.2.3 < 192.168.1.5
    EXPECT_EQ(v[1].ip, kIpA);
    EXPECT_EQ(v[2].ip, kIpB);
    EXPECT_EQ(v[1].expiry_epoch, 111111);
    std::remove(path.c_str());
}

TEST(BanRegistry, AtomicSaveLeavesNoTempFile) {
    const std::string path = tmp_path();
    std::remove(path.c_str());
    BanRegistry reg(path);
    reg.record(kIpA, 999999);
    reg.save();
    EXPECT_TRUE(file_exists(path));
    EXPECT_FALSE(file_exists(path + ".tmp"));
    std::remove(path.c_str());
}

TEST(BanRegistry, RecordDoesNotPersistWithoutSave) {
    const std::string path = tmp_path();
    std::remove(path.c_str());
    {
        BanRegistry reg(path);
        reg.record(kIpA, 5000);  // no save()
    }
    EXPECT_FALSE(file_exists(path));
    std::remove(path.c_str());
}

TEST(BanRegistry, InMemoryOnlyWhenNoStateFile) {
    BanRegistry reg;  // empty state file
    reg.record(kIpA, 2000);
    reg.save();                 // no-op, must not crash
    EXPECT_EQ(reg.load(), 0u);  // empty path returns early, before clearing
    EXPECT_EQ(reg.size(), 1u);  // in-memory entry survives
}

TEST(BanRegistry, LoadMissingFileIsNotError) {
    BanRegistry reg("/tmp/flowsentinel_ban_definitely_absent_xyz.json");
    EXPECT_EQ(reg.load(), 0u);
}

TEST(BanRegistry, MalformedFileThrows) {
    const std::string path = tmp_path();
    write_file(path, "{ this is not json");
    BanRegistry reg(path);
    EXPECT_THROW(reg.load(), BanStoreError);
    write_file(path, R"({"not_bans": 1})");
    EXPECT_THROW(reg.load(), BanStoreError);
    std::remove(path.c_str());
}

TEST(BanRegistry, SkipsMalformedRows) {
    const std::string path = tmp_path();
    write_file(path, R"({"bans":[
        {"ip":"10.1.2.3","expiry":5000},
        {"ip":"not-an-ip","expiry":5000},
        {"ip":"8.8.8.8"},
        {"expiry":5000},
        {"ip":"192.168.1.5","expiry":6000}
    ]})");
    BanRegistry reg(path);
    EXPECT_EQ(reg.load(), 2u);  // only the two well-formed rows
    std::remove(path.c_str());
}
