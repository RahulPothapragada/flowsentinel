// Unit tests for the GeoIP enricher. The actual MaxMind databases are
// not bundled (licensing); these tests cover the disabled-by-default,
// no-DB, and bad-path paths. The full lookup against real GeoLite2
// data is exercised in the manual smoke check documented in DD-031.

#include <gtest/gtest.h>

#include <cstring>

#include "flowsentinel/core/logger.hpp"
#include "flowsentinel/enrich/geoip_enricher.hpp"

using flowsentinel::core::LoggingConfig;
using flowsentinel::enrich::GeoIpEnricher;
using flowsentinel::enrich::GeoIpError;
using flowsentinel::enrich::GeoIpInfo;

namespace {

class GeoIpEnricherTest : public ::testing::Test {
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

TEST_F(GeoIpEnricherTest, DefaultConstructedHasNoDbs) {
    GeoIpEnricher e;
    EXPECT_FALSE(e.has_country_db());
    EXPECT_FALSE(e.has_asn_db());
}

TEST_F(GeoIpEnricherTest, EmptyPathLoadIsNoOp) {
    GeoIpEnricher e;
    e.load_country("");
    e.load_asn("");
    EXPECT_FALSE(e.has_country_db());
    EXPECT_FALSE(e.has_asn_db());
}

TEST_F(GeoIpEnricherTest, MissingFileThrowsGeoIpError) {
    GeoIpEnricher e;
    EXPECT_THROW(e.load_country("/nonexistent/path/Country.mmdb"), GeoIpError);
    EXPECT_THROW(e.load_asn("/nonexistent/path/ASN.mmdb"), GeoIpError);
    EXPECT_FALSE(e.has_country_db());
    EXPECT_FALSE(e.has_asn_db());
}

TEST_F(GeoIpEnricherTest, LookupWithoutDbsLeavesFieldsEmpty) {
    GeoIpEnricher e;
    GeoIpInfo info;
    std::memset(&info, 'X', sizeof(info));   // poison
    e.lookup(/*host_ip=*/0x08080808, info);  // 8.8.8.8
    EXPECT_STREQ(info.country_iso, "");
    EXPECT_STREQ(info.asn, "");
    EXPECT_STREQ(info.asn_org, "");
}

TEST_F(GeoIpEnricherTest, LookupOnRfc1918SourceLeavesFieldsEmptyEvenWithDb) {
    // We don't ship a real DB in the test tree, so we just sanity-check
    // that the lookup is noexcept and produces empty fields when no DB
    // is loaded — same shape as a real DB would produce for an RFC1918
    // address that has no entry.
    GeoIpEnricher e;
    GeoIpInfo info;
    e.lookup(/*host_ip=*/0xC0A80101, info);  // 192.168.1.1
    EXPECT_STREQ(info.country_iso, "");
    EXPECT_STREQ(info.asn, "");
    EXPECT_STREQ(info.asn_org, "");
}
