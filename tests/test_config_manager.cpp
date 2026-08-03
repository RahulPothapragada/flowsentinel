#include <gtest/gtest.h>
#include <unistd.h>

#include <fstream>
#include <string>

#include "flowsentinel/core/config_manager.hpp"

using flowsentinel::core::Config;
using flowsentinel::core::ConfigError;
using flowsentinel::core::load_config;

namespace {
std::string make_tmp_path(const char* suffix) {
    return std::string("/tmp/flowsentinel_test_") +
           std::to_string(::testing::UnitTest::GetInstance()
                              ->current_test_info()
                              ->result()
                              ->start_timestamp()) +
           suffix;
}
}  // namespace

namespace {

const char* kValidConfig = R"({
  "capture": {
    "interface": "eth0",
    "snaplen": 65535,
    "promiscuous": false,
    "bpf_filter": "",
    "read_timeout_ms": 100
  },
  "logging": {
    "level": "info",
    "file": "logs/flowsentinel.log",
    "syslog": true
  },
  "detection": {
    "icmp_flood":  { "enabled": true, "threshold_pps": 200, "window_seconds": 5 },
    "syn_flood":   { "enabled": true, "threshold_pps": 500, "window_seconds": 5 },
    "udp_flood":   { "enabled": true, "threshold_pps": 800, "window_seconds": 5 },
    "sctp_flood":  { "enabled": true, "threshold_pps": 100, "window_seconds": 5 },
    "traffic_anomaly": {
      "enabled": true,
      "packet_drop_threshold": 50,
      "packet_error_threshold": 20,
      "traffic_spike_multiplier": 5.0,
      "conn_failure_threshold": 100,
      "window_seconds": 10
    }
  },
  "mitigation": {
    "nft_table": "flowsentinel",
    "nft_set": "blacklist_v4",
    "block_duration_seconds": 300,
    "whitelist": ["127.0.0.1", "192.168.1.1"]
  },
  "alerting": {
    "json_output": "logs/alerts.jsonl",
    "syslog_facility": "local0"
  }
})";

class ConfigFile : public ::testing::Test {
  protected:
    std::string path;

    void SetUp() override {
        path = make_tmp_path(".json");
    }

    void TearDown() override {
        ::unlink(path.c_str());
    }

    void write(const std::string& contents) {
        std::ofstream out(path);
        out << contents;
    }
};

}  // namespace

TEST_F(ConfigFile, LoadsValidConfig) {
    write(kValidConfig);
    Config cfg = load_config(path);

    EXPECT_EQ(cfg.capture.interface, "eth0");
    EXPECT_EQ(cfg.capture.snaplen, 65535);
    EXPECT_FALSE(cfg.capture.promiscuous);
    EXPECT_EQ(cfg.capture.read_timeout_ms, 100);

    EXPECT_EQ(cfg.logging.level, "info");
    EXPECT_TRUE(cfg.logging.syslog);

    EXPECT_TRUE(cfg.detection.icmp_flood.enabled);
    EXPECT_EQ(cfg.detection.icmp_flood.threshold_pps, 200);
    EXPECT_EQ(cfg.detection.syn_flood.threshold_pps, 500);
    EXPECT_EQ(cfg.detection.udp_flood.threshold_pps, 800);
    EXPECT_EQ(cfg.detection.sctp_flood.threshold_pps, 100);

    EXPECT_EQ(cfg.detection.traffic_anomaly.packet_drop_threshold, 50);
    EXPECT_DOUBLE_EQ(cfg.detection.traffic_anomaly.traffic_spike_multiplier, 5.0);

    EXPECT_EQ(cfg.mitigation.nft_table, "flowsentinel");
    EXPECT_EQ(cfg.mitigation.block_duration_seconds, 300);
    ASSERT_EQ(cfg.mitigation.whitelist.size(), 2u);
    EXPECT_EQ(cfg.mitigation.whitelist[0], "127.0.0.1");

    EXPECT_EQ(cfg.alerting.syslog_facility, "local0");
}

TEST_F(ConfigFile, AcceptsAndIgnoresSchemaKey) {
    // A "$schema" key (editor autocomplete pointer, DD-035) must load
    // cleanly rather than trip the unknown-top-level-key check.
    write(R"({
        "$schema":   "./schema.json",
        "capture":   {"interface": "eth0"},
        "logging":   {},
        "detection": {"icmp_flood":{"enabled":false},"syn_flood":{"enabled":false},
                      "udp_flood":{"enabled":false},"sctp_flood":{"enabled":false},
                      "traffic_anomaly":{"enabled":false}},
        "mitigation": {},
        "alerting":   {}
    })");
    Config cfg = load_config(path);
    EXPECT_EQ(cfg.capture.interface, "eth0");
}

TEST_F(ConfigFile, AcceptsWebhooksAndThreatIntel) {
    write(R"({
        "capture":   {"interface": "eth0"},
        "logging":   {},
        "detection": {"icmp_flood":{"enabled":false},"syn_flood":{"enabled":false},
                      "udp_flood":{"enabled":false},"sctp_flood":{"enabled":false},
                      "traffic_anomaly":{"enabled":false}},
        "mitigation": {},
        "alerting":   {"webhooks": {"enabled": true,
                        "endpoints": [{"url":"http://127.0.0.1:9/x","format":"slack"}]}},
        "threat_intel": {"enabled": true, "sources": ["/tmp/x.txt"]}
    })");
    Config cfg = load_config(path);
    ASSERT_EQ(cfg.alerting.webhooks.endpoints.size(), 1u);
    EXPECT_TRUE(cfg.alerting.webhooks.enabled);
    EXPECT_EQ(cfg.alerting.webhooks.endpoints[0].format, "slack");
    ASSERT_EQ(cfg.threat_intel.sources.size(), 1u);
    EXPECT_TRUE(cfg.threat_intel.enabled);
}

TEST_F(ConfigFile, RejectsBadWebhookFormat) {
    write(R"({
        "capture":   {"interface": "eth0"},
        "logging":   {},
        "detection": {"icmp_flood":{"enabled":false},"syn_flood":{"enabled":false},
                      "udp_flood":{"enabled":false},"sctp_flood":{"enabled":false},
                      "traffic_anomaly":{"enabled":false}},
        "mitigation": {},
        "alerting":   {"webhooks": {"enabled": true,
                        "endpoints": [{"url":"http://x/y","format":"email"}]}}
    })");
    EXPECT_THROW(load_config(path), ConfigError);
}

TEST_F(ConfigFile, RejectsHttpBackendWithoutEndpoint) {
    write(R"({
        "capture":   {"interface": "eth0"},
        "logging":   {},
        "detection": {"icmp_flood":{"enabled":false},"syn_flood":{"enabled":false},
                      "udp_flood":{"enabled":false},"sctp_flood":{"enabled":false},
                      "traffic_anomaly":{"enabled":false}},
        "mitigation": {"backend": "http"},
        "alerting":   {}
    })");
    EXPECT_THROW(load_config(path), ConfigError);
}

TEST_F(ConfigFile, AcceptsHttpBackendWithEndpoint) {
    write(R"({
        "capture":   {"interface": "eth0"},
        "logging":   {},
        "detection": {"icmp_flood":{"enabled":false},"syn_flood":{"enabled":false},
                      "udp_flood":{"enabled":false},"sctp_flood":{"enabled":false},
                      "traffic_anomaly":{"enabled":false}},
        "mitigation": {"backend": "http", "http_endpoint": "http://relay:8080/x"},
        "alerting":   {}
    })");
    Config cfg = load_config(path);
    EXPECT_EQ(cfg.mitigation.backend, "http");
    EXPECT_EQ(cfg.mitigation.http_endpoint, "http://relay:8080/x");
}

TEST_F(ConfigFile, RejectsMissingRequiredKey) {
    write(R"({
        "logging":   {"level": "info"},
        "detection": {"icmp_flood":{"enabled":false},"syn_flood":{"enabled":false},
                      "udp_flood":{"enabled":false},"sctp_flood":{"enabled":false},
                      "traffic_anomaly":{"enabled":false}},
        "mitigation": {},
        "alerting":   {}
    })");
    EXPECT_THROW(load_config(path), ConfigError);
}

TEST_F(ConfigFile, RejectsBadType) {
    write(R"({
        "capture":   {"interface": 42},
        "logging":   {},
        "detection": {"icmp_flood":{"enabled":false},"syn_flood":{"enabled":false},
                      "udp_flood":{"enabled":false},"sctp_flood":{"enabled":false},
                      "traffic_anomaly":{"enabled":false}},
        "mitigation": {},
        "alerting":   {}
    })");
    EXPECT_THROW(load_config(path), ConfigError);
}

TEST_F(ConfigFile, RejectsUnknownTopLevelKey) {
    write(R"({
        "capture":   {"interface": "eth0"},
        "logging":   {},
        "detection": {"icmp_flood":{"enabled":false},"syn_flood":{"enabled":false},
                      "udp_flood":{"enabled":false},"sctp_flood":{"enabled":false},
                      "traffic_anomaly":{"enabled":false}},
        "mitigation": {},
        "alerting":   {},
        "typo_here":  {}
    })");
    EXPECT_THROW(load_config(path), ConfigError);
}

TEST_F(ConfigFile, RejectsNegativeThreshold) {
    write(R"({
        "capture":   {"interface": "eth0"},
        "logging":   {},
        "detection": {
            "icmp_flood":  {"enabled": true, "threshold_pps": -1, "window_seconds": 5},
            "syn_flood":   {"enabled": false},
            "udp_flood":   {"enabled": false},
            "sctp_flood":  {"enabled": false},
            "traffic_anomaly": {"enabled": false}
        },
        "mitigation": {},
        "alerting":   {}
    })");
    EXPECT_THROW(load_config(path), ConfigError);
}

TEST(ConfigFileMissing, ThrowsOnMissingFile) {
    EXPECT_THROW(load_config("/nonexistent/path/to/config.json"), ConfigError);
}

TEST_F(ConfigFile, RejectsMalformedJson) {
    write("{ this is not json ");
    EXPECT_THROW(load_config(path), ConfigError);
}
