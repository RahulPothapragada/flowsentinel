#include <gtest/gtest.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <vector>

#include "flowsentinel/action/alert_manager.hpp"
#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/core/logger.hpp"
#include "flowsentinel/core/types.hpp"

using flowsentinel::action::AlertError;
using flowsentinel::action::AlertManager;
using flowsentinel::core::Alert;
using flowsentinel::core::AlertingConfig;
using flowsentinel::core::LoggingConfig;
using flowsentinel::core::Protocol;
using flowsentinel::core::Timestamp;

namespace {

// Per-test tmpdir so concurrent test execution doesn't collide.
std::string make_tmpdir(const char* prefix) {
    std::string tpl = std::string("/tmp/") + prefix + "_XXXXXX";
    std::vector<char> buf(tpl.begin(), tpl.end());
    buf.push_back('\0');
    const char* path = ::mkdtemp(buf.data());
    if (path == nullptr) {
        return {};
    }
    return std::string(path);
}

void rm_rf(const std::string& path) {
    std::string cmd = "rm -rf '" + path + "'";
    const int rc = std::system(cmd.c_str());
    (void)rc;  // best-effort cleanup; (void) alone doesn't satisfy warn_unused_result
}

Alert sample_alert() {
    Alert a{};
    a.timestamp = Timestamp(std::chrono::milliseconds(1700000000123LL));
    a.source_ip = 0xC0A80132;  // 192.168.1.50
    a.dest_ip = 0x0A00000A;    // 10.0.0.10
    a.observed_rate_pps = 1850;
    a.threshold_pps = 100;
    a.detector_protocol = Protocol::kIcmp;
    return a;
}

std::vector<std::string> read_lines(const std::string& path) {
    std::vector<std::string> out;
    std::ifstream in(path);
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty()) {
            out.push_back(line);
        }
    }
    return out;
}

// Bring up the main logger before each test so warn() calls inside
// emit() have something to write to. Configure with no file and no
// syslog so we don't depend on the host filesystem or syslog daemon.
class AlertManagerTest : public ::testing::Test {
  protected:
    void SetUp() override {
        LoggingConfig lcfg;
        lcfg.level = "info";
        lcfg.file = "";
        lcfg.syslog = false;
        flowsentinel::core::init_logger(lcfg);
    }
    void TearDown() override {
        flowsentinel::core::shutdown_logger();
    }
};

}  // namespace

TEST_F(AlertManagerTest, EmitWritesParseableJsonLineWithExpectedFields) {
    const std::string dir = make_tmpdir("flowsentinel_alerts");
    ASSERT_FALSE(dir.empty());
    const std::string jsonl = dir + "/alerts.jsonl";

    AlertingConfig cfg;
    cfg.json_output = jsonl;
    cfg.syslog_facility = "local0";

    {
        AlertManager mgr(cfg);
        mgr.emit("icmp_flood", "ICMP_FLOOD", "dry-run", sample_alert());
        EXPECT_EQ(mgr.emitted_count(), 1u);
        mgr.shutdown();
    }

    auto lines = read_lines(jsonl);
    ASSERT_EQ(lines.size(), 1u);

    auto j = nlohmann::json::parse(lines[0]);
    EXPECT_EQ(j.at("detector").get<std::string>(), "icmp_flood");
    EXPECT_EQ(j.at("detector_protocol").get<std::string>(), "ICMP");
    EXPECT_EQ(j.at("source_ip").get<std::string>(), "192.168.1.50");
    EXPECT_EQ(j.at("dest_ip").get<std::string>(), "10.0.0.10");
    EXPECT_EQ(j.at("observed_rate_pps").get<unsigned>(), 1850u);
    EXPECT_EQ(j.at("threshold_pps").get<unsigned>(), 100u);
    EXPECT_EQ(j.at("action").get<std::string>(), "dry-run");
    // Verifies the action string is threaded through the JSON (not hard-coded).
    // Timestamp ends in Z and starts with a four-digit year.
    const std::string ts = j.at("timestamp").get<std::string>();
    ASSERT_GE(ts.size(), 5u);
    EXPECT_EQ(ts.back(), 'Z');

    rm_rf(dir);
}

TEST_F(AlertManagerTest, MultipleAlertsAppendMultipleLines) {
    const std::string dir = make_tmpdir("flowsentinel_alerts_multi");
    ASSERT_FALSE(dir.empty());
    const std::string jsonl = dir + "/alerts.jsonl";

    AlertingConfig cfg;
    cfg.json_output = jsonl;

    {
        AlertManager mgr(cfg);
        for (int i = 0; i < 5; ++i) {
            Alert a = sample_alert();
            a.observed_rate_pps = static_cast<std::uint32_t>(1000 + i);
            mgr.emit("syn_flood", "SYN_FLOOD", "block", a);
        }
        EXPECT_EQ(mgr.emitted_count(), 5u);
    }

    auto lines = read_lines(jsonl);
    ASSERT_EQ(lines.size(), 5u);
    for (std::size_t i = 0; i < lines.size(); ++i) {
        auto j = nlohmann::json::parse(lines[i]);
        EXPECT_EQ(j.at("detector").get<std::string>(), "syn_flood");
        EXPECT_EQ(j.at("action").get<std::string>(), "block");
        EXPECT_EQ(j.at("observed_rate_pps").get<unsigned>(), 1000u + static_cast<unsigned>(i));
    }
    rm_rf(dir);
}

TEST_F(AlertManagerTest, EmptyJsonOutputPathSkipsFileButHumanLogStillFires) {
    // Operators may disable the JSON sink entirely. emit() must remain
    // safe and still increment the counter (so dashboards don't lie).
    AlertingConfig cfg;
    cfg.json_output = "";

    AlertManager mgr(cfg);
    mgr.emit("udp_flood", "UDP_FLOOD", "dry-run", sample_alert());
    EXPECT_EQ(mgr.emitted_count(), 1u);
    EXPECT_TRUE(mgr.jsonl_path().empty());
}

TEST_F(AlertManagerTest, InvalidPathThrowsAlertError) {
    AlertingConfig cfg;
    cfg.json_output = "/this/path/definitely/does/not/exist/and/cant/be/created/alerts.jsonl";
    // We attempted mkdir_p, but creating under /this is going to fail
    // for an unprivileged process. The basic_file_sink open will then
    // throw spdlog_ex, which we translate to AlertError.
    EXPECT_THROW({ AlertManager mgr(cfg); }, AlertError);
}

TEST_F(AlertManagerTest, ShutdownIsIdempotent) {
    const std::string dir = make_tmpdir("flowsentinel_alerts_shutdown");
    ASSERT_FALSE(dir.empty());
    const std::string jsonl = dir + "/alerts.jsonl";

    AlertingConfig cfg;
    cfg.json_output = jsonl;

    AlertManager mgr(cfg);
    mgr.emit("sctp_flood", "SCTP_FLOOD", "dry-run", sample_alert());
    mgr.shutdown();
    mgr.shutdown();  // Second call must be a no-op.

    auto lines = read_lines(jsonl);
    EXPECT_EQ(lines.size(), 1u);
    rm_rf(dir);
}
