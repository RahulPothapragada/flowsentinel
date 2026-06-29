#include <gtest/gtest.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <vector>

#include "flowsentinel/action/alert_manager.hpp"
#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/core/logger.hpp"
#include "flowsentinel/detection/traffic_anomaly.hpp"
#include "flowsentinel/health/health_endpoint.hpp"

using flowsentinel::action::AlertManager;
using flowsentinel::core::AlertingConfig;
using flowsentinel::core::LoggingConfig;
using flowsentinel::core::TrafficAnomalyConfig;
using flowsentinel::detection::InterfaceCounters;
using flowsentinel::detection::TrafficAnomalyDetector;
using flowsentinel::health::Stats;

namespace {

std::string make_tmpdir(const char* prefix) {
    std::string tpl = std::string("/tmp/") + prefix + "_XXXXXX";
    std::vector<char> buf(tpl.begin(), tpl.end());
    buf.push_back('\0');
    const char* path = ::mkdtemp(buf.data());
    return path != nullptr ? std::string(path) : std::string();
}

void rm_rf(const std::string& path) {
    const int rc = std::system(("rm -rf '" + path + "'").c_str());
    (void)rc;  // best-effort cleanup; (void) alone doesn't satisfy warn_unused_result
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

class TrafficAnomalyTest : public ::testing::Test {
  protected:
    void SetUp() override {
        LoggingConfig lcfg;
        lcfg.level = "error";
        lcfg.file = "";
        lcfg.syslog = false;
        flowsentinel::core::init_logger(lcfg);
        tmpdir_ = make_tmpdir("flowsentinel_traffic_anomaly");
        ASSERT_FALSE(tmpdir_.empty());

        AlertingConfig acfg;
        acfg.json_output = tmpdir_ + "/alerts.jsonl";
        alert_manager_.reset(new AlertManager(acfg));
        jsonl_path_ = acfg.json_output;
    }

    void TearDown() override {
        alert_manager_->shutdown();
        alert_manager_.reset();
        rm_rf(tmpdir_);
        flowsentinel::core::shutdown_logger();
    }

    TrafficAnomalyConfig base_cfg() {
        TrafficAnomalyConfig c;
        c.enabled = true;
        c.window_seconds = 1;
        return c;
    }

    Stats stats_;
    std::unique_ptr<AlertManager> alert_manager_;
    std::string tmpdir_;
    std::string jsonl_path_;
};

}  // namespace

TEST_F(TrafficAnomalyTest, FirstPollEstablishesBaselineWithoutAlert) {
    auto cfg = base_cfg();
    cfg.packet_drop_threshold = 5;
    InterfaceCounters seed{};
    seed.rx_drops = 100;
    TrafficAnomalyDetector det(cfg, "eth0", stats_, *alert_manager_,
                               [seed](const std::string&, InterfaceCounters& out) {
                                   out = seed;
                                   return true;
                               });
    EXPECT_EQ(det.poll_once(), 0);
    EXPECT_EQ(det.alert_count(), 0u);
}

TEST_F(TrafficAnomalyTest, DropDeltaAboveThresholdFiresAlert) {
    auto cfg = base_cfg();
    cfg.packet_drop_threshold = 50;
    int call = 0;
    TrafficAnomalyDetector det(cfg, "eth0", stats_, *alert_manager_,
                               [&call](const std::string&, InterfaceCounters& out) {
                                   out = InterfaceCounters{};
                                   // First call: baseline at 0. Second: drops jumped by 200.
                                   if (call++ == 1) {
                                       out.rx_drops = 200;
                                   }
                                   return true;
                               });
    EXPECT_EQ(det.poll_once(), 0);  // baseline
    EXPECT_EQ(det.poll_once(), 1);  // fires
    EXPECT_EQ(det.alert_count(), 1u);
    alert_manager_->shutdown();
    auto lines = read_lines(jsonl_path_);
    ASSERT_EQ(lines.size(), 1u);
    auto j = nlohmann::json::parse(lines[0]);
    EXPECT_EQ(j.at("detector").get<std::string>(), "traffic_anomaly_drops");
    EXPECT_EQ(j.at("action").get<std::string>(), "alert-only");
}

TEST_F(TrafficAnomalyTest, ErrorDeltaAboveThresholdFiresAlert) {
    auto cfg = base_cfg();
    cfg.packet_error_threshold = 10;
    int call = 0;
    TrafficAnomalyDetector det(cfg, "eth0", stats_, *alert_manager_,
                               [&call](const std::string&, InterfaceCounters& out) {
                                   out = InterfaceCounters{};
                                   if (call++ == 1) {
                                       out.tx_errors = 50;
                                   }
                                   return true;
                               });
    EXPECT_EQ(det.poll_once(), 0);
    EXPECT_EQ(det.poll_once(), 1);
    EXPECT_EQ(det.alert_count(), 1u);
}

TEST_F(TrafficAnomalyTest, ConnFailureDeltaFiresOnHotPathRsts) {
    auto cfg = base_cfg();
    cfg.conn_failure_threshold = 5;
    TrafficAnomalyDetector det(cfg, "eth0", stats_, *alert_manager_,
                               [](const std::string&, InterfaceCounters& out) {
                                   out = InterfaceCounters{};
                                   return true;
                               });
    EXPECT_EQ(det.poll_once(), 0);  // baseline
    // Simulate hot-path RST observations.
    for (int i = 0; i < 20; ++i) {
        det.note_tcp_rst();
    }
    EXPECT_EQ(det.poll_once(), 1);
    EXPECT_EQ(det.alert_count(), 1u);
    EXPECT_EQ(det.tcp_rst_count(), 20u);
}

TEST_F(TrafficAnomalyTest, SpikeMultiplierFiresWhenPacketDeltaExceedsBaseline) {
    auto cfg = base_cfg();
    cfg.traffic_spike_multiplier = 3.0;
    TrafficAnomalyDetector det(cfg, "eth0", stats_, *alert_manager_,
                               [](const std::string&, InterfaceCounters& out) {
                                   out = InterfaceCounters{};
                                   return true;
                               });
    // Establish baseline of 100 pps for 4 windows.
    for (int i = 0; i < 4; ++i) {
        stats_.packets.fetch_add(100, std::memory_order_relaxed);
        det.poll_once();
    }
    EXPECT_EQ(det.alert_count(), 0u);
    // Big spike: 1000 packets (10x baseline).
    stats_.packets.fetch_add(1000, std::memory_order_relaxed);
    EXPECT_EQ(det.poll_once(), 1);
    EXPECT_EQ(det.alert_count(), 1u);
}

TEST_F(TrafficAnomalyTest, ReaderFailureResetsBaseline) {
    auto cfg = base_cfg();
    cfg.packet_drop_threshold = 5;
    int call = 0;
    TrafficAnomalyDetector det(cfg, "eth0", stats_, *alert_manager_,
                               [&call](const std::string&, InterfaceCounters& out) {
                                   if (call == 1) {
                                       ++call;
                                       return false;  // interface vanished
                                   }
                                   out = InterfaceCounters{};
                                   out.rx_drops = static_cast<std::uint64_t>(call * 1000);
                                   ++call;
                                   return true;
                               });
    EXPECT_EQ(det.poll_once(), 0);  // baseline rx_drops=0
    EXPECT_EQ(det.poll_once(), 0);  // reader failure -> baseline reset
    EXPECT_EQ(det.poll_once(), 0);  // new baseline rx_drops=2000
    EXPECT_EQ(det.poll_once(), 1);  // delta now 1000 > 5
}

TEST_F(TrafficAnomalyTest, DisabledThresholdNeverFires) {
    auto cfg = base_cfg();
    cfg.packet_drop_threshold = 0;  // 0 = disabled
    cfg.packet_error_threshold = 0;
    cfg.conn_failure_threshold = 0;
    cfg.traffic_spike_multiplier = 0.0;
    int call = 0;
    TrafficAnomalyDetector det(cfg, "eth0", stats_, *alert_manager_,
                               [&call](const std::string&, InterfaceCounters& out) {
                                   out = InterfaceCounters{};
                                   out.rx_drops = static_cast<std::uint64_t>(call++ * 100000);
                                   return true;
                               });
    for (int i = 0; i < 5; ++i) {
        det.poll_once();
    }
    EXPECT_EQ(det.alert_count(), 0u);
}

TEST_F(TrafficAnomalyTest, MultipleThresholdsCanFireInOnePoll) {
    auto cfg = base_cfg();
    cfg.packet_drop_threshold = 10;
    cfg.packet_error_threshold = 10;
    cfg.conn_failure_threshold = 5;
    int call = 0;
    TrafficAnomalyDetector det(cfg, "eth0", stats_, *alert_manager_,
                               [&call](const std::string&, InterfaceCounters& out) {
                                   out = InterfaceCounters{};
                                   if (call++ == 1) {
                                       out.rx_drops = 100;
                                       out.tx_errors = 100;
                                   }
                                   return true;
                               });
    EXPECT_EQ(det.poll_once(), 0);
    for (int i = 0; i < 20; ++i) {
        det.note_tcp_rst();
    }
    EXPECT_EQ(det.poll_once(), 3);  // drops + errors + conn_failures
    EXPECT_EQ(det.alert_count(), 3u);
}
