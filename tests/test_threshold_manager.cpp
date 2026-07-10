#include <gtest/gtest.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "flowsentinel/action/alert_manager.hpp"
#include "flowsentinel/action/nft_backend.hpp"
#include "flowsentinel/action/nftables_controller.hpp"
#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/core/logger.hpp"
#include "flowsentinel/detection/icmp_flood.hpp"
#include "flowsentinel/detection/syn_flood.hpp"
#include "flowsentinel/detection/traffic_anomaly.hpp"
#include "flowsentinel/detection/udp_flood.hpp"
#include "flowsentinel/engine/threshold_manager.hpp"
#include "flowsentinel/health/health_endpoint.hpp"

using flowsentinel::action::AlertManager;
using flowsentinel::action::NftablesController;
using flowsentinel::core::AlertingConfig;
using flowsentinel::core::LoggingConfig;
using flowsentinel::core::MitigationConfig;
using flowsentinel::core::TrafficAnomalyConfig;
using flowsentinel::detection::IcmpFloodDetector;
using flowsentinel::detection::SynFloodDetector;
using flowsentinel::detection::TrafficAnomalyDetector;
using flowsentinel::detection::UdpFloodDetector;
using flowsentinel::engine::ThresholdManager;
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

void write_config(const std::string& path, int icmp_threshold, int syn_threshold,
                  const std::vector<std::string>& whitelist) {
    std::ofstream out(path);
    out << R"({
  "capture": { "interface": "lo", "snaplen": 1500, "promiscuous": false, "bpf_filter": "", "read_timeout_ms": 100 },
  "logging": { "level": "info", "file": "", "syslog": false, "max_file_size_mb": 10, "max_files": 2 },
  "detection": {
    "icmp_flood": { "enabled": true, "threshold_pps": )"
        << icmp_threshold << R"(, "window_seconds": 1 },
    "syn_flood":  { "enabled": true, "threshold_pps": )"
        << syn_threshold << R"(, "window_seconds": 1 },
    "udp_flood":  { "enabled": true, "threshold_pps": 800, "window_seconds": 1 },
    "sctp_flood": { "enabled": true, "threshold_pps": 100, "window_seconds": 1 },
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
    "enforce": false,
    "whitelist": [)";
    for (std::size_t i = 0; i < whitelist.size(); ++i) {
        if (i > 0)
            out << ",";
        out << "\"" << whitelist[i] << "\"";
    }
    out << R"(]
  },
  "alerting": { "json_output": "", "syslog_facility": "local0" }
})";
}

class ThresholdManagerTest : public ::testing::Test {
  protected:
    void SetUp() override {
        LoggingConfig lcfg;
        lcfg.level = "error";
        lcfg.file = "";
        lcfg.syslog = false;
        flowsentinel::core::init_logger(lcfg);
        tmpdir_ = make_tmpdir("flowsentinel_threshold");
        ASSERT_FALSE(tmpdir_.empty());
        config_path_ = tmpdir_ + "/config.json";

        AlertingConfig acfg;
        acfg.json_output = "";
        alert_manager_.reset(new AlertManager(acfg));

        icmp_.reset(new IcmpFloodDetector(200, std::chrono::seconds(1)));
        syn_.reset(new SynFloodDetector(500, std::chrono::seconds(1)));
        udp_.reset(new UdpFloodDetector(800, std::chrono::seconds(1)));

        TrafficAnomalyConfig tcfg;
        tcfg.enabled = true;
        tcfg.window_seconds = 1;
        tcfg.packet_drop_threshold = 50;
        tcfg.packet_error_threshold = 20;
        traffic_.reset(new TrafficAnomalyDetector(
            tcfg, "lo", stats_, *alert_manager_,
            [](const std::string&, flowsentinel::detection::InterfaceCounters& out) {
                out = flowsentinel::detection::InterfaceCounters{};
                return true;
            }));

        MitigationConfig mcfg;
        mcfg.enforce = false;
        mcfg.whitelist = {"127.0.0.1"};
        // A trivial always-succeeds backend; the threshold manager tests
        // only care about the whitelist plumbing, not nft mechanics.
        struct AlwaysOkBackend : flowsentinel::action::NftBackend {
            bool bootstrap(const std::string&, const std::string&) override {
                return true;
            }
            bool add_element(const std::string&, const std::string&, flowsentinel::core::IpV4Addr,
                             std::uint32_t) override {
                return true;
            }
            bool remove_element(const std::string&, const std::string&,
                                flowsentinel::core::IpV4Addr) override {
                return true;
            }
            const char* name() const noexcept override {
                return "ok";
            }
        };
        controller_.reset(new NftablesController(
            mcfg, std::unique_ptr<flowsentinel::action::NftBackend>(new AlwaysOkBackend())));
    }

    void TearDown() override {
        controller_.reset();
        traffic_.reset();
        udp_.reset();
        syn_.reset();
        icmp_.reset();
        alert_manager_->shutdown();
        alert_manager_.reset();
        rm_rf(tmpdir_);
        flowsentinel::core::shutdown_logger();
    }

    Stats stats_;
    std::string tmpdir_;
    std::string config_path_;
    std::unique_ptr<AlertManager> alert_manager_;
    std::unique_ptr<IcmpFloodDetector> icmp_;
    std::unique_ptr<SynFloodDetector> syn_;
    std::unique_ptr<UdpFloodDetector> udp_;
    std::unique_ptr<TrafficAnomalyDetector> traffic_;
    std::unique_ptr<NftablesController> controller_;
};

}  // namespace

TEST_F(ThresholdManagerTest, MultipleIcmpDetectorsAllGetReconfigured) {
    // Multi-worker capture (DD-026) registers one detector per worker.
    // Reload must apply the new threshold to every registered instance.
    auto worker2 =
        std::unique_ptr<IcmpFloodDetector>(new IcmpFloodDetector(200, std::chrono::seconds(1)));
    auto worker3 =
        std::unique_ptr<IcmpFloodDetector>(new IcmpFloodDetector(200, std::chrono::seconds(1)));

    write_config(config_path_, /*icmp=*/42, /*syn=*/500, {});
    ThresholdManager mgr(config_path_);
    mgr.register_icmp_detector(icmp_.get());
    mgr.register_icmp_detector(worker2.get());
    mgr.register_icmp_detector(worker3.get());

    ASSERT_TRUE(mgr.reload_now());
    EXPECT_EQ(icmp_->threshold_pps(), 42u);
    EXPECT_EQ(worker2->threshold_pps(), 42u);
    EXPECT_EQ(worker3->threshold_pps(), 42u);
}

TEST_F(ThresholdManagerTest, ReloadNowAppliesNewIcmpThreshold) {
    write_config(config_path_, /*icmp=*/77, /*syn=*/500, {"127.0.0.1"});

    ThresholdManager mgr(config_path_);
    mgr.register_icmp_detector(icmp_.get());

    EXPECT_EQ(icmp_->threshold_pps(), 200u);
    ASSERT_TRUE(mgr.reload_now());
    EXPECT_EQ(icmp_->threshold_pps(), 77u);
    EXPECT_EQ(mgr.reload_count(), 1u);
    EXPECT_EQ(mgr.reload_failure_count(), 0u);
}

TEST_F(ThresholdManagerTest, ReloadNowAppliesAcrossAllRegisteredDetectors) {
    write_config(config_path_, /*icmp=*/99, /*syn=*/333, {"127.0.0.1"});

    ThresholdManager mgr(config_path_);
    mgr.register_icmp_detector(icmp_.get());
    mgr.register_syn_detector(syn_.get());
    mgr.register_udp_detector(udp_.get());
    mgr.register_traffic_anomaly(traffic_.get());
    mgr.register_controller(controller_.get());

    ASSERT_TRUE(mgr.reload_now());
    EXPECT_EQ(icmp_->threshold_pps(), 99u);
    EXPECT_EQ(syn_->threshold_pps(), 333u);
    EXPECT_EQ(udp_->threshold_pps(), 800u);
}

TEST_F(ThresholdManagerTest, MalformedConfigKeepsCurrentThresholds) {
    // Write a busted config first to verify reload doesn't clobber.
    std::ofstream out(config_path_);
    out << "{ this is not valid json";
    out.close();

    ThresholdManager mgr(config_path_);
    mgr.register_icmp_detector(icmp_.get());

    EXPECT_FALSE(mgr.reload_now());
    EXPECT_EQ(icmp_->threshold_pps(), 200u);  // unchanged
    EXPECT_EQ(mgr.reload_failure_count(), 1u);
    EXPECT_EQ(mgr.reload_count(), 0u);
}

TEST_F(ThresholdManagerTest, MissingFileIncrementsFailureCount) {
    ThresholdManager mgr(tmpdir_ + "/does_not_exist.json");
    mgr.register_icmp_detector(icmp_.get());
    EXPECT_FALSE(mgr.reload_now());
    EXPECT_EQ(mgr.reload_failure_count(), 1u);
}

TEST_F(ThresholdManagerTest, BackgroundThreadHonorsAsyncRequestReload) {
    write_config(config_path_, /*icmp=*/55, /*syn=*/500, {"127.0.0.1"});
    ThresholdManager mgr(config_path_);
    mgr.register_icmp_detector(icmp_.get());
    mgr.start();

    // request_reload is async-signal-safe — just one atomic store.
    mgr.request_reload();

    // Watcher thread polls every 500 ms; give it 2 polls of slack.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (mgr.reload_count() == 0 && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    EXPECT_EQ(mgr.reload_count(), 1u);
    EXPECT_EQ(icmp_->threshold_pps(), 55u);
    mgr.stop();
}

TEST_F(ThresholdManagerTest, MultipleReloadsTakeEffectInOrder) {
    write_config(config_path_, /*icmp=*/100, /*syn=*/500, {});
    ThresholdManager mgr(config_path_);
    mgr.register_icmp_detector(icmp_.get());

    ASSERT_TRUE(mgr.reload_now());
    EXPECT_EQ(icmp_->threshold_pps(), 100u);

    write_config(config_path_, /*icmp=*/250, /*syn=*/500, {});
    ASSERT_TRUE(mgr.reload_now());
    EXPECT_EQ(icmp_->threshold_pps(), 250u);

    write_config(config_path_, /*icmp=*/50, /*syn=*/500, {});
    ASSERT_TRUE(mgr.reload_now());
    EXPECT_EQ(icmp_->threshold_pps(), 50u);
    EXPECT_EQ(mgr.reload_count(), 3u);
}

TEST_F(ThresholdManagerTest, WhitelistUpdateTakesEffectImmediately) {
    write_config(config_path_, /*icmp=*/100, /*syn=*/500, {"10.0.0.1"});
    ThresholdManager mgr(config_path_);
    mgr.register_controller(controller_.get());

    ASSERT_TRUE(mgr.reload_now());

    // 10.0.0.1 host order is 0x0A000001 — should now be whitelisted.
    EXPECT_EQ(controller_->try_block(0x0A000001u),
              flowsentinel::action::BlockOutcome::kWhitelisted);
    // 192.168.1.1 (was originally whitelisted via setup) is no longer.
    EXPECT_EQ(controller_->try_block(0xC0A80101u), flowsentinel::action::BlockOutcome::kDryRun);
}

TEST_F(ThresholdManagerTest, BadWhitelistEntryKeepsOldWhitelist) {
    write_config(config_path_, /*icmp=*/100, /*syn=*/500, {"not-an-ip"});
    ThresholdManager mgr(config_path_);
    mgr.register_controller(controller_.get());

    EXPECT_FALSE(mgr.reload_now());
    // 127.0.0.1 from setup is still whitelisted.
    EXPECT_EQ(controller_->try_block(0x7F000001u),
              flowsentinel::action::BlockOutcome::kWhitelisted);
    EXPECT_EQ(mgr.reload_failure_count(), 1u);
}
