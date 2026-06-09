#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <vector>

#include "flowsentinel/action/nftables_controller.hpp"
#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/core/logger.hpp"
#include "flowsentinel/core/types.hpp"

using flowsentinel::action::BlockOutcome;
using flowsentinel::action::NftablesController;
using flowsentinel::action::NftablesError;
using flowsentinel::action::to_string;
using flowsentinel::core::IpV4Addr;
using flowsentinel::core::LoggingConfig;
using flowsentinel::core::MitigationConfig;

namespace {

// Bring up a stdout-only logger so bootstrap() / log::info() inside the
// controller have somewhere to write without touching the disk.
class NftablesControllerTest : public ::testing::Test {
  protected:
    void SetUp() override {
        LoggingConfig lcfg;
        lcfg.level = "error";  // suppress info during tests
        lcfg.file = "";
        lcfg.syslog = false;
        flowsentinel::core::init_logger(lcfg);
    }
    void TearDown() override {
        flowsentinel::core::shutdown_logger();
    }
};

MitigationConfig base_cfg() {
    MitigationConfig m;
    m.nft_table = "flowsentinel_test";
    m.nft_set = "blacklist_v4_test";
    m.block_duration_seconds = 60;
    m.enforce = false;
    return m;
}

}  // namespace

TEST_F(NftablesControllerTest, ToStringCoversAllOutcomes) {
    EXPECT_STREQ(to_string(BlockOutcome::kDryRun), "dry-run");
    EXPECT_STREQ(to_string(BlockOutcome::kEnforced), "block");
    EXPECT_STREQ(to_string(BlockOutcome::kWhitelisted), "whitelisted");
    EXPECT_STREQ(to_string(BlockOutcome::kFailed), "block-failed");
}

TEST_F(NftablesControllerTest, DryRunNeverInvokesRunner) {
    auto cfg = base_cfg();
    cfg.enforce = false;

    int runner_calls = 0;
    NftablesController ctrl(cfg, [&runner_calls](const std::string&) {
        ++runner_calls;
        return true;
    });
    ctrl.bootstrap();  // should be a no-op
    EXPECT_EQ(runner_calls, 0);

    for (int i = 0; i < 5; ++i) {
        EXPECT_EQ(ctrl.try_block(0xAC100001u + static_cast<std::uint32_t>(i)),
                  BlockOutcome::kDryRun);
    }
    EXPECT_EQ(runner_calls, 0);
    EXPECT_EQ(ctrl.dry_run_count(), 5u);
    EXPECT_EQ(ctrl.enforced_count(), 0u);
}

TEST_F(NftablesControllerTest, WhitelistedSourceShortCircuitsEvenInEnforce) {
    auto cfg = base_cfg();
    cfg.enforce = true;
    cfg.whitelist = {"192.168.1.1", "10.0.0.5"};

    int runner_calls = 0;
    NftablesController ctrl(cfg, [&runner_calls](const std::string&) {
        ++runner_calls;
        return true;
    });
    ctrl.bootstrap();
    // Bootstrap script must have fired exactly once in enforce mode.
    EXPECT_EQ(runner_calls, 1);

    // 192.168.1.1 in host order:
    EXPECT_EQ(ctrl.try_block(0xC0A80101u), BlockOutcome::kWhitelisted);
    // 10.0.0.5 in host order:
    EXPECT_EQ(ctrl.try_block(0x0A000005u), BlockOutcome::kWhitelisted);
    // Whitelisted calls must not have invoked nft.
    EXPECT_EQ(runner_calls, 1);
    EXPECT_EQ(ctrl.whitelisted_count(), 2u);
    EXPECT_EQ(ctrl.enforced_count(), 0u);
}

TEST_F(NftablesControllerTest, EnforceCallsRunnerWithExpectedNftCommand) {
    auto cfg = base_cfg();
    cfg.enforce = true;

    std::vector<std::string> captured;
    NftablesController ctrl(cfg, [&captured](const std::string& s) {
        captured.push_back(s);
        return true;
    });
    ctrl.bootstrap();
    ASSERT_EQ(captured.size(), 1u);
    // Bootstrap should reference our test table and set.
    EXPECT_NE(captured[0].find("add table ip flowsentinel_test"), std::string::npos);
    EXPECT_NE(captured[0].find("add set ip flowsentinel_test blacklist_v4_test"),
              std::string::npos);

    // 172.16.0.1 — host order 0xAC100001.
    EXPECT_EQ(ctrl.try_block(0xAC100001u), BlockOutcome::kEnforced);

    ASSERT_EQ(captured.size(), 2u);
    EXPECT_NE(captured[1].find("add element ip flowsentinel_test blacklist_v4_test"),
              std::string::npos);
    EXPECT_NE(captured[1].find("172.16.0.1"), std::string::npos);
    EXPECT_NE(captured[1].find("timeout 60s"), std::string::npos);
    EXPECT_EQ(ctrl.enforced_count(), 1u);
}

TEST_F(NftablesControllerTest, FailingRunnerIncrementsFailedCounter) {
    auto cfg = base_cfg();
    cfg.enforce = true;

    int call = 0;
    NftablesController ctrl(cfg, [&call](const std::string&) {
        // Bootstrap (call 0) must succeed so we can reach try_block.
        return (call++) == 0;
    });
    ctrl.bootstrap();

    EXPECT_EQ(ctrl.try_block(0xAC100001u), BlockOutcome::kFailed);
    EXPECT_EQ(ctrl.try_block(0xAC100002u), BlockOutcome::kFailed);
    EXPECT_EQ(ctrl.failed_count(), 2u);
    EXPECT_EQ(ctrl.enforced_count(), 0u);
}

TEST_F(NftablesControllerTest, BootstrapFailureInEnforceThrows) {
    auto cfg = base_cfg();
    cfg.enforce = true;

    NftablesController ctrl(cfg, [](const std::string&) { return false; });
    EXPECT_THROW(ctrl.bootstrap(), NftablesError);
}

TEST_F(NftablesControllerTest, InvalidWhitelistEntryThrows) {
    auto cfg = base_cfg();
    cfg.whitelist = {"not-an-ip"};
    EXPECT_THROW({ NftablesController ctrl(cfg); }, NftablesError);
}

TEST_F(NftablesControllerTest, RunnerThrowingIsCaughtAsFailed) {
    auto cfg = base_cfg();
    cfg.enforce = true;

    int call = 0;
    NftablesController ctrl(cfg, [&call](const std::string&) -> bool {
        if (call++ == 0) {
            return true;  // bootstrap ok
        }
        throw std::runtime_error("simulated nft crash");
    });
    ctrl.bootstrap();

    EXPECT_EQ(ctrl.try_block(0xAC100001u), BlockOutcome::kFailed);
    EXPECT_EQ(ctrl.failed_count(), 1u);
}
