#include <gtest/gtest.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "flowsentinel/action/nft_backend.hpp"
#include "flowsentinel/action/nftables_controller.hpp"
#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/core/logger.hpp"
#include "flowsentinel/core/types.hpp"

using flowsentinel::action::BlockOutcome;
using flowsentinel::action::NftablesController;
using flowsentinel::action::NftablesError;
using flowsentinel::action::NftBackend;
using flowsentinel::action::to_string;
using flowsentinel::core::IpV4Addr;
using flowsentinel::core::LoggingConfig;
using flowsentinel::core::MitigationConfig;

namespace {

// Mock backend that records every operation it would have performed.
// Lets the controller tests verify both the policy logic and the
// arguments passed down to the mechanism layer.
struct AddElementCall {
    std::string table;
    std::string set_name;
    IpV4Addr ip;
    std::uint32_t timeout_seconds;
};

class MockBackend : public NftBackend {
  public:
    bool bootstrap(const std::string& table, const std::string& set_name) override {
        bootstrap_calls.push_back({table, set_name});
        return bootstrap_succeeds;
    }
    bool add_element(const std::string& table, const std::string& set_name, IpV4Addr ip,
                     std::uint32_t timeout_seconds) override {
        add_element_calls.push_back({table, set_name, ip, timeout_seconds});
        if (throw_on_add) {
            throw std::runtime_error("simulated backend crash");
        }
        return add_element_succeeds;
    }
    const char* name() const noexcept override {
        return "mock";
    }

    std::vector<std::pair<std::string, std::string>> bootstrap_calls;
    std::vector<AddElementCall> add_element_calls;
    bool bootstrap_succeeds = true;
    bool add_element_succeeds = true;
    bool throw_on_add = false;
};

class NftablesControllerTest : public ::testing::Test {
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

    MitigationConfig base_cfg() {
        MitigationConfig m;
        m.nft_table = "flowsentinel_test";
        m.nft_set = "blacklist_v4_test";
        m.block_duration_seconds = 60;
        m.enforce = false;
        m.backend = "shell";  // irrelevant — tests inject the backend
        return m;
    }

    std::pair<std::unique_ptr<NftablesController>, MockBackend*> make_controller(
        const MitigationConfig& cfg) {
        auto backend = std::unique_ptr<MockBackend>(new MockBackend());
        MockBackend* ptr = backend.get();
        std::unique_ptr<NftablesController> ctrl(new NftablesController(cfg, std::move(backend)));
        return {std::move(ctrl), ptr};
    }
};

}  // namespace

TEST_F(NftablesControllerTest, ToStringCoversAllOutcomes) {
    EXPECT_STREQ(to_string(BlockOutcome::kDryRun), "dry-run");
    EXPECT_STREQ(to_string(BlockOutcome::kEnforced), "block");
    EXPECT_STREQ(to_string(BlockOutcome::kWhitelisted), "whitelisted");
    EXPECT_STREQ(to_string(BlockOutcome::kFailed), "block-failed");
}

TEST_F(NftablesControllerTest, DryRunNeverInvokesBackend) {
    auto cfg = base_cfg();
    cfg.enforce = false;
    auto pair = make_controller(cfg);
    auto& ctrl = *pair.first;
    auto* backend = pair.second;

    ctrl.bootstrap();
    EXPECT_TRUE(backend->bootstrap_calls.empty());

    for (int i = 0; i < 5; ++i) {
        EXPECT_EQ(ctrl.try_block(0xAC100001u + static_cast<std::uint32_t>(i)),
                  BlockOutcome::kDryRun);
    }
    EXPECT_TRUE(backend->add_element_calls.empty());
    EXPECT_EQ(ctrl.dry_run_count(), 5u);
    EXPECT_EQ(ctrl.enforced_count(), 0u);
}

TEST_F(NftablesControllerTest, WhitelistedSourceShortCircuitsEvenInEnforce) {
    auto cfg = base_cfg();
    cfg.enforce = true;
    cfg.whitelist = {"192.168.1.1", "10.0.0.5"};
    auto pair = make_controller(cfg);
    auto& ctrl = *pair.first;
    auto* backend = pair.second;

    ctrl.bootstrap();
    EXPECT_EQ(backend->bootstrap_calls.size(), 1u);

    EXPECT_EQ(ctrl.try_block(0xC0A80101u), BlockOutcome::kWhitelisted);
    EXPECT_EQ(ctrl.try_block(0x0A000005u), BlockOutcome::kWhitelisted);
    EXPECT_TRUE(backend->add_element_calls.empty());
    EXPECT_EQ(ctrl.whitelisted_count(), 2u);
    EXPECT_EQ(ctrl.enforced_count(), 0u);
}

TEST_F(NftablesControllerTest, EnforceCallsBackendAddElementWithExpectedArgs) {
    auto cfg = base_cfg();
    cfg.enforce = true;
    auto pair = make_controller(cfg);
    auto& ctrl = *pair.first;
    auto* backend = pair.second;

    ctrl.bootstrap();
    ASSERT_EQ(backend->bootstrap_calls.size(), 1u);
    EXPECT_EQ(backend->bootstrap_calls[0].first, "flowsentinel_test");
    EXPECT_EQ(backend->bootstrap_calls[0].second, "blacklist_v4_test");

    EXPECT_EQ(ctrl.try_block(0xAC100001u), BlockOutcome::kEnforced);
    ASSERT_EQ(backend->add_element_calls.size(), 1u);
    const auto& call = backend->add_element_calls[0];
    EXPECT_EQ(call.table, "flowsentinel_test");
    EXPECT_EQ(call.set_name, "blacklist_v4_test");
    EXPECT_EQ(call.ip, 0xAC100001u);
    EXPECT_EQ(call.timeout_seconds, 60u);
    EXPECT_EQ(ctrl.enforced_count(), 1u);
}

TEST_F(NftablesControllerTest, FailingBackendAddElementIncrementsFailedCounter) {
    auto cfg = base_cfg();
    cfg.enforce = true;
    auto pair = make_controller(cfg);
    auto& ctrl = *pair.first;
    auto* backend = pair.second;

    ctrl.bootstrap();
    backend->add_element_succeeds = false;

    EXPECT_EQ(ctrl.try_block(0xAC100001u), BlockOutcome::kFailed);
    EXPECT_EQ(ctrl.try_block(0xAC100002u), BlockOutcome::kFailed);
    EXPECT_EQ(ctrl.failed_count(), 2u);
    EXPECT_EQ(ctrl.enforced_count(), 0u);
}

TEST_F(NftablesControllerTest, BootstrapFailureInEnforceThrows) {
    auto cfg = base_cfg();
    cfg.enforce = true;
    auto pair = make_controller(cfg);
    auto& ctrl = *pair.first;
    auto* backend = pair.second;

    backend->bootstrap_succeeds = false;
    EXPECT_THROW(ctrl.bootstrap(), NftablesError);
}

TEST_F(NftablesControllerTest, InvalidWhitelistEntryThrows) {
    auto cfg = base_cfg();
    cfg.whitelist = {"not-an-ip"};
    EXPECT_THROW({ NftablesController ctrl(cfg); }, NftablesError);
}

TEST_F(NftablesControllerTest, BackendThrowingIsCaughtAsFailed) {
    auto cfg = base_cfg();
    cfg.enforce = true;
    auto pair = make_controller(cfg);
    auto& ctrl = *pair.first;
    auto* backend = pair.second;

    ctrl.bootstrap();
    backend->throw_on_add = true;

    EXPECT_EQ(ctrl.try_block(0xAC100001u), BlockOutcome::kFailed);
    EXPECT_EQ(ctrl.failed_count(), 1u);
}

TEST_F(NftablesControllerTest, BackendNameIsReported) {
    auto cfg = base_cfg();
    auto pair = make_controller(cfg);
    EXPECT_STREQ(pair.first->backend_name(), "mock");
}
