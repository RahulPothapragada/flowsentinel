#include <gtest/gtest.h>

#include <cstdint>
#include <cstdio>
#include <ctime>
#include <fstream>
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
    bool remove_element(const std::string& table, const std::string& set_name,
                        IpV4Addr ip) override {
        remove_element_calls.push_back({table, set_name, ip, 0});
        return remove_element_succeeds;
    }
    const char* name() const noexcept override {
        return "mock";
    }

    std::vector<std::pair<std::string, std::string>> bootstrap_calls;
    std::vector<AddElementCall> add_element_calls;
    std::vector<AddElementCall> remove_element_calls;
    bool bootstrap_succeeds = true;
    bool add_element_succeeds = true;
    bool remove_element_succeeds = true;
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

TEST_F(NftablesControllerTest, WhitelistMatchesCidrBlock) {
    auto cfg = base_cfg();
    cfg.enforce = true;
    cfg.whitelist = {"10.0.0.0/8", "192.168.1.0/24"};
    auto pair = make_controller(cfg);
    auto& ctrl = *pair.first;
    auto* backend = pair.second;
    ctrl.bootstrap();

    // Inside the /8 and inside the /24 — whitelisted, backend untouched.
    EXPECT_EQ(ctrl.try_block(0x0A010203u), BlockOutcome::kWhitelisted);  // 10.1.2.3
    EXPECT_EQ(ctrl.try_block(0xC0A801C8u), BlockOutcome::kWhitelisted);  // 192.168.1.200
    EXPECT_TRUE(backend->add_element_calls.empty());

    // One past the /24 boundary — enforced.
    EXPECT_EQ(ctrl.try_block(0xC0A80201u), BlockOutcome::kEnforced);  // 192.168.2.1
    EXPECT_EQ(backend->add_element_calls.size(), 1u);
    EXPECT_EQ(ctrl.whitelisted_count(), 2u);
}

TEST_F(NftablesControllerTest, WhitelistSlash32IsExactHost) {
    auto cfg = base_cfg();
    cfg.enforce = true;
    cfg.whitelist = {"203.0.113.5/32"};
    auto pair = make_controller(cfg);
    auto& ctrl = *pair.first;
    ctrl.bootstrap();

    EXPECT_EQ(ctrl.try_block(0xCB007105u), BlockOutcome::kWhitelisted);  // 203.0.113.5
    EXPECT_EQ(ctrl.try_block(0xCB007106u), BlockOutcome::kEnforced);     // 203.0.113.6
}

TEST_F(NftablesControllerTest, WhitelistSlashZeroMatchesEverything) {
    auto cfg = base_cfg();
    cfg.enforce = true;
    cfg.whitelist = {"0.0.0.0/0"};
    auto pair = make_controller(cfg);
    auto& ctrl = *pair.first;
    auto* backend = pair.second;
    ctrl.bootstrap();

    EXPECT_EQ(ctrl.try_block(0x08080808u), BlockOutcome::kWhitelisted);
    EXPECT_EQ(ctrl.try_block(0xFFFFFFFFu), BlockOutcome::kWhitelisted);
    EXPECT_TRUE(backend->add_element_calls.empty());
}

TEST_F(NftablesControllerTest, InvalidCidrEntryThrows) {
    auto cfg = base_cfg();
    cfg.whitelist = {"10.0.0.0/33"};
    EXPECT_THROW({ NftablesController ctrl(cfg); }, NftablesError);

    cfg.whitelist = {"10.0.0.0/abc"};
    EXPECT_THROW({ NftablesController ctrl(cfg); }, NftablesError);

    cfg.whitelist = {"10.0.0.0/"};
    EXPECT_THROW({ NftablesController ctrl(cfg); }, NftablesError);
}

TEST_F(NftablesControllerTest, ReconfigureWhitelistAppliesCidr) {
    auto cfg = base_cfg();
    cfg.enforce = true;
    auto pair = make_controller(cfg);
    auto& ctrl = *pair.first;
    ctrl.bootstrap();

    // Not whitelisted yet — enforced.
    EXPECT_EQ(ctrl.try_block(0x0A010203u), BlockOutcome::kEnforced);  // 10.1.2.3

    ctrl.reconfigure_whitelist({"10.0.0.0/8"});
    EXPECT_EQ(ctrl.try_block(0x0A010203u), BlockOutcome::kWhitelisted);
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

TEST_F(NftablesControllerTest, EnforcedBlockIsRecordedInRegistry) {
    auto cfg = base_cfg();
    cfg.enforce = true;
    cfg.block_duration_seconds = 300;
    auto pair = make_controller(cfg);
    auto& ctrl = *pair.first;
    ctrl.bootstrap();

    EXPECT_EQ(ctrl.try_block(0x0A010203u), BlockOutcome::kEnforced);  // 10.1.2.3
    const auto bans = ctrl.list_bans();
    ASSERT_EQ(bans.size(), 1u);
    EXPECT_EQ(bans[0].ip, 0x0A010203u);
    // Expiry is roughly now + block_duration.
    const std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));
    EXPECT_GT(bans[0].expiry_epoch, now + 250);
    EXPECT_LE(bans[0].expiry_epoch, now + 300);
}

TEST_F(NftablesControllerTest, ReapplyPersistedBansOnBootstrap) {
    const std::string path = std::string("/tmp/flowsentinel_ctrl_state_") +
                             ::testing::UnitTest::GetInstance()->current_test_info()->name() +
                             ".json";
    std::remove(path.c_str());
    const std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));
    // One active ban (expires in an hour) and one already expired.
    {
        std::ofstream out(path.c_str(), std::ios::trunc);
        out << "{\"bans\":[" << "{\"ip\":\"203.0.113.7\",\"expiry\":" << (now + 3600) << "},"
            << "{\"ip\":\"198.51.100.9\",\"expiry\":" << (now - 100) << "}" << "]}";
    }

    auto cfg = base_cfg();
    cfg.enforce = true;
    cfg.state_file = path;
    auto pair = make_controller(cfg);
    auto& ctrl = *pair.first;
    auto* backend = pair.second;

    ctrl.bootstrap();  // loads state, prunes expired, re-applies survivors

    // Only the active ban is pushed back into the backend.
    ASSERT_EQ(backend->add_element_calls.size(), 1u);
    EXPECT_EQ(backend->add_element_calls[0].ip, 0xCB007107u);  // 203.0.113.7
    EXPECT_GT(backend->add_element_calls[0].timeout_seconds, 3000u);

    // The expired entry is gone; only the active one remains listed.
    const auto bans = ctrl.list_bans();
    ASSERT_EQ(bans.size(), 1u);
    EXPECT_EQ(bans[0].ip, 0xCB007107u);

    std::remove(path.c_str());
}

TEST_F(NftablesControllerTest, UnblockRemovesFromBackendAndRegistry) {
    auto cfg = base_cfg();
    cfg.enforce = true;
    auto pair = make_controller(cfg);
    auto& ctrl = *pair.first;
    auto* backend = pair.second;
    ctrl.bootstrap();

    EXPECT_EQ(ctrl.try_block(0x0A010203u), BlockOutcome::kEnforced);
    ASSERT_EQ(ctrl.list_bans().size(), 1u);

    EXPECT_TRUE(ctrl.try_unblock(0x0A010203u));
    ASSERT_EQ(backend->remove_element_calls.size(), 1u);
    EXPECT_EQ(backend->remove_element_calls[0].ip, 0x0A010203u);
    EXPECT_TRUE(ctrl.list_bans().empty());
}

TEST_F(NftablesControllerTest, UnblockInDryRunSkipsBackend) {
    auto cfg = base_cfg();
    cfg.enforce = false;  // dry-run
    auto pair = make_controller(cfg);
    auto& ctrl = *pair.first;
    auto* backend = pair.second;
    ctrl.bootstrap();

    EXPECT_TRUE(ctrl.try_unblock(0x0A010203u));  // succeeds, but must not touch the backend
    EXPECT_TRUE(backend->remove_element_calls.empty());
}
