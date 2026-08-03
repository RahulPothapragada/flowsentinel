#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "flowsentinel/action/dns_whitelist_resolver.hpp"
#include "flowsentinel/action/nftables_controller.hpp"
#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/core/logger.hpp"

using flowsentinel::action::BlockOutcome;
using flowsentinel::action::DnsWhitelistResolver;
using flowsentinel::action::NftablesController;
using flowsentinel::core::MitigationConfig;

namespace {

// A dry-run controller: try_block() checks the whitelist before ever
// touching the backend, so no bootstrap is needed for these tests.
MitigationConfig dry_run_cfg() {
    MitigationConfig m;
    m.enforce = false;
    m.backend = "shell";
    return m;
}

class DnsWhitelistTest : public ::testing::Test {
  protected:
    void SetUp() override {
        flowsentinel::core::LoggingConfig lcfg;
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

TEST_F(DnsWhitelistTest, ResolvesNumericHostIntoWhitelist) {
    NftablesController controller(dry_run_cfg());
    // A numeric address resolves through getaddrinfo without DNS, so the
    // test is deterministic and needs no network.
    std::vector<std::string> names;
    names.push_back("127.0.0.1");
    DnsWhitelistResolver resolver(names, 300, controller);

    EXPECT_GE(resolver.resolve_once(), 1u);
    EXPECT_EQ(controller.try_block(0x7F000001u), BlockOutcome::kWhitelisted);  // 127.0.0.1
    EXPECT_EQ(controller.try_block(0x08080808u), BlockOutcome::kDryRun);  // 8.8.8.8, not listed
}

TEST_F(DnsWhitelistTest, EmptyHostnamesResolveToNothing) {
    NftablesController controller(dry_run_cfg());
    DnsWhitelistResolver resolver(std::vector<std::string>{}, 300, controller);
    EXPECT_EQ(resolver.resolve_once(), 0u);
}

TEST_F(DnsWhitelistTest, ReresolveReplacesPreviousSet) {
    NftablesController controller(dry_run_cfg());
    std::vector<std::string> names;
    names.push_back("127.0.0.1");
    DnsWhitelistResolver resolver(names, 300, controller);
    resolver.resolve_once();
    EXPECT_EQ(controller.try_block(0x7F000001u), BlockOutcome::kWhitelisted);

    // Re-point at a different host and re-resolve: the old entry is gone.
    DnsWhitelistResolver resolver2({std::string("8.8.8.8")}, 300, controller);
    resolver2.resolve_once();
    EXPECT_EQ(controller.try_block(0x08080808u), BlockOutcome::kWhitelisted);  // now listed
    EXPECT_EQ(controller.try_block(0x7F000001u), BlockOutcome::kDryRun);       // replaced set
}
