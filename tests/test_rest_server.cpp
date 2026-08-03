#include <gtest/gtest.h>

#include <memory>
#include <nlohmann/json.hpp>
#include <string>

#include "flowsentinel/action/nft_backend.hpp"
#include "flowsentinel/action/nftables_controller.hpp"
#include "flowsentinel/control/rest_server.hpp"
#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/core/logger.hpp"

using flowsentinel::action::NftablesController;
using flowsentinel::control::RestServer;
using flowsentinel::control::StatusSnapshot;
using flowsentinel::core::LoggingConfig;
using flowsentinel::core::MitigationConfig;

namespace {

class AlwaysOkBackend : public flowsentinel::action::NftBackend {
  public:
    bool bootstrap(const std::string&, const std::string&) override {
        return true;
    }
    bool add_element(const std::string&, const std::string&, flowsentinel::core::IpV4Addr,
                     std::uint32_t) override {
        ++adds;
        return true;
    }
    bool remove_element(const std::string&, const std::string&,
                        flowsentinel::core::IpV4Addr) override {
        ++removes;
        return true;
    }
    const char* name() const noexcept override {
        return "ok";
    }
    int adds = 0;
    int removes = 0;
};

class RestServerTest : public ::testing::Test {
  protected:
    void SetUp() override {
        LoggingConfig lcfg;
        lcfg.level = "error";
        lcfg.file = "";
        lcfg.syslog = false;
        flowsentinel::core::init_logger(lcfg);

        MitigationConfig mcfg;
        mcfg.enforce = true;  // exercise the backend code path
        backend_ = new AlwaysOkBackend();
        controller_.reset(new NftablesController(
            mcfg, std::unique_ptr<flowsentinel::action::NftBackend>(backend_)));

        snapshot_.packets_total = 1234;
        snapshot_.alerts_total = 5;
        snapshot_.mitigation_enforced = 3;
        rest_.reset(new RestServer(
            "127.0.0.1", 0, [this]() { return snapshot_; }, controller_.get(), nullptr));
    }
    void TearDown() override {
        rest_.reset();
        controller_.reset();
        flowsentinel::core::shutdown_logger();
    }

    AlwaysOkBackend* backend_ = nullptr;  // owned by controller_
    std::unique_ptr<NftablesController> controller_;
    StatusSnapshot snapshot_{};
    std::unique_ptr<RestServer> rest_;
};

}  // namespace

TEST_F(RestServerTest, HealthReturnsOk) {
    int status = 0;
    const std::string body = rest_->dispatch("GET", "/v1/health", "", status);
    EXPECT_EQ(status, 200);
    EXPECT_EQ(body, "{\"status\":\"ok\"}");
}

TEST_F(RestServerTest, StatusReturnsJsonSnapshot) {
    int status = 0;
    const std::string body = rest_->dispatch("GET", "/v1/status", "", status);
    EXPECT_EQ(status, 200);
    auto j = nlohmann::json::parse(body);
    EXPECT_EQ(j["packets_total"], 1234u);
    EXPECT_EQ(j["alerts_total"], 5u);
    EXPECT_EQ(j["mitigation"]["enforced"], 3u);
}

TEST_F(RestServerTest, UnknownRouteReturns404) {
    int status = 0;
    const std::string body = rest_->dispatch("GET", "/v1/nope", "", status);
    EXPECT_EQ(status, 404);
    auto j = nlohmann::json::parse(body);
    EXPECT_TRUE(j.contains("error"));
}

TEST_F(RestServerTest, BlacklistRejectsMissingIp) {
    int status = 0;
    const std::string body = rest_->dispatch("POST", "/v1/blacklist", "{}", status);
    EXPECT_EQ(status, 400);
}

TEST_F(RestServerTest, BlacklistRejectsMalformedJson) {
    int status = 0;
    const std::string body = rest_->dispatch("POST", "/v1/blacklist", "not json", status);
    EXPECT_EQ(status, 400);
}

TEST_F(RestServerTest, BlacklistRejectsInvalidIpv4) {
    int status = 0;
    const std::string body =
        rest_->dispatch("POST", "/v1/blacklist", "{\"ip\":\"not.an.ip\"}", status);
    EXPECT_EQ(status, 400);
}

TEST_F(RestServerTest, BlacklistAcceptsValidIpAndCallsBackend) {
    int status = 0;
    const std::string body =
        rest_->dispatch("POST", "/v1/blacklist", "{\"ip\":\"203.0.113.7\"}", status);
    EXPECT_EQ(status, 200);
    auto j = nlohmann::json::parse(body);
    EXPECT_EQ(j["ip"], "203.0.113.7");
    EXPECT_EQ(j["outcome"], "block");
    EXPECT_EQ(backend_->adds, 1);
}

TEST_F(RestServerTest, ReloadWithoutThresholdManagerReturns503) {
    // The fixture wires nullptr for threshold_manager, so /v1/reload
    // must return 503 rather than dereference null.
    int status = 0;
    const std::string body = rest_->dispatch("POST", "/v1/reload", "", status);
    EXPECT_EQ(status, 503);
}

TEST_F(RestServerTest, RequestCounterIncrementsPerCall) {
    int status = 0;
    const auto before = rest_->request_count();
    rest_->dispatch("GET", "/v1/health", "", status);
    rest_->dispatch("GET", "/v1/health", "", status);
    rest_->dispatch("GET", "/v1/health", "", status);
    EXPECT_EQ(rest_->request_count(), before + 3);
}
