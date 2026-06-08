#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>

#include <fstream>
#include <sstream>
#include <string>

#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/core/log.hpp"
#include "flowsentinel/core/logger.hpp"

using flowsentinel::core::ConfigError;
using flowsentinel::core::init_logger;
using flowsentinel::core::LoggingConfig;
using flowsentinel::core::shutdown_logger;

namespace {

std::string tmp_log_path() {
    auto stamp = std::to_string(
        ::testing::UnitTest::GetInstance()->current_test_info()->result()->start_timestamp());
    return std::string("/tmp/flowsentinel_log_") + stamp + ".log";
}

std::string read_file(const std::string& p) {
    std::ifstream in(p);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

bool file_exists(const std::string& p) {
    struct stat st;
    return ::stat(p.c_str(), &st) == 0;
}

}  // namespace

class LoggerLifecycle : public ::testing::Test {
  protected:
    std::string log_path;

    void SetUp() override {
        log_path = tmp_log_path();
        ::unlink(log_path.c_str());
    }

    void TearDown() override {
        shutdown_logger();
        ::unlink(log_path.c_str());
    }
};

TEST_F(LoggerLifecycle, InitAndLogWritesToFile) {
    LoggingConfig cfg;
    cfg.level = "info";
    cfg.file = log_path;
    cfg.syslog = false;

    init_logger(cfg);
    flowsentinel::log::info("hello from test {}", 42);
    // Async drain happens on shutdown.
    shutdown_logger();

    ASSERT_TRUE(file_exists(log_path));
    auto contents = read_file(log_path);
    EXPECT_NE(contents.find("hello from test 42"), std::string::npos);
}

TEST_F(LoggerLifecycle, ReinitAfterShutdownWorks) {
    LoggingConfig cfg;
    cfg.file = log_path;
    cfg.syslog = false;

    init_logger(cfg);
    shutdown_logger();
    EXPECT_NO_THROW(init_logger(cfg));
}

TEST_F(LoggerLifecycle, RespectsLogLevel) {
    LoggingConfig cfg;
    cfg.level = "warn";
    cfg.file = log_path;
    cfg.syslog = false;

    init_logger(cfg);
    flowsentinel::log::info("this is info, should be filtered");
    flowsentinel::log::warn("this is a warning, should appear");
    shutdown_logger();

    auto contents = read_file(log_path);
    EXPECT_EQ(contents.find("should be filtered"), std::string::npos);
    EXPECT_NE(contents.find("should appear"), std::string::npos);
}

TEST(LoggerInit, ThrowsWhenFileDirUnwritable) {
    LoggingConfig cfg;
    // /proc/1 is a directory the dev user cannot write into. spdlog must
    // fail to open a file there and we translate that to ConfigError.
    cfg.file = "/proc/1/flowsentinel_should_not_exist.log";
    cfg.syslog = false;
    EXPECT_THROW(init_logger(cfg), ConfigError);
    shutdown_logger();
}
