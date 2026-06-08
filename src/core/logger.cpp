#include "flowsentinel/core/logger.hpp"

#include <spdlog/async.h>
#include <spdlog/sinks/rotating_file_sink.h>
#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/sinks/syslog_sink.h>
#include <spdlog/spdlog.h>
#include <sys/stat.h>
#include <syslog.h>

#include <cerrno>
#include <cstddef>
#include <memory>
#include <string>
#include <vector>

namespace flowsentinel {
namespace core {

namespace {

constexpr std::size_t kAsyncQueueSize = 8192;
constexpr std::size_t kAsyncThreadCount = 1;

// POSIX equivalent of std::filesystem::create_directories. Walks the
// path components and mkdirs each one. Ignores already-exists errors.
// Returns true on success or "already there"; false on hard failure.
// Cold-path setup only.
bool mkdir_p(const std::string& dir) {
    if (dir.empty()) {
        return true;
    }
    std::string acc;
    acc.reserve(dir.size());
    for (std::size_t i = 0; i < dir.size(); ++i) {
        const char c = dir[i];
        acc.push_back(c);
        if (c == '/' && !acc.empty() && acc != "/") {
            if (::mkdir(acc.c_str(), 0755) != 0 && errno != EEXIST) {
                return false;
            }
        }
    }
    if (!acc.empty() && acc.back() != '/') {
        if (::mkdir(acc.c_str(), 0755) != 0 && errno != EEXIST) {
            return false;
        }
    }
    return true;
}

// Return the parent directory of `path`, or empty string if there's no
// '/' in it (which means "current working directory" anyway).
std::string parent_dir(const std::string& path) {
    const auto pos = path.find_last_of('/');
    if (pos == std::string::npos) {
        return {};
    }
    return path.substr(0, pos);
}

spdlog::level::level_enum to_level(const std::string& s) {
    if (s == "trace") {
        return spdlog::level::trace;
    }
    if (s == "debug") {
        return spdlog::level::debug;
    }
    if (s == "warn") {
        return spdlog::level::warn;
    }
    if (s == "error") {
        return spdlog::level::err;
    }
    return spdlog::level::info;
}

}  // namespace

void init_logger(const LoggingConfig& cfg) {
    // Tear down any prior logger state so init_logger() is idempotent.
    spdlog::shutdown();
    spdlog::init_thread_pool(kAsyncQueueSize, kAsyncThreadCount);

    std::vector<spdlog::sink_ptr> sinks;
    sinks.push_back(std::make_shared<spdlog::sinks::stdout_color_sink_mt>());

    if (!cfg.file.empty()) {
        const std::string parent = parent_dir(cfg.file);
        if (!parent.empty()) {
            (void)mkdir_p(parent);
            // Directory creation failures are not fatal here — the file
            // open below is the authoritative check.
        }
        try {
            const std::size_t max_bytes =
                static_cast<std::size_t>(cfg.max_file_size_mb) * 1024UL * 1024UL;
            sinks.push_back(std::make_shared<spdlog::sinks::rotating_file_sink_mt>(
                cfg.file, max_bytes, static_cast<std::size_t>(cfg.max_files)));
        } catch (const spdlog::spdlog_ex& e) {
            throw ConfigError(std::string("failed to open log file '") + cfg.file +
                              "': " + e.what());
        }
    }

    if (cfg.syslog) {
        sinks.push_back(std::make_shared<spdlog::sinks::syslog_sink_mt>(
            "flowsentinel", LOG_PID, LOG_USER, /*enable_formatting=*/true));
    }

    auto logger = std::make_shared<spdlog::async_logger>(
        "flowsentinel", sinks.begin(), sinks.end(), spdlog::thread_pool(),
        spdlog::async_overflow_policy::overrun_oldest);

    logger->set_level(to_level(cfg.level));
    logger->set_pattern("[%Y-%m-%d %H:%M:%S.%e] [%n] [%^%l%$] [%t] %v");
    logger->flush_on(spdlog::level::warn);

    spdlog::set_default_logger(logger);
}

void shutdown_logger() {
    spdlog::shutdown();
}

}  // namespace core
}  // namespace flowsentinel
