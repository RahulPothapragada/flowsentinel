#pragma once

#include "flowsentinel/core/config_manager.hpp"

namespace flowsentinel {
namespace core {

// Initialize the process-wide spdlog default logger from validated config.
//
// The logger runs in async mode with a bounded queue and an overrun-oldest
// overflow policy: when the queue is full, the OLDEST queued message is
// dropped instead of blocking the producer. This is mandatory at telecom
// packet rates — the capture/detect path must never stall on a log write.
//
// Sinks attached:
//   - stdout (colored, always on)
//   - rotating file at cfg.file with size/count from cfg
//   - syslog (user facility) when cfg.syslog is true
//
// Throws ConfigError if the log file cannot be opened.
void init_logger(const LoggingConfig& cfg);

// Flush and tear down the process-wide logger. Must be called once
// before process exit to drain the async queue and close sinks.
// Safe to call multiple times.
void shutdown_logger();

}  // namespace core
}  // namespace flowsentinel
