#include <spdlog/spdlog.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>

#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/core/logger.hpp"

namespace {

std::atomic<bool> g_shutdown{false};

extern "C" void handle_signal(int /*sig*/) {
    g_shutdown.store(true, std::memory_order_relaxed);
}

void print_usage(const char* prog) {
    std::cerr << "Usage: " << prog << " --config <path>\n"
              << "       " << prog << " --help\n";
}

}  // namespace

int main(int argc, char* argv[]) {
    std::string config_path;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if ((arg == "--config" || arg == "-c") && i + 1 < argc) {
            config_path = argv[++i];
        } else if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        } else {
            std::cerr << "unknown argument: " << arg << "\n";
            print_usage(argv[0]);
            return 2;
        }
    }

    if (config_path.empty()) {
        std::cerr << "error: --config <path> is required\n";
        print_usage(argv[0]);
        return 2;
    }

    flowsentinel::core::Config cfg;
    try {
        cfg = flowsentinel::core::load_config(config_path);
    } catch (const flowsentinel::core::ConfigError& e) {
        std::cerr << "config error: " << e.what() << "\n";
        return 1;
    }

    try {
        flowsentinel::core::init_logger(cfg.logging);
    } catch (const flowsentinel::core::ConfigError& e) {
        std::cerr << "logger init failed: " << e.what() << "\n";
        return 1;
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    spdlog::info("flowsentinel v0.1.0 starting");
    spdlog::info("config: interface={} snaplen={} promiscuous={}", cfg.capture.interface,
                 cfg.capture.snaplen, cfg.capture.promiscuous);
    spdlog::info("daemon idle - capture/detection not yet wired up");

    while (!g_shutdown.load(std::memory_order_relaxed)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }

    spdlog::info("flowsentinel shutting down");
    flowsentinel::core::shutdown_logger();
    return 0;
}
