#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/spdlog.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <thread>

namespace {

std::atomic<bool> g_shutdown{false};

extern "C" void handle_signal(int sig) {
    g_shutdown.store(true, std::memory_order_relaxed);
    (void)sig;
}

}  // namespace

int main() {
    auto logger = spdlog::stdout_color_mt("flowsentinel");
    spdlog::set_default_logger(logger);
    spdlog::set_level(spdlog::level::debug);
    spdlog::set_pattern("[%Y-%m-%d %H:%M:%S.%e] [%n] [%^%l%$] %v");

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    spdlog::info("flowsentinel v0.1.0 starting");
    spdlog::info("daemon idle — no detection modules wired up yet");

    while (!g_shutdown.load(std::memory_order_relaxed)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }

    spdlog::info("flowsentinel shut down cleanly");
    return 0;
}
