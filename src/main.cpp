#include <atomic>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>

#include "flowsentinel/capture/packet_capture.hpp"
#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/core/log.hpp"
#include "flowsentinel/core/logger.hpp"

namespace {

// Set when the capture loop is live so the signal handler can break it.
// Plain pointer (not atomic shared_ptr) — we set it after construction
// and clear it before destruction.
std::atomic<flowsentinel::capture::PacketCapture*> g_capture{nullptr};

extern "C" void handle_signal(int /*sig*/) {
    auto* capture = g_capture.load(std::memory_order_relaxed);
    if (capture != nullptr) {
        capture->stop();
    }
}

// Placeholder handler. Counts packets and emits a sampled progress line.
// Will be replaced by ProtocolDecoder -> DetectionEngine in upcoming
// modules.
class CountingHandler : public flowsentinel::capture::PacketHandler {
  public:
    void on_packet(const flowsentinel::core::Timestamp& /*ts*/, const std::uint8_t* /*data*/,
                   std::size_t cap_len) noexcept override {
        ++packet_count_;
        total_bytes_ += cap_len;
        if (packet_count_ % 100 == 0) {
            // Sampled so we don't blow out the log queue under load.
            flowsentinel::log::info("packets={} bytes={}", packet_count_, total_bytes_);
        }
    }

    std::uint64_t packet_count() const noexcept {
        return packet_count_;
    }
    std::uint64_t total_bytes() const noexcept {
        return total_bytes_;
    }

  private:
    std::uint64_t packet_count_ = 0;
    std::uint64_t total_bytes_ = 0;
};

void print_usage(const char* prog) {
    std::cerr << "Usage: " << prog << " --config <path> [--pcap-file <path>]\n"
              << "       " << prog << " --help\n"
              << "\n"
              << "  --config      Path to JSON config (required).\n"
              << "  --pcap-file   Read packets from an offline pcap file instead of the\n"
              << "                live interface. No CAP_NET_RAW required. Mainly for\n"
              << "                system tests and incident replay.\n";
}

}  // namespace

int main(int argc, char* argv[]) {
    std::string config_path;
    std::string pcap_file;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if ((arg == "--config" || arg == "-c") && i + 1 < argc) {
            config_path = argv[++i];
        } else if (arg == "--pcap-file" && i + 1 < argc) {
            pcap_file = argv[++i];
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

    flowsentinel::log::info("flowsentinel v0.1.0 starting");
    if (pcap_file.empty()) {
        flowsentinel::log::info("mode=live interface={} snaplen={} promiscuous={} bpf='{}'",
                                cfg.capture.interface, cfg.capture.snaplen, cfg.capture.promiscuous,
                                cfg.capture.bpf_filter);
    } else {
        flowsentinel::log::info("mode=offline pcap_file={}", pcap_file);
    }

    CountingHandler handler;
    std::unique_ptr<flowsentinel::capture::PacketCapture> capture;
    try {
        if (pcap_file.empty()) {
            capture = flowsentinel::capture::PacketCapture::open_live(cfg.capture, handler);
        } else {
            capture = flowsentinel::capture::PacketCapture::open_offline(pcap_file, handler);
        }
    } catch (const flowsentinel::capture::CaptureError& e) {
        flowsentinel::log::error("capture open failed: {}", e.what());
        flowsentinel::core::shutdown_logger();
        return 1;
    }

    g_capture.store(capture.get(), std::memory_order_relaxed);
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    flowsentinel::log::info("entering capture loop");
    int exit_code = 0;
    try {
        capture->run();
    } catch (const flowsentinel::capture::CaptureError& e) {
        flowsentinel::log::error("capture loop failed: {}", e.what());
        exit_code = 1;
    }

    g_capture.store(nullptr, std::memory_order_relaxed);
    flowsentinel::log::info("captured {} packets ({} bytes) before shutdown",
                            handler.packet_count(), handler.total_bytes());
    flowsentinel::log::info("flowsentinel shutting down");
    flowsentinel::core::shutdown_logger();
    return exit_code;
}
