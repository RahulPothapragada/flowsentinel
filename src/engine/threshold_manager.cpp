#include "flowsentinel/engine/threshold_manager.hpp"

#include <chrono>
#include <utility>

#include "flowsentinel/core/log.hpp"

namespace flowsentinel {
namespace engine {

namespace {

// How often the watcher thread checks the reload flag. SIGHUP is
// operational signalling — sub-second responsiveness is overkill and
// would waste cycles spinning. 500 ms is the same cadence systemd uses
// for its own SIGHUP wiring.
constexpr auto kPollInterval = std::chrono::milliseconds(500);

}  // namespace

ThresholdManager::ThresholdManager(std::string config_path)
    : config_path_(std::move(config_path)) {}

ThresholdManager::~ThresholdManager() {
    stop();
}

void ThresholdManager::start() {
    if (running_.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    log::info("threshold_manager: watching {} for SIGHUP reload", config_path_);
    thread_ = std::thread(&ThresholdManager::thread_main, this);
}

void ThresholdManager::stop() noexcept {
    if (!running_.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    stop_cv_.notify_all();
    if (thread_.joinable()) {
        thread_.join();
    }
}

bool ThresholdManager::reload_now() {
    try {
        const core::Config cfg = core::load_config(config_path_);
        apply(cfg);
        reload_count_.fetch_add(1, std::memory_order_relaxed);
        log::info("threshold_manager: reload OK from {} (reload_count={})", config_path_,
                  reload_count_.load(std::memory_order_relaxed));
        return true;
    } catch (const core::ConfigError& e) {
        reload_failure_count_.fetch_add(1, std::memory_order_relaxed);
        log::error("threshold_manager: reload FAILED from {}: {} — keeping current thresholds",
                   config_path_, e.what());
        return false;
    } catch (const action::NftablesError& e) {
        reload_failure_count_.fetch_add(1, std::memory_order_relaxed);
        log::error(
            "threshold_manager: whitelist reload FAILED: {} — keeping current whitelist intact",
            e.what());
        return false;
    } catch (const std::exception& e) {
        reload_failure_count_.fetch_add(1, std::memory_order_relaxed);
        log::error("threshold_manager: unexpected reload failure: {}", e.what());
        return false;
    }
}

void ThresholdManager::apply(const core::Config& cfg) {
    if (cfg.detection.icmp_flood.enabled) {
        const auto v = static_cast<std::uint32_t>(cfg.detection.icmp_flood.threshold_pps);
        for (auto* d : icmp_) {
            d->reconfigure(v);
        }
    }
    if (cfg.detection.syn_flood.enabled) {
        const auto v = static_cast<std::uint32_t>(cfg.detection.syn_flood.threshold_pps);
        for (auto* d : syn_) {
            d->reconfigure(v);
        }
    }
    if (cfg.detection.udp_flood.enabled) {
        const auto v = static_cast<std::uint32_t>(cfg.detection.udp_flood.threshold_pps);
        for (auto* d : udp_) {
            d->reconfigure(v);
        }
    }
    if (cfg.detection.sctp_flood.enabled) {
        const auto v = static_cast<std::uint32_t>(cfg.detection.sctp_flood.threshold_pps);
        for (auto* d : sctp_) {
            d->reconfigure(v);
        }
    }
    if (traffic_ != nullptr) {
        traffic_->reconfigure(cfg.detection.traffic_anomaly);
    }
    if (controller_ != nullptr) {
        // Whitelist parse failure throws NftablesError — caught in reload_now,
        // logged, and current whitelist is left untouched because the swap
        // inside reconfigure_whitelist is atomic-or-bust.
        controller_->reconfigure_whitelist(cfg.mitigation.whitelist);
    }
}

void ThresholdManager::thread_main() noexcept {
    while (running_.load(std::memory_order_acquire)) {
        if (reload_requested_.exchange(false, std::memory_order_acq_rel)) {
            try {
                (void)reload_now();
            } catch (...) {
                // reload_now already logs; this catch only exists to keep
                // the thread alive against unexpected propagating errors.
            }
        }
        std::unique_lock<std::mutex> lk(stop_mutex_);
        stop_cv_.wait_for(lk, kPollInterval,
                          [this] { return !running_.load(std::memory_order_acquire); });
    }
}

}  // namespace engine
}  // namespace flowsentinel
