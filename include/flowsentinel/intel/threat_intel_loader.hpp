#pragma once

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/core/types.hpp"

namespace flowsentinel {
namespace intel {

// Loads proactive blocklists from local files and/or http:// feeds and
// pushes each listed IPv4 address through a caller-supplied block
// callback (typically NftablesController::try_block, so the whitelist
// still applies). Reloads on a timer so feed updates and TTL-expired
// entries are refreshed. CIDR lines are counted and skipped — the
// nft/xdp set holds host addresses (DD-040).
class ThreatIntelLoader {
  public:
    using BlockFn = std::function<void(core::IpV4Addr)>;

    ThreatIntelLoader(const core::ThreatIntelConfig& cfg, BlockFn block_fn);
    ~ThreatIntelLoader();
    ThreatIntelLoader(const ThreatIntelLoader&) = delete;
    ThreatIntelLoader& operator=(const ThreatIntelLoader&) = delete;

    // Spawn the refresh worker: an immediate load, then every
    // refresh_seconds. No-op if disabled or no sources.
    void start();
    void stop() noexcept;

    // Load every source once, synchronously; returns IPs blocked this
    // pass. Exposed for tests and used by the worker.
    std::size_t load_once();

    std::uint64_t blocked_count() const noexcept {
        return blocked_.load(std::memory_order_relaxed);
    }
    // CIDR + malformed lines that were skipped.
    std::uint64_t skipped_count() const noexcept {
        return skipped_.load(std::memory_order_relaxed);
    }

  private:
    void worker_main();
    std::size_t load_source(const std::string& source);
    std::size_t ingest(const std::string& content);

    core::ThreatIntelConfig cfg_;
    BlockFn block_fn_;
    std::thread worker_;
    std::mutex mutex_;
    std::condition_variable cv_;
    bool stop_ = false;
    std::atomic<std::uint64_t> blocked_{0};
    std::atomic<std::uint64_t> skipped_{0};
};

}  // namespace intel
}  // namespace flowsentinel
