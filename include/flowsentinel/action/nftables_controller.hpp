#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <vector>

#include "flowsentinel/action/nft_backend.hpp"
#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/core/types.hpp"

namespace flowsentinel {
namespace xdp {
class XdpProgram;
}
namespace action {

class NftablesError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

enum class BlockOutcome : std::uint8_t {
    kDryRun,
    kEnforced,
    kWhitelisted,
    kFailed,
};

const char* to_string(BlockOutcome o) noexcept;

// Pure policy layer. Decides whether a source IP should be blocked,
// what mode to operate in, and tracks counters. Delegates all "how do
// we actually talk to nftables" mechanics to an injected NftBackend
// (DD-025: shell-based or netlink-based).
//
// Dry-run mode: never invokes the backend. Just increments dry_run
// counter and returns kDryRun.
// Enforce mode: bootstrap() runs the backend's bootstrap once at start;
// each try_block() in enforce mode calls backend->add_element() with
// the configured timeout. The kernel auto-removes the entry when the
// timeout fires.
// Whitelist short-circuits both modes — a whitelisted IP is never
// blocked, dry-run or otherwise.
class NftablesController {
  public:
    // Production constructor: picks a backend based on cfg.backend.
    // Throws NftablesError if cfg.backend == "xdp" — that variant needs
    // an XdpProgram (use the overload below).
    explicit NftablesController(const core::MitigationConfig& cfg);

    // XDP-aware constructor: same selection logic as above, but
    // cfg.backend == "xdp" now resolves to an XdpBackend wrapping the
    // supplied program. Other backend values still pick shell/netlink.
    NftablesController(const core::MitigationConfig& cfg, xdp::XdpProgram& xdp_program);

    // Test/explicit constructor: caller supplies the backend.
    NftablesController(const core::MitigationConfig& cfg, std::unique_ptr<NftBackend> backend);

    void bootstrap();

    BlockOutcome try_block(core::IpV4Addr source_ip) noexcept;

    void reconfigure_whitelist(const std::vector<std::string>& whitelist);

    std::uint64_t dry_run_count() const noexcept {
        return dry_run_.load(std::memory_order_relaxed);
    }
    std::uint64_t enforced_count() const noexcept {
        return enforced_.load(std::memory_order_relaxed);
    }
    std::uint64_t whitelisted_count() const noexcept {
        return whitelisted_.load(std::memory_order_relaxed);
    }
    std::uint64_t failed_count() const noexcept {
        return failed_.load(std::memory_order_relaxed);
    }

    bool enforce() const noexcept {
        return enforce_;
    }
    const char* backend_name() const noexcept;

  private:
    bool enforce_;
    std::string nft_table_;
    std::string nft_set_;
    std::uint32_t block_duration_seconds_;
    mutable std::mutex whitelist_mutex_;
    std::unordered_set<core::IpV4Addr> whitelist_;
    std::unique_ptr<NftBackend> backend_;
    std::atomic<std::uint64_t> dry_run_{0};
    std::atomic<std::uint64_t> enforced_{0};
    std::atomic<std::uint64_t> whitelisted_{0};
    std::atomic<std::uint64_t> failed_{0};
};

}  // namespace action
}  // namespace flowsentinel
