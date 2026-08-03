#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <vector>

#include "flowsentinel/action/ban_registry.hpp"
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

// A single IPv4 whitelist CIDR block, held in host byte order with its
// network address pre-masked to `prefix`. Entries written as a bare
// "A.B.C.D" (or an explicit "/32") go into the exact-match set instead,
// so this only ever holds true prefixes (0..31) — the common
// single-host case keeps its O(1) hash lookup on the hot path.
struct CidrV4 {
    core::IpV4Addr network;  // host order, masked to `prefix`
    std::uint8_t prefix;     // 0..31
    bool contains(core::IpV4Addr ip) const noexcept;
};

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

    // Replace the DNS-resolved whitelist set (host-order IPs). Kept
    // separate from the static whitelist so a SIGHUP config reload and the
    // DNS resolver never overwrite each other (DD-042).
    void reconfigure_dns_whitelist(const std::vector<core::IpV4Addr>& ips);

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

    // Prune expired bans and persist the active set to the state file (if
    // one is configured). Cheap no-op when no state_file is set. Intended
    // to be called periodically by the daemon (DD-037).
    void flush_ban_state();

    // Snapshot of currently-active bans (host-order IP + expiry epoch)
    // for the control API / fsctl. Empty when no bans are tracked.
    std::vector<BanEntry> list_bans() const;

    // Manually remove a ban (control API / fsctl unban). In enforce mode
    // removes the element from the backend; always drops it from the
    // registry. Returns whether the backend removal succeeded.
    bool try_unblock(core::IpV4Addr ip);

  private:
    // Load persisted bans, drop expired ones, and re-apply the survivors
    // to the backend with their remaining TTL. Called from bootstrap in
    // enforce mode.
    void reapply_persisted_bans();

    bool enforce_;
    std::string nft_table_;
    std::string nft_set_;
    std::uint32_t block_duration_seconds_;
    mutable std::mutex whitelist_mutex_;
    std::unordered_set<core::IpV4Addr> whitelist_;
    std::vector<CidrV4> whitelist_cidrs_;
    std::unordered_set<core::IpV4Addr> dns_whitelist_;
    std::unique_ptr<NftBackend> backend_;
    BanRegistry ban_registry_;
    std::atomic<std::uint64_t> dry_run_{0};
    std::atomic<std::uint64_t> enforced_{0};
    std::atomic<std::uint64_t> whitelisted_{0};
    std::atomic<std::uint64_t> failed_{0};
};

}  // namespace action
}  // namespace flowsentinel
