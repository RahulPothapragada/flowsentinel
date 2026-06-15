#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <vector>

#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/core/types.hpp"

namespace flowsentinel {
namespace action {

class NftablesError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

// Outcome of a single try_block() call. The string form lands in the
// JSON alert's "action" field, so downstream SIEM rules can pivot on
// whether a block was real, simulated, or skipped.
enum class BlockOutcome : std::uint8_t {
    kDryRun,       // mode=dry-run; logged, no kernel touch
    kEnforced,     // mode=enforce; nft add element succeeded
    kWhitelisted,  // source IP was in the configured whitelist; skipped
    kFailed,       // mode=enforce but nft invocation returned non-zero
};

// Stable text form for JSON output. Kept as a free function so the
// AlertManager can call it without depending on the controller class.
const char* to_string(BlockOutcome o) noexcept;

// Translates "source X tripped a detector" into an nftables blacklist
// entry with a per-element timeout. The kernel auto-removes the entry
// when the timeout fires — we never have to track expiry in userspace
// (DD-001).
//
// Two modes:
//   - Dry-run (default, DD-008): every try_block returns kDryRun and
//     increments the dry_run counter. Never invokes nft. Operators read
//     dry-run logs to validate threshold tuning before enforcing.
//   - Enforce: try_block runs `nft add element ip <table> <set> { <ip>
//     timeout <N>s }`. Returns kEnforced on exit 0, kFailed otherwise.
//
// Whitelist short-circuits both modes — a whitelisted IP is never
// blocked (real OR simulated). False-positive blocks of a whitelisted
// upstream (a peering BGP partner, an internal NMS poller, etc.) cost
// far more than missing one attack source.
//
// Thread-safety: try_block is callable from the capture thread. The
// shell-out is synchronous (one fork+execve per call); acceptable
// because alerts are edge-triggered (≤1/s/source typical at our
// thresholds). If measurements ever show pressure here we'd push blocks
// onto an SPSC queue drained by a dedicated thread (DD-008 escape
// hatch).
//
// Testability: production constructor uses popen("nft -f -"). Tests
// inject an NftRunner so they can exercise dry-run, whitelist, enforce
// success, and enforce failure without needing root or a real kernel.
class NftablesController {
  public:
    // Callback signature: receives the full nft script (one or more
    // lines), returns true on success. Default implementation popen()'s
    // nft and pipes the script to its stdin.
    using NftRunner = std::function<bool(const std::string&)>;

    // Production constructor: uses the default popen-based runner.
    explicit NftablesController(const core::MitigationConfig& cfg);

    // Test constructor: caller supplies the runner.
    NftablesController(const core::MitigationConfig& cfg, NftRunner runner);

    // Cold-path setup. In enforce mode, idempotently creates the table,
    // chain (hooked at input), and the timeout-flagged set. In dry-run
    // mode this is a no-op. Throws NftablesError if the bootstrap
    // script fails — the daemon should refuse to start rather than run
    // with a partially-initialised firewall.
    void bootstrap();

    // Per-alert action. Hot-path-callable. Never throws.
    BlockOutcome try_block(core::IpV4Addr source_ip) noexcept;

    // Live whitelist update without restart. Called by ThresholdManager
    // on SIGHUP. Bad entries throw NftablesError; in that case the
    // current whitelist is preserved untouched.
    void reconfigure_whitelist(const std::vector<std::string>& whitelist);

    // Telemetry — printed in the summary log line and surfaced through
    // the health endpoint (later commit).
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

  private:
    bool enforce_;
    std::string nft_table_;
    std::string nft_set_;
    int block_duration_seconds_;
    mutable std::mutex whitelist_mutex_;
    std::unordered_set<core::IpV4Addr> whitelist_;
    NftRunner runner_;
    std::atomic<std::uint64_t> dry_run_{0};
    std::atomic<std::uint64_t> enforced_{0};
    std::atomic<std::uint64_t> whitelisted_{0};
    std::atomic<std::uint64_t> failed_{0};
};

}  // namespace action
}  // namespace flowsentinel
