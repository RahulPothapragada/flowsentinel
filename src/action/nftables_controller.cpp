#include "flowsentinel/action/nftables_controller.hpp"

#include <arpa/inet.h>

#include <cstdio>
#include <cstdlib>
#include <utility>

#include "flowsentinel/core/log.hpp"

namespace flowsentinel {
namespace action {

namespace {

// Format a host-order IPv4 address into the caller's buffer as a
// dotted-quad string. Allocation-free.
void format_ipv4(core::IpV4Addr addr, char* buf, std::size_t bufsize) noexcept {
    std::snprintf(buf, bufsize, "%u.%u.%u.%u", (addr >> 24) & 0xff, (addr >> 16) & 0xff,
                  (addr >> 8) & 0xff, addr & 0xff);
}

// Parse a dotted-quad into a host-order IpV4Addr. Returns true on
// success, false if the string isn't a valid IPv4 address. Used at
// construction time; not hot-path.
bool parse_ipv4(const std::string& s, core::IpV4Addr& out) {
    in_addr addr{};
    if (::inet_pton(AF_INET, s.c_str(), &addr) != 1) {
        return false;
    }
    out = ::ntohl(addr.s_addr);
    return true;
}

// Default runner: pipe the script through `nft -f -`. Pre-pend "2>&1"
// in the command line so any nft error message reaches our log via
// pclose's exit status (we don't capture stderr separately — the bench
// is intentionally simple for v1).
bool default_nft_runner(const std::string& script) {
    FILE* pipe = ::popen("nft -f - 2>&1", "w");
    if (pipe == nullptr) {
        return false;
    }
    const std::size_t written = std::fwrite(script.data(), 1, script.size(), pipe);
    const int rc = ::pclose(pipe);
    if (written != script.size()) {
        return false;
    }
    return rc == 0;
}

}  // namespace

const char* to_string(BlockOutcome o) noexcept {
    switch (o) {
        case BlockOutcome::kDryRun:
            return "dry-run";
        case BlockOutcome::kEnforced:
            return "block";
        case BlockOutcome::kWhitelisted:
            return "whitelisted";
        case BlockOutcome::kFailed:
            return "block-failed";
    }
    return "unknown";
}

NftablesController::NftablesController(const core::MitigationConfig& cfg)
    : NftablesController(cfg, &default_nft_runner) {}

NftablesController::NftablesController(const core::MitigationConfig& cfg, NftRunner runner)
    : enforce_(cfg.enforce),
      nft_table_(cfg.nft_table),
      nft_set_(cfg.nft_set),
      block_duration_seconds_(cfg.block_duration_seconds),
      runner_(std::move(runner)) {
    whitelist_.reserve(cfg.whitelist.size());
    for (const std::string& s : cfg.whitelist) {
        core::IpV4Addr ip = 0;
        if (!parse_ipv4(s, ip)) {
            throw NftablesError("invalid IP in mitigation.whitelist: '" + s + "'");
        }
        whitelist_.insert(ip);
    }
}

void NftablesController::reconfigure_whitelist(const std::vector<std::string>& whitelist) {
    // Parse into a temporary first so a bad entry doesn't corrupt the
    // live whitelist mid-replacement.
    std::unordered_set<core::IpV4Addr> next;
    next.reserve(whitelist.size());
    for (const std::string& s : whitelist) {
        core::IpV4Addr ip = 0;
        if (!parse_ipv4(s, ip)) {
            throw NftablesError("invalid IP in mitigation.whitelist: '" + s + "'");
        }
        next.insert(ip);
    }
    std::lock_guard<std::mutex> lk(whitelist_mutex_);
    whitelist_.swap(next);
}

void NftablesController::bootstrap() {
    if (!enforce_) {
        log::info("nftables controller: mode=dry-run (no kernel state will be touched)");
        return;
    }

    // `add table` and `add set` are idempotent in nft. `add rule` is
    // NOT — every call appends another copy. Flush the chain before
    // re-adding the rule so re-running bootstrap stays a no-op.
    std::string script;
    script.reserve(256);
    script += "add table ip " + nft_table_ + "\n";
    script += "add chain ip " + nft_table_ + " input { type filter hook input priority filter; }\n";
    script += "add set ip " + nft_table_ + " " + nft_set_ + " { type ipv4_addr; flags timeout; }\n";
    script += "flush chain ip " + nft_table_ + " input\n";
    script += "add rule ip " + nft_table_ + " input ip saddr @" + nft_set_ + " drop\n";

    if (!runner_(script)) {
        throw NftablesError(
            "nft bootstrap script failed; check that the daemon has CAP_NET_ADMIN "
            "and the nft binary is on PATH");
    }
    log::info(
        "nftables controller: mode=enforce table={} set={} block_duration={}s whitelist_size={}",
        nft_table_, nft_set_, block_duration_seconds_, whitelist_.size());
}

BlockOutcome NftablesController::try_block(core::IpV4Addr source_ip) noexcept {
    {
        std::lock_guard<std::mutex> lk(whitelist_mutex_);
        if (whitelist_.find(source_ip) != whitelist_.end()) {
            whitelisted_.fetch_add(1, std::memory_order_relaxed);
            return BlockOutcome::kWhitelisted;
        }
    }

    if (!enforce_) {
        dry_run_.fetch_add(1, std::memory_order_relaxed);
        return BlockOutcome::kDryRun;
    }

    char ip_buf[16];
    format_ipv4(source_ip, ip_buf, sizeof(ip_buf));

    // One-line nft script: add the element with a per-element timeout.
    // Adding an already-present element is idempotent and refreshes the
    // timeout — exactly what we want when a flooder keeps tripping the
    // detector every window.
    char script[160];
    std::snprintf(script, sizeof(script), "add element ip %s %s { %s timeout %ds }\n",
                  nft_table_.c_str(), nft_set_.c_str(), ip_buf, block_duration_seconds_);

    bool ok = false;
    try {
        ok = runner_(script);
    } catch (...) {
        ok = false;
    }
    if (ok) {
        enforced_.fetch_add(1, std::memory_order_relaxed);
        return BlockOutcome::kEnforced;
    }
    failed_.fetch_add(1, std::memory_order_relaxed);
    return BlockOutcome::kFailed;
}

}  // namespace action
}  // namespace flowsentinel
