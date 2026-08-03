#include "flowsentinel/action/nftables_controller.hpp"

#include <arpa/inet.h>

#include <ctime>
#include <utility>

#include "flowsentinel/action/http_nft_backend.hpp"
#include "flowsentinel/action/netlink_nft_backend.hpp"
#include "flowsentinel/action/shell_nft_backend.hpp"
#include "flowsentinel/action/xdp_nft_backend.hpp"
#include "flowsentinel/core/log.hpp"

namespace flowsentinel {
namespace action {

namespace {

bool parse_ipv4(const std::string& s, core::IpV4Addr& out) {
    in_addr addr{};
    if (::inet_pton(AF_INET, s.c_str(), &addr) != 1) {
        return false;
    }
    out = ::ntohl(addr.s_addr);
    return true;
}

// Turn a CIDR prefix length (0..32) into a host-order netmask.
core::IpV4Addr prefix_to_mask(std::uint8_t prefix) {
    if (prefix == 0) {
        return 0u;
    }
    if (prefix >= 32) {
        return 0xFFFFFFFFu;
    }
    return static_cast<core::IpV4Addr>(~((core::IpV4Addr(1) << (32 - prefix)) - 1));
}

// Parse one whitelist entry: either an exact host "A.B.C.D" (or an
// explicit "/32") or a CIDR block "A.B.C.D/N". On success exactly one
// output is set: ip_out when is_cidr==false, cidr_out when is_cidr==true.
bool parse_whitelist_entry(const std::string& s, core::IpV4Addr& ip_out, CidrV4& cidr_out,
                           bool& is_cidr) {
    const std::string::size_type slash = s.find('/');
    if (slash == std::string::npos) {
        is_cidr = false;
        return parse_ipv4(s, ip_out);
    }
    core::IpV4Addr net = 0;
    if (!parse_ipv4(s.substr(0, slash), net)) {
        return false;
    }
    const std::string len = s.substr(slash + 1);
    if (len.empty() || len.size() > 2u) {
        return false;
    }
    int prefix = 0;
    for (char c : len) {
        if (c < '0' || c > '9') {
            return false;
        }
        prefix = prefix * 10 + (c - '0');
    }
    if (prefix > 32) {
        return false;
    }
    // A /32 is an exact host; route it to the O(1) set, not the linear scan.
    if (prefix == 32) {
        is_cidr = false;
        ip_out = net;
        return true;
    }
    is_cidr = true;
    cidr_out.prefix = static_cast<std::uint8_t>(prefix);
    cidr_out.network = net & prefix_to_mask(cidr_out.prefix);
    return true;
}

// Build the exact-match set and CIDR list from raw config strings.
// Throws NftablesError on the first malformed entry, all-or-nothing, so
// a bad hot-reload never leaves a half-applied whitelist.
void build_whitelist(const std::vector<std::string>& entries,
                     std::unordered_set<core::IpV4Addr>& exact_out, std::vector<CidrV4>& cidr_out) {
    exact_out.clear();
    cidr_out.clear();
    exact_out.reserve(entries.size());
    for (const std::string& s : entries) {
        core::IpV4Addr ip = 0;
        CidrV4 cidr{};
        bool is_cidr = false;
        if (!parse_whitelist_entry(s, ip, cidr, is_cidr)) {
            throw NftablesError("invalid entry in mitigation.whitelist: '" + s +
                                "' (expected A.B.C.D or A.B.C.D/N)");
        }
        if (is_cidr) {
            cidr_out.push_back(cidr);
        } else {
            exact_out.insert(ip);
        }
    }
}

std::unique_ptr<NftBackend> make_backend(const core::MitigationConfig& cfg) {
    const std::string& kind = cfg.backend;
    if (kind == "xdp") {
        throw NftablesError(
            "backend='xdp' requires NftablesController(cfg, XdpProgram&) constructor — the XDP "
            "backend needs a loaded BPF program injected by main");
    }
    if (kind == "shell") {
        return std::unique_ptr<NftBackend>(new ShellNftBackend());
    }
    if (kind == "http") {
        return std::unique_ptr<NftBackend>(new HttpNftBackend(cfg.http_endpoint));
    }
    // Default: netlink. Anything unrecognised falls back to netlink with
    // a loud config-load error elsewhere; the controller doesn't double-
    // validate here.
    return std::unique_ptr<NftBackend>(new NetlinkNftBackend());
}

std::unique_ptr<NftBackend> make_backend_xdp(const core::MitigationConfig& cfg,
                                             xdp::XdpProgram& program) {
    if (cfg.backend == "xdp") {
        return std::unique_ptr<NftBackend>(new XdpBackend(program));
    }
    return make_backend(cfg);
}

}  // namespace

bool CidrV4::contains(core::IpV4Addr ip) const noexcept {
    return (ip & prefix_to_mask(prefix)) == network;
}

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
    : NftablesController(cfg, cfg.backend == "xdp"
                                  ? throw NftablesError("backend=xdp requires NftablesController("
                                                        "cfg, XdpProgram&) constructor")
                                  : make_backend(cfg)) {}

NftablesController::NftablesController(const core::MitigationConfig& cfg,
                                       xdp::XdpProgram& xdp_program)
    : NftablesController(cfg, make_backend_xdp(cfg, xdp_program)) {}

NftablesController::NftablesController(const core::MitigationConfig& cfg,
                                       std::unique_ptr<NftBackend> backend)
    : enforce_(cfg.enforce),
      nft_table_(cfg.nft_table),
      nft_set_(cfg.nft_set),
      block_duration_seconds_(static_cast<std::uint32_t>(cfg.block_duration_seconds)),
      backend_(std::move(backend)),
      ban_registry_(cfg.state_file) {
    build_whitelist(cfg.whitelist, whitelist_, whitelist_cidrs_);
}

const char* NftablesController::backend_name() const noexcept {
    return backend_ != nullptr ? backend_->name() : "none";
}

void NftablesController::reconfigure_whitelist(const std::vector<std::string>& whitelist) {
    std::unordered_set<core::IpV4Addr> next;
    std::vector<CidrV4> next_cidrs;
    build_whitelist(whitelist, next, next_cidrs);
    std::lock_guard<std::mutex> lk(whitelist_mutex_);
    whitelist_.swap(next);
    whitelist_cidrs_.swap(next_cidrs);
}

void NftablesController::reconfigure_dns_whitelist(const std::vector<core::IpV4Addr>& ips) {
    std::unordered_set<core::IpV4Addr> next(ips.begin(), ips.end());
    std::lock_guard<std::mutex> lk(whitelist_mutex_);
    dns_whitelist_.swap(next);
}

void NftablesController::bootstrap() {
    if (!enforce_) {
        log::info("nftables controller: mode=dry-run (no kernel state will be touched)");
        return;
    }
    if (!backend_->bootstrap(nft_table_, nft_set_)) {
        throw NftablesError(std::string("nft bootstrap failed via backend '") + backend_->name() +
                            "'; check CAP_NET_ADMIN and that the nft binary is on PATH");
    }
    log::info(
        "nftables controller: mode=enforce backend={} table={} set={} block_duration={}s "
        "whitelist_size={}",
        backend_->name(), nft_table_, nft_set_, block_duration_seconds_, whitelist_.size());
    reapply_persisted_bans();
}

BlockOutcome NftablesController::try_block(core::IpV4Addr source_ip) noexcept {
    {
        std::lock_guard<std::mutex> lk(whitelist_mutex_);
        if (whitelist_.find(source_ip) != whitelist_.end()) {
            whitelisted_.fetch_add(1, std::memory_order_relaxed);
            return BlockOutcome::kWhitelisted;
        }
        for (const CidrV4& block : whitelist_cidrs_) {
            if (block.contains(source_ip)) {
                whitelisted_.fetch_add(1, std::memory_order_relaxed);
                return BlockOutcome::kWhitelisted;
            }
        }
        if (dns_whitelist_.find(source_ip) != dns_whitelist_.end()) {
            whitelisted_.fetch_add(1, std::memory_order_relaxed);
            return BlockOutcome::kWhitelisted;
        }
    }

    if (!enforce_) {
        dry_run_.fetch_add(1, std::memory_order_relaxed);
        return BlockOutcome::kDryRun;
    }

    bool ok = false;
    try {
        ok = backend_->add_element(nft_table_, nft_set_, source_ip, block_duration_seconds_);
    } catch (...) {
        ok = false;
    }
    if (ok) {
        enforced_.fetch_add(1, std::memory_order_relaxed);
        try {
            const std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));
            ban_registry_.record(source_ip,
                                 now + static_cast<std::int64_t>(block_duration_seconds_));
        } catch (...) {
            // Registry bookkeeping is best-effort; a failure here must not
            // change the outcome. The kernel ban (with its own TTL) stands.
        }
        return BlockOutcome::kEnforced;
    }
    failed_.fetch_add(1, std::memory_order_relaxed);
    return BlockOutcome::kFailed;
}

void NftablesController::reapply_persisted_bans() {
    std::size_t loaded = 0;
    try {
        loaded = ban_registry_.load();
    } catch (const BanStoreError& e) {
        log::warn("ban registry: {} — starting with an empty ban store", e.what());
        return;
    }
    const std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));
    const std::size_t pruned = ban_registry_.prune(now);
    const std::vector<BanEntry> active = ban_registry_.list(now);
    std::size_t reapplied = 0;
    for (const BanEntry& entry : active) {
        const std::int64_t remaining = entry.expiry_epoch - now;
        if (remaining <= 0) {
            continue;
        }
        const std::uint32_t ttl =
            remaining > 0xFFFFFFFFLL ? 0xFFFFFFFFu : static_cast<std::uint32_t>(remaining);
        bool ok = false;
        try {
            ok = backend_->add_element(nft_table_, nft_set_, entry.ip, ttl);
        } catch (...) {
            ok = false;
        }
        if (ok) {
            ++reapplied;
        }
    }
    try {
        ban_registry_.save();
    } catch (...) {
        // best-effort persistence
    }
    if (loaded > 0 || reapplied > 0) {
        log::info("ban registry: loaded {} entries, pruned {}, re-applied {} to backend", loaded,
                  pruned, reapplied);
    }
}

void NftablesController::flush_ban_state() {
    const std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));
    ban_registry_.prune(now);
    try {
        ban_registry_.save();
    } catch (...) {
        // best-effort persistence
    }
}

std::vector<BanEntry> NftablesController::list_bans() const {
    const std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));
    return ban_registry_.list(now);
}

bool NftablesController::try_unblock(core::IpV4Addr source_ip) {
    bool ok = true;
    if (enforce_) {
        try {
            ok = backend_->remove_element(nft_table_, nft_set_, source_ip);
        } catch (...) {
            ok = false;
        }
    }
    ban_registry_.remove(source_ip);
    return ok;
}

}  // namespace action
}  // namespace flowsentinel
