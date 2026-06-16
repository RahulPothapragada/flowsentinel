#include "flowsentinel/action/nftables_controller.hpp"

#include <arpa/inet.h>

#include <utility>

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

std::unique_ptr<NftBackend> make_backend(const std::string& kind) {
    if (kind == "xdp") {
        throw NftablesError(
            "backend='xdp' requires NftablesController(cfg, XdpProgram&) constructor — the XDP "
            "backend needs a loaded BPF program injected by main");
    }
    if (kind == "shell") {
        return std::unique_ptr<NftBackend>(new ShellNftBackend());
    }
    // Default: netlink. Anything unrecognised falls back to netlink with
    // a loud config-load error elsewhere; the controller doesn't double-
    // validate here.
    return std::unique_ptr<NftBackend>(new NetlinkNftBackend());
}

std::unique_ptr<NftBackend> make_backend_xdp(const std::string& kind, xdp::XdpProgram& program) {
    if (kind == "xdp") {
        return std::unique_ptr<NftBackend>(new XdpBackend(program));
    }
    return make_backend(kind);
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
    : NftablesController(cfg, cfg.backend == "xdp"
                                  ? throw NftablesError("backend=xdp requires NftablesController("
                                                        "cfg, XdpProgram&) constructor")
                                  : make_backend(cfg.backend)) {}

NftablesController::NftablesController(const core::MitigationConfig& cfg,
                                       xdp::XdpProgram& xdp_program)
    : NftablesController(cfg, make_backend_xdp(cfg.backend, xdp_program)) {}

NftablesController::NftablesController(const core::MitigationConfig& cfg,
                                       std::unique_ptr<NftBackend> backend)
    : enforce_(cfg.enforce),
      nft_table_(cfg.nft_table),
      nft_set_(cfg.nft_set),
      block_duration_seconds_(static_cast<std::uint32_t>(cfg.block_duration_seconds)),
      backend_(std::move(backend)) {
    whitelist_.reserve(cfg.whitelist.size());
    for (const std::string& s : cfg.whitelist) {
        core::IpV4Addr ip = 0;
        if (!parse_ipv4(s, ip)) {
            throw NftablesError("invalid IP in mitigation.whitelist: '" + s + "'");
        }
        whitelist_.insert(ip);
    }
}

const char* NftablesController::backend_name() const noexcept {
    return backend_ != nullptr ? backend_->name() : "none";
}

void NftablesController::reconfigure_whitelist(const std::vector<std::string>& whitelist) {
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
    if (!backend_->bootstrap(nft_table_, nft_set_)) {
        throw NftablesError(std::string("nft bootstrap failed via backend '") + backend_->name() +
                            "'; check CAP_NET_ADMIN and that the nft binary is on PATH");
    }
    log::info(
        "nftables controller: mode=enforce backend={} table={} set={} block_duration={}s "
        "whitelist_size={}",
        backend_->name(), nft_table_, nft_set_, block_duration_seconds_, whitelist_.size());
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

    bool ok = false;
    try {
        ok = backend_->add_element(nft_table_, nft_set_, source_ip, block_duration_seconds_);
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
