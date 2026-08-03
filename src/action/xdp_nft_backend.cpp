#include "flowsentinel/action/xdp_nft_backend.hpp"

#include <arpa/inet.h>

#include "flowsentinel/core/log.hpp"
#include "flowsentinel/xdp/xdp_program.hpp"

namespace flowsentinel {
namespace action {

XdpBackend::XdpBackend(xdp::XdpProgram& program) noexcept : program_(&program) {}

bool XdpBackend::bootstrap(const std::string& table, const std::string& set_name) {
    // XDP program owns its own maps; nftables table/set names are
    // ignored. Keep them in the log line for cross-backend grep parity.
    if (!program_->is_loaded()) {
        log::error("xdp backend bootstrap called before XdpProgram::load() — refusing");
        return false;
    }
    log::info("xdp backend bootstrap: table='{}' set='{}' (names unused; map is in-kernel)", table,
              set_name);
    return true;
}

bool XdpBackend::add_element(const std::string& /*table*/, const std::string& /*set_name*/,
                             core::IpV4Addr ip, std::uint32_t timeout_seconds) {
    if (!program_->is_loaded()) {
        return false;
    }
    const std::uint32_t ip_be = ::htonl(ip);
    try {
        program_->blacklist_add(ip_be, static_cast<std::uint64_t>(timeout_seconds));
    } catch (const xdp::XdpError& e) {
        log::warn("xdp blacklist_add failed: {}", e.what());
        return false;
    } catch (...) {
        return false;
    }
    return true;
}

bool XdpBackend::remove_element(const std::string& /*table*/, const std::string& /*set_name*/,
                                core::IpV4Addr ip) {
    if (!program_->is_loaded()) {
        return false;
    }
    const std::uint32_t ip_be = ::htonl(ip);
    return program_->blacklist_remove(ip_be);
}

}  // namespace action
}  // namespace flowsentinel
