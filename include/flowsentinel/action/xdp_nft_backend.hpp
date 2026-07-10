#pragma once

#include <cstdint>
#include <string>

#include "flowsentinel/action/nft_backend.hpp"

namespace flowsentinel {
namespace xdp {
class XdpProgram;
}
namespace action {

// NftBackend implementation that pushes block decisions into the eBPF
// blacklist map instead of nftables. The XDP program drops matching
// packets at the NIC driver level — orders of magnitude cheaper than
// the kernel netfilter path that nftables traverses.
//
// Wiring shape:
//   detector -> NftablesController::try_block -> NftBackend::add_element
//             -> XdpProgram::blacklist_add -> kernel LRU_HASH map
//
// The backend is non-owning; main.cpp owns the XdpProgram lifetime so
// the program survives controller reconfiguration (e.g., SIGHUP). The
// program must already be loaded before any add_element() call —
// bootstrap() does NOT load it because loading needs a path that
// belongs to the daemon's config, not the nftables config struct.
//
// Byte order: NftBackend::add_element takes core::IpV4Addr in HOST
// order (see core/types.hpp). XdpProgram::blacklist_add wants network
// order (matches iphdr->saddr layout). Conversion happens here.
//
// Error mode: XdpProgram::blacklist_add throws XdpError on map update
// failure. We catch and return false so the controller's noexcept
// hot-path contract (DD-008) holds and the failed_ counter ticks.
class XdpBackend : public NftBackend {
  public:
    explicit XdpBackend(xdp::XdpProgram& program) noexcept;

    bool bootstrap(const std::string& table, const std::string& set_name) override;
    bool add_element(const std::string& table, const std::string& set_name, core::IpV4Addr ip,
                     std::uint32_t timeout_seconds) override;
    bool remove_element(const std::string& table, const std::string& set_name,
                        core::IpV4Addr ip) override;
    const char* name() const noexcept override {
        return "xdp";
    }

  private:
    xdp::XdpProgram* program_;
};

}  // namespace action
}  // namespace flowsentinel
