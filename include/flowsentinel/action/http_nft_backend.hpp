#pragma once

#include <cstdint>
#include <string>

#include "flowsentinel/action/nft_backend.hpp"

namespace flowsentinel {
namespace action {

// NftBackend that enforces bans by POSTing JSON actions to an external
// HTTP endpoint — the reference "cloud / edge" mitigation backend. A
// Cloudflare, AWS WAF, or BGP-Flowspec adapter is a thin variant of this
// that targets the respective control API (directly or via a relay). It
// keeps the daemon's mitigation *mechanism* pluggable behind the same
// NftBackend seam the local backends use (DD-041).
//
// Plain HTTP only (front an HTTPS API with a TLS-terminating relay).
// POST bodies:
//   bootstrap : {"action":"bootstrap","table":..,"set":..}
//   ban       : {"action":"ban","table":..,"set":..,"ip":"x.x.x.x","timeout_seconds":N}
//   unban     : {"action":"unban","table":..,"set":..,"ip":"x.x.x.x"}
class HttpNftBackend : public NftBackend {
  public:
    explicit HttpNftBackend(const std::string& endpoint_url);

    bool bootstrap(const std::string& table, const std::string& set_name) override;
    bool add_element(const std::string& table, const std::string& set_name, core::IpV4Addr ip,
                     std::uint32_t timeout_seconds) override;
    bool remove_element(const std::string& table, const std::string& set_name,
                        core::IpV4Addr ip) override;
    const char* name() const noexcept override {
        return "http";
    }

  private:
    bool post_action(const std::string& body);

    std::string host_;
    int port_ = 0;
    std::string path_;
    bool valid_ = false;
};

}  // namespace action
}  // namespace flowsentinel
