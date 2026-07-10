#pragma once

#include <cstdint>
#include <string>

#include "flowsentinel/core/types.hpp"

namespace flowsentinel {
namespace action {

// Pure mechanism abstraction for "talk to nftables." NftablesController
// holds an instance and treats it as a black box; how the backend
// actually communicates with the kernel (shelling out to `nft` vs.
// direct netlink via libmnl/libnftnl) is a swappable concern.
//
// Two methods cover everything the controller needs:
//
//   bootstrap(table, set_name)
//     One-time setup at daemon start. Creates the table, chain, set,
//     and the drop rule. Must be idempotent — re-running on an already-
//     bootstrapped daemon is expected and must not duplicate state.
//
//   add_element(table, set_name, ip, timeout_seconds)
//     Per-alert hot-path-adjacent operation. Add (or refresh) an IPv4
//     address in the set with a per-element timeout. The kernel
//     auto-removes the entry when the timeout expires.
//
// Both return true on success, false on any kind of backend failure.
// Failures must be loggable but never throw — the controller's hot path
// is noexcept (DD-008).
class NftBackend {
  public:
    virtual ~NftBackend() = default;

    // Bootstrap is cold-path; exceptions are tolerated. The controller
    // catches and translates them to NftablesError.
    virtual bool bootstrap(const std::string& table, const std::string& set_name) = 0;

    // add_element is called from the controller's try_block which is
    // itself noexcept (DD-008). The controller wraps this call in a
    // try/catch — backend impls that can't help allocating (libnftnl)
    // may throw on bad_alloc, and the controller treats that as kFailed.
    virtual bool add_element(const std::string& table, const std::string& set_name,
                             core::IpV4Addr ip, std::uint32_t timeout_seconds) = 0;

    // Remove an element from the set (manual unban via the control API).
    // Idempotent: removing an address that is not present is treated as
    // success. Cold-path (operator-driven), not the flood hot path.
    // Returns true on success, false on backend failure.
    virtual bool remove_element(const std::string& table, const std::string& set_name,
                                core::IpV4Addr ip) = 0;

    // Human-readable identifier for log lines.
    virtual const char* name() const noexcept = 0;
};

}  // namespace action
}  // namespace flowsentinel
