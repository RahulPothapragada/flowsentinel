#pragma once

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>

#include "flowsentinel/action/nft_backend.hpp"

// Forward-declare the libmnl socket so the header doesn't pull in
// linux/netlink.h transitively. The fully-qualified type only matters
// inside the .cpp.
struct mnl_socket;

namespace flowsentinel {
namespace action {

// nftables backend that talks the netlink protocol directly via libmnl
// + libnftnl. The kernel speaks netlink to userspace; the `nft` binary
// is just one userspace consumer of that protocol — we cut it out.
//
// Pros (vs ShellNftBackend):
//   - No fork+execve per call. add_element() is one socket sendto + one
//     recvfrom. Order of microseconds vs tens of microseconds.
//   - Structured kernel error codes (errno on ACK) rather than parsing
//     nft's stderr.
//   - Removes the `nft` binary as a runtime dependency for the hot
//     path. (Bootstrap still shells out because the drop-rule
//     expression encoding via libnftnl is mechanical but verbose; the
//     one-time cost is irrelevant.)
//
// Cons:
//   - Needs CAP_NET_ADMIN.
//   - libmnl + libnftnl as build/runtime dependencies (standard on
//     every modern Linux distro; both are kernel-side libraries).
//   - Bytes-on-the-wire is harder to debug than `nft` shell output.
//
// Thread safety:
//   The netlink socket and the sequence-number counter are protected
//   by a mutex. Multiple capture threads can call add_element()
//   concurrently; they serialise on the socket. At our alert rates
//   that's fine. For multi-threaded capture (DD-026 forthcoming) we'd
//   revisit with per-thread sockets.
class NetlinkNftBackend : public NftBackend {
  public:
    NetlinkNftBackend();
    ~NetlinkNftBackend() override;

    NetlinkNftBackend(const NetlinkNftBackend&) = delete;
    NetlinkNftBackend& operator=(const NetlinkNftBackend&) = delete;

    bool bootstrap(const std::string& table, const std::string& set_name) override;
    bool add_element(const std::string& table, const std::string& set_name, core::IpV4Addr ip,
                     std::uint32_t timeout_seconds) override;
    const char* name() const noexcept override {
        return "netlink";
    }

  private:
    bool ensure_socket() noexcept;

    std::mutex socket_mutex_;
    struct mnl_socket* nl_ = nullptr;
    std::atomic<std::uint32_t> seq_{0};
};

}  // namespace action
}  // namespace flowsentinel
