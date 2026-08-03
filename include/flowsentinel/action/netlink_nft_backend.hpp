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
    bool remove_element(const std::string& table, const std::string& set_name,
                        core::IpV4Addr ip) override;
    const char* name() const noexcept override {
        return "netlink";
    }

  private:
    bool ensure_socket() noexcept;

    // Shared batch machinery for both add (NFT_MSG_NEWSETELEM) and remove
    // (NFT_MSG_DELSETELEM). When set_timeout is true the element carries a
    // per-element timeout (add only). `tolerated_errno` is the kernel
    // error treated as success — EEXIST on add (refresh), ENOENT on
    // remove (already gone).
    bool send_set_elem(std::uint16_t msg_type, std::uint16_t extra_flags, const std::string& table,
                       const std::string& set_name, core::IpV4Addr ip, std::uint64_t timeout_ms,
                       bool set_timeout, int tolerated_errno);

    std::mutex socket_mutex_;
    struct mnl_socket* nl_ = nullptr;
    std::atomic<std::uint32_t> seq_{0};
};

}  // namespace action
}  // namespace flowsentinel
