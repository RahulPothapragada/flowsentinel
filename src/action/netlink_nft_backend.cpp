#include "flowsentinel/action/netlink_nft_backend.hpp"

#include <arpa/inet.h>
#include <libmnl/libmnl.h>
#include <libnftnl/batch.h>
#include <libnftnl/set.h>
#include <libnftnl/table.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <time.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "flowsentinel/action/shell_nft_backend.hpp"
#include "flowsentinel/core/log.hpp"

namespace flowsentinel {
namespace action {

namespace {

// Bootstrap is one-time. The chain+rule install requires constructing a
// payload-load + lookup + immediate-verdict expression sequence which is
// mechanical but a lot of libnftnl code for a rare path. Cleaner to
// delegate the one-time bootstrap to the shell — `nft` is the right
// tool for "translate one rule expression to netlink" — and let the
// hot-path add_element() be the part that uses netlink directly. See
// DD-025 for the design.
ShellNftBackend& bootstrap_helper() {
    static ShellNftBackend helper;
    return helper;
}

}  // namespace

NetlinkNftBackend::NetlinkNftBackend() = default;

NetlinkNftBackend::~NetlinkNftBackend() {
    std::lock_guard<std::mutex> lk(socket_mutex_);
    if (nl_ != nullptr) {
        ::mnl_socket_close(nl_);
        nl_ = nullptr;
    }
}

bool NetlinkNftBackend::ensure_socket() noexcept {
    if (nl_ != nullptr) {
        return true;
    }
    nl_ = ::mnl_socket_open(NETLINK_NETFILTER);
    if (nl_ == nullptr) {
        log::error("netlink_nft_backend: mnl_socket_open failed: {}", std::strerror(errno));
        return false;
    }
    if (::mnl_socket_bind(nl_, 0, MNL_SOCKET_AUTOPID) < 0) {
        log::error("netlink_nft_backend: mnl_socket_bind failed: {}", std::strerror(errno));
        ::mnl_socket_close(nl_);
        nl_ = nullptr;
        return false;
    }
    // Seed the sequence number from the wall clock so daemon restarts
    // don't reuse low sequence numbers and confuse the kernel's
    // generation tracking. Relaxed atomic is fine — no cross-thread
    // ordering needed.
    seq_.store(static_cast<std::uint32_t>(::time(nullptr)), std::memory_order_relaxed);
    return true;
}

bool NetlinkNftBackend::bootstrap(const std::string& table, const std::string& set_name) {
    // See bootstrap_helper() comment — one-time complex expression path
    // is cleaner via shell. add_element() is the hot path that uses
    // netlink directly.
    return bootstrap_helper().bootstrap(table, set_name);
}

bool NetlinkNftBackend::send_set_elem(std::uint16_t msg_type, std::uint16_t extra_flags,
                                      const std::string& table, const std::string& set_name,
                                      core::IpV4Addr ip, std::uint64_t timeout_ms, bool set_timeout,
                                      int tolerated_errno) {
    std::lock_guard<std::mutex> lk(socket_mutex_);
    if (!ensure_socket()) {
        return false;
    }

    // 1. Build the set element: key = IPv4 in network byte order,
    //    timeout in milliseconds.
    struct nftnl_set_elem* elem = ::nftnl_set_elem_alloc();
    if (elem == nullptr) {
        return false;
    }
    const std::uint32_t ip_be = ::htonl(ip);
    ::nftnl_set_elem_set(elem, NFTNL_SET_ELEM_KEY, &ip_be, sizeof(ip_be));
    if (set_timeout) {
        ::nftnl_set_elem_set_u64(elem, NFTNL_SET_ELEM_TIMEOUT, timeout_ms);
    }

    // 2. Build the set wrapper containing the element.
    struct nftnl_set* s = ::nftnl_set_alloc();
    if (s == nullptr) {
        ::nftnl_set_elem_free(elem);
        return false;
    }
    ::nftnl_set_set_str(s, NFTNL_SET_TABLE, table.c_str());
    ::nftnl_set_set_str(s, NFTNL_SET_NAME, set_name.c_str());
    ::nftnl_set_set_u32(s, NFTNL_SET_FAMILY, NFPROTO_IPV4);
    ::nftnl_set_elem_add(s, elem);  // takes ownership of elem

    // 3. Serialise into a batched netlink message. Set operations
    //    inside nftables MUST be wrapped in NFNL_MSG_BATCH_BEGIN /
    //    NFNL_MSG_BATCH_END — the kernel commits the batch atomically.
    // MNL_SOCKET_BUFFER_SIZE is sysconf(_SC_PAGESIZE) clamped to ≥ 8 KiB
    // on libmnl, i.e. not a compile-time constant on all platforms. Use a
    // generous fixed-size stack buffer instead — netlink batches for a
    // single set-element add never exceed a few hundred bytes.
    constexpr std::size_t kBatchBufferSize = 16384;
    char buf[kBatchBufferSize];
    struct mnl_nlmsg_batch* batch = ::mnl_nlmsg_batch_start(buf, sizeof(buf));
    if (batch == nullptr) {
        ::nftnl_set_free(s);
        return false;
    }

    const std::uint32_t seq_begin = seq_.fetch_add(1, std::memory_order_relaxed);
    ::nftnl_batch_begin(static_cast<char*>(::mnl_nlmsg_batch_current(batch)), seq_begin);
    ::mnl_nlmsg_batch_next(batch);

    const std::uint32_t seq_msg = seq_.fetch_add(1, std::memory_order_relaxed);
    struct nlmsghdr* nlh = ::nftnl_nlmsg_build_hdr(
        static_cast<char*>(::mnl_nlmsg_batch_current(batch)), msg_type, NFPROTO_IPV4,
        static_cast<std::uint16_t>(NLM_F_ACK | extra_flags), seq_msg);
    ::nftnl_set_elems_nlmsg_build_payload(nlh, s);
    ::mnl_nlmsg_batch_next(batch);

    const std::uint32_t seq_end = seq_.fetch_add(1, std::memory_order_relaxed);
    ::nftnl_batch_end(static_cast<char*>(::mnl_nlmsg_batch_current(batch)), seq_end);
    ::mnl_nlmsg_batch_next(batch);

    // 4. Send.
    const ssize_t sent =
        ::mnl_socket_sendto(nl_, ::mnl_nlmsg_batch_head(batch), ::mnl_nlmsg_batch_size(batch));
    ::mnl_nlmsg_batch_stop(batch);
    ::nftnl_set_free(s);
    if (sent < 0) {
        log::error("netlink_nft_backend: sendto failed: {}", std::strerror(errno));
        return false;
    }

    // 5. Read ACKs. The batch produces an ACK per inner message plus
    //    a final batch ACK. We drain all of them and consider the
    //    operation successful unless the kernel reported an error.
    //
    //    EEXIST on a set element is "the IP is already in the set" —
    //    treated as success. nftables refreshes the timeout on a
    //    re-add, which is exactly what we want when a flooder keeps
    //    tripping the detector.
    char recv_buf[kBatchBufferSize];
    bool ok = true;
    while (true) {
        const ssize_t got = ::mnl_socket_recvfrom(nl_, recv_buf, sizeof(recv_buf));
        if (got <= 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            log::error("netlink_nft_backend: recvfrom failed: {}", std::strerror(errno));
            ok = false;
            break;
        }
        const int ret = ::mnl_cb_run(recv_buf, static_cast<size_t>(got), seq_begin,
                                     ::mnl_socket_get_portid(nl_), nullptr, nullptr);
        if (ret == -1) {
            if (errno == tolerated_errno) {
                // add: element already present (timeout refreshed);
                // remove: element already gone. Both count as success.
                continue;
            }
            log::error("netlink_nft_backend: kernel rejected set-elem op: {}",
                       std::strerror(errno));
            ok = false;
            break;
        }
        if (ret == MNL_CB_STOP) {
            break;
        }
    }
    return ok;
}

bool NetlinkNftBackend::add_element(const std::string& table, const std::string& set_name,
                                    core::IpV4Addr ip, std::uint32_t timeout_seconds) {
    const std::uint64_t timeout_ms = static_cast<std::uint64_t>(timeout_seconds) * 1000ULL;
    return send_set_elem(NFT_MSG_NEWSETELEM, NLM_F_CREATE, table, set_name, ip, timeout_ms,
                         /*set_timeout=*/true, EEXIST);
}

bool NetlinkNftBackend::remove_element(const std::string& table, const std::string& set_name,
                                       core::IpV4Addr ip) {
    return send_set_elem(NFT_MSG_DELSETELEM, 0, table, set_name, ip, /*timeout_ms=*/0,
                         /*set_timeout=*/false, ENOENT);
}

}  // namespace action
}  // namespace flowsentinel
