#pragma once

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>

// Forward-declare libbpf opaque types so this public header doesn't
// transitively pull <bpf/libbpf.h> into the rest of the codebase.
struct bpf_object;
struct bpf_program;

namespace flowsentinel {
namespace xdp {

class XdpError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

// Result of a single packet processed by the BPF program. Matches the
// XDP_* return values: PASS = forward to kernel stack, DROP = silently
// drop, ABORTED = something went wrong inside the program.
enum class Verdict : int {
    kPass = 2,      // XDP_PASS
    kDrop = 1,      // XDP_DROP
    kAborted = 0,   // XDP_ABORTED
    kRedirect = 4,  // XDP_REDIRECT (we don't currently use this)
};

const char* to_string(Verdict v) noexcept;

// Summed counters from the per-CPU array map. Userspace reads the
// per-CPU slots and sums into this struct so callers see one consistent
// view across all cores.
struct Counters {
    std::uint64_t packets_passed = 0;
    std::uint64_t packets_dropped = 0;
    std::uint64_t packets_non_ipv4 = 0;
    std::uint64_t packets_short = 0;
};

// libbpf-driven loader/attacher for the FlowSentinel XDP filter
// (bpf/flowsentinel_filter.c). The class owns the bpf_object lifetime;
// destructor unloads the program and closes maps.
//
// Lifecycle:
//   1. construct (no kernel state)
//   2. load(path_to_bpf_o) — kernel verifier runs; throws XdpError on rejection
//   3. attach(ifindex) — wire to a NIC, OPTIONAL (skip for TEST_RUN tests)
//   4. blacklist_add() / blacklist_remove() / read_counters() / test_run()
//      can be called any time after load
//   5. detach() and/or destruction
//
// Thread safety: the libbpf map ops we use are kernel-side atomic.
// Multiple threads can call blacklist_add() concurrently; the per-CPU
// counter map is lock-free by construction. We do NOT serialise inside
// the class — callers that need a single-writer invariant must enforce
// it themselves.
class XdpProgram {
  public:
    XdpProgram();
    ~XdpProgram();

    XdpProgram(const XdpProgram&) = delete;
    XdpProgram& operator=(const XdpProgram&) = delete;

    // Open the compiled BPF object file and load it into the kernel.
    // The kernel verifier runs synchronously here; rejection throws
    // XdpError with the verifier log appended.
    void load(const std::string& bpf_object_path);

    // Attach the program to a NIC by interface index. Generic XDP mode
    // (XDP_FLAGS_SKB_MODE) is used so we work on any interface — including
    // loopback in tests — at the cost of some performance vs native XDP.
    // Production deployments should pass use_native=true when the NIC
    // driver supports it.
    void attach(int ifindex, bool use_native = false);

    void detach() noexcept;

    // Add an IP to the blacklist with a relative TTL. `ip_be` is the
    // IPv4 address in network byte order (matches iphdr->saddr layout).
    // Re-adding refreshes the timeout.
    void blacklist_add(std::uint32_t ip_be, std::uint64_t ttl_seconds);

    // Remove an IP from the blacklist. Idempotent — returns true even
    // if the IP wasn't present.
    bool blacklist_remove(std::uint32_t ip_be) noexcept;

    bool blacklist_contains(std::uint32_t ip_be) noexcept;

    // Sum the per-CPU counter array into one Counters struct.
    Counters read_counters() const;

    // For tests: run the BPF program against a synthetic packet via
    // BPF_PROG_TEST_RUN. Returns the verdict. No NIC required, but the
    // kernel does need CAP_BPF or CAP_SYS_ADMIN.
    Verdict test_run(const std::uint8_t* packet_bytes, std::size_t packet_len) const;

    bool is_loaded() const noexcept {
        return obj_ != nullptr;
    }

  private:
    bpf_object* obj_ = nullptr;
    bpf_program* prog_ = nullptr;
    int prog_fd_ = -1;
    int blacklist_fd_ = -1;
    int stats_fd_ = -1;
    int attached_ifindex_ = -1;
    bool attached_native_ = false;
};

}  // namespace xdp
}  // namespace flowsentinel
