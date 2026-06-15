// FlowSentinel XDP fast-path filter.
//
// Runs at the NIC driver level — packets are inspected here BEFORE they
// reach the kernel's network stack. If the source IP is in the blacklist
// map (populated by the userspace daemon when a detection trips), the
// packet is XDP_DROP'd at the absolute earliest point we can drop it.
// Everything else returns XDP_PASS to the kernel stack where libpcap's
// AF_PACKET socket sees it for the slow-path detection logic.
//
// Architectural rationale lives in DD-029. Short version:
//   - libpcap is fine for monitoring at low Gbps; XDP is what's needed
//     for enforcement at 10/40/100 Gbps. The kernel stack cost per
//     dropped packet (allocation, conntrack lookup, etc.) dominates at
//     line rate. XDP_DROP at the NIC driver avoids all of it.
//   - This is the data plane. The userspace daemon is the control plane:
//     it observes, decides, and writes blacklist entries into the BPF
//     map. The split is intentional — keep complex policy out of the
//     verifier-restricted environment.
//
// Verifier constraints we observe in this code:
//   - Every memory access is preceded by a bounds check against data_end.
//   - No loops (the only iteration is per-packet, single-pass).
//   - Stack usage is ~16 bytes (a handful of locals).
//   - All map operations are bpf_map_lookup_elem / bpf_map_update_elem,
//     never raw pointer math.
//   - License is GPL because bpf_ktime_get_ns is a GPL-only helper.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

// Per-source blacklist. Key is the IPv4 source address in network byte
// order (matches iphdr->saddr without conversion); value is the
// blacklist expiry timestamp in nanoseconds (bpf_ktime_get_ns
// frame-of-reference).
//
// LRU eviction means an attacker spraying unique sources can't OOM the
// kernel — the map evicts the oldest entries when full. 65536 entries
// is generous (DD-016 noted the production deployment sees < 100 in
// the userspace blacklist; this layer is wider because XDP needs space
// for the burst before userspace catches up).
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, __u64);
} flowsentinel_blacklist SEC(".maps");

// PERCPU_ARRAY counters — one slot per CPU so updates are lock-free
// from the XDP program. Userspace sums across CPUs when reading.
struct flowsentinel_counters {
    __u64 packets_passed;
    __u64 packets_dropped;
    __u64 packets_non_ipv4;
    __u64 packets_short;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct flowsentinel_counters);
} flowsentinel_stats SEC(".maps");

SEC("xdp")
int flowsentinel_xdp(struct xdp_md *ctx) {
    const void *data = (void *)(long)ctx->data;
    const void *data_end = (void *)(long)ctx->data_end;

    __u32 zero = 0;
    struct flowsentinel_counters *cnt = bpf_map_lookup_elem(&flowsentinel_stats, &zero);
    if (!cnt) {
        // Should never happen for a PERCPU_ARRAY; fall back to PASS.
        return XDP_PASS;
    }

    // Ethernet header bounds-check.
    const struct ethhdr *eth = data;
    if ((const void *)(eth + 1) > data_end) {
        __sync_fetch_and_add(&cnt->packets_short, 1);
        return XDP_PASS;
    }

    if (eth->h_proto != bpf_htons(ETH_P_IP)) {
        // IPv6 / ARP / etc. — pass through. IPv6 support lands in a
        // follow-up commit (DD-009 deferred).
        __sync_fetch_and_add(&cnt->packets_non_ipv4, 1);
        return XDP_PASS;
    }

    // IPv4 header bounds-check.
    const struct iphdr *iph = (const struct iphdr *)(eth + 1);
    if ((const void *)(iph + 1) > data_end) {
        __sync_fetch_and_add(&cnt->packets_short, 1);
        return XDP_PASS;
    }

    // Blacklist lookup. saddr is already in network byte order; the
    // userspace daemon inserts entries in the same order so the lookup
    // is just a byte-for-byte hash hit.
    const __u32 saddr = iph->saddr;
    __u64 *expiry_ns = bpf_map_lookup_elem(&flowsentinel_blacklist, &saddr);
    if (expiry_ns) {
        const __u64 now_ns = bpf_ktime_get_ns();
        if (now_ns < *expiry_ns) {
            __sync_fetch_and_add(&cnt->packets_dropped, 1);
            return XDP_DROP;
        }
        // Expired — let the packet through. Userspace GC sweeps these
        // out periodically; deleting from inside the XDP program is
        // possible but adds verifier complexity for no real win.
    }

    __sync_fetch_and_add(&cnt->packets_passed, 1);
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
