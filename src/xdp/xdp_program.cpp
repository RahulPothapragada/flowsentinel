#include "flowsentinel/xdp/xdp_program.hpp"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/if_link.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <string>
#include <vector>

#include "flowsentinel/core/log.hpp"

namespace flowsentinel {
namespace xdp {

namespace {

constexpr const char* kProgramSection = "xdp";
constexpr const char* kBlacklistMapName = "flowsentinel_blacklist";
constexpr const char* kStatsMapName = "flowsentinel_stats";

// libbpf print callback — funnel verifier + load messages into our
// structured log so operators see them alongside the rest.
int libbpf_log_cb(enum libbpf_print_level level, const char* fmt, va_list args) noexcept {
    char buf[1024];
    const int n = std::vsnprintf(buf, sizeof(buf), fmt, args);
    if (n <= 0) {
        return 0;
    }
    // Strip trailing newline for cleaner log lines.
    std::size_t len = static_cast<std::size_t>(n);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
        buf[--len] = '\0';
    }
    switch (level) {
        case LIBBPF_WARN:
            log::warn("libbpf: {}", buf);
            break;
        case LIBBPF_INFO:
            log::info("libbpf: {}", buf);
            break;
        case LIBBPF_DEBUG:
        default:
            // Skip debug spam; verbose logs come through warn/err.
            break;
    }
    return 0;
}

bool libbpf_cb_installed = false;

void ensure_libbpf_logging() noexcept {
    if (libbpf_cb_installed) {
        return;
    }
    ::libbpf_set_print(&libbpf_log_cb);
    libbpf_cb_installed = true;
}

int num_possible_cpus() noexcept {
    const long n = ::sysconf(_SC_NPROCESSORS_CONF);
    return n > 0 ? static_cast<int>(n) : 1;
}

}  // namespace

const char* to_string(Verdict v) noexcept {
    switch (v) {
        case Verdict::kPass:
            return "pass";
        case Verdict::kDrop:
            return "drop";
        case Verdict::kAborted:
            return "aborted";
        case Verdict::kRedirect:
            return "redirect";
    }
    return "unknown";
}

XdpProgram::XdpProgram() {
    ensure_libbpf_logging();
}

XdpProgram::~XdpProgram() {
    detach();
    if (obj_ != nullptr) {
        ::bpf_object__close(obj_);
        obj_ = nullptr;
    }
}

void XdpProgram::load(const std::string& bpf_object_path) {
    if (obj_ != nullptr) {
        throw XdpError("XdpProgram already loaded");
    }

    obj_ = ::bpf_object__open_file(bpf_object_path.c_str(), nullptr);
    if (!obj_ || ::libbpf_get_error(obj_)) {
        const long err = obj_ ? ::libbpf_get_error(obj_) : -ENOENT;
        obj_ = nullptr;
        throw XdpError(std::string("bpf_object__open_file('") + bpf_object_path +
                       "') failed: " + std::strerror(static_cast<int>(-err)));
    }

    const int rc = ::bpf_object__load(obj_);
    if (rc != 0) {
        const int saved = errno;
        ::bpf_object__close(obj_);
        obj_ = nullptr;
        throw XdpError(std::string("bpf_object__load failed: ") + std::strerror(saved) +
                       " — check kernel verifier output above; you likely need CAP_BPF "
                       "or CAP_SYS_ADMIN");
    }

    prog_ = ::bpf_object__find_program_by_name(obj_, "flowsentinel_xdp");
    if (prog_ == nullptr) {
        // Older libbpf names programs by section title.
        prog_ = ::bpf_object__find_program_by_name(obj_, kProgramSection);
    }
    if (prog_ == nullptr) {
        ::bpf_object__close(obj_);
        obj_ = nullptr;
        throw XdpError("xdp program not found in object file (looked for 'flowsentinel_xdp')");
    }
    prog_fd_ = ::bpf_program__fd(prog_);

    bpf_map* blacklist_map = ::bpf_object__find_map_by_name(obj_, kBlacklistMapName);
    bpf_map* stats_map = ::bpf_object__find_map_by_name(obj_, kStatsMapName);
    if (blacklist_map == nullptr || stats_map == nullptr) {
        ::bpf_object__close(obj_);
        obj_ = nullptr;
        throw XdpError("required BPF map not found in object file");
    }
    blacklist_fd_ = ::bpf_map__fd(blacklist_map);
    stats_fd_ = ::bpf_map__fd(stats_map);

    log::info("xdp: loaded {} (prog_fd={} blacklist_fd={} stats_fd={})", bpf_object_path, prog_fd_,
              blacklist_fd_, stats_fd_);
}

void XdpProgram::attach(int ifindex, bool use_native) {
    if (prog_fd_ < 0) {
        throw XdpError("XdpProgram::attach called before load()");
    }
    const __u32 flags = use_native ? XDP_FLAGS_DRV_MODE : XDP_FLAGS_SKB_MODE;
    const int rc = ::bpf_xdp_attach(ifindex, prog_fd_, flags, nullptr);
    if (rc != 0) {
        throw XdpError(std::string("bpf_xdp_attach(ifindex=") + std::to_string(ifindex) + ", " +
                       (use_native ? "native" : "skb") + ") failed: " + std::strerror(-rc));
    }
    attached_ifindex_ = ifindex;
    attached_native_ = use_native;
    log::info("xdp: attached prog_fd={} to ifindex={} ({})", prog_fd_, ifindex,
              use_native ? "native" : "skb");
}

void XdpProgram::detach() noexcept {
    if (attached_ifindex_ < 0) {
        return;
    }
    const __u32 flags = attached_native_ ? XDP_FLAGS_DRV_MODE : XDP_FLAGS_SKB_MODE;
    ::bpf_xdp_detach(attached_ifindex_, flags, nullptr);
    attached_ifindex_ = -1;
}

void XdpProgram::blacklist_add(std::uint32_t ip_be, std::uint64_t ttl_seconds) {
    if (blacklist_fd_ < 0) {
        throw XdpError("XdpProgram not loaded");
    }
    // Value is an expiry timestamp in the bpf_ktime_get_ns frame of
    // reference. We approximate with CLOCK_MONOTONIC which the kernel's
    // ktime_get_ns also uses internally.
    struct timespec ts {};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    const std::uint64_t now_ns = static_cast<std::uint64_t>(ts.tv_sec) * 1000000000ULL +
                                 static_cast<std::uint64_t>(ts.tv_nsec);
    const std::uint64_t expiry_ns = now_ns + ttl_seconds * 1000000000ULL;
    const int rc = ::bpf_map_update_elem(blacklist_fd_, &ip_be, &expiry_ns, BPF_ANY);
    if (rc != 0) {
        throw XdpError(std::string("bpf_map_update_elem(blacklist) failed: ") + std::strerror(-rc));
    }
}

bool XdpProgram::blacklist_remove(std::uint32_t ip_be) noexcept {
    if (blacklist_fd_ < 0) {
        return false;
    }
    const int rc = ::bpf_map_delete_elem(blacklist_fd_, &ip_be);
    return rc == 0;
}

bool XdpProgram::blacklist_contains(std::uint32_t ip_be) noexcept {
    if (blacklist_fd_ < 0) {
        return false;
    }
    std::uint64_t expiry_ns = 0;
    return ::bpf_map_lookup_elem(blacklist_fd_, &ip_be, &expiry_ns) == 0;
}

Counters XdpProgram::read_counters() const {
    Counters out{};
    if (stats_fd_ < 0) {
        return out;
    }
    const int n_cpus = num_possible_cpus();
    // PERCPU_ARRAY values are returned as one struct per CPU.
    struct Per {
        std::uint64_t passed;
        std::uint64_t dropped;
        std::uint64_t non_ipv4;
        std::uint64_t short_pkt;
    };
    std::vector<Per> per_cpu(static_cast<std::size_t>(n_cpus));
    const __u32 key = 0;
    if (::bpf_map_lookup_elem(stats_fd_, &key, per_cpu.data()) != 0) {
        return out;
    }
    for (const Per& p : per_cpu) {
        out.packets_passed += p.passed;
        out.packets_dropped += p.dropped;
        out.packets_non_ipv4 += p.non_ipv4;
        out.packets_short += p.short_pkt;
    }
    return out;
}

Verdict XdpProgram::test_run(const std::uint8_t* packet_bytes, std::size_t packet_len) const {
    if (prog_fd_ < 0) {
        return Verdict::kAborted;
    }
    // Output buffer must be >= input size (kernel writes back any
    // packet modifications). We don't modify, so same-size is fine.
    std::vector<std::uint8_t> out_buf(packet_len);

    LIBBPF_OPTS(bpf_test_run_opts, opts);
    opts.data_in = packet_bytes;
    opts.data_size_in = static_cast<__u32>(packet_len);
    opts.data_out = out_buf.data();
    opts.data_size_out = static_cast<__u32>(packet_len);
    opts.repeat = 1;

    const int rc = ::bpf_prog_test_run_opts(prog_fd_, &opts);
    if (rc != 0) {
        log::warn("xdp test_run failed: {}", std::strerror(-rc));
        return Verdict::kAborted;
    }
    return static_cast<Verdict>(opts.retval);
}

}  // namespace xdp
}  // namespace flowsentinel
