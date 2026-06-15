#include "flowsentinel/capture/capture_pool.hpp"

#include <linux/if_packet.h>
#include <pcap/pcap.h>
#include <pthread.h>
#include <sched.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <random>
#include <stdexcept>
#include <utility>

#include "flowsentinel/core/log.hpp"

namespace flowsentinel {
namespace capture {

namespace {

// Set PACKET_FANOUT on the AF_PACKET socket underlying a libpcap handle.
// All workers on the same interface share `group_id` so the kernel
// distributes packets among them. PACKET_FANOUT_HASH uses (saddr, daddr,
// sport, dport) by default — DD-026 notes the operator-tuning lever for
// source-IP-consistent distribution.
bool set_fanout(pcap_t* handle, std::uint16_t group_id) noexcept {
    const int fd = pcap_get_selectable_fd(handle);
    if (fd < 0) {
        return false;
    }
    const std::uint32_t arg = static_cast<std::uint32_t>(group_id) |
                              (static_cast<std::uint32_t>(PACKET_FANOUT_HASH) << 16);
    if (::setsockopt(fd, SOL_PACKET, PACKET_FANOUT, &arg, sizeof(arg)) < 0) {
        return false;
    }
    return true;
}

// Best-effort CPU affinity. Returns true if the pin succeeded, false
// otherwise. Failure is non-fatal — the kernel scheduler still runs
// the thread; we just lose the NUMA-locality optimisation.
bool pin_to_cpu(std::thread& thread, int cpu) noexcept {
    if (cpu < 0) {
        return false;
    }
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(static_cast<unsigned>(cpu), &set);
    const int rc = ::pthread_setaffinity_np(thread.native_handle(), sizeof(set), &set);
    return rc == 0;
}

// Open one live pcap handle with the BPF filter applied. Used per
// worker. Pulls the loop-setup details from PacketCapture::open_live's
// implementation so we don't duplicate them — but we need a raw handle
// (not a PacketCapture) so we can twiddle its fd before wrapping.
pcap_t* open_live_handle(const core::CaptureConfig& cfg) {
    char errbuf[PCAP_ERRBUF_SIZE] = {};
    pcap_t* handle = pcap_open_live(cfg.interface.c_str(), cfg.snaplen, cfg.promiscuous ? 1 : 0,
                                    cfg.read_timeout_ms, errbuf);
    if (handle == nullptr) {
        throw CaptureError(std::string("pcap_open_live('") + cfg.interface +
                           "') failed: " + errbuf);
    }
    if (!cfg.bpf_filter.empty()) {
        struct bpf_program program;
        if (pcap_compile(handle, &program, cfg.bpf_filter.c_str(), /*optimize=*/1,
                         PCAP_NETMASK_UNKNOWN) == -1) {
            const std::string err = pcap_geterr(handle);
            pcap_close(handle);
            throw CaptureError("BPF compile failed: " + err);
        }
        if (pcap_setfilter(handle, &program) == -1) {
            const std::string err = pcap_geterr(handle);
            pcap_freecode(&program);
            pcap_close(handle);
            throw CaptureError("BPF setfilter failed: " + err);
        }
        pcap_freecode(&program);
    }
    return handle;
}

std::uint16_t pick_fanout_group() noexcept {
    // Per-process random group id so concurrent daemons on the same host
    // don't share a fanout group accidentally. Time-seeded LCG, masked
    // into the 16-bit group id range. We don't need cryptographic
    // uniqueness, just stable-per-process.
    std::mt19937 rng(static_cast<std::uint32_t>(::time(nullptr)) ^
                     static_cast<std::uint32_t>(::getpid()));
    return static_cast<std::uint16_t>(rng() & 0xFFFF);
}

}  // namespace

std::unique_ptr<CapturePool> CapturePool::open_live(const core::CaptureConfig& cfg,
                                                    HandlerFactory factory) {
    if (cfg.worker_threads < 1) {
        throw CaptureError("CapturePool: worker_threads must be >= 1");
    }
    std::unique_ptr<CapturePool> pool(new CapturePool());
    pool->workers_.resize(static_cast<std::size_t>(cfg.worker_threads));

    const std::uint16_t group_id = pick_fanout_group();
    log::info("capture pool: live interface={} workers={} fanout_group_id={}", cfg.interface,
              cfg.worker_threads, group_id);

    for (std::size_t i = 0; i < pool->workers_.size(); ++i) {
        pcap_t* handle = open_live_handle(cfg);
        // Fanout only makes sense when worker_threads > 1, but setting
        // it for a single worker is harmless and keeps the kernel-side
        // setup uniform.
        if (cfg.worker_threads > 1) {
            if (!set_fanout(handle, group_id)) {
                pcap_close(handle);
                pool->workers_.clear();
                throw CaptureError(
                    "PACKET_FANOUT setsockopt failed; multi-worker capture "
                    "requires Linux AF_PACKET (this is a non-Linux build, an "
                    "unsupported pcap backend, or insufficient privileges)");
            }
        }
        pool->workers_[i].handler = factory(i);
        pool->workers_[i].capture = PacketCapture::wrap(handle, *pool->workers_[i].handler);
    }
    pool->cpu_affinity_ = cfg.cpu_affinity;
    return pool;
}

std::unique_ptr<CapturePool> CapturePool::open_offline(const std::string& pcap_file,
                                                       const core::CaptureConfig& cfg,
                                                       HandlerFactory factory) {
    (void)cfg;  // worker_threads ignored for offline; pcap files are sequential.
    std::unique_ptr<CapturePool> pool(new CapturePool());
    pool->workers_.resize(1);
    pool->workers_[0].handler = factory(0);
    pool->workers_[0].capture = PacketCapture::open_offline(pcap_file, *pool->workers_[0].handler);
    return pool;
}

CapturePool::~CapturePool() {
    stop();
    for (Worker& w : workers_) {
        if (w.thread.joinable()) {
            w.thread.join();
        }
    }
}

void CapturePool::run() {
    // Spawn a thread per worker, optionally pin to a CPU. The thread
    // function records any thrown CaptureError into the worker so run()
    // can rethrow after all are joined.
    for (std::size_t i = 0; i < workers_.size(); ++i) {
        Worker& w = workers_[i];
        w.thread = std::thread([&w]() {
            try {
                w.capture->run();
            } catch (...) {
                w.exception = std::current_exception();
            }
        });
        if (i < cpu_affinity_.size()) {
            const int cpu = cpu_affinity_[i];
            if (pin_to_cpu(w.thread, cpu)) {
                log::info("capture pool: worker {} pinned to CPU {}", i, cpu);
            } else {
                log::warn(
                    "capture pool: failed to pin worker {} to CPU {} ({}). "
                    "Kernel scheduler still runs the thread; NUMA-locality not enforced.",
                    i, cpu, std::strerror(errno));
            }
        }
    }

    for (Worker& w : workers_) {
        if (w.thread.joinable()) {
            w.thread.join();
        }
    }
    for (Worker& w : workers_) {
        if (w.exception) {
            std::rethrow_exception(w.exception);
        }
    }
}

void CapturePool::stop() noexcept {
    if (stopping_.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    for (Worker& w : workers_) {
        if (w.capture != nullptr) {
            w.capture->stop();
        }
    }
}

}  // namespace capture
}  // namespace flowsentinel
