#pragma once

#include <atomic>
#include <cstddef>
#include <exception>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "flowsentinel/capture/packet_capture.hpp"
#include "flowsentinel/core/config_manager.hpp"

namespace flowsentinel {
namespace capture {

// Multi-worker capture manager.
//
// Live mode: opens N PacketCapture instances on the same interface and
// configures each one's underlying AF_PACKET socket with PACKET_FANOUT
// pointing at a shared group ID. The kernel hashes each incoming packet
// to one of the workers; each worker runs on its own thread. Workers
// can be CPU-pinned via cfg.cpu_affinity. Aimed at NICs with hardware
// RSS feeding multiple queues — the daemon turns into a multi-threaded
// consumer of those queues without leaving userspace.
//
// Offline mode: pcap files are sequential, so the worker_threads
// setting is ignored and a single worker reads the file. Same
// CapturePool interface so main.cpp doesn't branch.
//
// Each worker has its own PacketHandler — the HandlerFactory is called
// once per worker at construction. This means each worker gets its own
// detector state (per-source maps, sliding windows), which is the right
// design: per-worker state is lock-free on the hot path, and aggregation
// for telemetry happens via shared atomic counters on the existing
// stats struct. See DD-026 for the per-thread-state rationale.
class CapturePool {
  public:
    // Called once per worker at pool construction. Receives the
    // zero-based worker index. Implementation builds the per-worker
    // detector instances and returns the handler that owns them.
    using HandlerFactory = std::function<std::unique_ptr<PacketHandler>(std::size_t worker_id)>;

    // Live capture: opens worker_threads pcap handles on cfg.interface,
    // configures PACKET_FANOUT, and primes one PacketCapture + handler
    // pair per worker. Throws CaptureError if any of that fails.
    static std::unique_ptr<CapturePool> open_live(const core::CaptureConfig& cfg,
                                                  HandlerFactory factory);

    // Offline capture: opens one pcap handle on the savefile and
    // ignores cfg.worker_threads. factory is called once with worker_id=0.
    static std::unique_ptr<CapturePool> open_offline(const std::string& pcap_file,
                                                     const core::CaptureConfig& cfg,
                                                     HandlerFactory factory);

    ~CapturePool();

    CapturePool(const CapturePool&) = delete;
    CapturePool& operator=(const CapturePool&) = delete;

    // Block until all worker threads exit. Each worker drives its own
    // pcap_loop. If any worker throws CaptureError, the first exception
    // is rethrown from run() after all workers are joined.
    void run();

    // Cause all in-progress worker loops to return. Signal-safe.
    // Idempotent.
    void stop() noexcept;

    std::size_t worker_count() const noexcept {
        return workers_.size();
    }

    // Access a worker's handler (e.g. so main.cpp can collect per-worker
    // detector counters or register them with ThresholdManager).
    PacketHandler& handler(std::size_t worker_id) noexcept {
        return *workers_[worker_id].handler;
    }

  private:
    struct Worker {
        std::unique_ptr<PacketHandler> handler;
        std::unique_ptr<PacketCapture> capture;
        std::thread thread;
        std::exception_ptr exception;
    };

    CapturePool() = default;

    std::vector<Worker> workers_;
    std::vector<int> cpu_affinity_;
    std::atomic<bool> stopping_{false};
};

}  // namespace capture
}  // namespace flowsentinel
