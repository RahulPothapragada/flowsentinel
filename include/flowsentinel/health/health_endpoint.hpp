#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <thread>

namespace flowsentinel {
namespace health {

// Atomic counters shared between the capture hot path and the health
// thread. Producers (the handler) call `fetch_add(1, memory_order_relaxed)`;
// the health thread calls `load(memory_order_relaxed)`. Relaxed ordering
// is enough because the health endpoint only needs eventual visibility
// of the counters, not a synchronisation point with packet processing.
struct Stats {
    std::atomic<std::uint64_t> packets{0};
    std::atomic<std::uint64_t> alerts{0};
    std::atomic<std::uint64_t> malformed{0};

    Stats() = default;
    Stats(const Stats&) = delete;
    Stats& operator=(const Stats&) = delete;
};

class HealthError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

// Background thread that listens on a Unix domain socket. On each
// accepted connection, writes a one-line JSON status snapshot and
// closes. Intended to be polled by external monitoring (a sidecar,
// systemd, or a simple cron + `nc -U`). Stub for v1; richer fields
// (per-detector counters, queue depths) come when those components
// land.
//
// Design notes (DD-016):
//   - Unix socket rather than TCP — file-system permissions, no port
//     allocation, no firewall question. Trivially upgradable to TCP
//     later if Jio needs remote checks.
//   - One thread, blocking accept, simple text response. No HTTP, no
//     framework — `nc -U /tmp/flowsentinel.sock` is the whole client.
//   - The thread reads from atomic counters that the hot path
//     increments with memory_order_relaxed. Zero locking; the health
//     snapshot is not a perfect point-in-time view, which is fine.
class HealthEndpoint {
  public:
    HealthEndpoint(std::string socket_path, const Stats& stats);
    ~HealthEndpoint();

    HealthEndpoint(const HealthEndpoint&) = delete;
    HealthEndpoint& operator=(const HealthEndpoint&) = delete;
    HealthEndpoint(HealthEndpoint&&) = delete;
    HealthEndpoint& operator=(HealthEndpoint&&) = delete;

    // Bind the socket and spawn the listener thread. Throws HealthError
    // if the socket can't be created or bound.
    void start();

    // Stop the listener and join the thread. Idempotent; safe from a
    // signal handler (only sets the flag and closes the fd — the actual
    // join happens in the calling thread). Called automatically by the
    // destructor.
    void stop() noexcept;

    const std::string& socket_path() const noexcept {
        return socket_path_;
    }

  private:
    void thread_main() noexcept;

    std::string socket_path_;
    const Stats& stats_;
    int listen_fd_ = -1;
    std::thread thread_;
    std::atomic<bool> running_{false};
    std::chrono::steady_clock::time_point start_time_;
};

}  // namespace health
}  // namespace flowsentinel
