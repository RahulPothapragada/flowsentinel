#pragma once

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/core/types.hpp"
#include "flowsentinel/forensics/rolling_pcap_buffer.hpp"

namespace flowsentinel {
namespace forensics {

// Owns the per-worker rolling pcap buffers plus a single background
// writer thread that drains dump requests to disk. The split keeps the
// hot path (push) lock-free and offloads file I/O — which can easily
// take hundreds of ms for a 64 MB buffer — away from the capture
// workers so they don't drop packets while writing.
//
// Lifecycle:
//   1. construct (allocates buffers but does NOT spawn the writer)
//   2. start() — spawns the writer thread; safe to call from main
//   3. capture workers call buffer_for(idx)->push(...) per packet
//   4. on alert, detector code calls request_dump(idx, reason, ip)
//   5. stop() — joins the writer thread, drops any unwritten requests
//
// Disabled config: enabled() returns false; buffer_for() returns null;
// request_dump() is a no-op. Callers null-check buffer_for() before
// pushing so the hot path adds one predictable-not-taken branch when
// forensics is off.
class ForensicsManager {
  public:
    ForensicsManager(const core::ForensicsConfig& cfg, std::size_t num_workers);
    ~ForensicsManager();

    ForensicsManager(const ForensicsManager&) = delete;
    ForensicsManager& operator=(const ForensicsManager&) = delete;

    void start();
    void stop() noexcept;

    bool enabled() const noexcept {
        return enabled_;
    }

    // Returns a per-worker buffer pointer. Null when disabled.
    RollingPcapBuffer* buffer_for(std::size_t worker_idx) noexcept;

    // Snapshot the named worker's buffer and queue it for the writer
    // thread. The reason / source_ip become part of the output filename.
    // Returns true if the request was queued; false if disabled, queue
    // full, or worker_idx out of range. Non-blocking.
    bool request_dump(std::size_t worker_idx, const std::string& reason,
                      core::IpV4Addr source_ip) noexcept;

    std::uint64_t dumps_written() const noexcept {
        return dumps_written_.load(std::memory_order_relaxed);
    }
    std::uint64_t dumps_dropped() const noexcept {
        return dumps_dropped_.load(std::memory_order_relaxed);
    }
    const std::string& output_dir() const noexcept {
        return output_dir_;
    }

  private:
    struct DumpRequest {
        RollingPcapBuffer::Snapshot snapshot;
        std::uint32_t snaplen;
        std::string output_path;
    };

    void writer_loop();
    void rotate_locked();
    std::string make_output_path(std::size_t worker_idx, const std::string& reason,
                                 core::IpV4Addr source_ip) const;

    bool enabled_;
    std::string output_dir_;
    std::size_t max_files_;
    std::size_t max_queue_;
    std::uint32_t snaplen_;
    std::vector<std::unique_ptr<RollingPcapBuffer>> buffers_;

    std::mutex queue_mutex_;
    std::condition_variable queue_cv_;
    std::deque<DumpRequest> queue_;
    bool stop_ = false;
    std::thread writer_thread_;

    std::atomic<std::uint64_t> dumps_written_{0};
    std::atomic<std::uint64_t> dumps_dropped_{0};
};

}  // namespace forensics
}  // namespace flowsentinel
