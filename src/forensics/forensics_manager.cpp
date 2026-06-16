#include "flowsentinel/forensics/forensics_manager.hpp"

#include <arpa/inet.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <utility>

#include "flowsentinel/core/log.hpp"

namespace flowsentinel {
namespace forensics {

namespace {

bool mkdir_p(const std::string& path) noexcept {
    if (path.empty()) {
        return false;
    }
    // POSIX mkdir is non-recursive; walk the path component by component.
    std::string accum;
    for (std::size_t i = 0; i <= path.size(); ++i) {
        if (i == path.size() || path[i] == '/') {
            if (!accum.empty() && accum != ".") {
                if (::mkdir(accum.c_str(), 0755) != 0 && errno != EEXIST) {
                    return false;
                }
            }
        }
        if (i < path.size()) {
            accum.push_back(path[i]);
        }
    }
    return true;
}

std::string format_iso_timestamp() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm_buf;
    ::gmtime_r(&t, &tm_buf);
    char buf[80];
    std::snprintf(buf, sizeof(buf), "%04d%02d%02dT%02d%02d%02dZ", 1900 + tm_buf.tm_year,
                  1 + tm_buf.tm_mon, tm_buf.tm_mday, tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec);
    return buf;
}

std::string format_ip(core::IpV4Addr host_order) {
    in_addr a;
    a.s_addr = ::htonl(host_order);
    char buf[INET_ADDRSTRLEN];
    if (::inet_ntop(AF_INET, &a, buf, sizeof(buf)) == nullptr) {
        return "0.0.0.0";
    }
    return buf;
}

// Strip anything weird from reason so it's filename-safe.
std::string sanitize_reason(const std::string& reason) {
    std::string out;
    out.reserve(reason.size());
    for (char c : reason) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
            c == '_' || c == '-') {
            out.push_back(c);
        } else {
            out.push_back('_');
        }
    }
    if (out.empty()) {
        out = "alert";
    }
    return out;
}

}  // namespace

ForensicsManager::ForensicsManager(const core::ForensicsConfig& cfg, std::size_t num_workers)
    : enabled_(cfg.enabled),
      output_dir_(cfg.output_dir),
      max_files_(static_cast<std::size_t>(cfg.max_files)),
      max_queue_(static_cast<std::size_t>(cfg.max_queue)),
      snaplen_(static_cast<std::uint32_t>(cfg.snaplen)) {
    if (!enabled_) {
        return;
    }
    buffers_.reserve(num_workers);
    const std::size_t per_worker_bytes = static_cast<std::size_t>(cfg.buffer_bytes_per_worker);
    for (std::size_t i = 0; i < num_workers; ++i) {
        buffers_.emplace_back(
            new RollingPcapBuffer(per_worker_bytes, static_cast<std::size_t>(cfg.snaplen)));
    }
    if (!mkdir_p(output_dir_)) {
        log::warn("forensics: failed to ensure output dir '{}': {}", output_dir_,
                  std::strerror(errno));
    }
}

ForensicsManager::~ForensicsManager() {
    stop();
}

void ForensicsManager::start() {
    if (!enabled_ || writer_thread_.joinable()) {
        return;
    }
    stop_ = false;
    writer_thread_ = std::thread(&ForensicsManager::writer_loop, this);
    log::info("forensics: writer started; output_dir='{}' max_files={} snaplen={} workers={}",
              output_dir_, max_files_, snaplen_, buffers_.size());
}

void ForensicsManager::stop() noexcept {
    if (!writer_thread_.joinable()) {
        return;
    }
    {
        std::lock_guard<std::mutex> lk(queue_mutex_);
        stop_ = true;
    }
    queue_cv_.notify_all();
    try {
        writer_thread_.join();
    } catch (...) {
        // Best-effort.
    }
}

RollingPcapBuffer* ForensicsManager::buffer_for(std::size_t worker_idx) noexcept {
    if (!enabled_ || worker_idx >= buffers_.size()) {
        return nullptr;
    }
    return buffers_[worker_idx].get();
}

bool ForensicsManager::request_dump(std::size_t worker_idx, const std::string& reason,
                                    core::IpV4Addr source_ip) noexcept {
    if (!enabled_ || worker_idx >= buffers_.size()) {
        return false;
    }
    DumpRequest req;
    try {
        req.snapshot = buffers_[worker_idx]->snapshot();
        req.snaplen = snaplen_;
        req.output_path = make_output_path(worker_idx, reason, source_ip);
    } catch (...) {
        dumps_dropped_.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    {
        std::lock_guard<std::mutex> lk(queue_mutex_);
        if (queue_.size() >= max_queue_) {
            dumps_dropped_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        queue_.push_back(std::move(req));
    }
    queue_cv_.notify_one();
    return true;
}

std::string ForensicsManager::make_output_path(std::size_t worker_idx, const std::string& reason,
                                               core::IpV4Addr source_ip) const {
    char buf[256];
    std::snprintf(buf, sizeof(buf), "%s/%s-w%zu-%s-%s.pcap", output_dir_.c_str(),
                  format_iso_timestamp().c_str(), worker_idx, format_ip(source_ip).c_str(),
                  sanitize_reason(reason).c_str());
    return buf;
}

void ForensicsManager::rotate_locked() {
    // Caller does NOT hold queue_mutex_ — this only touches the file
    // system. List output_dir_, sort by name (which is timestamp-prefixed
    // so name-sort == time-sort), delete oldest until <= max_files_.
    if (max_files_ == 0) {
        return;
    }
    DIR* d = ::opendir(output_dir_.c_str());
    if (d == nullptr) {
        return;
    }
    std::vector<std::string> entries;
    struct dirent* de;
    while ((de = ::readdir(d)) != nullptr) {
        const std::string name = de->d_name;
        if (name.size() < 6 || name.compare(name.size() - 5, 5, ".pcap") != 0) {
            continue;
        }
        entries.push_back(name);
    }
    ::closedir(d);
    if (entries.size() <= max_files_) {
        return;
    }
    std::sort(entries.begin(), entries.end());
    const std::size_t to_delete = entries.size() - max_files_;
    for (std::size_t i = 0; i < to_delete; ++i) {
        const std::string full = output_dir_ + "/" + entries[i];
        if (::unlink(full.c_str()) != 0) {
            log::warn("forensics: failed to unlink rotated dump '{}': {}", full,
                      std::strerror(errno));
        }
    }
}

void ForensicsManager::writer_loop() {
    for (;;) {
        DumpRequest req;
        {
            std::unique_lock<std::mutex> lk(queue_mutex_);
            queue_cv_.wait(lk, [this] { return stop_ || !queue_.empty(); });
            if (stop_ && queue_.empty()) {
                return;
            }
            req = std::move(queue_.front());
            queue_.pop_front();
        }
        const bool ok =
            RollingPcapBuffer::write_pcap_file(req.output_path, req.snapshot, req.snaplen);
        if (ok) {
            dumps_written_.fetch_add(1, std::memory_order_relaxed);
            log::info("forensics: wrote {} ({} records)", req.output_path,
                      req.snapshot.headers.size());
            rotate_locked();
        } else {
            dumps_dropped_.fetch_add(1, std::memory_order_relaxed);
            log::warn("forensics: failed to write {}: {}", req.output_path, std::strerror(errno));
        }
    }
}

}  // namespace forensics
}  // namespace flowsentinel
