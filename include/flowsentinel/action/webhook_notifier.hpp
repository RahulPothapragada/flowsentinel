#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "flowsentinel/core/config_manager.hpp"

namespace flowsentinel {
namespace action {

// Asynchronously POSTs each alert's JSON to one or more configured HTTP
// endpoints (Slack / Discord / Teams-compatible intakes, a SIEM webhook,
// an internal relay, ...). Delivery runs on a dedicated worker thread
// behind a bounded, drop-oldest queue, so a slow or dead endpoint can
// never block the alert path or grow memory without bound (DD-039).
//
// Plain HTTP only — for HTTPS endpoints put a TLS-terminating relay or a
// forward proxy in front. On hardened boxes daemon egress goes through a
// proxy anyway, and keeping TLS out of the daemon avoids an OpenSSL
// dependency and cert-reload complexity.
class WebhookNotifier {
  public:
    explicit WebhookNotifier(const core::WebhookConfig& cfg);
    ~WebhookNotifier();

    WebhookNotifier(const WebhookNotifier&) = delete;
    WebhookNotifier& operator=(const WebhookNotifier&) = delete;

    // Spawn the delivery worker. No-op if no usable endpoints parsed.
    void start();
    // Stop the worker and join it. Idempotent.
    void stop() noexcept;

    // Enqueue an alert JSON payload for delivery. noexcept; drops (and
    // counts) the oldest queued payload if the queue is full.
    void enqueue(const std::string& alert_json) noexcept;

    bool active() const noexcept {
        return !endpoints_.empty();
    }
    std::uint64_t delivered_count() const noexcept {
        return delivered_.load(std::memory_order_relaxed);
    }
    std::uint64_t failed_count() const noexcept {
        return failed_.load(std::memory_order_relaxed);
    }
    std::uint64_t dropped_count() const noexcept {
        return dropped_.load(std::memory_order_relaxed);
    }

  private:
    struct Endpoint {
        std::string host;
        int port = 0;
        std::string path;
        std::string format;  // "generic" | "slack"
    };

    void worker_main();
    void deliver(const std::string& alert_json);

    std::vector<Endpoint> endpoints_;
    std::size_t max_queue_;
    std::deque<std::string> queue_;
    std::mutex mutex_;
    std::condition_variable cv_;
    std::thread worker_;
    bool stop_ = false;
    std::atomic<std::uint64_t> delivered_{0};
    std::atomic<std::uint64_t> failed_{0};
    std::atomic<std::uint64_t> dropped_{0};
};

}  // namespace action
}  // namespace flowsentinel
