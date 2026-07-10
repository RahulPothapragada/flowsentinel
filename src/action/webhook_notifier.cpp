#include "flowsentinel/action/webhook_notifier.hpp"

#include <nlohmann/json.hpp>
#include <utility>

#include "flowsentinel/core/log.hpp"
#include "flowsentinel/util/http_client.hpp"

namespace flowsentinel {
namespace action {

namespace {

using json = nlohmann::json;

constexpr int kTimeoutMs = 3000;

}  // namespace

WebhookNotifier::WebhookNotifier(const core::WebhookConfig& cfg)
    : max_queue_(cfg.max_queue > 0 ? static_cast<std::size_t>(cfg.max_queue) : 256) {
    for (const core::WebhookEndpoint& e : cfg.endpoints) {
        Endpoint ep;
        if (!util::parse_http_url(e.url, ep.host, ep.port, ep.path)) {
            log::warn(
                "webhook: skipping endpoint '{}' — only http:// URLs are supported (front https "
                "with a TLS relay/proxy)",
                e.url);
            continue;
        }
        ep.format = e.format;
        endpoints_.push_back(ep);
    }
}

WebhookNotifier::~WebhookNotifier() {
    stop();
}

void WebhookNotifier::start() {
    if (endpoints_.empty() || worker_.joinable()) {
        return;
    }
    worker_ = std::thread(&WebhookNotifier::worker_main, this);
    log::info("webhook notifier: delivering alerts to {} endpoint(s)", endpoints_.size());
}

void WebhookNotifier::stop() noexcept {
    {
        std::lock_guard<std::mutex> lk(mutex_);
        stop_ = true;
    }
    cv_.notify_all();
    if (worker_.joinable()) {
        worker_.join();
    }
}

void WebhookNotifier::enqueue(const std::string& alert_json) noexcept {
    if (endpoints_.empty()) {
        return;
    }
    {
        std::lock_guard<std::mutex> lk(mutex_);
        try {
            if (queue_.size() >= max_queue_) {
                queue_.pop_front();
                dropped_.fetch_add(1, std::memory_order_relaxed);
            }
            queue_.push_back(alert_json);
        } catch (...) {
            dropped_.fetch_add(1, std::memory_order_relaxed);
            return;
        }
    }
    cv_.notify_one();
}

void WebhookNotifier::worker_main() {
    for (;;) {
        std::string payload;
        {
            std::unique_lock<std::mutex> lk(mutex_);
            cv_.wait(lk, [this] { return stop_ || !queue_.empty(); });
            if (stop_ && queue_.empty()) {
                return;
            }
            payload = std::move(queue_.front());
            queue_.pop_front();
        }
        deliver(payload);
    }
}

void WebhookNotifier::deliver(const std::string& alert_json) {
    for (const Endpoint& ep : endpoints_) {
        std::string body;
        if (ep.format == "slack") {
            json wrapper;
            wrapper["text"] = alert_json;
            body = wrapper.dump();
        } else {
            body = alert_json;
        }
        util::HttpResponse resp;
        const bool ok =
            util::http_request("POST", ep.host, ep.port, ep.path, body, kTimeoutMs, resp) &&
            resp.status >= 200 && resp.status < 300;
        if (ok) {
            delivered_.fetch_add(1, std::memory_order_relaxed);
        } else {
            failed_.fetch_add(1, std::memory_order_relaxed);
        }
    }
}

}  // namespace action
}  // namespace flowsentinel
