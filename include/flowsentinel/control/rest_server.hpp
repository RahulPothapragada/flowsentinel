#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <string>
#include <thread>

#include "flowsentinel/core/types.hpp"

namespace flowsentinel {
namespace action {
class NftablesController;
}
namespace engine {
class ThresholdManager;
}
namespace control {

class RestError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

// Point-in-time view of the daemon for /v1/status. Same idea as the
// Prometheus MetricsSnapshot but smaller — REST status is meant for
// humans poking with curl, not high-frequency scraping. main.cpp builds
// this on every request via the StatusSource callback.
struct StatusSnapshot {
    std::uint64_t uptime_seconds = 0;
    std::uint64_t packets_total = 0;
    std::uint64_t bytes_total = 0;
    std::uint64_t alerts_total = 0;
    std::uint64_t mitigation_dry_run = 0;
    std::uint64_t mitigation_enforced = 0;
    std::uint64_t mitigation_whitelisted = 0;
    std::uint64_t mitigation_failed = 0;
};

// Minimal HTTP/1.1 control API. Listens on a TCP socket, accepts
// connections one at a time, dispatches to one of four handlers. Same
// shape as PrometheusExporter (DD-028) and HealthEndpoint (DD-016) —
// one thread, blocking accept, Connection: close per response. Designed
// for low-frequency operator use (curl, deploy scripts, dashboards),
// not high-frequency machine traffic.
//
// Routes (all under /v1):
//   GET  /v1/health     → 200 {"status":"ok"}  (liveness probe)
//   GET  /v1/status     → 200 StatusSnapshot rendered as JSON
//   POST /v1/reload     → 202 + threshold manager reload request
//   POST /v1/blacklist  → 200 + BlockOutcome  (body: {"ip":"x.x.x.x"})
//                       or 400 if body is malformed
//
// Bind defaults to 127.0.0.1 so a fat-fingered enabled flag doesn't
// expose the control plane to the network. TLS / auth are NOT provided;
// production deployments front this with a reverse proxy that enforces
// both (mirrors the Prometheus exporter posture from DD-028).
class RestServer {
  public:
    using StatusSource = std::function<StatusSnapshot()>;

    RestServer(std::string bind_address, int port, StatusSource status_source,
               action::NftablesController* controller, engine::ThresholdManager* threshold_manager);
    ~RestServer();

    RestServer(const RestServer&) = delete;
    RestServer& operator=(const RestServer&) = delete;

    void start();
    void stop() noexcept;

    // For tests: dispatch a single request without going through the
    // TCP listener. Returns the response body; sets out_status to the
    // HTTP status code.
    std::string dispatch(const std::string& method, const std::string& path,
                         const std::string& body, int& out_status);

    const std::string& bind_address() const noexcept {
        return bind_address_;
    }
    int port() const noexcept {
        return port_;
    }

    std::uint64_t request_count() const noexcept {
        return request_count_.load(std::memory_order_relaxed);
    }

  private:
    void thread_main() noexcept;
    void handle_connection(int client_fd) noexcept;

    std::string handle_health() const;
    std::string handle_status() const;
    std::string handle_reload(int& out_status);
    std::string handle_blacklist_post(const std::string& body, int& out_status);
    std::string handle_blacklist_get() const;
    std::string handle_unblacklist_post(const std::string& body, int& out_status);

    std::string bind_address_;
    int port_;
    StatusSource status_source_;
    action::NftablesController* controller_;
    engine::ThresholdManager* threshold_manager_;
    int listen_fd_ = -1;
    std::thread thread_;
    std::atomic<bool> running_{false};
    std::atomic<std::uint64_t> request_count_{0};
    std::chrono::steady_clock::time_point start_time_;
};

}  // namespace control
}  // namespace flowsentinel
