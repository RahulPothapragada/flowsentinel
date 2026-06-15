#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <string>
#include <thread>

namespace flowsentinel {
namespace observability {

class PrometheusError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

// Point-in-time view of every metric the exporter publishes. main.cpp
// builds this snapshot by walking the registered components on each
// scrape — that gives a consistent view (no torn reads across atomic
// counters) and decouples the exporter from any specific component's
// internal layout.
//
// Fields are uint64 counters and gauges. Labels (protocol, detector,
// outcome) are encoded by the exporter when it renders the response.
struct MetricsSnapshot {
    // Top-level capture-side counters.
    std::uint64_t packets_total = 0;
    std::uint64_t bytes_total = 0;
    std::uint64_t malformed_total = 0;

    // Per-protocol packet counts.
    std::uint64_t icmp_packets = 0;
    std::uint64_t tcp_packets = 0;
    std::uint64_t udp_packets = 0;
    std::uint64_t sctp_packets = 0;
    std::uint64_t unknown_packets = 0;

    // Per-detector alert counts (sum across workers).
    std::uint64_t icmp_flood_alerts = 0;
    std::uint64_t syn_flood_alerts = 0;
    std::uint64_t udp_flood_alerts = 0;
    std::uint64_t sctp_flood_alerts = 0;
    std::uint64_t traffic_anomaly_alerts = 0;

    // Per-detector tracked sources (gauge — current size of the per-source map).
    std::uint64_t icmp_tracked_sources = 0;
    std::uint64_t syn_tracked_sources = 0;
    std::uint64_t udp_tracked_sources = 0;
    std::uint64_t sctp_tracked_sources = 0;

    // Per-detector untracked-overflow counts — sources refused at the bound (DD-016).
    std::uint64_t icmp_untracked_overflow = 0;
    std::uint64_t syn_untracked_overflow = 0;
    std::uint64_t udp_untracked_overflow = 0;
    std::uint64_t sctp_untracked_overflow = 0;

    // Mitigation outcomes — see NftablesController BlockOutcome.
    std::uint64_t mitigation_dry_run = 0;
    std::uint64_t mitigation_enforced = 0;
    std::uint64_t mitigation_whitelisted = 0;
    std::uint64_t mitigation_failed = 0;

    // Live-reload counters from ThresholdManager.
    std::uint64_t reload_count = 0;
    std::uint64_t reload_failures = 0;

    // Hot-path TCP RST observations (TrafficAnomalyDetector).
    std::uint64_t tcp_rsts_seen = 0;

    // Uptime since process start, seconds.
    std::uint64_t uptime_seconds = 0;
};

// Minimal Prometheus exposition-format HTTP server. Listens on a TCP
// socket, accepts connections one at a time, serves GET /metrics with
// the rendered snapshot, returns 404 for anything else. No keep-alive,
// no TLS — operators front it with a reverse proxy if they need either.
//
// Design notes (DD-028):
//   - HTTP/1.1 minimum: parse the request line, dispatch by path.
//   - Connection: close on every response so we don't need pipelining
//     state machines. Prometheus uses fresh connections per scrape
//     anyway.
//   - One thread, blocking accept. Same shape as HealthEndpoint (DD-016).
//     Scrapes are infrequent (default 15s); we don't need a thread pool.
//   - MetricsSource callback is invoked synchronously inside the handler.
//     Snapshot construction must be fast — main.cpp's implementation
//     walks atomic counters and returns within microseconds.
//   - Default bind_address is 127.0.0.1 so a fat-fingered "enabled: true"
//     doesn't expose internal counters to the network. Operators set
//     bind_address explicitly when binding to a management interface.
class PrometheusExporter {
  public:
    using MetricsSource = std::function<MetricsSnapshot()>;

    PrometheusExporter(std::string bind_address, int port, MetricsSource source);
    ~PrometheusExporter();

    PrometheusExporter(const PrometheusExporter&) = delete;
    PrometheusExporter& operator=(const PrometheusExporter&) = delete;

    // Bind the socket and spawn the listener thread. Throws PrometheusError
    // if the socket can't be created, bound, or set to listen.
    void start();

    // Stop the listener and join the thread. Idempotent.
    void stop() noexcept;

    // For tests: render the current metrics as a Prometheus text format
    // body, without going through the HTTP listener.
    std::string render() const;

    const std::string& bind_address() const noexcept {
        return bind_address_;
    }
    int port() const noexcept {
        return port_;
    }

  private:
    void thread_main() noexcept;

    std::string bind_address_;
    int port_;
    MetricsSource source_;
    int listen_fd_ = -1;
    std::thread thread_;
    std::atomic<bool> running_{false};
    std::chrono::steady_clock::time_point start_time_;
};

}  // namespace observability
}  // namespace flowsentinel
