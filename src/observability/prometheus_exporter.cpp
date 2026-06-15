#include "flowsentinel/observability/prometheus_exporter.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <string>
#include <utility>

#include "flowsentinel/core/log.hpp"

namespace flowsentinel {
namespace observability {

namespace {

// Read up to `max_bytes` from `fd` into `buf`. Stops at the first \r\n\r\n.
// For our minimal use we only care about the first request line; we
// drain enough to read past the headers but won't try to parse them.
ssize_t read_request(int fd, char* buf, std::size_t max_bytes) noexcept {
    std::size_t total = 0;
    while (total < max_bytes) {
        const ssize_t n = ::read(fd, buf + total, max_bytes - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            break;  // peer closed
        }
        total += static_cast<std::size_t>(n);
        // Look for end of headers.
        if (total >= 4 && std::memcmp(buf + total - 4, "\r\n\r\n", 4) == 0) {
            break;
        }
    }
    return static_cast<ssize_t>(total);
}

ssize_t write_all(int fd, const char* data, std::size_t len) noexcept {
    std::size_t written = 0;
    while (written < len) {
        const ssize_t n = ::write(fd, data + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        written += static_cast<std::size_t>(n);
    }
    return static_cast<ssize_t>(written);
}

// Append one Prometheus-format counter or gauge line to `out`.
void emit_metric(std::string& out, const char* name, const char* help, const char* type,
                 std::uint64_t value) {
    out.append("# HELP ");
    out.append(name);
    out.append(" ");
    out.append(help);
    out.append("\n# TYPE ");
    out.append(name);
    out.append(" ");
    out.append(type);
    out.append("\n");
    out.append(name);
    out.append(" ");
    out.append(std::to_string(value));
    out.append("\n");
}

// Append a labelled metric line. Multiple labelled lines under the same
// metric name share one # HELP / # TYPE preamble; the caller is
// responsible for emitting that preamble once.
void emit_labelled(std::string& out, const char* name, const char* label_key,
                   const char* label_value, std::uint64_t value) {
    out.append(name);
    out.append("{");
    out.append(label_key);
    out.append("=\"");
    out.append(label_value);
    out.append("\"} ");
    out.append(std::to_string(value));
    out.append("\n");
}

void emit_preamble(std::string& out, const char* name, const char* help, const char* type) {
    out.append("# HELP ");
    out.append(name);
    out.append(" ");
    out.append(help);
    out.append("\n# TYPE ");
    out.append(name);
    out.append(" ");
    out.append(type);
    out.append("\n");
}

std::string render_snapshot(const MetricsSnapshot& s) {
    std::string out;
    out.reserve(4096);

    emit_metric(out, "flowsentinel_uptime_seconds", "Process uptime in seconds", "gauge",
                s.uptime_seconds);

    // Packets, per protocol.
    emit_preamble(out, "flowsentinel_packets_total", "Packets observed by the capture layer",
                  "counter");
    emit_labelled(out, "flowsentinel_packets_total", "protocol", "icmp", s.icmp_packets);
    emit_labelled(out, "flowsentinel_packets_total", "protocol", "tcp", s.tcp_packets);
    emit_labelled(out, "flowsentinel_packets_total", "protocol", "udp", s.udp_packets);
    emit_labelled(out, "flowsentinel_packets_total", "protocol", "sctp", s.sctp_packets);
    emit_labelled(out, "flowsentinel_packets_total", "protocol", "unknown", s.unknown_packets);

    emit_metric(out, "flowsentinel_bytes_total", "Total bytes captured", "counter", s.bytes_total);
    emit_metric(out, "flowsentinel_malformed_packets_total",
                "Packets rejected by the decoder as malformed", "counter", s.malformed_total);
    emit_metric(out, "flowsentinel_tcp_rsts_total",
                "TCP RST segments observed (for conn-failure detection)", "counter",
                s.tcp_rsts_seen);

    // Alerts per detector.
    emit_preamble(out, "flowsentinel_alerts_total", "Alerts emitted, by detector type", "counter");
    emit_labelled(out, "flowsentinel_alerts_total", "detector", "icmp_flood", s.icmp_flood_alerts);
    emit_labelled(out, "flowsentinel_alerts_total", "detector", "syn_flood", s.syn_flood_alerts);
    emit_labelled(out, "flowsentinel_alerts_total", "detector", "udp_flood", s.udp_flood_alerts);
    emit_labelled(out, "flowsentinel_alerts_total", "detector", "sctp_flood", s.sctp_flood_alerts);
    emit_labelled(out, "flowsentinel_alerts_total", "detector", "traffic_anomaly",
                  s.traffic_anomaly_alerts);

    // Per-detector source tracking — current size of the bounded map.
    emit_preamble(out, "flowsentinel_tracked_sources",
                  "Number of source IPs currently tracked, per detector", "gauge");
    emit_labelled(out, "flowsentinel_tracked_sources", "detector", "icmp_flood",
                  s.icmp_tracked_sources);
    emit_labelled(out, "flowsentinel_tracked_sources", "detector", "syn_flood",
                  s.syn_tracked_sources);
    emit_labelled(out, "flowsentinel_tracked_sources", "detector", "udp_flood",
                  s.udp_tracked_sources);
    emit_labelled(out, "flowsentinel_tracked_sources", "detector", "sctp_flood",
                  s.sctp_tracked_sources);

    // Per-detector untracked-overflow counters — sources refused at the cap.
    emit_preamble(out, "flowsentinel_untracked_overflow_total",
                  "Sources refused because the per-detector cap was reached (DD-016)", "counter");
    emit_labelled(out, "flowsentinel_untracked_overflow_total", "detector", "icmp_flood",
                  s.icmp_untracked_overflow);
    emit_labelled(out, "flowsentinel_untracked_overflow_total", "detector", "syn_flood",
                  s.syn_untracked_overflow);
    emit_labelled(out, "flowsentinel_untracked_overflow_total", "detector", "udp_flood",
                  s.udp_untracked_overflow);
    emit_labelled(out, "flowsentinel_untracked_overflow_total", "detector", "sctp_flood",
                  s.sctp_untracked_overflow);

    // Mitigation outcomes.
    emit_preamble(out, "flowsentinel_mitigation_total", "Mitigation decisions by outcome (DD-022)",
                  "counter");
    emit_labelled(out, "flowsentinel_mitigation_total", "outcome", "dry-run", s.mitigation_dry_run);
    emit_labelled(out, "flowsentinel_mitigation_total", "outcome", "block", s.mitigation_enforced);
    emit_labelled(out, "flowsentinel_mitigation_total", "outcome", "whitelisted",
                  s.mitigation_whitelisted);
    emit_labelled(out, "flowsentinel_mitigation_total", "outcome", "block-failed",
                  s.mitigation_failed);

    // ThresholdManager live-reload counters.
    emit_preamble(out, "flowsentinel_reloads_total", "SIGHUP live-reload outcomes (DD-024)",
                  "counter");
    emit_labelled(out, "flowsentinel_reloads_total", "result", "ok", s.reload_count);
    emit_labelled(out, "flowsentinel_reloads_total", "result", "failed", s.reload_failures);

    return out;
}

void send_response(int client_fd, const char* status, const char* body) {
    char header[256];
    const std::size_t body_len = std::strlen(body);
    std::snprintf(header, sizeof(header),
                  "HTTP/1.1 %s\r\n"
                  "Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"
                  "Content-Length: %zu\r\n"
                  "Connection: close\r\n"
                  "\r\n",
                  status, body_len);
    write_all(client_fd, header, std::strlen(header));
    write_all(client_fd, body, body_len);
}

void send_response_string(int client_fd, const char* status, const std::string& body) {
    char header[256];
    std::snprintf(header, sizeof(header),
                  "HTTP/1.1 %s\r\n"
                  "Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"
                  "Content-Length: %zu\r\n"
                  "Connection: close\r\n"
                  "\r\n",
                  status, body.size());
    write_all(client_fd, header, std::strlen(header));
    write_all(client_fd, body.data(), body.size());
}

}  // namespace

PrometheusExporter::PrometheusExporter(std::string bind_address, int port, MetricsSource source)
    : bind_address_(std::move(bind_address)), port_(port), source_(std::move(source)) {}

PrometheusExporter::~PrometheusExporter() {
    stop();
}

void PrometheusExporter::start() {
    if (running_.load(std::memory_order_acquire)) {
        return;
    }

    listen_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listen_fd_ < 0) {
        throw PrometheusError(std::string("socket() failed: ") + std::strerror(errno));
    }

    const int one = 1;
    ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = ::htons(static_cast<std::uint16_t>(port_));
    if (::inet_pton(AF_INET, bind_address_.c_str(), &addr.sin_addr) != 1) {
        ::close(listen_fd_);
        listen_fd_ = -1;
        throw PrometheusError("invalid bind_address '" + bind_address_ + "'");
    }

    if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        const int saved = errno;
        ::close(listen_fd_);
        listen_fd_ = -1;
        throw PrometheusError(std::string("bind(") + bind_address_ + ":" + std::to_string(port_) +
                              ") failed: " + std::strerror(saved));
    }

    if (::listen(listen_fd_, /*backlog=*/16) != 0) {
        const int saved = errno;
        ::close(listen_fd_);
        listen_fd_ = -1;
        throw PrometheusError(std::string("listen() failed: ") + std::strerror(saved));
    }

    start_time_ = std::chrono::steady_clock::now();
    running_.store(true, std::memory_order_release);
    thread_ = std::thread(&PrometheusExporter::thread_main, this);
}

void PrometheusExporter::stop() noexcept {
    if (!running_.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    if (listen_fd_ >= 0) {
        ::shutdown(listen_fd_, SHUT_RDWR);
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
    if (thread_.joinable()) {
        thread_.join();
    }
}

std::string PrometheusExporter::render() const {
    MetricsSnapshot snap = source_();
    // Inject uptime if we've been started.
    if (start_time_.time_since_epoch().count() != 0 && snap.uptime_seconds == 0) {
        const auto elapsed = std::chrono::steady_clock::now() - start_time_;
        snap.uptime_seconds = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(elapsed).count());
    }
    return render_snapshot(snap);
}

void PrometheusExporter::thread_main() noexcept {
    while (running_.load(std::memory_order_acquire)) {
        const int client_fd = ::accept(listen_fd_, nullptr, nullptr);
        if (client_fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        char buf[2048];
        const ssize_t n = read_request(client_fd, buf, sizeof(buf) - 1);
        if (n <= 0) {
            ::close(client_fd);
            continue;
        }
        buf[n] = '\0';

        // Parse the first line: "METHOD PATH VERSION\r\n"
        const char* sp1 = std::strchr(buf, ' ');
        if (sp1 == nullptr) {
            send_response(client_fd, "400 Bad Request", "bad request\n");
            ::close(client_fd);
            continue;
        }
        const std::size_t method_len = static_cast<std::size_t>(sp1 - buf);
        const char* path_start = sp1 + 1;
        const char* sp2 = std::strchr(path_start, ' ');
        if (sp2 == nullptr) {
            send_response(client_fd, "400 Bad Request", "bad request\n");
            ::close(client_fd);
            continue;
        }
        const std::size_t path_len = static_cast<std::size_t>(sp2 - path_start);

        if (method_len != 3 || std::memcmp(buf, "GET", 3) != 0) {
            send_response(client_fd, "405 Method Not Allowed", "method not allowed\n");
            ::close(client_fd);
            continue;
        }

        if (path_len == 8 && std::memcmp(path_start, "/metrics", 8) == 0) {
            const std::string body = render();
            send_response_string(client_fd, "200 OK", body);
        } else if (path_len == 1 && path_start[0] == '/') {
            send_response(client_fd, "200 OK",
                          "flowsentinel exporter — scrape /metrics for Prometheus format output\n");
        } else {
            send_response(client_fd, "404 Not Found", "not found\n");
        }
        ::close(client_fd);
    }
}

}  // namespace observability
}  // namespace flowsentinel
