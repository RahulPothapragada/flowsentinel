#include "flowsentinel/control/rest_server.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <nlohmann/json.hpp>
#include <string>
#include <utility>

#include "flowsentinel/action/nftables_controller.hpp"
#include "flowsentinel/core/log.hpp"
#include "flowsentinel/engine/threshold_manager.hpp"

namespace flowsentinel {
namespace control {

namespace {

using json = nlohmann::json;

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

// Slurp headers + body into a single buffer. We read until we've seen
// "\r\n\r\n", then look for Content-Length and continue reading until
// that many extra bytes are in. For our needs (tiny JSON bodies, ≤ 256
// bytes typical), a single 4 KB buffer is plenty.
ssize_t read_request(int fd, char* buf, std::size_t max_bytes,
                     std::size_t& header_end_out) noexcept {
    std::size_t total = 0;
    header_end_out = 0;
    while (total < max_bytes) {
        const ssize_t n = ::read(fd, buf + total, max_bytes - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            break;
        }
        total += static_cast<std::size_t>(n);
        if (header_end_out == 0 && total >= 4) {
            // Search for "\r\n\r\n" in the newly-arrived range.
            for (std::size_t i = 3; i < total; ++i) {
                if (buf[i - 3] == '\r' && buf[i - 2] == '\n' && buf[i - 1] == '\r' &&
                    buf[i] == '\n') {
                    header_end_out = i + 1;
                    break;
                }
            }
        }
        if (header_end_out > 0) {
            // Headers seen; look up Content-Length to know if more body
            // is expected.
            std::string headers(buf, header_end_out);
            const std::string key = "Content-Length:";
            std::size_t pos = 0;
            std::size_t content_length = 0;
            // Header field names are case-insensitive; do a case-folded find.
            std::string lower;
            lower.reserve(headers.size());
            for (char c : headers) {
                lower.push_back(static_cast<char>(c >= 'A' && c <= 'Z' ? c + 32 : c));
            }
            const std::string key_lower = "content-length:";
            pos = lower.find(key_lower);
            if (pos != std::string::npos) {
                content_length = static_cast<std::size_t>(
                    std::strtoul(headers.c_str() + pos + key_lower.size(), nullptr, 10));
            }
            const std::size_t needed = header_end_out + content_length;
            if (total >= needed) {
                break;
            }
        }
    }
    return static_cast<ssize_t>(total);
}

std::string http_response(const char* status, const std::string& body,
                          const char* content_type = "application/json") {
    char header[256];
    std::snprintf(header, sizeof(header),
                  "HTTP/1.1 %s\r\n"
                  "Content-Type: %s\r\n"
                  "Content-Length: %zu\r\n"
                  "Connection: close\r\n"
                  "\r\n",
                  status, content_type, body.size());
    std::string out(header);
    out.append(body);
    return out;
}

bool parse_ipv4_host_order(const std::string& s, core::IpV4Addr& out) {
    in_addr addr{};
    if (::inet_pton(AF_INET, s.c_str(), &addr) != 1) {
        return false;
    }
    out = ::ntohl(addr.s_addr);
    return true;
}

// host-order IPv4 -> dotted string. Empty on failure.
std::string format_ipv4_host_order(core::IpV4Addr host_order) {
    in_addr addr{};
    addr.s_addr = ::htonl(host_order);
    char buf[INET_ADDRSTRLEN];
    if (::inet_ntop(AF_INET, &addr, buf, sizeof(buf)) == nullptr) {
        return std::string();
    }
    return std::string(buf);
}

}  // namespace

RestServer::RestServer(std::string bind_address, int port, StatusSource status_source,
                       action::NftablesController* controller,
                       engine::ThresholdManager* threshold_manager)
    : bind_address_(std::move(bind_address)),
      port_(port),
      status_source_(std::move(status_source)),
      controller_(controller),
      threshold_manager_(threshold_manager) {}

RestServer::~RestServer() {
    stop();
}

void RestServer::start() {
    if (running_.load(std::memory_order_acquire)) {
        return;
    }
    listen_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listen_fd_ < 0) {
        throw RestError(std::string("socket() failed: ") + std::strerror(errno));
    }
    const int one = 1;
    ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = ::htons(static_cast<std::uint16_t>(port_));
    if (::inet_pton(AF_INET, bind_address_.c_str(), &addr.sin_addr) != 1) {
        ::close(listen_fd_);
        listen_fd_ = -1;
        throw RestError("invalid bind_address '" + bind_address_ + "'");
    }
    if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        const int saved = errno;
        ::close(listen_fd_);
        listen_fd_ = -1;
        throw RestError(std::string("bind(") + bind_address_ + ":" + std::to_string(port_) +
                        ") failed: " + std::strerror(saved));
    }
    if (::listen(listen_fd_, /*backlog=*/16) != 0) {
        const int saved = errno;
        ::close(listen_fd_);
        listen_fd_ = -1;
        throw RestError(std::string("listen() failed: ") + std::strerror(saved));
    }

    start_time_ = std::chrono::steady_clock::now();
    running_.store(true, std::memory_order_release);
    thread_ = std::thread(&RestServer::thread_main, this);

    log::info("control: REST API listening on {}:{}", bind_address_, port_);
}

void RestServer::stop() noexcept {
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

std::string RestServer::handle_health() const {
    return "{\"status\":\"ok\"}";
}

std::string RestServer::handle_status() const {
    StatusSnapshot s = status_source_ ? status_source_() : StatusSnapshot{};
    if (start_time_.time_since_epoch().count() != 0 && s.uptime_seconds == 0) {
        const auto elapsed = std::chrono::steady_clock::now() - start_time_;
        s.uptime_seconds = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(elapsed).count());
    }
    json j;
    j["uptime_seconds"] = s.uptime_seconds;
    j["packets_total"] = s.packets_total;
    j["bytes_total"] = s.bytes_total;
    j["alerts_total"] = s.alerts_total;
    j["mitigation"] = {
        {"dry_run", s.mitigation_dry_run},
        {"enforced", s.mitigation_enforced},
        {"whitelisted", s.mitigation_whitelisted},
        {"failed", s.mitigation_failed},
    };
    return j.dump();
}

std::string RestServer::handle_reload(int& out_status) {
    if (threshold_manager_ == nullptr) {
        out_status = 503;
        return "{\"error\":\"threshold_manager not wired\"}";
    }
    threshold_manager_->request_reload();
    out_status = 202;
    return "{\"status\":\"reload requested\"}";
}

std::string RestServer::handle_blacklist_post(const std::string& body, int& out_status) {
    if (controller_ == nullptr) {
        out_status = 503;
        return "{\"error\":\"controller not wired\"}";
    }
    json req;
    try {
        req = json::parse(body);
    } catch (const json::parse_error& e) {
        out_status = 400;
        return std::string("{\"error\":\"invalid JSON: ") + e.what() + "\"}";
    }
    if (!req.is_object() || !req.contains("ip") || !req["ip"].is_string()) {
        out_status = 400;
        return "{\"error\":\"missing required field 'ip' (string)\"}";
    }
    core::IpV4Addr ip = 0;
    if (!parse_ipv4_host_order(req["ip"].get<std::string>(), ip)) {
        out_status = 400;
        return "{\"error\":\"'ip' is not a valid IPv4 address\"}";
    }
    const action::BlockOutcome outcome = controller_->try_block(ip);
    out_status = 200;
    json resp;
    resp["ip"] = req["ip"];
    resp["outcome"] = action::to_string(outcome);
    return resp.dump();
}

std::string RestServer::handle_blacklist_get() const {
    json arr = json::array();
    if (controller_ != nullptr) {
        const std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));
        const auto bans = controller_->list_bans();
        for (const action::BanEntry& e : bans) {
            json o;
            o["ip"] = format_ipv4_host_order(e.ip);
            o["expiry_epoch"] = e.expiry_epoch;
            o["expires_in_seconds"] = e.expiry_epoch - now;
            arr.push_back(o);
        }
    }
    json resp;
    resp["bans"] = arr;
    return resp.dump();
}

std::string RestServer::handle_unblacklist_post(const std::string& body, int& out_status) {
    if (controller_ == nullptr) {
        out_status = 503;
        return "{\"error\":\"controller not wired\"}";
    }
    json req;
    try {
        req = json::parse(body);
    } catch (const json::parse_error& e) {
        out_status = 400;
        return std::string("{\"error\":\"invalid JSON: ") + e.what() + "\"}";
    }
    if (!req.is_object() || !req.contains("ip") || !req["ip"].is_string()) {
        out_status = 400;
        return "{\"error\":\"missing required field 'ip' (string)\"}";
    }
    core::IpV4Addr ip = 0;
    if (!parse_ipv4_host_order(req["ip"].get<std::string>(), ip)) {
        out_status = 400;
        return "{\"error\":\"'ip' is not a valid IPv4 address\"}";
    }
    const bool removed = controller_->try_unblock(ip);
    out_status = 200;
    json resp;
    resp["ip"] = req["ip"];
    resp["removed"] = removed;
    return resp.dump();
}

std::string RestServer::dispatch(const std::string& method, const std::string& path,
                                 const std::string& body, int& out_status) {
    request_count_.fetch_add(1, std::memory_order_relaxed);
    out_status = 200;

    if (method == "GET" && path == "/v1/health") {
        return handle_health();
    }
    if (method == "GET" && path == "/v1/status") {
        return handle_status();
    }
    if (method == "POST" && path == "/v1/reload") {
        return handle_reload(out_status);
    }
    if (method == "POST" && path == "/v1/blacklist") {
        return handle_blacklist_post(body, out_status);
    }
    if (method == "GET" && path == "/v1/blacklist") {
        return handle_blacklist_get();
    }
    if (method == "POST" && path == "/v1/unblacklist") {
        return handle_unblacklist_post(body, out_status);
    }
    out_status = 404;
    return "{\"error\":\"no such route\"}";
}

void RestServer::handle_connection(int client_fd) noexcept {
    char buf[4096];
    std::size_t header_end = 0;
    const ssize_t n = read_request(client_fd, buf, sizeof(buf) - 1, header_end);
    if (n <= 0) {
        ::close(client_fd);
        return;
    }
    buf[n] = '\0';

    // Parse request line.
    const char* sp1 = std::strchr(buf, ' ');
    if (sp1 == nullptr) {
        const std::string resp = http_response("400 Bad Request", "{\"error\":\"bad request\"}");
        write_all(client_fd, resp.data(), resp.size());
        ::close(client_fd);
        return;
    }
    const std::string method(buf, static_cast<std::size_t>(sp1 - buf));
    const char* path_start = sp1 + 1;
    const char* sp2 = std::strchr(path_start, ' ');
    if (sp2 == nullptr) {
        const std::string resp = http_response("400 Bad Request", "{\"error\":\"bad request\"}");
        write_all(client_fd, resp.data(), resp.size());
        ::close(client_fd);
        return;
    }
    const std::string path(path_start, static_cast<std::size_t>(sp2 - path_start));
    const std::string body =
        header_end > 0 ? std::string(buf + header_end, static_cast<std::size_t>(n) - header_end)
                       : std::string();

    int status = 200;
    const std::string resp_body = dispatch(method, path, body, status);
    const char* status_line = "200 OK";
    char status_buf[32];
    if (status != 200) {
        std::snprintf(status_buf, sizeof(status_buf), "%d %s", status,
                      status == 202   ? "Accepted"
                      : status == 400 ? "Bad Request"
                      : status == 404 ? "Not Found"
                      : status == 503 ? "Service Unavailable"
                                      : "Error");
        status_line = status_buf;
    }
    const std::string resp = http_response(status_line, resp_body);
    write_all(client_fd, resp.data(), resp.size());
    ::close(client_fd);
}

void RestServer::thread_main() noexcept {
    while (running_.load(std::memory_order_acquire)) {
        const int client_fd = ::accept(listen_fd_, nullptr, nullptr);
        if (client_fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        handle_connection(client_fd);
    }
}

}  // namespace control
}  // namespace flowsentinel
