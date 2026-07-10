// fsctl — lightweight CLI for the FlowSentinel control API (DD-036).
//
// Speaks HTTP/1.1 to the daemon's REST control plane (default
// 127.0.0.1:9091). A thin, dependency-light client: raw POSIX sockets +
// nlohmann/json, mirroring the hand-rolled-protocol philosophy of the
// server side (DD-028, DD-033). No libcurl, no HTTP framework, no link
// against flowsentinel_core.
//
//   fsctl [--host H] [--port P] <command> [args]
//     status        uptime, packets, alerts, mitigation counters (GET /v1/status)
//     ban <ip>      push an IPv4 into the blacklist (POST /v1/blacklist)
//     reload        trigger a threshold-manager reload (POST /v1/reload)
//     health        liveness probe (GET /v1/health)
//
// unban/list arrive once the daemon exposes the corresponding endpoints
// (they need the controller-side ban registry — see the roadmap DD).

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

namespace {

using json = nlohmann::json;

struct HttpResponse {
    int status = 0;
    std::string body;
};

// Closes a file descriptor on scope exit. Non-copyable so the fd is
// owned by exactly one guard.
class FdCloser {
  public:
    explicit FdCloser(int fd) : fd_(fd) {}
    ~FdCloser() {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }
    FdCloser(const FdCloser&) = delete;
    FdCloser& operator=(const FdCloser&) = delete;

  private:
    int fd_;
};

// Minimal blocking HTTP/1.1 client. Connects to host:port, sends one
// request with Connection: close, reads the whole response to EOF, then
// splits out the status code and body. Returns false with `err` set on
// any socket-level failure so the caller can print a friendly message.
bool http_request(const std::string& host, int port, const std::string& method,
                  const std::string& path, const std::string& body, HttpResponse& out,
                  std::string& err) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        err = std::string("socket: ") + std::strerror(errno);
        return false;
    }
    FdCloser closer(fd);

    sockaddr_in addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = ::htons(static_cast<std::uint16_t>(port));
    if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
        err = "invalid --host address: " + host;
        return false;
    }
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        err = "connect to " + host + ":" + std::to_string(port) +
              " failed: " + std::strerror(errno) +
              " (is the daemon running with control.enabled = true?)";
        return false;
    }

    std::string req = method + " " + path + " HTTP/1.1\r\n";
    req += "Host: " + host + "\r\n";
    req += "Connection: close\r\n";
    if (!body.empty()) {
        req += "Content-Type: application/json\r\n";
        req += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    }
    req += "\r\n";
    req += body;

    std::size_t sent = 0;
    while (sent < req.size()) {
        const ssize_t n = ::send(fd, req.data() + sent, req.size() - sent, 0);
        if (n < 0) {
            err = std::string("send: ") + std::strerror(errno);
            return false;
        }
        sent += static_cast<std::size_t>(n);
    }

    std::string raw;
    char buf[4096];
    for (;;) {
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n < 0) {
            err = std::string("recv: ") + std::strerror(errno);
            return false;
        }
        if (n == 0) {
            break;
        }
        raw.append(buf, static_cast<std::size_t>(n));
    }

    const std::string::size_type sp = raw.find(' ');
    if (sp == std::string::npos) {
        err = "malformed HTTP response";
        return false;
    }
    out.status = std::atoi(raw.substr(sp + 1, 3).c_str());
    const std::string::size_type hdr_end = raw.find("\r\n\r\n");
    out.body = (hdr_end == std::string::npos) ? std::string() : raw.substr(hdr_end + 4);
    return true;
}

int fail(const std::string& msg) {
    std::cerr << "fsctl: " << msg << "\n";
    return 1;
}

int cmd_status(const std::string& host, int port) {
    HttpResponse resp;
    std::string err;
    if (!http_request(host, port, "GET", "/v1/status", "", resp, err)) {
        return fail(err);
    }
    if (resp.status != 200) {
        return fail("status endpoint returned HTTP " + std::to_string(resp.status) + ": " +
                    resp.body);
    }
    json j;
    try {
        j = json::parse(resp.body);
    } catch (const json::parse_error& e) {
        return fail(std::string("could not parse status JSON: ") + e.what());
    }
    const json m = j.value("mitigation", json::object());
    std::cout << "FlowSentinel status\n"
              << "  uptime:     " << j.value("uptime_seconds", std::uint64_t{0}) << "s\n"
              << "  packets:    " << j.value("packets_total", std::uint64_t{0}) << "\n"
              << "  bytes:      " << j.value("bytes_total", std::uint64_t{0}) << "\n"
              << "  alerts:     " << j.value("alerts_total", std::uint64_t{0}) << "\n"
              << "  mitigation: enforced=" << m.value("enforced", std::uint64_t{0})
              << " dry_run=" << m.value("dry_run", std::uint64_t{0})
              << " whitelisted=" << m.value("whitelisted", std::uint64_t{0})
              << " failed=" << m.value("failed", std::uint64_t{0}) << "\n";
    return 0;
}

int cmd_ban(const std::string& host, int port, const std::string& ip) {
    json body;
    body["ip"] = ip;
    HttpResponse resp;
    std::string err;
    if (!http_request(host, port, "POST", "/v1/blacklist", body.dump(), resp, err)) {
        return fail(err);
    }
    if (resp.status != 200) {
        return fail("ban failed (HTTP " + std::to_string(resp.status) + "): " + resp.body);
    }
    std::string outcome = "?";
    try {
        outcome = json::parse(resp.body).value("outcome", std::string("?"));
    } catch (const json::parse_error&) {
        // Fall through with the placeholder; the ban itself succeeded.
    }
    std::cout << "banned " << ip << " -> outcome=" << outcome << "\n";
    return 0;
}

int cmd_unban(const std::string& host, int port, const std::string& ip) {
    json body;
    body["ip"] = ip;
    HttpResponse resp;
    std::string err;
    if (!http_request(host, port, "POST", "/v1/unblacklist", body.dump(), resp, err)) {
        return fail(err);
    }
    if (resp.status != 200) {
        return fail("unban failed (HTTP " + std::to_string(resp.status) + "): " + resp.body);
    }
    bool removed = false;
    try {
        removed = json::parse(resp.body).value("removed", false);
    } catch (const json::parse_error&) {
        // Placeholder; the request itself returned 200.
    }
    std::cout << "unbanned " << ip << " -> removed=" << (removed ? "true" : "false") << "\n";
    return 0;
}

int cmd_list(const std::string& host, int port) {
    HttpResponse resp;
    std::string err;
    if (!http_request(host, port, "GET", "/v1/blacklist", "", resp, err)) {
        return fail(err);
    }
    if (resp.status != 200) {
        return fail("list failed (HTTP " + std::to_string(resp.status) + "): " + resp.body);
    }
    json j;
    try {
        j = json::parse(resp.body);
    } catch (const json::parse_error& e) {
        return fail(std::string("could not parse blacklist JSON: ") + e.what());
    }
    const json bans = j.value("bans", json::array());
    if (bans.empty()) {
        std::cout << "no active bans\n";
        return 0;
    }
    std::cout << "active bans (" << bans.size() << "):\n";
    for (const auto& b : bans) {
        std::cout << "  " << b.value("ip", std::string("?"))
                  << "  expires_in=" << b.value("expires_in_seconds", std::int64_t{0}) << "s\n";
    }
    return 0;
}

int cmd_reload(const std::string& host, int port) {
    HttpResponse resp;
    std::string err;
    if (!http_request(host, port, "POST", "/v1/reload", "", resp, err)) {
        return fail(err);
    }
    if (resp.status == 200 || resp.status == 202) {
        std::cout << "reload requested\n";
        return 0;
    }
    return fail("reload failed (HTTP " + std::to_string(resp.status) + "): " + resp.body);
}

int cmd_health(const std::string& host, int port) {
    HttpResponse resp;
    std::string err;
    if (!http_request(host, port, "GET", "/v1/health", "", resp, err)) {
        return fail(err);
    }
    if (resp.status == 200) {
        std::cout << "ok\n";
        return 0;
    }
    return fail("unhealthy (HTTP " + std::to_string(resp.status) + "): " + resp.body);
}

void usage() {
    std::cerr << "usage: fsctl [--host H] [--port P] <command> [args]\n"
              << "commands:\n"
              << "  status        show uptime, counters, mitigation totals\n"
              << "  list          list currently-active bans and time remaining\n"
              << "  ban <ip>      block an IPv4 address\n"
              << "  unban <ip>    remove a ban\n"
              << "  reload        reload thresholds/whitelist (SIGHUP-equivalent)\n"
              << "  health        liveness probe\n";
}

}  // namespace

int main(int argc, char** argv) {
    std::string host = "127.0.0.1";
    int port = 9091;
    std::vector<std::string> args;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--host" && i + 1 < argc) {
            host = argv[++i];
        } else if (a == "--port" && i + 1 < argc) {
            port = std::atoi(argv[++i]);
        } else if (a == "-h" || a == "--help") {
            usage();
            return 0;
        } else {
            args.push_back(a);
        }
    }

    if (args.empty()) {
        usage();
        return 2;
    }

    const std::string& cmd = args[0];
    if (cmd == "status") {
        return cmd_status(host, port);
    }
    if (cmd == "health") {
        return cmd_health(host, port);
    }
    if (cmd == "list") {
        return cmd_list(host, port);
    }
    if (cmd == "reload") {
        return cmd_reload(host, port);
    }
    if (cmd == "ban") {
        if (args.size() < 2) {
            return fail("ban requires an <ip> argument");
        }
        return cmd_ban(host, port, args[1]);
    }
    if (cmd == "unban") {
        if (args.size() < 2) {
            return fail("unban requires an <ip> argument");
        }
        return cmd_unban(host, port, args[1]);
    }

    std::cerr << "fsctl: unknown command '" << cmd << "'\n";
    usage();
    return 2;
}
