#include "flowsentinel/health/health_endpoint.hpp"

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <utility>

namespace flowsentinel {
namespace health {

HealthEndpoint::HealthEndpoint(std::string socket_path, const Stats& stats)
    : socket_path_(std::move(socket_path)), stats_(stats) {}

HealthEndpoint::~HealthEndpoint() {
    stop();
}

void HealthEndpoint::start() {
    if (running_.load(std::memory_order_acquire)) {
        return;
    }

    // Path length sanity — sun_path is fixed-size on Linux (108 bytes).
    if (socket_path_.size() >= sizeof(::sockaddr_un{}.sun_path)) {
        throw HealthError("health socket path too long: " + socket_path_);
    }

    // Remove any leftover socket file from a previous crash. If the
    // file doesn't exist, unlink returns ENOENT — ignore that.
    if (::unlink(socket_path_.c_str()) != 0 && errno != ENOENT) {
        throw HealthError(std::string("could not unlink stale socket '") + socket_path_ +
                          "': " + std::strerror(errno));
    }

    listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listen_fd_ < 0) {
        throw HealthError(std::string("socket() failed: ") + std::strerror(errno));
    }

    ::sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, socket_path_.c_str(), sizeof(addr.sun_path) - 1);

    if (::bind(listen_fd_, reinterpret_cast<::sockaddr*>(&addr), sizeof(addr)) != 0) {
        const int saved = errno;
        ::close(listen_fd_);
        listen_fd_ = -1;
        throw HealthError(std::string("bind(") + socket_path_ +
                          ") failed: " + std::strerror(saved));
    }

    if (::listen(listen_fd_, /*backlog=*/8) != 0) {
        const int saved = errno;
        ::close(listen_fd_);
        ::unlink(socket_path_.c_str());
        listen_fd_ = -1;
        throw HealthError(std::string("listen() failed: ") + std::strerror(saved));
    }

    start_time_ = std::chrono::steady_clock::now();
    running_.store(true, std::memory_order_release);
    thread_ = std::thread(&HealthEndpoint::thread_main, this);
}

void HealthEndpoint::stop() noexcept {
    bool was_running = running_.exchange(false, std::memory_order_acq_rel);
    if (!was_running) {
        return;
    }
    // Shutting down the listen fd is what kicks the blocking accept()
    // out of the kernel. After shutdown, the next accept call returns
    // EINVAL and the thread loop exits.
    if (listen_fd_ >= 0) {
        ::shutdown(listen_fd_, SHUT_RDWR);
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
    if (thread_.joinable()) {
        thread_.join();
    }
    // Best-effort cleanup of the socket file. If something else
    // already removed it (or it's on a read-only fs), there's nothing
    // useful for us to do here.
    ::unlink(socket_path_.c_str());
}

void HealthEndpoint::thread_main() noexcept {
    while (running_.load(std::memory_order_acquire)) {
        const int client_fd = ::accept(listen_fd_, nullptr, nullptr);
        if (client_fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            // Anything else means the listening socket was closed
            // (typical: stop() ran). Exit the loop.
            break;
        }

        const auto uptime = std::chrono::steady_clock::now() - start_time_;
        const auto uptime_s = std::chrono::duration_cast<std::chrono::seconds>(uptime).count();

        char buf[256];
        const int n = std::snprintf(
            buf, sizeof(buf),
            "{\"status\":\"alive\",\"uptime_seconds\":%lld,\"packets\":%llu,\"alerts\":%llu,"
            "\"malformed\":%llu}\n",
            static_cast<long long>(uptime_s),
            static_cast<unsigned long long>(stats_.packets.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(stats_.alerts.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(stats_.malformed.load(std::memory_order_relaxed)));

        if (n > 0) {
            ssize_t written = 0;
            const std::size_t total = static_cast<std::size_t>(n);
            while (static_cast<std::size_t>(written) < total) {
                const ssize_t w =
                    ::write(client_fd, buf + written, total - static_cast<std::size_t>(written));
                if (w < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    break;
                }
                written += w;
            }
        }
        ::close(client_fd);
    }
}

}  // namespace health
}  // namespace flowsentinel
