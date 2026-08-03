#include <arpa/inet.h>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <functional>
#include <string>
#include <thread>

#include "flowsentinel/action/webhook_notifier.hpp"

using flowsentinel::action::WebhookNotifier;
using flowsentinel::core::WebhookConfig;
using flowsentinel::core::WebhookEndpoint;

namespace {

// One-shot mock HTTP server: binds an ephemeral loopback port, accepts a
// single connection, records the request, and replies 200.
class MockHttpServer {
  public:
    MockHttpServer() {
        listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in addr;
        std::memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        ::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        ::listen(listen_fd_, 1);
        socklen_t len = sizeof(addr);
        ::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&addr), &len);
        port_ = ::ntohs(addr.sin_port);
    }
    ~MockHttpServer() {
        if (listen_fd_ >= 0) {
            ::close(listen_fd_);
        }
    }
    MockHttpServer(const MockHttpServer&) = delete;
    MockHttpServer& operator=(const MockHttpServer&) = delete;

    int port() const {
        return port_;
    }
    bool received() const {
        return received_.load();
    }
    const std::string& request() const {
        return request_;
    }

    // Accept one connection (up to timeout_ms), capture the request, reply 200.
    void serve_one(int timeout_ms) {
        struct pollfd pfd;
        pfd.fd = listen_fd_;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (::poll(&pfd, 1, timeout_ms) <= 0) {
            return;
        }
        const int cfd = ::accept(listen_fd_, nullptr, nullptr);
        if (cfd < 0) {
            return;
        }
        char buf[2048];
        const ssize_t n = ::recv(cfd, buf, sizeof(buf) - 1, 0);
        if (n > 0) {
            request_.assign(buf, static_cast<std::size_t>(n));
            received_.store(true);
        }
        const char* resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        ::send(cfd, resp, std::strlen(resp), 0);
        ::close(cfd);
    }

  private:
    int listen_fd_ = -1;
    int port_ = 0;
    std::atomic<bool> received_{false};
    std::string request_;
};

void wait_for(const std::function<bool()>& done, int max_ms) {
    for (int i = 0; i * 10 < max_ms && !done(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

WebhookConfig one_endpoint(const std::string& url, const std::string& format) {
    WebhookConfig cfg;
    cfg.enabled = true;
    WebhookEndpoint ep;
    ep.url = url;
    ep.format = format;
    cfg.endpoints.push_back(ep);
    return cfg;
}

}  // namespace

TEST(WebhookNotifier, DeliversAlertToEndpoint) {
    MockHttpServer server;
    std::thread server_thread([&server] { server.serve_one(3000); });

    WebhookNotifier notifier(
        one_endpoint("http://127.0.0.1:" + std::to_string(server.port()) + "/hook", "generic"));
    notifier.start();
    notifier.enqueue("{\"alert\":\"test\"}");
    wait_for([&notifier] { return notifier.delivered_count() > 0; }, 3000);
    notifier.stop();
    server_thread.join();

    EXPECT_EQ(notifier.delivered_count(), 1u);
    EXPECT_TRUE(server.received());
    EXPECT_NE(server.request().find("POST /hook"), std::string::npos);
    EXPECT_NE(server.request().find("{\"alert\":\"test\"}"), std::string::npos);
}

TEST(WebhookNotifier, SlackFormatWrapsInTextField) {
    MockHttpServer server;
    std::thread server_thread([&server] { server.serve_one(3000); });

    WebhookNotifier notifier(
        one_endpoint("http://127.0.0.1:" + std::to_string(server.port()) + "/slack", "slack"));
    notifier.start();
    notifier.enqueue("{\"a\":1}");
    wait_for([&notifier] { return notifier.delivered_count() > 0; }, 3000);
    notifier.stop();
    server_thread.join();

    EXPECT_TRUE(server.received());
    EXPECT_NE(server.request().find("\"text\""), std::string::npos);
}

TEST(WebhookNotifier, HttpsEndpointIsSkipped) {
    WebhookNotifier notifier(one_endpoint("https://hooks.example.com/x", "generic"));
    EXPECT_FALSE(notifier.active());  // no usable (http) endpoints parsed
}

TEST(WebhookNotifier, DeadEndpointCountsFailureNotCrash) {
    WebhookNotifier notifier(one_endpoint("http://127.0.0.1:1/nope", "generic"));
    notifier.start();
    notifier.enqueue("{\"x\":1}");
    wait_for([&notifier] { return notifier.failed_count() > 0; }, 3000);
    notifier.stop();
    EXPECT_GE(notifier.failed_count(), 1u);
    EXPECT_EQ(notifier.delivered_count(), 0u);
}
