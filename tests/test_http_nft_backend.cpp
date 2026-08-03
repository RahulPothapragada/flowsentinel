#include <arpa/inet.h>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstring>
#include <string>
#include <thread>

#include "flowsentinel/action/http_nft_backend.hpp"

using flowsentinel::action::HttpNftBackend;
using flowsentinel::core::IpV4Addr;

namespace {

// Accepts one connection, captures the request, replies 200.
class CaptureServer {
  public:
    CaptureServer() {
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in addr;
        std::memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        ::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        ::listen(fd_, 1);
        socklen_t len = sizeof(addr);
        ::getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &len);
        port_ = ::ntohs(addr.sin_port);
    }
    ~CaptureServer() {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }
    CaptureServer(const CaptureServer&) = delete;
    CaptureServer& operator=(const CaptureServer&) = delete;

    int port() const {
        return port_;
    }
    const std::string& request() const {
        return request_;
    }

    void serve_one(int timeout_ms) {
        struct pollfd pfd;
        pfd.fd = fd_;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (::poll(&pfd, 1, timeout_ms) <= 0) {
            return;
        }
        const int cfd = ::accept(fd_, nullptr, nullptr);
        if (cfd < 0) {
            return;
        }
        char buf[2048];
        const ssize_t n = ::recv(cfd, buf, sizeof(buf) - 1, 0);
        if (n > 0) {
            request_.assign(buf, static_cast<std::size_t>(n));
        }
        const char* resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        (void)::send(cfd, resp, std::strlen(resp), 0);
        ::close(cfd);
    }

  private:
    int fd_ = -1;
    int port_ = 0;
    std::string request_;
};

std::string url_for(int port) {
    return "http://127.0.0.1:" + std::to_string(port) + "/enforce";
}

}  // namespace

TEST(HttpNftBackend, AddElementPostsBanAction) {
    CaptureServer server;
    std::thread t([&server] { server.serve_one(3000); });
    HttpNftBackend backend(url_for(server.port()));
    const bool ok = backend.add_element("mytable", "myset", 0x0A010203u, 300);  // 10.1.2.3
    t.join();

    EXPECT_TRUE(ok);
    EXPECT_NE(server.request().find("POST /enforce"), std::string::npos);
    EXPECT_NE(server.request().find("\"action\":\"ban\""), std::string::npos);
    EXPECT_NE(server.request().find("10.1.2.3"), std::string::npos);
    EXPECT_NE(server.request().find("300"), std::string::npos);
}

TEST(HttpNftBackend, RemoveElementPostsUnbanAction) {
    CaptureServer server;
    std::thread t([&server] { server.serve_one(3000); });
    HttpNftBackend backend(url_for(server.port()));
    const bool ok = backend.remove_element("t", "s", 0x0A010203u);
    t.join();

    EXPECT_TRUE(ok);
    EXPECT_NE(server.request().find("\"action\":\"unban\""), std::string::npos);
    EXPECT_NE(server.request().find("10.1.2.3"), std::string::npos);
}

TEST(HttpNftBackend, InvalidUrlFailsBootstrapAndOps) {
    HttpNftBackend backend("https://cloud.example.com/x");  // https unsupported
    EXPECT_FALSE(backend.bootstrap("t", "s"));
    EXPECT_FALSE(backend.add_element("t", "s", 0x01020304u, 60));
    EXPECT_FALSE(backend.remove_element("t", "s", 0x01020304u));
}
