#include <arpa/inet.h>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#include "flowsentinel/intel/threat_intel_loader.hpp"

using flowsentinel::core::IpV4Addr;
using flowsentinel::core::ThreatIntelConfig;
using flowsentinel::intel::ThreatIntelLoader;

namespace {

std::string tmp_path() {
    return std::string("/tmp/flowsentinel_intel_") +
           ::testing::UnitTest::GetInstance()->current_test_info()->name() + ".txt";
}

void write_file(const std::string& path, const std::string& content) {
    std::ofstream out(path.c_str(), std::ios::trunc);
    out << content;
}

ThreatIntelConfig one_source(const std::string& src) {
    ThreatIntelConfig c;
    c.enabled = true;
    c.refresh_seconds = 3600;
    c.sources.push_back(src);
    return c;
}

// Serves one HTTP request with a fixed body, on an ephemeral loopback port.
class MockFeedServer {
  public:
    MockFeedServer() {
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
    ~MockFeedServer() {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }
    MockFeedServer(const MockFeedServer&) = delete;
    MockFeedServer& operator=(const MockFeedServer&) = delete;

    int port() const {
        return port_;
    }

    void serve_one(const std::string& body, int timeout_ms) {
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
        char buf[1024];
        (void)::recv(cfd, buf, sizeof(buf), 0);
        std::string resp = "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) +
                           "\r\nConnection: close\r\n\r\n" + body;
        (void)::send(cfd, resp.data(), resp.size(), 0);
        ::close(cfd);
    }

  private:
    int fd_ = -1;
    int port_ = 0;
};

}  // namespace

TEST(ThreatIntelLoader, LoadsIpsFromFileSkipsCidrAndComments) {
    const std::string path = tmp_path();
    write_file(path,
               "# a comment\n"
               "10.1.2.3\n"
               "  5.6.7.8   \n"
               "192.168.0.0/16   ; inline comment\n"
               "not-an-ip\n"
               "203.0.113.9\n"
               "\n");
    std::vector<IpV4Addr> blocked;
    ThreatIntelLoader loader(one_source(path), [&blocked](IpV4Addr ip) { blocked.push_back(ip); });

    EXPECT_EQ(loader.load_once(), 3u);
    ASSERT_EQ(blocked.size(), 3u);
    EXPECT_EQ(blocked[0], 0x0A010203u);  // 10.1.2.3
    EXPECT_EQ(blocked[1], 0x05060708u);  // 5.6.7.8
    EXPECT_EQ(blocked[2], 0xCB007109u);  // 203.0.113.9
    EXPECT_EQ(loader.blocked_count(), 3u);
    EXPECT_EQ(loader.skipped_count(), 2u);  // one CIDR + one malformed
    std::remove(path.c_str());
}

TEST(ThreatIntelLoader, MissingFileIsHandledGracefully) {
    std::vector<IpV4Addr> blocked;
    ThreatIntelLoader loader(one_source("/tmp/flowsentinel_intel_absent_xyz.txt"),
                             [&blocked](IpV4Addr ip) { blocked.push_back(ip); });
    EXPECT_EQ(loader.load_once(), 0u);
    EXPECT_TRUE(blocked.empty());
}

TEST(ThreatIntelLoader, FetchesFromHttpSource) {
    MockFeedServer server;
    std::thread server_thread([&server] { server.serve_one("1.2.3.4\n5.6.7.8\n", 3000); });

    std::vector<IpV4Addr> blocked;
    ThreatIntelLoader loader(
        one_source("http://127.0.0.1:" + std::to_string(server.port()) + "/feed"),
        [&blocked](IpV4Addr ip) { blocked.push_back(ip); });

    const std::size_t n = loader.load_once();
    server_thread.join();

    EXPECT_EQ(n, 2u);
    ASSERT_EQ(blocked.size(), 2u);
    EXPECT_EQ(blocked[0], 0x01020304u);  // 1.2.3.4
}
