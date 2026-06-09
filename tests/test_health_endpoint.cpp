#include <gtest/gtest.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <chrono>
#include <cstring>
#include <string>
#include <thread>

#include "flowsentinel/health/health_endpoint.hpp"

using flowsentinel::health::HealthEndpoint;
using flowsentinel::health::HealthError;
using flowsentinel::health::Stats;

namespace {

// Build a unique-ish per-test socket path under /tmp so concurrent
// tests don't collide.
std::string tmp_socket_path() {
    auto stamp = std::to_string(
        ::testing::UnitTest::GetInstance()->current_test_info()->result()->start_timestamp());
    return std::string("/tmp/flowsentinel_health_") + stamp + ".sock";
}

// Connect to a Unix socket and read all bytes until EOF or the buffer
// is full. Returns the response as a string.
std::string read_response(const std::string& path) {
    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return {};
    }
    ::sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, path.c_str(), sizeof(addr.sun_path) - 1);
    if (::connect(fd, reinterpret_cast<::sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return {};
    }
    std::string out;
    char buf[256];
    while (true) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n <= 0) {
            break;
        }
        out.append(buf, static_cast<std::size_t>(n));
    }
    ::close(fd);
    return out;
}

}  // namespace

class HealthEndpointTest : public ::testing::Test {
  protected:
    std::string path;

    void SetUp() override {
        path = tmp_socket_path();
        ::unlink(path.c_str());
    }
    void TearDown() override {
        ::unlink(path.c_str());
    }
};

TEST_F(HealthEndpointTest, StartListenServesResponse) {
    Stats stats;
    stats.packets.store(42, std::memory_order_relaxed);
    stats.alerts.store(3, std::memory_order_relaxed);
    stats.malformed.store(1, std::memory_order_relaxed);

    HealthEndpoint ep(path, stats);
    ASSERT_NO_THROW(ep.start());

    const std::string response = read_response(path);
    EXPECT_FALSE(response.empty()) << "no response from health endpoint";
    EXPECT_NE(response.find("\"status\":\"alive\""), std::string::npos) << response;
    EXPECT_NE(response.find("\"packets\":42"), std::string::npos) << response;
    EXPECT_NE(response.find("\"alerts\":3"), std::string::npos) << response;
    EXPECT_NE(response.find("\"malformed\":1"), std::string::npos) << response;

    ep.stop();
}

TEST_F(HealthEndpointTest, MultipleSequentialClientsAreServed) {
    Stats stats;
    HealthEndpoint ep(path, stats);
    ASSERT_NO_THROW(ep.start());

    for (int i = 0; i < 5; ++i) {
        stats.packets.store(static_cast<std::uint64_t>(i), std::memory_order_relaxed);
        const std::string response = read_response(path);
        EXPECT_NE(response.find("\"packets\":" + std::to_string(i)), std::string::npos)
            << "iteration " << i << ": " << response;
    }

    ep.stop();
}

TEST_F(HealthEndpointTest, StopIsIdempotentAndDestructorWorks) {
    Stats stats;
    HealthEndpoint ep(path, stats);
    ASSERT_NO_THROW(ep.start());

    ep.stop();
    ep.stop();  // second call must be a no-op
    // Destructor also calls stop — that's the next sequence point.
}

TEST_F(HealthEndpointTest, BindFailsForExistingNonSocketPath) {
    // Create a regular file at the path; bind() should fail with EADDRINUSE
    // because unlink() removes it, and then... actually unlink will succeed
    // on a regular file. The test below verifies behaviour for a path the
    // process can't access at all.
    Stats stats;
    // /proc/1 is not writeable for non-root users; binding here must fail.
    HealthEndpoint ep("/proc/1/should_not_be_creatable.sock", stats);
    EXPECT_THROW(ep.start(), HealthError);
}
