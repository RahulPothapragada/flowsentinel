#include <arpa/inet.h>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <random>
#include <string>
#include <thread>

#include "flowsentinel/core/logger.hpp"
#include "flowsentinel/observability/prometheus_exporter.hpp"

using flowsentinel::core::LoggingConfig;
using flowsentinel::observability::MetricsSnapshot;
using flowsentinel::observability::PrometheusError;
using flowsentinel::observability::PrometheusExporter;

namespace {

class PrometheusExporterTest : public ::testing::Test {
  protected:
    void SetUp() override {
        LoggingConfig lcfg;
        lcfg.level = "error";
        lcfg.file = "";
        lcfg.syslog = false;
        flowsentinel::core::init_logger(lcfg);
    }
    void TearDown() override {
        flowsentinel::core::shutdown_logger();
    }

    // Pick a random ephemeral port in the 30000-40000 range. Concurrent
    // test runs almost never collide.
    int pick_port() {
        std::mt19937 rng(static_cast<std::uint32_t>(::time(nullptr)));
        return 30000 + static_cast<int>(rng() % 10000);
    }
};

MetricsSnapshot sample_snapshot() {
    MetricsSnapshot s{};
    s.packets_total = 100;
    s.icmp_packets = 50;
    s.tcp_packets = 30;
    s.udp_packets = 15;
    s.sctp_packets = 5;
    s.icmp_flood_alerts = 7;
    s.syn_flood_alerts = 3;
    s.icmp_tracked_sources = 4;
    s.mitigation_dry_run = 7;
    s.mitigation_enforced = 0;
    s.reload_count = 2;
    s.tcp_rsts_seen = 42;
    return s;
}

std::string http_get(const std::string& host, int port, const std::string& path) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return {};
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = ::htons(static_cast<std::uint16_t>(port));
    ::inet_pton(AF_INET, host.c_str(), &addr.sin_addr);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return {};
    }
    const std::string req =
        "GET " + path + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ::send(fd, req.data(), req.size(), 0);
    std::string resp;
    char buf[2048];
    while (true) {
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) {
            break;
        }
        resp.append(buf, static_cast<std::size_t>(n));
    }
    ::close(fd);
    return resp;
}

}  // namespace

TEST_F(PrometheusExporterTest, RenderProducesExpectedMetricNames) {
    PrometheusExporter exp("127.0.0.1", pick_port(), []() { return sample_snapshot(); });
    const std::string body = exp.render();
    // Spot-check that every metric family is present.
    EXPECT_NE(body.find("flowsentinel_packets_total"), std::string::npos);
    EXPECT_NE(body.find("flowsentinel_alerts_total"), std::string::npos);
    EXPECT_NE(body.find("flowsentinel_mitigation_total"), std::string::npos);
    EXPECT_NE(body.find("flowsentinel_reloads_total"), std::string::npos);
    EXPECT_NE(body.find("flowsentinel_tracked_sources"), std::string::npos);
    EXPECT_NE(body.find("flowsentinel_untracked_overflow_total"), std::string::npos);
    EXPECT_NE(body.find("flowsentinel_malformed_packets_total"), std::string::npos);
    EXPECT_NE(body.find("flowsentinel_bytes_total"), std::string::npos);
    EXPECT_NE(body.find("flowsentinel_tcp_rsts_total"), std::string::npos);
    EXPECT_NE(body.find("flowsentinel_uptime_seconds"), std::string::npos);
}

TEST_F(PrometheusExporterTest, RenderEmitsHelpAndTypeLines) {
    PrometheusExporter exp("127.0.0.1", pick_port(), []() { return sample_snapshot(); });
    const std::string body = exp.render();
    EXPECT_NE(body.find("# HELP flowsentinel_packets_total"), std::string::npos);
    EXPECT_NE(body.find("# TYPE flowsentinel_packets_total counter"), std::string::npos);
    EXPECT_NE(body.find("# TYPE flowsentinel_tracked_sources gauge"), std::string::npos);
}

TEST_F(PrometheusExporterTest, RenderEmbedsValuesFromSnapshot) {
    PrometheusExporter exp("127.0.0.1", pick_port(), []() { return sample_snapshot(); });
    const std::string body = exp.render();
    EXPECT_NE(body.find("flowsentinel_packets_total{protocol=\"icmp\"} 50"), std::string::npos);
    EXPECT_NE(body.find("flowsentinel_packets_total{protocol=\"tcp\"} 30"), std::string::npos);
    EXPECT_NE(body.find("flowsentinel_alerts_total{detector=\"icmp_flood\"} 7"), std::string::npos);
    EXPECT_NE(body.find("flowsentinel_mitigation_total{outcome=\"dry-run\"} 7"), std::string::npos);
    EXPECT_NE(body.find("flowsentinel_reloads_total{result=\"ok\"} 2"), std::string::npos);
    EXPECT_NE(body.find("flowsentinel_tcp_rsts_total 42"), std::string::npos);
}

TEST_F(PrometheusExporterTest, EndToEndScrapeOverTcpReturns200WithMetricsBody) {
    const int port = pick_port();
    PrometheusExporter exp("127.0.0.1", port, []() { return sample_snapshot(); });
    exp.start();
    // Give the listener thread a moment to call accept().
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    const std::string resp = http_get("127.0.0.1", port, "/metrics");
    ASSERT_FALSE(resp.empty());
    EXPECT_NE(resp.find("HTTP/1.1 200 OK"), std::string::npos);
    EXPECT_NE(resp.find("Content-Type: text/plain"), std::string::npos);
    EXPECT_NE(resp.find("flowsentinel_packets_total"), std::string::npos);
    EXPECT_NE(resp.find("flowsentinel_alerts_total{detector=\"icmp_flood\"} 7"), std::string::npos);
    exp.stop();
}

TEST_F(PrometheusExporterTest, ScrapeOfUnknownPathReturns404) {
    const int port = pick_port();
    PrometheusExporter exp("127.0.0.1", port, []() { return sample_snapshot(); });
    exp.start();
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    const std::string resp = http_get("127.0.0.1", port, "/does-not-exist");
    EXPECT_NE(resp.find("HTTP/1.1 404 Not Found"), std::string::npos);
    exp.stop();
}

TEST_F(PrometheusExporterTest, PostMethodIsRejectedWith405) {
    const int port = pick_port();
    PrometheusExporter exp("127.0.0.1", port, []() { return sample_snapshot(); });
    exp.start();
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = ::htons(static_cast<std::uint16_t>(port));
    ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    const std::string req =
        "POST /metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: "
        "close\r\n\r\n";
    ::send(fd, req.data(), req.size(), 0);
    char buf[1024];
    const ssize_t n = ::recv(fd, buf, sizeof(buf) - 1, 0);
    ASSERT_GT(n, 0);
    buf[n] = '\0';
    EXPECT_NE(std::string(buf).find("HTTP/1.1 405"), std::string::npos);
    ::close(fd);
    exp.stop();
}

TEST_F(PrometheusExporterTest, InvalidBindAddressThrows) {
    PrometheusExporter exp("not-an-ip", pick_port(), []() { return sample_snapshot(); });
    EXPECT_THROW(exp.start(), PrometheusError);
}

TEST_F(PrometheusExporterTest, StopIsIdempotent) {
    PrometheusExporter exp("127.0.0.1", pick_port(), []() { return sample_snapshot(); });
    exp.start();
    exp.stop();
    exp.stop();  // must be safe
}
