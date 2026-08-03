#include "flowsentinel/intel/threat_intel_loader.hpp"

#include <arpa/inet.h>

#include <cctype>
#include <chrono>
#include <fstream>
#include <sstream>
#include <utility>

#include "flowsentinel/core/log.hpp"
#include "flowsentinel/util/http_client.hpp"

namespace flowsentinel {
namespace intel {

namespace {

constexpr int kHttpTimeoutMs = 5000;

std::string strip(const std::string& s) {
    std::string::size_type b = 0;
    std::string::size_type e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b])) != 0) {
        ++b;
    }
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1])) != 0) {
        --e;
    }
    return s.substr(b, e - b);
}

bool read_file(const std::string& path, std::string& out) {
    std::ifstream in(path.c_str(), std::ios::binary);
    if (!in.is_open()) {
        return false;
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    out = ss.str();
    return true;
}

}  // namespace

ThreatIntelLoader::ThreatIntelLoader(const core::ThreatIntelConfig& cfg, BlockFn block_fn)
    : cfg_(cfg), block_fn_(std::move(block_fn)) {}

ThreatIntelLoader::~ThreatIntelLoader() {
    stop();
}

void ThreatIntelLoader::start() {
    if (!cfg_.enabled || cfg_.sources.empty() || worker_.joinable()) {
        return;
    }
    worker_ = std::thread(&ThreatIntelLoader::worker_main, this);
}

void ThreatIntelLoader::stop() noexcept {
    {
        std::lock_guard<std::mutex> lk(mutex_);
        stop_ = true;
    }
    cv_.notify_all();
    if (worker_.joinable()) {
        worker_.join();
    }
}

std::size_t ThreatIntelLoader::ingest(const std::string& content) {
    std::size_t blocked = 0;
    std::istringstream stream(content);
    std::string raw;
    while (std::getline(stream, raw)) {
        const std::string::size_type comment = raw.find_first_of("#;");
        if (comment != std::string::npos) {
            raw = raw.substr(0, comment);
        }
        const std::string line = strip(raw);
        if (line.empty()) {
            continue;
        }
        if (line.find('/') != std::string::npos) {
            // CIDR block — the nft/xdp set holds host addresses. Count + skip.
            skipped_.fetch_add(1, std::memory_order_relaxed);
            continue;
        }
        in_addr addr;
        if (::inet_pton(AF_INET, line.c_str(), &addr) != 1) {
            skipped_.fetch_add(1, std::memory_order_relaxed);
            continue;
        }
        const core::IpV4Addr ip = ::ntohl(addr.s_addr);
        if (block_fn_) {
            block_fn_(ip);
        }
        ++blocked;
    }
    blocked_.fetch_add(blocked, std::memory_order_relaxed);
    return blocked;
}

std::size_t ThreatIntelLoader::load_source(const std::string& source) {
    std::string content;
    if (source.compare(0, 7, "http://") == 0) {
        std::string host;
        std::string path;
        int port = 0;
        if (!util::parse_http_url(source, host, port, path)) {
            log::warn("threat_intel: bad source URL '{}'", source);
            return 0;
        }
        util::HttpResponse resp;
        if (!util::http_request("GET", host, port, path, "", kHttpTimeoutMs, resp) ||
            resp.status < 200 || resp.status >= 300) {
            log::warn("threat_intel: fetch failed for '{}' (status {})", source, resp.status);
            return 0;
        }
        content = resp.body;
    } else if (!read_file(source, content)) {
        log::warn("threat_intel: cannot read source file '{}'", source);
        return 0;
    }
    return ingest(content);
}

std::size_t ThreatIntelLoader::load_once() {
    std::size_t total = 0;
    for (const std::string& src : cfg_.sources) {
        total += load_source(src);
    }
    log::info("threat_intel: loaded {} address(es) from {} source(s), {} skipped (cidr/invalid)",
              total, cfg_.sources.size(), skipped_count());
    return total;
}

void ThreatIntelLoader::worker_main() {
    for (;;) {
        load_once();
        std::unique_lock<std::mutex> lk(mutex_);
        cv_.wait_for(lk, std::chrono::seconds(cfg_.refresh_seconds), [this] { return stop_; });
        if (stop_) {
            return;
        }
    }
}

}  // namespace intel
}  // namespace flowsentinel
