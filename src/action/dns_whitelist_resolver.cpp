#include "flowsentinel/action/dns_whitelist_resolver.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <chrono>
#include <cstring>
#include <utility>

#include "flowsentinel/action/nftables_controller.hpp"
#include "flowsentinel/core/log.hpp"
#include "flowsentinel/core/types.hpp"

namespace flowsentinel {
namespace action {

DnsWhitelistResolver::DnsWhitelistResolver(std::vector<std::string> hostnames, int refresh_seconds,
                                           NftablesController& controller)
    : hostnames_(std::move(hostnames)),
      refresh_seconds_(refresh_seconds > 0 ? refresh_seconds : 300),
      controller_(controller) {}

DnsWhitelistResolver::~DnsWhitelistResolver() {
    stop();
}

void DnsWhitelistResolver::start() {
    if (hostnames_.empty() || worker_.joinable()) {
        return;
    }
    worker_ = std::thread(&DnsWhitelistResolver::worker_main, this);
}

void DnsWhitelistResolver::stop() noexcept {
    {
        std::lock_guard<std::mutex> lk(mutex_);
        stop_ = true;
    }
    cv_.notify_all();
    if (worker_.joinable()) {
        worker_.join();
    }
}

std::size_t DnsWhitelistResolver::resolve_once() {
    std::vector<core::IpV4Addr> ips;
    for (const std::string& host : hostnames_) {
        addrinfo hints;
        std::memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        if (::getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || res == nullptr) {
            log::warn("dns whitelist: could not resolve '{}'", host);
            continue;
        }
        for (addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
            if (ai->ai_family != AF_INET || ai->ai_addr == nullptr) {
                continue;
            }
            // memcpy rather than a sockaddr* -> sockaddr_in* cast to stay
            // clear of -Wcast-align; ai_family == AF_INET guarantees the
            // storage is a sockaddr_in.
            sockaddr_in sin;
            std::memcpy(&sin, ai->ai_addr, sizeof(sin));
            ips.push_back(::ntohl(sin.sin_addr.s_addr));
        }
        ::freeaddrinfo(res);
    }
    controller_.reconfigure_dns_whitelist(ips);
    log::info("dns whitelist: resolved {} address(es) from {} hostname(s)", ips.size(),
              hostnames_.size());
    return ips.size();
}

void DnsWhitelistResolver::worker_main() {
    for (;;) {
        resolve_once();
        std::unique_lock<std::mutex> lk(mutex_);
        cv_.wait_for(lk, std::chrono::seconds(refresh_seconds_), [this] { return stop_; });
        if (stop_) {
            return;
        }
    }
}

}  // namespace action
}  // namespace flowsentinel
