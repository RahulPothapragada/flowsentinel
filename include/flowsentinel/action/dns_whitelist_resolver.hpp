#pragma once

#include <condition_variable>
#include <cstddef>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace flowsentinel {
namespace action {

class NftablesController;

// Opt-in DNS-based whitelisting (DD-042). Periodically resolves a set of
// hostnames to IPv4 A records and pushes them into the controller's
// separate DNS-whitelist set. This is a security footgun — DNS is
// untrusted and a spoofed answer whitelists an attacker — so it runs only
// when hostnames are explicitly configured and never touches the static
// whitelist (which a SIGHUP reload owns).
class DnsWhitelistResolver {
  public:
    DnsWhitelistResolver(std::vector<std::string> hostnames, int refresh_seconds,
                         NftablesController& controller);
    ~DnsWhitelistResolver();
    DnsWhitelistResolver(const DnsWhitelistResolver&) = delete;
    DnsWhitelistResolver& operator=(const DnsWhitelistResolver&) = delete;

    // Spawn the refresh worker: an immediate resolve, then every
    // refresh_seconds. No-op if no hostnames configured.
    void start();
    void stop() noexcept;

    // Resolve all hostnames once and push the union to the controller.
    // Returns the number of resolved addresses. Exposed for tests.
    std::size_t resolve_once();

  private:
    void worker_main();

    std::vector<std::string> hostnames_;
    int refresh_seconds_;
    NftablesController& controller_;
    std::thread worker_;
    std::mutex mutex_;
    std::condition_variable cv_;
    bool stop_ = false;
};

}  // namespace action
}  // namespace flowsentinel
