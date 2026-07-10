#pragma once

#include <functional>
#include <string>

#include "flowsentinel/action/nft_backend.hpp"

namespace flowsentinel {
namespace action {

// nftables backend that shells out to `nft -f -` for every operation.
// Builds the nft script text in-process, pipes it through stdin, checks
// pclose() exit status.
//
// Pros: portable to any host with the nft binary on PATH; output is
// directly debuggable with the shell. Bootstrap with the full
// "add rule ip saddr @set drop" expression is mechanically simple here
// because nft does the expression-to-netlink translation.
//
// Cons: fork+execve per call. ~50 µs of fixed overhead. At edge-triggered
// alert rates this is irrelevant; at sustained high-alert rates it shows.
// See DD-025 for when to prefer the netlink backend.
//
// The script runner is injectable for tests: the default is a popen-
// based implementation, but unit tests pass a lambda that captures the
// emitted script and returns a deterministic success/failure code.
class ShellNftBackend : public NftBackend {
  public:
    using Runner = std::function<bool(const std::string&)>;

    // Production constructor: uses popen("nft -f - 2>&1").
    ShellNftBackend();

    // Test constructor: caller supplies the script runner.
    explicit ShellNftBackend(Runner runner);

    bool bootstrap(const std::string& table, const std::string& set_name) override;
    bool add_element(const std::string& table, const std::string& set_name, core::IpV4Addr ip,
                     std::uint32_t timeout_seconds) override;
    bool remove_element(const std::string& table, const std::string& set_name,
                        core::IpV4Addr ip) override;
    const char* name() const noexcept override {
        return "shell";
    }

  private:
    Runner runner_;
};

}  // namespace action
}  // namespace flowsentinel
