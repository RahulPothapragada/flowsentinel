#include "flowsentinel/action/shell_nft_backend.hpp"

#include <cstdio>
#include <utility>

namespace flowsentinel {
namespace action {

namespace {

void format_ipv4(core::IpV4Addr addr, char* buf, std::size_t bufsize) noexcept {
    std::snprintf(buf, bufsize, "%u.%u.%u.%u", (addr >> 24) & 0xff, (addr >> 16) & 0xff,
                  (addr >> 8) & 0xff, addr & 0xff);
}

bool default_runner(const std::string& script) {
    FILE* pipe = ::popen("nft -f - 2>&1", "w");
    if (pipe == nullptr) {
        return false;
    }
    const std::size_t written = std::fwrite(script.data(), 1, script.size(), pipe);
    const int rc = ::pclose(pipe);
    if (written != script.size()) {
        return false;
    }
    return rc == 0;
}

}  // namespace

ShellNftBackend::ShellNftBackend() : runner_(&default_runner) {}

ShellNftBackend::ShellNftBackend(Runner runner) : runner_(std::move(runner)) {}

bool ShellNftBackend::bootstrap(const std::string& table, const std::string& set_name) {
    // `add table` and `add set` are idempotent in nft. `add rule` is
    // NOT — every call appends a new rule. We flush the chain right
    // before re-adding the rule so re-running bootstrap stays a no-op.
    std::string script;
    script.reserve(256);
    script += "add table ip " + table + "\n";
    script += "add chain ip " + table + " input { type filter hook input priority filter; }\n";
    script += "add set ip " + table + " " + set_name + " { type ipv4_addr; flags timeout; }\n";
    script += "flush chain ip " + table + " input\n";
    script += "add rule ip " + table + " input ip saddr @" + set_name + " drop\n";
    try {
        return runner_(script);
    } catch (...) {
        return false;
    }
}

bool ShellNftBackend::add_element(const std::string& table, const std::string& set_name,
                                  core::IpV4Addr ip, std::uint32_t timeout_seconds) {
    char ip_buf[16];
    format_ipv4(ip, ip_buf, sizeof(ip_buf));
    char script[160];
    std::snprintf(script, sizeof(script), "add element ip %s %s { %s timeout %us }\n",
                  table.c_str(), set_name.c_str(), ip_buf, timeout_seconds);
    try {
        return runner_(script);
    } catch (...) {
        return false;
    }
}

bool ShellNftBackend::remove_element(const std::string& table, const std::string& set_name,
                                     core::IpV4Addr ip) {
    char ip_buf[16];
    format_ipv4(ip, ip_buf, sizeof(ip_buf));
    char script[160];
    std::snprintf(script, sizeof(script), "delete element ip %s %s { %s }\n", table.c_str(),
                  set_name.c_str(), ip_buf);
    try {
        return runner_(script);
    } catch (...) {
        return false;
    }
}

}  // namespace action
}  // namespace flowsentinel
