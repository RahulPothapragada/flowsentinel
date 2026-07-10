#include "flowsentinel/action/http_nft_backend.hpp"

#include <arpa/inet.h>

#include <nlohmann/json.hpp>

#include "flowsentinel/core/log.hpp"
#include "flowsentinel/util/http_client.hpp"

namespace flowsentinel {
namespace action {

namespace {

using json = nlohmann::json;

constexpr int kTimeoutMs = 3000;

std::string ip_to_string(core::IpV4Addr host_order) {
    in_addr addr;
    addr.s_addr = ::htonl(host_order);
    char buf[INET_ADDRSTRLEN];
    if (::inet_ntop(AF_INET, &addr, buf, sizeof(buf)) == nullptr) {
        return std::string();
    }
    return std::string(buf);
}

}  // namespace

HttpNftBackend::HttpNftBackend(const std::string& endpoint_url) {
    valid_ = util::parse_http_url(endpoint_url, host_, port_, path_);
    if (!valid_) {
        log::error("http backend: invalid endpoint URL '{}' (http:// only)", endpoint_url);
    }
}

bool HttpNftBackend::post_action(const std::string& body) {
    if (!valid_) {
        return false;
    }
    util::HttpResponse resp;
    return util::http_request("POST", host_, port_, path_, body, kTimeoutMs, resp) &&
           resp.status >= 200 && resp.status < 300;
}

bool HttpNftBackend::bootstrap(const std::string& table, const std::string& set_name) {
    // A misconfigured endpoint (unparseable URL) fails startup like any
    // other backend. But an endpoint that is merely *unreachable* right
    // now should not stop the daemon from booting — edge/cloud
    // enforcement should degrade to "retry on the next block", so a
    // failed bootstrap POST is logged, not fatal.
    if (!valid_) {
        return false;
    }
    json j;
    j["action"] = "bootstrap";
    j["table"] = table;
    j["set"] = set_name;
    if (!post_action(j.dump())) {
        log::warn("http backend: bootstrap POST to {}:{}{} failed; continuing", host_, port_,
                  path_);
    }
    return true;
}

bool HttpNftBackend::add_element(const std::string& table, const std::string& set_name,
                                 core::IpV4Addr ip, std::uint32_t timeout_seconds) {
    json j;
    j["action"] = "ban";
    j["table"] = table;
    j["set"] = set_name;
    j["ip"] = ip_to_string(ip);
    j["timeout_seconds"] = timeout_seconds;
    return post_action(j.dump());
}

bool HttpNftBackend::remove_element(const std::string& table, const std::string& set_name,
                                    core::IpV4Addr ip) {
    json j;
    j["action"] = "unban";
    j["table"] = table;
    j["set"] = set_name;
    j["ip"] = ip_to_string(ip);
    return post_action(j.dump());
}

}  // namespace action
}  // namespace flowsentinel
