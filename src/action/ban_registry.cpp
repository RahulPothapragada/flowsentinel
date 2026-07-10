#include "flowsentinel/action/ban_registry.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <nlohmann/json.hpp>
#include <utility>

#include "flowsentinel/core/log.hpp"

namespace flowsentinel {
namespace action {
namespace {

using json = nlohmann::json;

// host-order IPv4 -> dotted string. Empty string on failure.
std::string ip_to_string(core::IpV4Addr host_order) {
    in_addr addr;
    addr.s_addr = ::htonl(host_order);
    char buf[INET_ADDRSTRLEN];
    if (::inet_ntop(AF_INET, &addr, buf, sizeof(buf)) == nullptr) {
        return std::string();
    }
    return std::string(buf);
}

// dotted string -> host-order IPv4. false on malformed input.
bool string_to_ip(const std::string& s, core::IpV4Addr& out) {
    in_addr addr;
    if (::inet_pton(AF_INET, s.c_str(), &addr) != 1) {
        return false;
    }
    out = ::ntohl(addr.s_addr);
    return true;
}

}  // namespace

BanRegistry::BanRegistry(std::string state_file) : state_file_(std::move(state_file)) {}

// record/remove/prune mutate in-memory state only. Persistence is
// explicit via save() so the caller controls flush cadence — the
// NftablesController records per block (cheap, no I/O on the block path)
// and flushes on bootstrap and on its periodic status tick, so a flood
// of blocked IPs never turns into a disk write per IP (DD-037).
void BanRegistry::record(core::IpV4Addr ip, std::int64_t expiry_epoch) {
    std::lock_guard<std::mutex> lk(mutex_);
    bans_[ip] = expiry_epoch;
}

bool BanRegistry::remove(core::IpV4Addr ip) {
    std::lock_guard<std::mutex> lk(mutex_);
    return bans_.erase(ip) != 0;
}

std::size_t BanRegistry::prune(std::int64_t now_epoch) {
    std::lock_guard<std::mutex> lk(mutex_);
    std::size_t dropped = 0;
    for (auto it = bans_.begin(); it != bans_.end();) {
        if (it->second <= now_epoch) {
            it = bans_.erase(it);
            ++dropped;
        } else {
            ++it;
        }
    }
    return dropped;
}

std::vector<BanEntry> BanRegistry::list(std::int64_t now_epoch) const {
    std::lock_guard<std::mutex> lk(mutex_);
    std::vector<BanEntry> out;
    out.reserve(bans_.size());
    for (const auto& kv : bans_) {
        if (kv.second > now_epoch) {
            BanEntry e;
            e.ip = kv.first;
            e.expiry_epoch = kv.second;
            out.push_back(e);
        }
    }
    std::sort(out.begin(), out.end(),
              [](const BanEntry& lhs, const BanEntry& rhs) { return lhs.ip < rhs.ip; });
    return out;
}

std::size_t BanRegistry::size() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return bans_.size();
}

std::size_t BanRegistry::load() {
    std::lock_guard<std::mutex> lk(mutex_);
    if (state_file_.empty()) {
        return 0;
    }
    std::ifstream in(state_file_.c_str());
    if (!in.is_open()) {
        return 0;  // No file yet is not an error — first run.
    }
    json root;
    try {
        in >> root;
    } catch (const json::parse_error& e) {
        throw BanStoreError(std::string("ban state file parse error: ") + e.what());
    }
    if (!root.is_object() || !root.contains("bans") || !root["bans"].is_array()) {
        throw BanStoreError("ban state file missing 'bans' array");
    }
    bans_.clear();
    for (const auto& item : root["bans"]) {
        if (!item.is_object() || !item.contains("ip") || !item.contains("expiry")) {
            continue;  // skip a malformed row rather than fail the whole load
        }
        core::IpV4Addr ip = 0;
        if (!item["ip"].is_string() || !string_to_ip(item["ip"].get<std::string>(), ip)) {
            continue;
        }
        if (!item["expiry"].is_number_integer()) {
            continue;
        }
        bans_[ip] = item["expiry"].get<std::int64_t>();
    }
    return bans_.size();
}

void BanRegistry::save() const {
    std::lock_guard<std::mutex> lk(mutex_);
    save_locked();
}

void BanRegistry::save_locked() const {
    if (state_file_.empty()) {
        return;
    }
    json arr = json::array();
    for (const auto& kv : bans_) {
        json e;
        e["ip"] = ip_to_string(kv.first);
        e["expiry"] = kv.second;
        arr.push_back(e);
    }
    json root;
    root["bans"] = arr;

    // Atomic write: dump to a temp file, then rename over the target so a
    // crash mid-write can never leave a truncated state file.
    const std::string tmp = state_file_ + ".tmp";
    {
        std::ofstream out(tmp.c_str(), std::ios::trunc);
        if (!out.is_open()) {
            log::warn("ban registry: cannot open temp state file {}", tmp);
            return;
        }
        out << root.dump(2);
        out.flush();
    }
    if (std::rename(tmp.c_str(), state_file_.c_str()) != 0) {
        log::warn("ban registry: atomic rename {} -> {} failed", tmp, state_file_);
        std::remove(tmp.c_str());
    }
}

}  // namespace action
}  // namespace flowsentinel
