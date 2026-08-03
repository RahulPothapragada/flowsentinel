#pragma once

#include <cstdint>
#include <mutex>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

#include "flowsentinel/core/types.hpp"

namespace flowsentinel {
namespace action {

class BanStoreError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

// One active ban: source IP (host byte order) and the unix-epoch second
// at which it expires.
struct BanEntry {
    core::IpV4Addr ip;
    std::int64_t expiry_epoch;
};

// Thread-safe registry of active bans with optional durable JSON
// persistence. The NftablesController records each enforced block here;
// on startup it reloads the file, drops expired entries, and re-applies
// the survivors so bans outlive a daemon restart or a flushed ruleset
// (DD-037). The registry is clock-free — every time value is supplied by
// the caller, which keeps it trivially testable. With an empty
// state_file it is in-memory only and save()/load() are no-ops.
class BanRegistry {
  public:
    explicit BanRegistry(std::string state_file = std::string());

    // Insert or refresh a ban that expires at `expiry_epoch` (in-memory
    // only; call save() to persist).
    void record(core::IpV4Addr ip, std::int64_t expiry_epoch);

    // Remove a ban. Returns true if it was present (in-memory only).
    bool remove(core::IpV4Addr ip);

    // Drop entries with expiry_epoch <= now_epoch, returning how many
    // were dropped (in-memory only).
    std::size_t prune(std::int64_t now_epoch);

    // Snapshot of entries still active at now_epoch, sorted by IP ascending.
    std::vector<BanEntry> list(std::int64_t now_epoch) const;

    // Current entry count (including any not-yet-pruned expired ones).
    std::size_t size() const;

    // Load entries from the state file (if configured and present),
    // replacing the in-memory set. Does not prune. Returns loaded count.
    // A present-but-malformed file throws BanStoreError; a missing file
    // is not an error (first run).
    std::size_t load();

    // Atomically persist the current entries (temp file + rename).
    void save() const;

  private:
    void save_locked() const;

    std::string state_file_;
    mutable std::mutex mutex_;
    std::unordered_map<core::IpV4Addr, std::int64_t> bans_;
};

}  // namespace action
}  // namespace flowsentinel
