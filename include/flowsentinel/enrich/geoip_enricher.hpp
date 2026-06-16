#pragma once

#include <cstdint>
#include <mutex>
#include <stdexcept>
#include <string>

#include "flowsentinel/core/types.hpp"

// Forward-declare libmaxminddb types so the public header doesn't pull
// <maxminddb.h> transitively.
struct MMDB_s;

namespace flowsentinel {
namespace enrich {

class GeoIpError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

// Compact info struct sized for stack use in AlertManager's hot path.
// Fields are filled where DB data is available; missing fields are left
// as empty C-strings ("") so the JSON emitter can treat them uniformly.
struct GeoIpInfo {
    char country_iso[8];  // e.g. "RU", "IN" — 2-letter ISO code (+NUL)
    char asn[16];         // e.g. "12345" — uint as decimal string (+NUL)
    char asn_org[80];     // e.g. "Reliance Jio Infocomm Limited" (+NUL)
};

// Wraps MaxMind GeoLite2 (or commercial GeoIP2) MMDB databases.
// Country DB → ISO country code. ASN DB → ASN number + org name.
// Either DB is optional; missing files just mean the corresponding
// fields stay empty in lookups.
//
// Thread safety: libmaxminddb's MMDB_lookup_sockaddr is thread-safe over
// a const MMDB_s* — once load_country/load_asn have completed, multiple
// worker threads can call lookup() concurrently without external
// synchronisation. However, lookup() reads the database pointers without
// acquiring the mutex; it is the caller's responsibility to sequence all
// load_*() calls BEFORE any lookup() — typically by doing all loads in
// main before the capture pool starts. Reloading at runtime would need a
// pointer-swap protocol (e.g. RCU); we don't currently support that
// because the deployment model is "load at startup, never reload."
//
// Memory: an MMDB database is mmap'd by libmaxminddb; the file stays
// resident in page cache as long as we hold an open handle. A typical
// GeoLite2 City DB is ~70 MB; ASN is ~9 MB. Both are read-only — no
// shared-write concerns.
class GeoIpEnricher {
  public:
    GeoIpEnricher() noexcept;
    ~GeoIpEnricher();

    GeoIpEnricher(const GeoIpEnricher&) = delete;
    GeoIpEnricher& operator=(const GeoIpEnricher&) = delete;

    // Open the country DB. Empty path is a no-op (treated as disabled).
    // Throws GeoIpError on file-not-found or corrupt-DB.
    void load_country(const std::string& path);

    // Open the ASN DB. Same semantics as load_country.
    void load_asn(const std::string& path);

    bool has_country_db() const noexcept;
    bool has_asn_db() const noexcept;

    // Look up a host-order IPv4 address. Always succeeds — every output
    // field starts as "" and is filled only when the corresponding DB
    // is loaded AND has data for that IP. noexcept; safe to call from
    // the AlertManager hot path.
    void lookup(core::IpV4Addr host_ip, GeoIpInfo& out) const noexcept;

  private:
    void close_locked() noexcept;

    mutable std::mutex mutex_;  // serialises load/unload only
    MMDB_s* country_db_ = nullptr;
    MMDB_s* asn_db_ = nullptr;
};

}  // namespace enrich
}  // namespace flowsentinel
