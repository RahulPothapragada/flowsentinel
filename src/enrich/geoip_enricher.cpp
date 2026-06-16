#include "flowsentinel/enrich/geoip_enricher.hpp"

#include <arpa/inet.h>
#include <maxminddb.h>

#include <cstdio>
#include <cstring>
#include <string>

#include "flowsentinel/core/log.hpp"

namespace flowsentinel {
namespace enrich {

namespace {

// Copy a libmaxminddb UTF-8 entry into a fixed-size C-string buffer.
// Truncates at bufsize-1, always NUL-terminates, and replaces any byte
// that would break a JSON string literal (control chars, ", \) with '_'.
// UTF-8 multi-byte sequences are preserved because their bytes are all
// >= 0x80 and don't collide with the sanitised set.
void copy_utf8_string(const MMDB_entry_data_s& entry, char* dst, std::size_t bufsize) noexcept {
    if (!entry.has_data || entry.type != MMDB_DATA_TYPE_UTF8_STRING || bufsize == 0) {
        dst[0] = '\0';
        return;
    }
    const std::size_t n = std::min(static_cast<std::size_t>(entry.data_size), bufsize - 1);
    for (std::size_t i = 0; i < n; ++i) {
        const unsigned char c = static_cast<unsigned char>(entry.utf8_string[i]);
        if (c < 0x20 || c == '"' || c == '\\') {
            dst[i] = '_';
        } else {
            dst[i] = static_cast<char>(c);
        }
    }
    dst[n] = '\0';
}

void copy_uint32_as_decimal(const MMDB_entry_data_s& entry, char* dst,
                            std::size_t bufsize) noexcept {
    if (!entry.has_data || entry.type != MMDB_DATA_TYPE_UINT32 || bufsize == 0) {
        dst[0] = '\0';
        return;
    }
    std::snprintf(dst, bufsize, "%u", static_cast<unsigned>(entry.uint32));
}

}  // namespace

GeoIpEnricher::GeoIpEnricher() noexcept = default;

GeoIpEnricher::~GeoIpEnricher() {
    std::lock_guard<std::mutex> lk(mutex_);
    close_locked();
}

void GeoIpEnricher::close_locked() noexcept {
    if (country_db_ != nullptr) {
        MMDB_close(country_db_);
        delete country_db_;
        country_db_ = nullptr;
    }
    if (asn_db_ != nullptr) {
        MMDB_close(asn_db_);
        delete asn_db_;
        asn_db_ = nullptr;
    }
}

void GeoIpEnricher::load_country(const std::string& path) {
    if (path.empty()) {
        return;
    }
    std::lock_guard<std::mutex> lk(mutex_);
    if (country_db_ != nullptr) {
        MMDB_close(country_db_);
        delete country_db_;
        country_db_ = nullptr;
    }
    MMDB_s* db = new MMDB_s();
    const int rc = MMDB_open(path.c_str(), MMDB_MODE_MMAP, db);
    if (rc != MMDB_SUCCESS) {
        delete db;
        throw GeoIpError(std::string("MMDB_open('") + path + "') failed: " + MMDB_strerror(rc));
    }
    country_db_ = db;
    log::info("geoip: country DB loaded from '{}'", path);
}

void GeoIpEnricher::load_asn(const std::string& path) {
    if (path.empty()) {
        return;
    }
    std::lock_guard<std::mutex> lk(mutex_);
    if (asn_db_ != nullptr) {
        MMDB_close(asn_db_);
        delete asn_db_;
        asn_db_ = nullptr;
    }
    MMDB_s* db = new MMDB_s();
    const int rc = MMDB_open(path.c_str(), MMDB_MODE_MMAP, db);
    if (rc != MMDB_SUCCESS) {
        delete db;
        throw GeoIpError(std::string("MMDB_open('") + path + "') failed: " + MMDB_strerror(rc));
    }
    asn_db_ = db;
    log::info("geoip: asn DB loaded from '{}'", path);
}

bool GeoIpEnricher::has_country_db() const noexcept {
    return country_db_ != nullptr;
}
bool GeoIpEnricher::has_asn_db() const noexcept {
    return asn_db_ != nullptr;
}

void GeoIpEnricher::lookup(core::IpV4Addr host_ip, GeoIpInfo& out) const noexcept {
    out.country_iso[0] = '\0';
    out.asn[0] = '\0';
    out.asn_org[0] = '\0';

    // libmaxminddb takes an addrinfo-style struct sockaddr; build one
    // pointing at our IPv4 address (network byte order).
    struct sockaddr_in sin {};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ::htonl(host_ip);

    if (country_db_ != nullptr) {
        int mmdb_err = 0;
        MMDB_lookup_result_s res = MMDB_lookup_sockaddr(
            country_db_, reinterpret_cast<const struct sockaddr*>(&sin), &mmdb_err);
        if (mmdb_err == MMDB_SUCCESS && res.found_entry) {
            MMDB_entry_data_s entry;
            // MaxMind country-like DBs nest the ISO code at country/iso_code.
            if (MMDB_get_value(&res.entry, &entry, "country", "iso_code", nullptr) ==
                MMDB_SUCCESS) {
                copy_utf8_string(entry, out.country_iso, sizeof(out.country_iso));
            }
        }
    }

    if (asn_db_ != nullptr) {
        int mmdb_err = 0;
        MMDB_lookup_result_s res = MMDB_lookup_sockaddr(
            asn_db_, reinterpret_cast<const struct sockaddr*>(&sin), &mmdb_err);
        if (mmdb_err == MMDB_SUCCESS && res.found_entry) {
            MMDB_entry_data_s entry;
            if (MMDB_get_value(&res.entry, &entry, "autonomous_system_number", nullptr) ==
                MMDB_SUCCESS) {
                copy_uint32_as_decimal(entry, out.asn, sizeof(out.asn));
            }
            if (MMDB_get_value(&res.entry, &entry, "autonomous_system_organization", nullptr) ==
                MMDB_SUCCESS) {
                copy_utf8_string(entry, out.asn_org, sizeof(out.asn_org));
            }
        }
    }
}

}  // namespace enrich
}  // namespace flowsentinel
