#include "flowsentinel/action/alert_manager.hpp"

#include <spdlog/sinks/basic_file_sink.h>
#include <spdlog/spdlog.h>
#include <sys/stat.h>

#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <ctime>

#include "flowsentinel/action/webhook_notifier.hpp"
#include "flowsentinel/core/log.hpp"
#include "flowsentinel/enrich/geoip_enricher.hpp"

namespace flowsentinel {
namespace action {

namespace {

// POSIX mkdir -p, mirroring logger.cpp's helper. Cold-path setup only.
bool mkdir_p(const std::string& dir) {
    if (dir.empty()) {
        return true;
    }
    std::string acc;
    acc.reserve(dir.size());
    for (std::size_t i = 0; i < dir.size(); ++i) {
        const char c = dir[i];
        acc.push_back(c);
        if (c == '/' && !acc.empty() && acc != "/") {
            if (::mkdir(acc.c_str(), 0755) != 0 && errno != EEXIST) {
                return false;
            }
        }
    }
    if (!acc.empty() && acc.back() != '/') {
        if (::mkdir(acc.c_str(), 0755) != 0 && errno != EEXIST) {
            return false;
        }
    }
    return true;
}

std::string parent_dir(const std::string& path) {
    const auto pos = path.find_last_of('/');
    if (pos == std::string::npos) {
        return {};
    }
    return path.substr(0, pos);
}

// Format a host-order IPv4 address into the caller's buffer. Allocation-free.
void format_ipv4(core::IpV4Addr addr, char* buf, std::size_t bufsize) noexcept {
    std::snprintf(buf, bufsize, "%u.%u.%u.%u", (addr >> 24) & 0xff, (addr >> 16) & 0xff,
                  (addr >> 8) & 0xff, addr & 0xff);
}

// Format a Timestamp into ISO-8601 UTC with millisecond precision into
// the caller's buffer. Buffer should be ≥ 28 bytes. Allocation-free.
void format_iso8601_utc(core::Timestamp ts, char* buf, std::size_t bufsize) noexcept {
    const auto secs = std::chrono::time_point_cast<std::chrono::seconds>(ts);
    const auto millis = std::chrono::duration_cast<std::chrono::milliseconds>(ts - secs).count();
    const std::time_t t = std::chrono::system_clock::to_time_t(secs);
    std::tm tm_buf{};
    ::gmtime_r(&t, &tm_buf);
    char date_buf[20];
    std::strftime(date_buf, sizeof(date_buf), "%Y-%m-%dT%H:%M:%S", &tm_buf);
    std::snprintf(buf, bufsize, "%s.%03lldZ", date_buf, static_cast<long long>(millis));
}

}  // namespace

AlertManager::AlertManager(const core::AlertingConfig& cfg) : jsonl_path_(cfg.json_output) {
    if (jsonl_path_.empty()) {
        // No file path configured -> no JSON sink. The human log line still
        // fires through the main logger, so operators don't lose
        // visibility entirely.
        return;
    }

    const std::string parent = parent_dir(jsonl_path_);
    if (!parent.empty()) {
        (void)mkdir_p(parent);
    }

    try {
        auto sink = std::make_shared<spdlog::sinks::basic_file_sink_mt>(jsonl_path_,
                                                                        /*truncate=*/false);
        jsonl_logger_ = std::make_shared<spdlog::logger>("flowsentinel.alerts", sink);
        // Message-only — every alert is a complete JSON object that
        // mustn't have a spdlog prefix.
        jsonl_logger_->set_pattern("%v");
        jsonl_logger_->set_level(spdlog::level::info);
        jsonl_logger_->flush_on(spdlog::level::info);
    } catch (const spdlog::spdlog_ex& e) {
        throw AlertError(std::string("failed to open alerts file '") + jsonl_path_ +
                         "': " + e.what());
    }
    active_ = true;
}

AlertManager::~AlertManager() {
    shutdown();
}

void AlertManager::emit(const char* detector_name, const char* display_label, const char* action,
                        const core::Alert& alert) noexcept {
    emitted_.fetch_add(1, std::memory_order_relaxed);

    char src[16];
    char dst[16];
    char ts[32];
    format_ipv4(alert.source_ip, src, sizeof(src));
    format_ipv4(alert.dest_ip, dst, sizeof(dst));
    format_iso8601_utc(alert.timestamp, ts, sizeof(ts));

    // Enrich the source IP if we have a GeoIP DB. The lookup is
    // noexcept and constant-time-ish (B+tree walk on an mmap'd file).
    enrich::GeoIpInfo geo;
    geo.country_iso[0] = '\0';
    geo.asn[0] = '\0';
    geo.asn_org[0] = '\0';
    if (enricher_ != nullptr) {
        enricher_->lookup(alert.source_ip, geo);
    }

    // Human warn-level line — operators read this in the main log.
    // Country/ASN show up only when non-empty so we don't clutter alerts
    // that come from RFC1918 sources.
    if (geo.country_iso[0] != '\0' || geo.asn[0] != '\0') {
        log::warn(
            "{} src={} dst={} observed_rate_pps={} threshold_pps={} action={} country={} asn={}",
            display_label, src, dst, alert.observed_rate_pps, alert.threshold_pps, action,
            geo.country_iso[0] ? geo.country_iso : "-", geo.asn[0] ? geo.asn : "-");
    } else {
        log::warn("{} src={} dst={} observed_rate_pps={} threshold_pps={} action={}", display_label,
                  src, dst, alert.observed_rate_pps, alert.threshold_pps, action);
    }

    if (!active_ && webhook_notifier_ == nullptr) {
        return;
    }

    // JSON line for SIEM ingest and webhook delivery. Fixed-size stack
    // buffer; snprintf truncates safely if anything overruns. Country/ASN
    // fields are included unconditionally (empty string when unknown) so
    // the JSONL schema stays stable across alerts.
    char line[640];
    std::snprintf(line, sizeof(line),
                  "{\"timestamp\":\"%s\",\"detector\":\"%s\",\"detector_protocol\":\"%s\","
                  "\"source_ip\":\"%s\",\"dest_ip\":\"%s\",\"observed_rate_pps\":%u,"
                  "\"threshold_pps\":%u,\"action\":\"%s\","
                  "\"source_country\":\"%s\",\"source_asn\":\"%s\",\"source_asn_org\":\"%s\"}",
                  ts, detector_name, core::to_string(alert.detector_protocol), src, dst,
                  alert.observed_rate_pps, alert.threshold_pps, action, geo.country_iso, geo.asn,
                  geo.asn_org);

    if (active_) {
        try {
            jsonl_logger_->info(line);
        } catch (...) {
            // Sink failure must not propagate out of the hot path; the
            // emitted_count diverging from a downstream tail-shipping
            // counter is the operator's signal.
        }
    }
    if (webhook_notifier_ != nullptr) {
        try {
            webhook_notifier_->enqueue(std::string(line));
        } catch (...) {
            // String construction under memory pressure must not escape
            // the noexcept hot path; the drop is the notifier's concern.
        }
    }
}

void AlertManager::shutdown() noexcept {
    if (!active_) {
        return;
    }
    try {
        jsonl_logger_->flush();
    } catch (...) {
    }
    jsonl_logger_.reset();
    active_ = false;
}

}  // namespace action
}  // namespace flowsentinel
