#include "flowsentinel/core/config_manager.hpp"

#include <fstream>
#include <nlohmann/json.hpp>
#include <set>
#include <string>

namespace flowsentinel {
namespace core {

namespace {

using json = nlohmann::json;

void require_object(const json& j, const std::string& name) {
    if (!j.is_object()) {
        throw ConfigError("'" + name + "' must be a JSON object");
    }
}

void reject_unknown_keys(const json& j, const std::set<std::string>& allowed,
                         const std::string& section) {
    for (auto it = j.begin(); it != j.end(); ++it) {
        if (allowed.find(it.key()) == allowed.end()) {
            throw ConfigError("unknown key '" + it.key() + "' in '" + section + "'");
        }
    }
}

void check_positive(int value, const std::string& key) {
    if (value <= 0) {
        throw ConfigError("'" + key + "' must be > 0 (got " + std::to_string(value) + ")");
    }
}

CaptureConfig parse_capture(const json& j) {
    require_object(j, "capture");
    reject_unknown_keys(j,
                        {"interface", "snaplen", "promiscuous", "bpf_filter", "read_timeout_ms",
                         "worker_threads", "cpu_affinity"},
                        "capture");
    CaptureConfig c;
    c.interface = j.at("interface").get<std::string>();
    if (c.interface.empty()) {
        throw ConfigError("'capture.interface' must be non-empty");
    }
    c.snaplen = j.value("snaplen", c.snaplen);
    c.promiscuous = j.value("promiscuous", c.promiscuous);
    c.bpf_filter = j.value("bpf_filter", c.bpf_filter);
    c.read_timeout_ms = j.value("read_timeout_ms", c.read_timeout_ms);
    c.worker_threads = j.value("worker_threads", c.worker_threads);
    c.cpu_affinity = j.value("cpu_affinity", std::vector<int>{});
    check_positive(c.snaplen, "capture.snaplen");
    check_positive(c.read_timeout_ms, "capture.read_timeout_ms");
    if (c.worker_threads < 1 || c.worker_threads > 64) {
        throw ConfigError("'capture.worker_threads' must be in [1, 64] (got " +
                          std::to_string(c.worker_threads) + ")");
    }
    return c;
}

LoggingConfig parse_logging(const json& j) {
    require_object(j, "logging");
    reject_unknown_keys(j, {"level", "file", "syslog", "max_file_size_mb", "max_files"}, "logging");
    LoggingConfig l;
    l.level = j.value("level", l.level);
    l.file = j.value("file", l.file);
    l.syslog = j.value("syslog", l.syslog);
    l.max_file_size_mb = j.value("max_file_size_mb", l.max_file_size_mb);
    l.max_files = j.value("max_files", l.max_files);
    static const std::set<std::string> valid_levels{"trace", "debug", "info", "warn", "error"};
    if (valid_levels.find(l.level) == valid_levels.end()) {
        throw ConfigError("'logging.level' must be one of trace|debug|info|warn|error");
    }
    check_positive(l.max_file_size_mb, "logging.max_file_size_mb");
    check_positive(l.max_files, "logging.max_files");
    return l;
}

DetectorConfig parse_detector(const json& j, const std::string& name) {
    require_object(j, name);
    reject_unknown_keys(j, {"enabled", "threshold_pps", "window_seconds"}, name);
    DetectorConfig d;
    d.enabled = j.value("enabled", d.enabled);
    d.threshold_pps = j.value("threshold_pps", d.threshold_pps);
    d.window_seconds = j.value("window_seconds", d.window_seconds);
    if (d.enabled) {
        check_positive(d.threshold_pps, name + ".threshold_pps");
        check_positive(d.window_seconds, name + ".window_seconds");
    }
    return d;
}

TrafficAnomalyConfig parse_traffic_anomaly(const json& j) {
    require_object(j, "detection.traffic_anomaly");
    reject_unknown_keys(j,
                        {"enabled", "packet_drop_threshold", "packet_error_threshold",
                         "traffic_spike_multiplier", "conn_failure_threshold", "window_seconds"},
                        "detection.traffic_anomaly");
    TrafficAnomalyConfig t;
    t.enabled = j.value("enabled", t.enabled);
    t.packet_drop_threshold = j.value("packet_drop_threshold", t.packet_drop_threshold);
    t.packet_error_threshold = j.value("packet_error_threshold", t.packet_error_threshold);
    t.traffic_spike_multiplier = j.value("traffic_spike_multiplier", t.traffic_spike_multiplier);
    t.conn_failure_threshold = j.value("conn_failure_threshold", t.conn_failure_threshold);
    t.window_seconds = j.value("window_seconds", t.window_seconds);
    if (t.enabled) {
        check_positive(t.packet_drop_threshold, "detection.traffic_anomaly.packet_drop_threshold");
        check_positive(t.packet_error_threshold,
                       "detection.traffic_anomaly.packet_error_threshold");
        check_positive(t.conn_failure_threshold,
                       "detection.traffic_anomaly.conn_failure_threshold");
        check_positive(t.window_seconds, "detection.traffic_anomaly.window_seconds");
        if (t.traffic_spike_multiplier <= 0.0) {
            throw ConfigError("'detection.traffic_anomaly.traffic_spike_multiplier' must be > 0");
        }
    }
    return t;
}

DetectionConfig parse_detection(const json& j) {
    require_object(j, "detection");
    reject_unknown_keys(
        j, {"icmp_flood", "syn_flood", "udp_flood", "sctp_flood", "traffic_anomaly"}, "detection");
    DetectionConfig d;
    d.icmp_flood = parse_detector(j.at("icmp_flood"), "detection.icmp_flood");
    d.syn_flood = parse_detector(j.at("syn_flood"), "detection.syn_flood");
    d.udp_flood = parse_detector(j.at("udp_flood"), "detection.udp_flood");
    d.sctp_flood = parse_detector(j.at("sctp_flood"), "detection.sctp_flood");
    d.traffic_anomaly = parse_traffic_anomaly(j.at("traffic_anomaly"));
    return d;
}

MitigationConfig parse_mitigation(const json& j) {
    require_object(j, "mitigation");
    reject_unknown_keys(j,
                        {"nft_table", "nft_set", "block_duration_seconds", "whitelist", "enforce",
                         "backend", "xdp_object_path", "state_file", "http_endpoint",
                         "whitelist_dns", "whitelist_dns_refresh_seconds"},
                        "mitigation");
    MitigationConfig m;
    m.nft_table = j.value("nft_table", m.nft_table);
    m.nft_set = j.value("nft_set", m.nft_set);
    m.block_duration_seconds = j.value("block_duration_seconds", m.block_duration_seconds);
    m.whitelist = j.value("whitelist", std::vector<std::string>{});
    m.enforce = j.value("enforce", m.enforce);
    m.backend = j.value("backend", m.backend);
    if (m.backend != "shell" && m.backend != "netlink" && m.backend != "xdp" &&
        m.backend != "http") {
        throw ConfigError(
            "'mitigation.backend' must be 'shell', 'netlink', 'xdp', or 'http' (got '" + m.backend +
            "')");
    }
    m.xdp_object_path = j.value("xdp_object_path", m.xdp_object_path);
    if (m.backend == "xdp" && m.xdp_object_path.empty()) {
        throw ConfigError("'mitigation.xdp_object_path' must be set when backend='xdp'");
    }
    m.state_file = j.value("state_file", m.state_file);
    m.http_endpoint = j.value("http_endpoint", m.http_endpoint);
    if (m.backend == "http" && m.http_endpoint.empty()) {
        throw ConfigError("'mitigation.http_endpoint' must be set when backend='http'");
    }
    m.whitelist_dns = j.value("whitelist_dns", std::vector<std::string>{});
    m.whitelist_dns_refresh_seconds =
        j.value("whitelist_dns_refresh_seconds", m.whitelist_dns_refresh_seconds);
    if (!m.whitelist_dns.empty()) {
        check_positive(m.whitelist_dns_refresh_seconds, "mitigation.whitelist_dns_refresh_seconds");
    }
    check_positive(m.block_duration_seconds, "mitigation.block_duration_seconds");
    return m;
}

AlertingConfig parse_alerting(const json& j) {
    require_object(j, "alerting");
    reject_unknown_keys(j, {"json_output", "syslog_facility", "webhooks"}, "alerting");
    AlertingConfig a;
    a.json_output = j.value("json_output", a.json_output);
    a.syslog_facility = j.value("syslog_facility", a.syslog_facility);
    if (j.contains("webhooks")) {
        const json& w = j.at("webhooks");
        require_object(w, "alerting.webhooks");
        reject_unknown_keys(w, {"enabled", "max_queue", "endpoints"}, "alerting.webhooks");
        a.webhooks.enabled = w.value("enabled", a.webhooks.enabled);
        a.webhooks.max_queue = w.value("max_queue", a.webhooks.max_queue);
        if (w.contains("endpoints")) {
            const json& eps = w.at("endpoints");
            if (!eps.is_array()) {
                throw ConfigError("'alerting.webhooks.endpoints' must be an array");
            }
            for (const json& e : eps) {
                require_object(e, "alerting.webhooks.endpoints[]");
                reject_unknown_keys(e, {"url", "format"}, "alerting.webhooks.endpoints[]");
                WebhookEndpoint ep;
                ep.url = e.value("url", std::string());
                ep.format = e.value("format", std::string("generic"));
                if (ep.url.empty()) {
                    throw ConfigError("'alerting.webhooks.endpoints[].url' must be non-empty");
                }
                if (ep.format != "generic" && ep.format != "slack") {
                    throw ConfigError(
                        "'alerting.webhooks.endpoints[].format' must be 'generic' or 'slack'");
                }
                a.webhooks.endpoints.push_back(ep);
            }
        }
        if (a.webhooks.enabled) {
            if (a.webhooks.endpoints.empty()) {
                throw ConfigError(
                    "'alerting.webhooks.enabled' is true but no endpoints configured");
            }
            check_positive(a.webhooks.max_queue, "alerting.webhooks.max_queue");
        }
    }
    return a;
}

HealthConfig parse_health(const json& j) {
    require_object(j, "health");
    reject_unknown_keys(j, {"enabled", "socket_path"}, "health");
    HealthConfig h;
    h.enabled = j.value("enabled", h.enabled);
    h.socket_path = j.value("socket_path", h.socket_path);
    if (h.enabled && h.socket_path.empty()) {
        throw ConfigError("'health.socket_path' must be non-empty when health is enabled");
    }
    return h;
}

PrometheusConfig parse_prometheus(const json& j) {
    require_object(j, "prometheus");
    reject_unknown_keys(j, {"enabled", "bind_address", "port"}, "prometheus");
    PrometheusConfig p;
    p.enabled = j.value("enabled", p.enabled);
    p.bind_address = j.value("bind_address", p.bind_address);
    p.port = j.value("port", p.port);
    if (p.enabled && (p.port < 1 || p.port > 65535)) {
        throw ConfigError("'prometheus.port' must be in [1, 65535] when enabled");
    }
    if (p.enabled && p.bind_address.empty()) {
        throw ConfigError("'prometheus.bind_address' must be non-empty when enabled");
    }
    return p;
}

ControlConfig parse_control(const json& j) {
    require_object(j, "control");
    reject_unknown_keys(j, {"enabled", "bind_address", "port"}, "control");
    ControlConfig c;
    c.enabled = j.value("enabled", c.enabled);
    c.bind_address = j.value("bind_address", c.bind_address);
    c.port = j.value("port", c.port);
    if (c.enabled) {
        if (c.bind_address.empty()) {
            throw ConfigError("'control.bind_address' must be non-empty when enabled");
        }
        if (c.port < 1 || c.port > 65535) {
            throw ConfigError("'control.port' must be in [1, 65535] when enabled");
        }
    }
    return c;
}

EnrichmentConfig parse_enrichment(const json& j) {
    require_object(j, "enrichment");
    reject_unknown_keys(j, {"enabled", "country_db_path", "asn_db_path"}, "enrichment");
    EnrichmentConfig e;
    e.enabled = j.value("enabled", e.enabled);
    e.country_db_path = j.value("country_db_path", e.country_db_path);
    e.asn_db_path = j.value("asn_db_path", e.asn_db_path);
    if (e.enabled && e.country_db_path.empty() && e.asn_db_path.empty()) {
        throw ConfigError(
            "'enrichment.enabled' is true but neither 'country_db_path' nor 'asn_db_path' set");
    }
    return e;
}

ForensicsConfig parse_forensics(const json& j) {
    require_object(j, "forensics");
    reject_unknown_keys(
        j,
        {"enabled", "output_dir", "buffer_bytes_per_worker", "snaplen", "max_files", "max_queue"},
        "forensics");
    ForensicsConfig f;
    f.enabled = j.value("enabled", f.enabled);
    f.output_dir = j.value("output_dir", f.output_dir);
    f.buffer_bytes_per_worker = j.value("buffer_bytes_per_worker", f.buffer_bytes_per_worker);
    f.snaplen = j.value("snaplen", f.snaplen);
    f.max_files = j.value("max_files", f.max_files);
    f.max_queue = j.value("max_queue", f.max_queue);
    if (f.enabled) {
        if (f.output_dir.empty()) {
            throw ConfigError("'forensics.output_dir' must be non-empty when enabled");
        }
        check_positive(f.buffer_bytes_per_worker, "forensics.buffer_bytes_per_worker");
        check_positive(f.snaplen, "forensics.snaplen");
        check_positive(f.max_files, "forensics.max_files");
        check_positive(f.max_queue, "forensics.max_queue");
    }
    return f;
}

ThreatIntelConfig parse_threat_intel(const json& j) {
    require_object(j, "threat_intel");
    reject_unknown_keys(j, {"enabled", "refresh_seconds", "sources"}, "threat_intel");
    ThreatIntelConfig t;
    t.enabled = j.value("enabled", t.enabled);
    t.refresh_seconds = j.value("refresh_seconds", t.refresh_seconds);
    t.sources = j.value("sources", std::vector<std::string>{});
    if (t.enabled) {
        if (t.sources.empty()) {
            throw ConfigError("'threat_intel.enabled' is true but no 'sources' configured");
        }
        check_positive(t.refresh_seconds, "threat_intel.refresh_seconds");
    }
    return t;
}

}  // namespace

Config load_config(const std::string& path) {
    std::ifstream stream(path);
    if (!stream.is_open()) {
        throw ConfigError("could not open config file: " + path);
    }

    json root;
    try {
        stream >> root;
    } catch (const json::parse_error& e) {
        throw ConfigError(std::string("JSON parse error: ") + e.what());
    }

    require_object(root, "<root>");
    // "$schema" is accepted and ignored: it lets operators point their
    // editor at config/schema.json for autocomplete/validation (DD-035)
    // without the daemon rejecting the config as having an unknown key.
    reject_unknown_keys(
        root,
        {"$schema", "capture", "logging", "detection", "mitigation", "alerting", "health",
         "prometheus", "forensics", "enrichment", "control", "threat_intel"},
        "<root>");

    Config cfg;
    try {
        cfg.capture = parse_capture(root.at("capture"));
        cfg.logging = parse_logging(root.at("logging"));
        cfg.detection = parse_detection(root.at("detection"));
        cfg.mitigation = parse_mitigation(root.at("mitigation"));
        cfg.alerting = parse_alerting(root.at("alerting"));
        if (root.contains("health")) {
            cfg.health = parse_health(root.at("health"));
        }
        if (root.contains("prometheus")) {
            cfg.prometheus = parse_prometheus(root.at("prometheus"));
        }
        if (root.contains("forensics")) {
            cfg.forensics = parse_forensics(root.at("forensics"));
        }
        if (root.contains("enrichment")) {
            cfg.enrichment = parse_enrichment(root.at("enrichment"));
        }
        if (root.contains("control")) {
            cfg.control = parse_control(root.at("control"));
        }
        if (root.contains("threat_intel")) {
            cfg.threat_intel = parse_threat_intel(root.at("threat_intel"));
        }
    } catch (const json::out_of_range& e) {
        throw ConfigError(std::string("missing required key: ") + e.what());
    } catch (const json::type_error& e) {
        throw ConfigError(std::string("type error: ") + e.what());
    }
    return cfg;
}

}  // namespace core
}  // namespace flowsentinel
