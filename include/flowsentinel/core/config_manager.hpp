#pragma once

#include <stdexcept>
#include <string>
#include <vector>

namespace flowsentinel {
namespace core {

struct CaptureConfig {
    std::string interface;
    int snaplen = 65535;
    bool promiscuous = false;
    std::string bpf_filter;
    int read_timeout_ms = 100;
    // Number of capture workers (kernel-side PACKET_FANOUT distributes
    // packets among them). Default 1 preserves the prior single-thread
    // behaviour. Live mode only — offline pcap always uses 1 worker
    // because pcap files are sequential.
    int worker_threads = 1;
    // Optional CPU affinity per worker. Empty -> let the kernel schedule.
    // If non-empty and shorter than worker_threads, late workers fall
    // back to no affinity. See DD-026.
    std::vector<int> cpu_affinity;
};

struct LoggingConfig {
    std::string level = "info";
    std::string file = "logs/flowsentinel.log";
    bool syslog = true;
    int max_file_size_mb = 50;
    int max_files = 10;
};

struct DetectorConfig {
    bool enabled = true;
    int threshold_pps = 0;
    int window_seconds = 0;
};

struct TrafficAnomalyConfig {
    bool enabled = true;
    int packet_drop_threshold = 0;
    int packet_error_threshold = 0;
    double traffic_spike_multiplier = 0.0;
    int conn_failure_threshold = 0;
    int window_seconds = 0;
};

struct DetectionConfig {
    DetectorConfig icmp_flood;
    DetectorConfig syn_flood;
    DetectorConfig udp_flood;
    DetectorConfig sctp_flood;
    TrafficAnomalyConfig traffic_anomaly;
};

struct MitigationConfig {
    std::string nft_table = "flowsentinel";
    std::string nft_set = "blacklist_v4";
    int block_duration_seconds = 300;
    std::vector<std::string> whitelist;
    // Dry-run by default per DD-008: log "would block" decisions but
    // don't touch nftables. Operators flip this only after threshold
    // tuning has been validated against the dry-run log.
    bool enforce = false;
    // "netlink" (default) talks libmnl + libnftnl direct to the kernel
    // for per-alert add_element. "shell" pipes nft scripts through
    // popen("nft -f -"). "xdp" pushes the source IP into the eBPF
    // blacklist map so the XDP program drops at the NIC driver — needs
    // xdp_object_path set and an XdpProgram loaded by main. See DD-025
    // and DD-029.
    std::string backend = "netlink";
    // Path to the compiled BPF object; required when backend == "xdp".
    std::string xdp_object_path;
    // Optional durable ban store. When set, active bans are written here
    // (atomic JSON) and re-applied on startup so they survive a daemon
    // restart or a flushed ruleset. Empty (default) = no persistence.
    // See DD-037.
    std::string state_file;
    // http:// endpoint that receives ban/unban POSTs; required when
    // backend == "http" (the reference cloud/edge backend, DD-041).
    std::string http_endpoint;
    // Opt-in DNS-based whitelisting: hostnames resolved periodically to
    // A records that are added to the (fail-open) whitelist. A security
    // footgun — DNS is untrusted — so it is off unless names are listed.
    // See DD-042.
    std::vector<std::string> whitelist_dns;
    int whitelist_dns_refresh_seconds = 300;
};

// One webhook delivery target. `url` is an http:// endpoint (HTTPS is
// not supported directly — front it with a TLS-terminating relay or a
// forward proxy; see DD-039). `format` selects the POST body shape:
// "generic" posts the raw alert JSON; "slack" wraps it as {"text": ...}
// which Slack / Discord / Teams-compatible intakes accept.
struct WebhookEndpoint {
    std::string url;
    std::string format = "generic";
};

// alerting.webhooks — fan alerts out to HTTP endpoints asynchronously.
struct WebhookConfig {
    bool enabled = false;
    int max_queue = 256;
    std::vector<WebhookEndpoint> endpoints;
};

struct AlertingConfig {
    std::string json_output = "logs/alerts.jsonl";
    std::string syslog_facility = "local0";
    WebhookConfig webhooks;
};

struct HealthConfig {
    bool enabled = false;
    std::string socket_path = "/tmp/flowsentinel.sock";
};

struct PrometheusConfig {
    bool enabled = false;
    // Default to localhost so an accidentally-enabled exporter doesn't
    // expose internal counters to the network. Operators bind to 0.0.0.0
    // (or the management interface address) explicitly.
    std::string bind_address = "127.0.0.1";
    int port = 9090;
};

// REST control API. Mirrors the Prometheus exporter defensive posture
// (bind 127.0.0.1, no TLS, no auth — put a reverse proxy in front in
// production). Endpoints documented in DD-033.
struct ControlConfig {
    bool enabled = false;
    std::string bind_address = "127.0.0.1";
    int port = 9091;
};

// MaxMind GeoIP2/GeoLite2 enrichment. When enabled and the configured
// database files exist, every alert in alerts.jsonl gains source_country
// (ISO 3166-1 alpha-2) and source_asn / source_asn_org fields. Both DBs
// are optional; only the loaded one contributes its fields. We do NOT
// bundle the DB files — they're MaxMind-licensed; operators download
// from MaxMind (free GeoLite2 with a registered account, or commercial
// GeoIP2). The paths below default to the standard Debian/Ubuntu
// install locations from the `geoipupdate` package.
struct EnrichmentConfig {
    bool enabled = false;
    std::string country_db_path = "/usr/share/GeoIP/GeoLite2-Country.mmdb";
    std::string asn_db_path = "/usr/share/GeoIP/GeoLite2-ASN.mmdb";
};

// Rolling pcap-on-alert. When a detector trips, the last few thousand
// packets each worker saw are written out to a .pcap file under
// output_dir. Lets the operator open the dump in Wireshark and see
// exactly what the daemon saw at the moment of the detection — the
// equivalent of a flight-data recorder for the network path.
struct ForensicsConfig {
    bool enabled = false;
    std::string output_dir = "forensics";
    // Per-worker ring memory budget. Default 16 MB × N workers.
    int buffer_bytes_per_worker = 16 * 1024 * 1024;
    // Max bytes stored per packet (excess truncated; original wire length
    // is preserved in the pcap record header).
    int snaplen = 2048;
    // Retain at most this many dump files; older ones are unlinked.
    int max_files = 100;
    // Pending writer-queue cap; further dumps are dropped (counted) so a
    // burst of alerts can't starve memory.
    int max_queue = 32;
};

// Proactive blocklist ingestion. Each source is a local file path or an
// http:// URL whose body is a newline-separated list of IPv4 addresses
// (# / ; comments and blank lines ignored). Loaded at startup and every
// refresh_seconds; each address is pushed through the mitigation
// pipeline. CIDR entries are counted and skipped (the nft set holds host
// addresses). See DD-040.
struct ThreatIntelConfig {
    bool enabled = false;
    int refresh_seconds = 3600;
    std::vector<std::string> sources;
};

struct Config {
    CaptureConfig capture;
    LoggingConfig logging;
    DetectionConfig detection;
    MitigationConfig mitigation;
    AlertingConfig alerting;
    HealthConfig health;
    PrometheusConfig prometheus;
    ForensicsConfig forensics;
    EnrichmentConfig enrichment;
    ControlConfig control;
    ThreatIntelConfig threat_intel;
};

class ConfigError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

// Load and validate a FlowSentinel config from a JSON file.
// Throws ConfigError on any parse, structural, or value-range failure.
Config load_config(const std::string& path);

}  // namespace core
}  // namespace flowsentinel
