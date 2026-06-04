# Configuration Guide

FlowSentinel reads its runtime configuration from a JSON file. See `config/flowsentinel.json.example` for a working template.

> Status: This guide is filled in incrementally as each module lands. Sections marked _(planned)_ describe intended keys before the consuming module exists.

## Top-Level Sections

| Section | Purpose | Status |
|---|---|---|
| `capture` | Interface, snap length, BPF filter | planned |
| `logging` | Log level, file path, syslog toggle | planned |
| `detection` | Per-detector thresholds and time windows | planned |
| `mitigation` | nftables table, block duration, whitelist | planned |
| `alerting` | JSON event output path, syslog facility | planned |

## `capture`

| Key | Type | Default | Description |
|---|---|---|---|
| `interface` | string | — | Network interface name (e.g. `eth0`, `lo`). Required. |
| `snaplen` | int | 65535 | Bytes captured per packet. |
| `promiscuous` | bool | false | Put interface in promiscuous mode. |
| `bpf_filter` | string | `""` | Optional BPF expression to pre-filter packets. |
| `read_timeout_ms` | int | 100 | pcap read timeout. |

## `logging`

| Key | Type | Default | Description |
|---|---|---|---|
| `level` | string | `"info"` | One of `trace`, `debug`, `info`, `warn`, `error`. |
| `file` | string | `"logs/flowsentinel.log"` | Path to rotating log file. Parent directory is auto-created. |
| `syslog` | bool | true | Also emit logs to syslog (user facility). |
| `max_file_size_mb` | int | 50 | Per-file rotation size threshold in MB. Must be > 0. |
| `max_files` | int | 10 | Number of rotated files to retain. Must be > 0. |

Logging is asynchronous with a bounded queue (8192 entries). Under sustained log pressure the oldest queued messages are dropped — by design — so that the capture path is never blocked by disk I/O. See `docs/design_decisions.md` DD-007.

## `detection` _(planned)_

Each detector has its own subsection with a uniform `{ threshold_pps, window_seconds, enabled }` shape, e.g.:

```json
"detection": {
  "icmp_flood":  { "enabled": true, "threshold_pps": 200, "window_seconds": 5 },
  "syn_flood":   { "enabled": true, "threshold_pps": 500, "window_seconds": 5 },
  "udp_flood":   { "enabled": true, "threshold_pps": 800, "window_seconds": 5 },
  "sctp_flood":  { "enabled": true, "threshold_pps": 100, "window_seconds": 5 }
}
```

## `mitigation` _(planned)_

| Key | Type | Default | Description |
|---|---|---|---|
| `nft_table` | string | `"flowsentinel"` | nftables table name. |
| `nft_set` | string | `"blacklist_v4"` | Set name for blocked IPv4 addresses. |
| `block_duration_seconds` | int | 300 | Set-element timeout. |
| `whitelist` | string[] | `[]` | IPs that are never blocked. |

## `alerting` _(planned)_

| Key | Type | Default | Description |
|---|---|---|---|
| `json_output` | string | `"logs/alerts.jsonl"` | One JSON object per line. |
| `syslog_facility` | string | `"local0"` | syslog facility for alert events. |

## Validation Rules

- Unknown top-level keys are rejected (fail-fast on typos).
- Every threshold value must be `> 0`.
- `interface` must exist on the host at startup; otherwise the daemon exits with a clear error.
