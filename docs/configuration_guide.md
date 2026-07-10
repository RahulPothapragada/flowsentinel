# Configuration Guide

FlowSentinel reads its runtime configuration from a JSON file. See `config/flowsentinel.json.example` for a working template.

> Status: This guide is filled in incrementally as each module lands. Sections marked _(planned)_ describe intended keys before the consuming module exists.

## Editor support (autocomplete + validation)

`config/schema.json` is a JSON Schema (draft-07) for the config. The example
template opts in with a top-level `"$schema": "./schema.json"`, which the daemon
accepts and ignores. Editors that understand `$schema` (VS Code out of the box)
then give you autocomplete, enum/range checking, and inline errors — e.g. a
mistyped key, `logging.level: "verbose"`, an enabled detector with
`threshold_pps: 0`, or a whitelist entry like `10.0.0.0/33` are all flagged
before you run the daemon. The schema mirrors the loader's own validation, so a
config that is green in the editor loads in the daemon. Keep `schema.json` next
to your config, or map it in your editor's `json.schemas` settings. See DD-035.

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
| `state_file` | string | `""` | Optional durable ban store. When set, active bans are persisted (atomic JSON) and re-applied on startup so they survive a restart or a flushed ruleset. Empty = no persistence. See DD-037. |
| `whitelist` | string[] | `[]` | Sources that are never blocked. Each entry is an exact IPv4 host (`203.0.113.5`) or a CIDR block (`10.0.0.0/8`, `192.168.1.0/24`). |

Whitelist entries are **fail-open**: a matching source is never blocked, in dry-run
or enforce mode. A CIDR block therefore exempts the whole range — `0.0.0.0/0`
disables blocking entirely, so scope prefixes deliberately. A malformed entry
(bad IP, prefix outside 0–32, e.g. `10.0.0.0/33`) is rejected at load and at
SIGHUP reload; a rejected reload keeps the previous whitelist intact rather than
applying a partial one. Hostnames do **not** go in this list — they go in the
separate opt-in `whitelist_dns` (resolved periodically, DD-042), because DNS is
untrusted and a spoofed answer would whitelist an attacker; use it only for
trusted internal names.

## `alerting` _(planned)_

| Key | Type | Default | Description |
|---|---|---|---|
| `json_output` | string | `"logs/alerts.jsonl"` | One JSON object per line. |
| `syslog_facility` | string | `"local0"` | syslog facility for alert events. |

## Validation Rules

- Unknown top-level keys are rejected (fail-fast on typos).
- Every threshold value must be `> 0`.
- `interface` must exist on the host at startup; otherwise the daemon exits with a clear error.
