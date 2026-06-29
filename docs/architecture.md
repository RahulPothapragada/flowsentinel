# FlowSentinel Architecture

FlowSentinel is a Linux daemon that captures network traffic, detects ICMP / TCP-SYN / UDP /
SCTP-INIT flood attacks and interface-level traffic anomalies, and mitigates them by adding the
offending source IPs to an nftables blacklist (or an eBPF/XDP drop map) with automatic expiry.
It is designed for telecom-scale traffic, so the design separates a strict **hot path** (per
packet) from a relaxed **cold path** (startup, admin), and defaults to a non-destructive
**dry-run** mode so it can be validated at scale before it ever writes kernel state.

---

## 1. Design philosophy

- **Modular, one responsibility per stage.** Each stage communicates through small value types
  (`include/flowsentinel/core/types.hpp`) and knows nothing of another stage's internals.
- **Hot path vs cold path** (see `docs/design_decisions.md`, DD-008). The per-packet path is held
  to strict rules; the startup/admin path is not.
- **Dry-run first.** Mitigation logs the blocks it *would* apply and touches no kernel state until
  enforcement is explicitly enabled.
- **Bounded state.** Any structure keyed by network-controlled input (source IP) has a hard cap
  and eviction, so the defender cannot be turned into a memory-exhaustion target.
- **Policy/mechanism split.** The controller decides *what* to block; pluggable backends decide
  *how* (nft CLI, netlink, or XDP map).

---

## 2. Architecture (current)

```
                       config.json ──► core/config_manager (load + validate)
                                              │
                                        core/logger (stdout + file + syslog, async)
                                              │
   live:  AF_PACKET PACKET_FANOUT  ┐
   offline: --pcap-file            ├──► capture/capture_pool ──► decoder/protocol_decoder
                                   ┘            (N workers)             │ PacketInfo (owned)
                                                                        ▼
                       detection/{icmp,syn,udp,sctp}_flood  +  detection/traffic_anomaly
                              (utils/sliding_window, bounded per-source state)
                                                       │ observation
                                                       ▼
                                       engine/threshold_manager  ◄── SIGHUP (reload thresholds + whitelist)
                                          │ block decision / Alert
            ┌──────────────────────────────┼───────────────────────────────┐
            ▼                               ▼                               ▼
   action/nftables_controller       action/alert_manager          forensics/forensics_manager
   (dry-run default, idempotent,     (JSON-lines + syslog)          (pcap-on-alert ring dump)
    auto-expiry via nft timeout)            │
    one backend, selected by config:        └─ enrich/geoip_enricher (country / ASN on alerts)
      ├─ shell_nft_backend   (nft CLI)
      ├─ netlink_nft_backend (libmnl / libnftnl)
      └─ xdp_nft_backend ──► bpf/flowsentinel_filter.c  (drop at the NIC via XDP)

   Observability (pull-model): observability/prometheus_exporter (/metrics)
                               control/rest_server (/v1/health, /v1/status, /v1/blacklist)
                               health/health_endpoint (liveness)
```

---

## 3. End-to-end packet lifecycle

1. **Startup / config (cold path).** `main` (`src/main.cpp`) loads and validates `config.json`
   through `core/config_manager` — it requires each top-level section, rejects unknown keys, and
   range-checks values. The logger comes up (`core/logger`: stdout + file + syslog sinks on an
   async spdlog worker with overrun-oldest overflow, so the capture thread never blocks on I/O —
   DD-007).
2. **Capture opens.** `capture/capture_pool` opens one of two sources:
   - **live** — AF_PACKET with `PACKET_FANOUT` spread across N worker threads (pinned to CPUs,
     NUMA-aware); or
   - **offline** — a single worker replaying a `--pcap-file` (used by every system test; note
     pcap replay is not time-paced).
3. **Decode (hot path).** Each worker passes the raw buffer to `decoder/protocol_decoder`, which
   parses Ethernet → IPv4 → {TCP, UDP, ICMP, SCTP}, **bounds-checks every header**, and emits a
   fully-owned `PacketInfo` value — no pointers back into the pcap buffer.
4. **Detect (hot path).** Each worker's detectors observe the packet:
   - Four `RateBasedFloodDetector` instances (ICMP, SYN, UDP, SCTP-INIT — one template,
     `include/flowsentinel/detection/rate_based_flood_detector.hpp`) keep per-source-IP
     **sliding-window** counters (`utils/sliding_window`) with bounded state + eviction.
   - `detection/traffic_anomaly` tracks interface drops/errors (from `/proc/net/dev`), traffic
     spikes, and TCP-RST counts as a connection-failure signal.
5. **Threshold + decision.** `engine/threshold_manager` runs the periodic check loop, compares
   each source's rate against the configured `threshold_pps`, honours the whitelist, and on a
   breach emits an `Alert` and asks the controller to block. It reloads thresholds and the
   whitelist live on **SIGHUP** (no restart, no inotify).
6. **Enrich.** `enrich/geoip_enricher` annotates the alert with country / ASN from a MaxMind
   GeoLite2 database, when configured.
7. **Mitigate.** `action/nftables_controller` applies the block. By default it runs **dry-run**
   (logs the would-be block, touches no kernel state); when enforcement is enabled it drives the
   single backend chosen in config (`mitigation.backend`):
   - `shell_nft_backend` — shells out to `nft`;
   - `netlink_nft_backend` — talks to the kernel via libmnl/libnftnl (no subprocess);
   - `xdp_nft_backend` — inserts the IP into a BPF map so the XDP program
     (`bpf/flowsentinel_filter.c`, loaded by `xdp/xdp_program`) drops it at the NIC.
   Blacklist entries **auto-expire** via the nftables set `timeout` attribute — no userspace timer
   loop — and re-blocking an existing source refreshes the timeout idempotently.
8. **Alert.** `action/alert_manager` writes the alert as JSON-lines (for SIEM ingest) and to
   syslog.
9. **Forensics.** `forensics/forensics_manager` keeps a rolling in-memory ring of recent packets
   per worker (`rolling_pcap_buffer`) and dumps them to a `.pcap` when an alert fires, with
   rotation bounded by `max_files`.
10. **Observe.** `observability/prometheus_exporter` serves `/metrics` (pull model);
    `control/rest_server` serves `/v1/health`, `/v1/status`, and `POST /v1/blacklist`;
    `health/health_endpoint` answers liveness checks.
11. **Lifecycle.** `capture_pool::run()` drives capture until pcap EOF (offline) or SIGINT/SIGTERM
    (live). Shutdown tears down the REST server, threshold manager, and logger cleanly.

---

## 4. Module responsibilities

| Module | Responsibility | Path | Source |
|---|---|---|---|
| `core/config_manager` | Load + validate JSON; reject unknown keys; typed accessors | cold | `src/core/config_manager.cpp` |
| `core/logger` | spdlog stdout/file/syslog sinks; async worker, overrun-oldest | cold init | `src/core/logger.cpp` |
| `core/types` | Shared `PacketInfo`, `Alert`, enums | — | `include/flowsentinel/core/types.hpp` |
| `utils/sliding_window` | Reusable time-windowed per-key counter | hot | `src/utils/sliding_window.cpp` |
| `capture/packet_capture` | libpcap wrapper: live + offline capture | hot | `src/capture/packet_capture.cpp` |
| `capture/capture_pool` | Multi-worker AF_PACKET fanout + CPU/NUMA pinning | hot | `src/capture/capture_pool.cpp` |
| `decoder/protocol_decoder` | Eth→IP→TCP/UDP/ICMP/SCTP, bounds-checked → `PacketInfo` | hot | `src/decoder/protocol_decoder.cpp` |
| `detection/base_detector` | Abstract detector interface | — | `include/flowsentinel/detection/base_detector.hpp` |
| `detection/rate_based_flood_detector` | Template behind the four flood detectors | hot | `include/.../rate_based_flood_detector.hpp` |
| `detection/traffic_anomaly` | Drops / errors / spikes / TCP-RST conn-failures | hot | `src/detection/traffic_anomaly.cpp` |
| `engine/threshold_manager` | Threshold checks; SIGHUP reload; routes to controller | mixed | `src/engine/threshold_manager.cpp` |
| `action/nftables_controller` | Block policy: dry-run, idempotent, auto-expiry | cold/mixed | `src/action/nftables_controller.cpp` |
| `action/shell_nft_backend` | Mechanism: `nft` CLI | cold | `src/action/shell_nft_backend.cpp` |
| `action/netlink_nft_backend` | Mechanism: libmnl/libnftnl netlink | cold | `src/action/netlink_nft_backend.cpp` |
| `action/xdp_nft_backend` | Mechanism: push IP into BPF blacklist map | cold | `src/action/xdp_nft_backend.cpp` |
| `action/alert_manager` | Alert sinks: JSON-lines + syslog | mixed | `src/action/alert_manager.cpp` |
| `xdp/xdp_program` | Load/manage the XDP program and its maps | cold | `src/xdp/xdp_program.cpp` |
| `bpf/flowsentinel_filter.c` | XDP hook: blacklist-map lookup → drop | kernel | `bpf/flowsentinel_filter.c` |
| `forensics/rolling_pcap_buffer` | In-memory recent-packet ring | hot | `src/forensics/rolling_pcap_buffer.cpp` |
| `forensics/forensics_manager` | pcap-on-alert dump + rotation | mixed | `src/forensics/forensics_manager.cpp` |
| `enrich/geoip_enricher` | MaxMind country/ASN enrichment | mixed | `src/enrich/geoip_enricher.cpp` |
| `observability/prometheus_exporter` | `/metrics` pull endpoint | cold/mixed | `src/observability/prometheus_exporter.cpp` |
| `health/health_endpoint` | Liveness/health | cold | `src/health/health_endpoint.cpp` |
| `control/rest_server` | `/v1/health`, `/v1/status`, `/v1/blacklist` | cold/mixed | `src/control/rest_server.cpp` |
| `main` | Wiring, signal handling, lifecycle | cold | `src/main.cpp` |

---

## 5. Data-flow invariants

- **Capture → Decoder:** raw `const u_char*` + length. The decoder rejects any packet shorter than
  the minimum header chain before reading a single field.
- **Decoder → Detection:** a `PacketInfo` value, fully owned — no pointers into the pcap buffer, so
  the buffer can be reused immediately.
- **Detection → Threshold Manager:** the detector reports an observation (source IP, event type,
  timestamp); the threshold manager owns all rate logic.
- **Threshold Manager → Action:** on a breach, exactly one `Alert` value is emitted; the action
  stage decides block vs log based on config and dry-run state.

---

## 6. Concurrency model

Live capture runs **N worker threads** via AF_PACKET `PACKET_FANOUT`, pinned to CPUs (NUMA-aware)
so each core owns a slice of the flow space; per-worker detector state means no cross-thread
sharing on the hot path. Offline mode forces a single worker (pcap files are sequential). The
logger always runs on its own spdlog worker thread with a bounded, overrun-oldest queue (DD-007),
so disk/syslog latency never stalls capture.

---

## 7. Mitigation backends

The daemon selects **one** backend at startup via `mitigation.backend` in config:

| Backend | Mechanism | When to use |
|---|---|---|
| `shell` | Runs the `nft` CLI | Simplest; good where libnftnl isn't available |
| `netlink` | libmnl / libnftnl directly | No subprocess; lower overhead; production default |
| `xdp` | Inserts IP into a BPF map; the XDP program drops at the NIC | Highest drop performance; needs an XDP-capable path |

All backends share the same policy from `nftables_controller`: **dry-run by default**, idempotent
(re-blocking refreshes the timeout), and **auto-expiry** via the nftables set `timeout` attribute.
Whitelisted sources are never blocked, regardless of rate.

---

## 8. Hot-path / cold-path rules

**Hot path** — everything reachable from the capture callback through detection:
- No heap allocations (pre-allocate at startup; reuse buffers).
- No exceptions (status returns / out-params).
- No unbounded state (every source-IP map has a hard cap + eviction + an eviction metric).
- No blocking I/O (logs go to the async queue; metrics are atomics).

**Cold path** — config load, init, signal handlers, admin endpoints:
- Allocations and exceptions are fine; failures should be loud and fail-fast.

Each module's header names which path each function belongs to. See DD-008 for the full rule set
and DD-007 for the async-logging decision.

---

## 9. Configuration surface

Config is a single JSON file with these top-level sections (full reference in
`docs/configuration_guide.md`): `capture`, `logging`, `detection` (with `icmp_flood`, `syn_flood`,
`udp_flood`, `sctp_flood`, `traffic_anomaly`), `mitigation`, `alerting`, `health`, `prometheus`,
`forensics`, `enrichment`, `control`. Each flood detector takes `enabled`, `threshold_pps`, and
`window_seconds`. Thresholds and the whitelist are re-read live on SIGHUP.

---

## 10. Design decisions

Numbered, newest-first, in `docs/design_decisions.md`. Architecture-relevant ones include:
hot/cold-path rules (DD-008), async logging (DD-007), C++11 baseline (DD-015), and the per-detector
source cap (DD-016). When a doc surfaces a decision that isn't logged yet (e.g. SIGHUP reload
instead of inotify; the three-backend mitigation split), add a `DD-NNN` entry.
```