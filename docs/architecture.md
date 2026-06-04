# FlowSentinel Architecture

## Pipeline

```
JSON Config
    ↓
Packet Capture Engine (libpcap)
    ↓
Protocol Decoder
    ↓
Detection Engines  ──→  Threshold Manager
    ↓                        ↓
nftables Controller     Alert Manager
                       (syslog + JSON)
```

Each stage has one responsibility and does not know the internals of any other stage. Stages communicate via small, well-defined data types (see `include/flowsentinel/core/types.hpp`).

## Module Responsibilities

| Module | Responsibility | Header |
|---|---|---|
| `core/config_manager` | Load and validate JSON config; expose typed accessors. | `include/flowsentinel/core/config_manager.hpp` |
| `core/logger` | Initialize spdlog sinks (stdout + file + syslog). | `include/flowsentinel/core/logger.hpp` |
| `core/types` | Shared data types (`PacketInfo`, `Alert`, enums). | `include/flowsentinel/core/types.hpp` |
| `capture/packet_capture` | libpcap-based capture loop. Emits raw packets to a decoder callback. | `include/flowsentinel/capture/packet_capture.hpp` |
| `decoder/protocol_decoder` | Parse Ethernet → IP → {TCP, UDP, ICMP, SCTP}. Bounds-check every header. | `include/flowsentinel/decoder/protocol_decoder.hpp` |
| `detection/base_detector` | Abstract base class for all detectors. | `include/flowsentinel/detection/base_detector.hpp` |
| `detection/{icmp,syn,udp,sctp}_flood` | Per-protocol flood detectors. | `include/flowsentinel/detection/...` |
| `detection/traffic_anomaly` | Packet drops, errors, traffic spikes, connection failures. | `include/flowsentinel/detection/traffic_anomaly.hpp` |
| `engine/threshold_manager` | Sliding-window counters; threshold checks. | `include/flowsentinel/engine/threshold_manager.hpp` |
| `engine/detection_engine` | Orchestrates detectors; routes decoded packets. | `include/flowsentinel/engine/detection_engine.hpp` |
| `action/nftables_controller` | Add/remove blacklist entries with timeout-based auto-expiry. | `include/flowsentinel/action/nftables_controller.hpp` |
| `action/alert_manager` | Emit alerts to syslog and as JSON events. | `include/flowsentinel/action/alert_manager.hpp` |
| `action/stats_collector` | Aggregate runtime statistics for observability. | `include/flowsentinel/action/stats_collector.hpp` |
| `utils/sliding_window` | Reusable time-windowed counter primitive. | `include/flowsentinel/utils/sliding_window.hpp` |
| `utils/ip_utils` | IP parsing and formatting helpers. | `include/flowsentinel/utils/ip_utils.hpp` |

## Data Flow Invariants

- **Capture → Decoder**: raw `const u_char*` + length. Decoder must reject any packet shorter than the minimum header chain.
- **Decoder → Detection**: `PacketInfo` value type, fully owned, no pointers into pcap buffer.
- **Detection → Threshold Manager**: detector reports an observation (src IP, event type, timestamp). Threshold manager owns the rate logic.
- **Threshold Manager → Action**: when a threshold trips, a single `Alert` value is emitted. The action stage decides what to do (block, log, alert) based on config.

## Hot Path vs Cold Path

This project runs against telecom-scale traffic (Reliance Jio integration target). Code is classified into two paths with very different rules. See `docs/design_decisions.md` DD-008 for the full rule set.

**Hot path** — everything reached from the libpcap callback through detection:
- No heap allocations. Pre-allocate at startup; reuse buffers.
- No exceptions. Errors return `std::optional` or status codes.
- No unbounded state. Every map keyed by source IP / flow tuple has a hard cap with eviction.
- No blocking I/O. Logs go to the async queue (DD-007); metrics are atomics.

**Cold path** — config load, daemon init, signal handlers, periodic admin tasks:
- Allocations and exceptions are fine.
- Failures should be loud and fail-fast.

Every module's header doc must name which path each function belongs to. Functions on the hot path are reviewed against the hot-path rules; functions on the cold path are not.

## Threading Model

Initial design is single-threaded: one capture loop drives everything synchronously. If profiling later shows the decode/detect path can't keep up with line rate, a single-producer/single-consumer ring buffer between capture and detection is the planned escape hatch — not earlier.

The logger is the one exception today: it already runs on a separate spdlog worker thread with a bounded queue and overrun-oldest overflow (DD-007), so the capture thread is never blocked by disk or syslog I/O.

## Bounded State Policy

Any data structure whose key space is influenced by network input — source IP maps, flow tables, per-attacker rate counters — must declare:

1. A hard maximum cardinality (configurable, sane default).
2. An eviction policy when full (LRU by default).
3. A counter for "evictions per second" exported as a metric.

If an attacker can grow the map without bound, we have built a memory-exhaustion vulnerability into the daemon whose purpose is to *defend against* such attacks. This rule is non-negotiable on the hot path.

## Why nftables and not iptables

nftables provides native set-element timeouts (the `timeout` keyword on set entries), which gives us free auto-expiry of blacklist entries without a userspace timer loop.
