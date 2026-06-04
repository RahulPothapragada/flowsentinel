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

## Threading Model

Initial design is single-threaded: one capture loop drives everything synchronously. If profiling later shows the decode/detect path can't keep up with line rate, a single-producer/single-consumer ring buffer between capture and detection is the planned escape hatch — not earlier.

## Why nftables and not iptables

nftables provides native set-element timeouts (the `timeout` keyword on set entries), which gives us free auto-expiry of blacklist entries without a userspace timer loop.
