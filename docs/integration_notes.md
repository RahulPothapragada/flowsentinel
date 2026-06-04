# Integration Notes

This project is targeted for integration into Reliance Jio's production codebase. We are building against the mentor's standalone-daemon spec without yet knowing Jio's internal conventions. This document tracks where our code touches external dependencies, what swap-cost each would carry if Jio uses something different, and what we still need to ask.

The goal is **bounded integration cost**: when the mentor tells us the actual targets, the rewrite should be confined to one or two modules per dependency, not scattered through the codebase.

---

## Dependency seams

Each row lists an external dependency, where it touches our code, and what an integration swap would look like.

| Dependency | Where it lives | What integration changes if Jio uses something else |
|---|---|---|
| **spdlog** (logging) | Setup confined to `core/logger`. Call sites use the `flowsentinel::log::*` facade (DD-012) so callers don't reference spdlog symbols directly. | Rewrite `core/logger.cpp` to initialise their backend; rewrite the inline bodies of `core/log.hpp` to call their API. All other code stays as-is. |
| **nlohmann_json** | Concentrated entirely in `src/core/config_manager.cpp`. No other module includes `<nlohmann/json.hpp>`. | Rewrite `parse_*` helpers in `config_manager.cpp` against their JSON / config library. Public `Config` struct stays. If Jio uses a different config schema, we add a one-shot mapping function and keep the rest of the codebase ignorant. |
| **libpcap** | Concentrated in `src/capture/packet_capture.cpp`. The public header forward-declares `pcap_t` so callers don't include `<pcap/pcap.h>`. | Replace `packet_capture.cpp` with an AF\_PACKET / DPDK / their-wrapper-of-choice implementation that still emits to `PacketHandler::on_packet()`. Detection and main require no change. |
| **nftables CLI / `libnftnl`** | Not yet implemented. Will be confined to `action/nftables_controller`. | Same pattern — replace one module. The `Alert → MitigationAction` interface stays. |
| **GoogleTest** | Test-only. | Replace if Jio mandates a different framework. Behavioural test code is portable. |
| **CMake + Ninja** | `CMakeLists.txt` (root + `tests/`). | If Jio uses Bazel / their own system, we mechanically translate. Code itself is plain C++17. |

## Architectural posture

- **Pure-logic modules have no external deps**: `core/types`, `utils/sliding_window`, and the planned `decoder/*`, `engine/threshold_manager` are pure value-types and algorithms. Zero integration risk.
- **Adapter modules concentrate I/O**: `capture/`, `core/logger`, `core/config_manager`, future `action/nftables_controller`, `action/alert_manager`. Each adapter is one file or two; if Jio replaces the dep behind it, we replace the adapter and nothing else.
- **Hot-path discipline (DD-008)** also serves integration: the hot path is allocation-free and exception-free, which is the same discipline most telecom-grade C++ codebases impose. Less likely to be rejected by their style guide.

## Operational integration unknowns

These are deployment-shape questions that don't show up as code dependencies but determine packaging:

- **Daemon vs library**: Is the deliverable a `flowsentinel` binary they run, or a library they link into an existing node-agent? Today we ship both — a static library (`libflowsentinel_core.a`) and a thin `main.cpp`. Easy to keep both.
- **Capability model**: We currently require `CAP_NET_RAW` + `CAP_NET_ADMIN` and recommend systemd `AmbientCapabilities=`. If Jio runs node agents as root, this is moot; if they run unprivileged with file caps, we're aligned; if they use a sidecar with elevated caps, the model maps.
- **Config delivery**: We read a JSON file path. If they push config via etcd / Consul / their own service, the `load_config` boundary stays the same — the caller just builds the JSON string from whatever source and parses it.
- **Observability**: Today logging is structured but not exported to metrics. Hot path will need per-detector counters as atomics; exposing them requires a Prometheus exporter or their internal equivalent. Defer this decision until we know which.

## Open questions to confirm with mentor

See `docs/questions_for_mentor.md` for the copy-paste ready list to send.

## Active integration risks (graded)

| Risk | Likelihood | Cost if hit | Mitigation |
|---|---|---|---|
| Jio uses an in-house logging library | Medium-High | Low (1 file + facade body) | Log facade in place; rewrite `core/logger.cpp` + `core/log.hpp` bodies. |
| Jio uses a different JSON / config library | Medium | Low (1 file) | All JSON code lives in `config_manager.cpp`. |
| Jio uses AF_PACKET / DPDK instead of libpcap | Medium | Medium (1 file, requires familiarity) | All pcap code lives in `packet_capture.cpp`; `PacketHandler` interface unchanged. |
| Jio mandates Bazel / their own build | Medium | Low-Medium (mechanical translation) | Code is plain C++17. |
| Jio's style guide rejects something fundamental (exceptions in cold path, etc.) | Low-Medium | Medium-High (audit + refactor) | Ask now via mentor questions; adopt their style proactively if known. |
| Jio's existing nftables management conflicts with ours | Medium | Medium (rewrite one module) | nftables controller hasn't been written yet — ask first, then implement. |
| Threading model mismatch (we are single-threaded; they assume thread-per-core) | Low | High (architectural) | Capture → detection is the seam where threading would change. SPSC ring buffer is already the planned escape hatch (DD-008). |
| Their target distro lacks a dep we use | Low | Low | All deps are ubuntu-24.04 packages. RHEL/SLES equivalents exist for every one. |

## Until we know more

- Do not add a second adapter for any dep without naming it as such.
- Do not call `spdlog::*` or `nlohmann::*` symbols from any module other than the one that owns the dep.
- New external deps require an entry in the table above.
- If a question to the mentor would resolve a non-trivial architectural choice (threading, deployment, observability), ask before implementing past the decision point.
