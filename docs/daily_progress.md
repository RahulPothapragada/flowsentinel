# Daily Progress Log

Newest entry first. One short entry per working day. Format:

```
## YYYY-MM-DD — Day N (Week W)
- What I did
- What I learned
- What's blocked / open question
- Next step tomorrow
```

---

## 2026-06-15 — Day 12 (Week 3 start) — eBPF/XDP fast path (data plane v1)
- The biggest architectural shift of the project. FlowSentinel now has a real data plane at the kernel/driver level. The BPF program (`bpf/flowsentinel_filter.c`) runs at the XDP hook on a NIC interface — it inspects every incoming packet, looks up the source IP in a BPF LRU_HASH blacklist map, and `XDP_DROP`s matches before any kernel-stack cost is incurred. Everything else `XDP_PASS`es to the kernel stack where libpcap's AF_PACKET socket sees it for the existing slow-path detection logic.
- Userspace control plane is the existing daemon. The detectors run the same; when a detection trips, the daemon writes into the BPF blacklist map (forthcoming controller integration). The two planes communicate only through BPF maps — no direct API coupling.
- BPF program design:
  - LRU_HASH for the blacklist (size 65536) — attacker spraying unique sources can't fill the map; kernel self-evicts oldest.
  - PERCPU_ARRAY for counters — lock-free per-CPU updates; userspace sums on read.
  - Verifier-correct bounds checks before every pointer dereference; no loops; ~16 bytes stack usage.
- Userspace loader (`include/flowsentinel/xdp/xdp_program.hpp`, ~180 lines): libbpf-driven open/load/attach. Exposes `blacklist_add(ip, ttl)`, `blacklist_remove(ip)`, `read_counters()`, `test_run(packet)`. RAII for the bpf_object.
- Tests use `BPF_PROG_TEST_RUN` — the kernel's standard mechanism for running a BPF program against synthetic packet bytes without attaching to a real interface. 6 tests covering pass/drop/ARP/remove/short-packet. They skip gracefully when CAP_BPF isn't available (typical in Docker-on-Mac); will run on real Linux CI runners.
- CMake glue: new `find_program(CLANG)` and an `add_custom_command` that compiles the BPF .c with `clang -target bpf -O2 -g`. The resulting `.bpf.o` is delivered alongside the daemon binary as a data file (loaded at runtime, not linked).
- CI workflow updated to install libbpf-dev, linux-tools-common, linux-libc-dev, and clang. Real CAP_BPF on the runner means tests should actually execute there.
- 141 tests total (was 135 — 6 new BPF tests). Dev container can't load BPF programs; tests skip cleanly.
- DD-029 captures the architecture: why XDP, why LRU_HASH, why skb-mode default, why BPF C not Rust, why CMake custom command, what's deferred (controller wiring + live-attach system test).
- **Status**: data plane lives. Architectural shift is done; integration is the next commit. Once landed, FlowSentinel goes from "monitoring tool" to "real DDoS enforcement tool at telecom Mpps rates."

## 2026-06-15 — Day 12 (Week 2, latest+3) — Prometheus exporter + Grafana stack
- Last piece of the production-grade lift. `observability::PrometheusExporter` is a minimal HTTP/1.1 server (~200 lines) that listens on a configurable TCP port and serves `/metrics` in Prometheus text format. Snapshot-callback decoupling: exporter has zero internal coupling to detectors/controller/threshold_manager; main.cpp owns "what to walk," exporter owns "how to render."
- Metrics exposed: per-protocol packets, per-detector alerts, per-detector tracked-source gauges, per-detector untracked-overflow counters, mitigation outcomes (dry-run/block/whitelisted/block-failed), reload counters by result, malformed/RST/bytes counters, process uptime. Full list in MetricsSnapshot struct.
- Defaults: bind_address=127.0.0.1 (defensive — a fat-fingered enabled:true must not expose internals to the network), port=9090.
- Config: `prometheus.{enabled, bind_address, port}` top-level section.
- 8 new unit tests (135 total) — render format, metric names, embedded values, end-to-end TCP scrape, 404 for unknown paths, 405 for POST, invalid bind throws, idempotent stop.
- End-to-end smoke verified: spun up the daemon offline with prometheus enabled, curl'd /metrics, got real values back.
- **Grafana dashboard** shipped as `deploy/observability/grafana_dashboard.json` — seven panels covering packet rate by protocol, alerts/5m by detector, tracked-sources gauge with the DD-016 100-source cap colour-banded, untracked-overflow rate (operator's signal to raise the cap), mitigation outcomes/5m, malformed-packets stat, reload history.
- docker-compose `--profile observability` brings up Prometheus + Grafana wired to the exporter. Run `docker compose --profile observability up -d`, hit http://localhost:3000, FlowSentinel dashboard is auto-provisioned.
- DD-028 records: why hand-rolled HTTP not prometheus-cpp, snapshot callback decoupling rationale, why 127.0.0.1 default, why Connection: close, what we expose vs deliberately don't (no per-source IPs, no whitelist contents).
- **Status — Week 2 production-grade lift is complete.** All four lifts shipped: libmnl netlink, multi-worker capture with PACKET_FANOUT + NUMA, security hardening via systemd unit + threat model, Prometheus + Grafana observability.
- **Next (Week 3)**: eBPF/XDP fast path. The biggest architectural lift. Drops malicious packets at the NIC driver before they reach the kernel network stack.

## 2026-06-15 — Day 12 (Week 2, latest+2) — security hardening via systemd unit + threat model
- Third piece of the production-grade lift. The daemon's security policy now lives in `deploy/systemd/flowsentinel.service` with defence-in-depth: non-root user, capability bounding (only CAP_NET_RAW + CAP_NET_ADMIN), filesystem isolation, syscall filtering, address-family restrictions, memory-deny-write-execute, no-new-privileges, locked personality, tasks/files/proc limits.
- Companion files: `deploy/systemd/flowsentinel.sysusers` creates the system user; `deploy/systemd/flowsentinel.tmpfiles` creates the runtime/log/state directories with correct ownership and modes. `deploy/README.md` documents installation + Docker equivalents for non-systemd deployments.
- Decision: hardening lives in the unit, NOT in the binary. Rationale documented in DD-027. Single source of truth for security policy; no risk of unit and code disagreeing.
- New `docs/threat_model.md` enumerates threats graded by likelihood × blast-radius. T1–T6 covered: attacker-controlled bytes, CPU exhaustion, operator misconfig, supply-chain, post-exploit lateral movement, local Unix socket access. Explicit out-of-scope list keeps the document honest.
- Regression guard system test `SystemSystemdUnit`: greps for every required hardening directive in the unit. Refactor accidentally drops `NoNewPrivileges=yes`? Test fails, can't ship. Runs without needing systemd installed on the host.
- 127 tests passing (was 126).
- DD-027 captures the full design: why systemd not in-binary, what's enforced, what's out of scope, how non-systemd deployments replicate the policy.
- **Status**: capture (multi-worker), mitigation (netlink + shell backends), policy (SIGHUP reload), security (systemd hardening) all in place. The daemon is now production-deployable on RHEL 9.4 with a clean security model.
- **Next**: Prometheus exporter — `/metrics` over HTTP for observability integration — then the Grafana dashboard JSON + docker-compose observability profile to wrap up Week 2.

## 2026-06-15 — Day 12 (Week 2, latest+1) — multi-worker capture with PACKET_FANOUT + NUMA pinning
- Second piece of the production-grade lift. `capture::CapturePool` owns N `PacketCapture` instances on the same interface, each with AF_PACKET PACKET_FANOUT configured against a shared group ID. Kernel distributes packets across workers; each worker runs on its own thread; optional CPU affinity via `cfg.capture.cpu_affinity`.
- Per-thread detector state — each worker has its own DetectingHandler holding its own per-protocol detectors. No locking on the hot path. ThresholdManager grew to vector-per-detector registration so SIGHUP reloads all worker instances atomically.
- Offline mode clamps to 1 worker (pcap files are sequential). System test `SystemMultiWorker` pins this — operators can set worker_threads=4 in config and offline replay still works correctly.
- CPU pinning is best-effort (`pthread_setaffinity_np`). Failing the pin logs a warning but doesn't fail the daemon. Container environments often restrict the syscall; that's fine.
- Random per-process fanout group ID so two concurrent daemons on the same host don't mix their packet streams.
- 126 tests passing (was 124; +1 multi-detector-reload unit test, +1 multi-worker system test).
- DD-026 records: per-thread state vs shared-with-locking tradeoff, FANOUT_HASH choice, why HandlerFactory closure, why offline clamps to 1, why CPU pinning is best-effort, the alert-aggregation gap that XDP-side counting will close later.
- **Status**: capture is now multi-threaded architecturally. At telecom Mpps rates this is the difference between scaling linearly with cores vs plateauing on one. Test bed numbers come in Week 3 alongside the XDP fast-path lift.
- **Next**: security hardening (cap bounding, seccomp, unprivileged user via systemd unit), then Prometheus + Grafana.

## 2026-06-15 — Day 12 (Week 2, latest) — libmnl netlink backend + policy/mechanism split
- First piece of the production-grade lift after the mentor-spec close-out: refactored NftablesController into pure policy + injected NftBackend mechanism. Two backends ship: ShellNftBackend (popen, what we had) and NetlinkNftBackend (libmnl + libnftnl direct kernel talk).
- Backend selectable via `mitigation.backend` config field. Default `"netlink"`; `"shell"` available for hardened hosts without libnftnl.
- The netlink backend uses real libnftnl APIs: nftnl_set_elem_alloc + NFTNL_SET_ELEM_KEY/TIMEOUT, batched into NFT_MSG_NEWSETELEM, sent via mnl_socket_sendto with NLM_F_ACK, drained ACKs with mnl_cb_run. EEXIST treated as success (refresh-timeout semantics on the kernel side).
- Bootstrap stays shell-based even in the netlink backend (drop-rule expression encoding via libnftnl is verbose; runs once; popen tax is irrelevant there). DD-025 explains the policy/mechanism split decision.
- NftBackend methods became non-noexcept (libnftnl + std::string can throw on bad_alloc; controller's try_block IS noexcept and catches anything). All test mocks updated.
- New system test SystemNetlinkBackend: exercises real netlink path against the kernel, creates a uniquely-named test table, runs flood pcap in enforce mode, verifies via `nft list set` that the flooder source landed in the blacklist. Skips gracefully when CAP_NET_ADMIN isn't ambient (so CI without privileges still passes).
- Existing SystemEnforceMode pinned to `backend: "shell"` so fake-nft-on-PATH still works.
- 124 tests total (was 122; one new system test, controller tests refactored to use mock backend).
- DD-025 records: why policy/mechanism split, why netlink default, why bootstrap stays shell, why mutex-not-per-thread sockets, why EEXIST = success, why not noexcept.
- **Next**: multi-threaded RSS-aware capture, then security hardening (cap bounding, seccomp), then Prometheus + Grafana.

## 2026-06-15 — Day 12 (Week 2, later) — threshold_manager (SIGHUP live reload)
- **Mentor's spec is now 100% complete.** The last must-have — live threshold reload without daemon restart — shipped. `engine::ThresholdManager` watches an atomic flag set by the SIGHUP handler, re-parses the config from disk on its own thread, and applies threshold + whitelist updates to all registered components.
- Hot-path changes: `RateBasedFloodDetector::threshold_pps_` is now `std::atomic<uint32_t>` — one relaxed load per packet, inlines to a single MOV. Pre-change was a plain int read; ABI-compatible because the layout is internal. SIGHUP-side cost: one atomic store, ~ns.
- TrafficAnomalyDetector grows a mutex around its config so the polling thread takes a snapshot at the top of each poll. Lock cost is negligible at 1-10s cadence.
- NftablesController whitelist is now mutex-protected with atomic-or-bust replacement on reload (parse all entries into a temporary set first; throw before touching the live set if any IP is malformed).
- Bad config on reload → keep current state, log loud error, increment `reload_failure_count_`. Daemon does NOT exit on a bad reload. Test pins this.
- 8 unit tests (122 total): reload applies single + multi-detector thresholds, malformed config preserves state, missing file fails cleanly, async-signal-safe request_reload + background thread wake-up, multi-reload sequence, whitelist add/remove, bad whitelist preserves old.
- main.cpp installs SIGHUP handler; handler does the minimum (one atomic store via `g_threshold_manager.load()->request_reload()`). All non-async-signal-safe work happens on the manager's own thread.
- DD-024 records the design: why watcher thread vs signal-handler work, why atomic threshold for the hot path, why mutex for the slow paths, fail-safe semantics, what's reloadable vs what requires restart.
- **Status**: All 12 mentor must-haves done. Production-grade lift begins next: libmnl netlink swap (kill the fork tax), then multi-threaded RSS-aware capture, security hardening, Prometheus + Grafana.

## 2026-06-15 — Day 12 (Week 2) — traffic_anomaly
- Resumed after a rest. Mentor's spec on the deliverable shifted: standalone prototype + comprehensive documentation, not Jio-codebase integration. Same code; different audience. We push for "production-ready reference daemon" instead of "Jio-internal component" — same engineering bar, more creative freedom on stack choices.
- `detection::TrafficAnomalyDetector` shipped — last mentor must-have detector. Poll-based (own thread, wakes every window_seconds), reads `/proc/net/dev` + shared atomic counters + a TCP RST counter the hot path increments. Four thresholds: drops, errors, conn-failures (RSTs), spike (current window vs rolling baseline).
- Bypasses NftablesController on emit — interface anomalies have no per-source IP to blacklist. Action string is `"alert-only"`. SIEM downstream rules pivot on that to distinguish observation from mitigation. Same schema, different consumer.
- 8 unit tests (114 total). Test-injectable proc reader so we don't depend on host /proc/net/dev. DetectingHandler now notes TCP RSTs to the anomaly detector — one atomic inc per RST observed.
- DD-023 records: why poll-based not hot-path, why bypass controller, why first poll silent, why 10-sample rolling baseline, why injectable reader.
- **Next**: `threshold_manager` (SIGHUP live reload — the other mentor must-have), then we open the production-grade lift (libmnl netlink → multi-threaded capture → security hardening → Prometheus+Grafana).

## 2026-06-09 — Day 6 (Week 2, latest+4) — nftables_controller
- The biggest remaining piece is in. `action::NftablesController` translates "source X tripped a detector" into `add element ip <table> <set> { <ip> timeout <N>s }`. Dry-run is the default per DD-008 — the operator opts into enforce with `mitigation.enforce: true`.
- Whitelist short-circuits both modes. IP strings parse via `inet_pton` at construction; bad entries throw `NftablesError` at startup (loud, fail-fast).
- Bootstrap is idempotent (`add table/chain/set` are idempotent in nft; `add rule` isn't, so we `flush chain` first). Hot-path `try_block` is noexcept and catches any runner throw → `kFailed`. spdlog backpressure rule (DD-007) holds: a broken nft never stalls capture.
- 8 unit tests + new `SystemEnforceMode` system test. The system test puts a fake `nft` script earlier on PATH and asserts the daemon called it with the right bootstrap script + add-element commands when running against the existing ICMP flood pcap. 106 tests total.
- AlertManager.emit() signature grew an `action` parameter (no longer hardcodes "dry-run"). DetectingHandler now calls `controller.try_block()` first and threads the outcome string through.
- Config: added `mitigation.enforce: false` field (optional, defaults to false). Schema in alerts.jsonl is unchanged shape; only the `action` value varies between "dry-run" / "block" / "whitelisted" / "block-failed" — downstream SIEM rules pivot on it with no schema migration.
- DD-022 records the whole design: why nftables (DD-001), why dry-run default (DD-008), why shell-out (vs netlink), why injectable runner (testability without root).
- **Status**: 11 modules done. Remaining (all should-haves, none must-haves): stats_collector, detection_engine, threshold_manager, traffic_anomaly. The whole detect-alert-block loop is functional and end-to-end-tested.

## 2026-06-09 — Day 6 (Week 2, latest+3) — alert_manager
- First non-detector module. `action::AlertManager` persists each Alert to a JSON-lines file (`logs/alerts.jsonl`) AND fires a human warn-level log line through the main logger. Schema fixed: timestamp (ISO-8601 UTC ms), detector, detector_protocol, source_ip, dest_ip, observed_rate_pps, threshold_pps, action.
- Hot-path-safe `emit(detector_name, display_label, alert)`: noexcept, allocation-free formatting via snprintf into stack buffers, all sink failures swallowed inside the try/catch so they can't stall the capture loop.
- 5 new unit tests (97 total): emit-then-parse JSON, multiple-alerts append, empty json_output path skips file but counter still ticks, invalid path throws AlertError, shutdown is idempotent.
- Extended `tests/system/icmp_flood.sh` to assert `alerts.jsonl` exists and contains a real entry. Proves the JSON sink works end-to-end in a real daemon run.
- Wired into main: `DetectingHandler` now calls `alert_manager.emit()` instead of its own `log_alert` helper; `format_ipv4` removed from main.cpp (lives in alert_manager.cpp as the single owner of alert formatting).
- DD-021 captures: why JSON-lines (SIEM-friendly), why a dedicated spdlog logger (raw output, no prefix), why both sinks fire from one emit (avoids divergence), why noexcept + swallow (DD-007 backpressure rule).
- **Next**: `nftables_controller` — the real work begins. Translates "alert fired for source X" into an nft rule "add element to blacklist_v4 with timeout 300s". Dry-run mode by default (per DD-008); enforce mode is a runtime flag. The seam: AlertManager.emit() will optionally call into the controller which queues the block decision.

## 2026-06-09 — Day 6 (Week 2, latest+2) — flood detectors collapsed into a template
- Refactor only — no behaviour change. All four flood detectors (ICMP, SYN, UDP, SCTP-INIT) are now `using` aliases of `RateBasedFloodDetector<Predicate>`. The `Predicate` is a stateless type carrying the gate, alert protocol, and detector name as constexpr statics; the compiler inlines all of it into `on_packet`.
- 4 `.cpp` files deleted, 4 headers shrunk to ~20 lines each, one new `rate_based_flood_detector.hpp` holds the shared body. Net: **−461 lines** (509 deletions / 48 insertions) while every test still passes (92/92).
- Tests and `main.cpp` were not touched — the public class names are preserved by the aliases. That's the strongest signal the refactor was clean.
- DD-020 records the design (predicate-type-carrying, why not std::function, why not a runtime-configured single class, what the cost is).
- **Next**: `alert_manager` — first non-detector module. Persists Alerts to a JSON-lines file (for SIEM ingest) and a syslog facility. Sets up the seam that `nftables_controller` will hang off later.

## 2026-06-09 — Day 6 (Week 2, latest+1) — SCTP-INIT flood detector
- Fourth and final flood detector landed: `SctpFloodDetector`. Gate is `protocol == kSctp && sctp_has_init`. DATA / SACK / HEARTBEAT chunks on established associations don't count — only the INIT chunk (connection-setup, telecom signalling).
- 8 new unit tests + new `SystemSctpFlood` system test. 92 tests total.
- `make_test_pcap` now emits a 36-byte Ethernet+IPv4+SCTP-common-header+INIT-chunk frame when called with `kind=sctp`. The detector reads only the first chunk type, so the INIT body is omitted (4-byte chunk header is enough).
- `DetectingHandler` now owns all four detectors. SCTP arm of the switch dispatches the new one.
- Four flood detectors now share ~95% of their bodies. DD-019 flags the next commit as the shared template refactor — `RateBasedFloodDetector<Predicate>` with a per-protocol gate.
- **Next**: shared template refactor (icmp/syn/udp/sctp folded into one class), then `alert_manager` so detections persist to a JSON-lines file + syslog instead of just a log line.

## 2026-06-09 — Day 6 (Week 2, latest) — UDP flood detector
- Third flood detector landed: `UdpFloodDetector`. Same per-source bounded-map + sliding-window + edge-trigger shape as icmp/syn, gate is just `protocol == kUdp`. 8 new unit tests + new `SystemUdpFlood` system test (1000 pps UDP burst, threshold 100, asserts `UDP_FLOOD` line). 83 tests total.
- `make_test_pcap` grew a `udp` kind that emits a 28-byte Ethernet+IPv4+UDP (DNS-shaped) datagram.
- `DetectingHandler` now owns three detectors; the UDP arm of the protocol switch dispatches the new one. Config plumbing was already in place from earlier; no changes to `config_manager` needed.
- DD-018 records the decision to land the third concrete instance first and refactor to a shared template after — keeps the abstraction grounded in three real call sites instead of one assumed pattern.
- **Next**: SCTP-INIT detector (gate on `pi.sctp_has_init`), then the planned shared template refactor, then `alert_manager` to make the alerts go somewhere durable.

## 2026-06-09 — Day 6 (Week 2, later) — SYN flood detector
- Second flood detector landed. `SynFloodDetector` reuses the icmp_flood structure (per-source SlidingWindow, edge-trigger flag, refuse-new at the bound) and adds the TCP gate: `(flags & (SYN|ACK)) == SYN`. SYN+ACK, ACK-only, and any non-TCP packet bail out at the top of `on_packet` at zero allocation cost.
- 9 new unit tests (75 total): below-threshold quiet, above-threshold alert + correct fields, ignores ICMP, ignores SYN+ACK, ignores ACK-only, sources are independent, edge-triggered, re-arms after the rate drops, bounded state refuses-new at cap.
- Extended `make_test_pcap` with a `kind` arg (`icmp` | `syn`) — the same helper now emits an Ethernet+IPv4+TCP-SYN frame when asked. Added `tests/system/syn_flood.sh`: synthesises 2000 SYN packets at 1ms stride, configures the daemon with only `syn_flood` enabled at threshold 100 pps, asserts a `SYN_FLOOD` log line appears. Registered as `SystemSynFlood` in ctest. Passes locally.
- `DetectingHandler` now owns both detectors and dispatches per protocol; `total_alerts()` aggregates across them. `--config <path>` flow unchanged for callers.
- DD-017 documents the design (SYN/ACK gate, why no template yet, system test approach).
- **Next**: UDP flood detector (basically identical, no flag gate), then SCTP-INIT (gate on `sctp_has_init`), or skip ahead to nftables_controller for first end-to-end mitigation in dry-run mode.

## 2026-06-09 — Day 6 (Week 2) — blacklist cap and health endpoint
- Two mentor-driven simplifications shipped, both small and focused.
- **Blacklist cap 10000 → 100.** Mentor confirmed the Jio workload sees fewer than 100 distinct concurrent source IPs. Updated `IcmpFloodDetector::kDefaultMaxSources` with a comment pointing to DD-016. Memory budget for the detector tracking map drops from ~1.7 MB to ~17 KB. `untracked_count` remains the safety valve.
- **Health endpoint (Unix socket, background thread).** New module `flowsentinel::health::{Stats, HealthEndpoint, HealthError}`. One thread, blocking accept, snprintf'd JSON response on each connection. Stats shared with the capture handler via atomic counters (packets/alerts/malformed) updated with `memory_order_relaxed` on the hot path — ~5 ns per packet. Stops cleanly by atomic flag + `shutdown(listen_fd, SHUT_RDWR)` from main; thread join in stop(). Non-fatal start failure (daemon keeps running without endpoint and logs the error).
- New `health` section in JSON config: `{enabled, socket_path}`. Defaults to disabled with `/tmp/flowsentinel.sock`. Backwards compatible: existing configs without a health section continue to work (parser uses `root.contains("health")`).
- 4 new unit tests (65 total): start+respond, multiple sequential clients, idempotent stop + destructor, bind failure for unwritable path.
- End-to-end demo: ran daemon with a 50K-packet 10K-pps pcap; three sequential `nc -U` probes return distinct snapshots showing `packets` climbing, `alerts` crossing to 1 at the threshold, `uptime_seconds` advancing. Exactly the operational shape Jio's monitoring should be able to consume.
- ADR DD-016 documents the design — why Unix socket over TCP, why one thread, why atomics with relaxed ordering, when to reconsider.
- **What changes for Jio integration**: the health endpoint sits at the boundary just like the logger does. If their monitoring stack expects something specific (Prometheus, HTTP, in-house format), we swap the `thread_main` body and the wire format — no other module changes. The `Stats` struct stays.

## 2026-06-08 — Day 5 (Week 2) — C++11 migration
- Mentor confirmed Jio's codebase is on C++11; we have to match. Single focused refactor commit landing the migration with running commentary so I learn what changed and why.
- 21 source files touched. Substitutions: nested namespaces split into `namespace X { namespace Y {`; `std::optional<T>` returns replaced with `bool` + reference out-param (matching the style we already used for `parse_ipv4` etc.); `std::string_view` → `const char*`; `std::filesystem` → `std::string` + POSIX `mkdir(2)` / `unlink(2)`; `std::make_unique` → explicit `unique_ptr<T>(new T(...))`; `inline constexpr` → plain `constexpr` at namespace scope; static constexpr class members now have out-of-class definitions; `constexpr` function bodies condensed to single return statements; `std::is_trivially_copyable_v` → `::value`; digit separators (`1'000'000`) → plain decimals; chrono literals (`5000ms`) → `std::chrono::milliseconds(5000)`.
- 61/61 tests still passing. Production code (`flowsentinel` binary + `libflowsentinel_core.a`) verified at `-std=c++11` via `compile_commands.json`. Tests are at `-std=c++14` because GoogleTest 1.14 requires it transitively; this is acceptable because tests don't ship to Jio.
- End-to-end ICMP-flood smoke produces identical output to the C++17 version: 2000-packet pcap at 1000 pps with threshold 100 → exactly one `ICMP_FLOOD` alert at the upward threshold crossing, `alerts=1` sustained through the burst, clean shutdown.
- ADR DD-015 captures the migration: what changed in code, what didn't change in design (DD-001 through DD-014 all hold), the test-vs-production standard split, when to reconsider.
- **What stays in scope after this**: bounded blacklist tightened to 100 sources (mentor's spec — currently 10K); health endpoint stub; doc 00 already shipped to make this code readable; rest of the learning curriculum (04-14). CPU pinning + multi-threading still deferred to one focused refactor once more modules are done.

## 2026-06-04 — Day 3 (Week 1, last entry of the day)
- Mentor checkpoint: he wants me to understand the project end-to-end before continuing to add modules. We agreed: finish this build sprint (one working detector + end-to-end alert flow), then pause new code and write a learning curriculum I can study from.
- Built first detector: `detection/base_detector.hpp` (single-method virtual interface), `detection/icmp_flood.{hpp,cpp}` (per-source SlidingWindow with `is_alerting` bool for edge-triggered alerts; bounded `std::unordered_map` with refuse-new-when-full policy for v1; `untracked_count` metric exposes the bound).
- Added minimal `Alert` struct to `core/types.hpp` (timestamp, src/dst IP, observed_rate_pps, threshold_pps, detector_protocol). Severity / action / block_duration come when alert_manager lands.
- Rewired `main.cpp`: `DecodingHandler` → `DetectingHandler`. Constructs the detector from `cfg.detection.icmp_flood` if enabled, routes ICMP packets through it, logs alerts as warnings with `src=`/`dst=`/`observed_rate_pps=`/`threshold_pps=`/`action=dry-run`. Final summary line now ends with `alerts=N`.
- Caught a real bug while watching the first run: detector was emitting one alert per packet over threshold (1901 alerts for a 2000-packet flood). Real IDSes are edge-triggered — alert once on the upward crossing, suppress while above, re-arm when below. Refactored on the spot. Now: clean `alerts=1` throughout a sustained flood.
- Extended `make_test_pcap` with an optional `stride_us` arg (default 1s, flood test uses 1ms). Added `tests/system/icmp_flood.sh` — registered with ctest as `SystemIcmpFlood`. Generates 2000 ICMP packets at 1000 pps, asserts the ICMP_FLOOD log line and `alerts>0` summary.
- 8 new GoogleTest cases + 1 new system test (61 total): below-threshold-no-alert, above-threshold-with-correct-fields, ignores-non-ICMP, sources-independent, edge-triggered-suppresses-duplicates, re-arms-after-quiet, bounded-state-refuses-at-cap.
- ADR DD-014 captures the design — virtual interface, per-source SlidingWindow, edge-triggered, refuse-new-at-cap (vs LRU for v2).
- **What's left to make this a real working IDS** (post-study, post-mentor-debrief): SYN-flood / UDP-flood / SCTP-INIT-flood detectors (same shape, different protocol matches), nftables controller for real mitigation, alert_manager for JSON/syslog output, traffic_anomaly detector. All of these mostly follow the icmp_flood pattern.
- **Next session**: stop building. Write `docs/learning/00–08` study series (overview, networking basics, protocols deep dive, attacks, libpcap, C++ for web devs, design walk-through, nftables, improvements roadmap). Then go through it.

## 2026-06-04 — Day 3 (Week 1, wrap)
- Discussed trajectory + resume story + integration risk strategically. Saved user-background memory (full-stack web dev moving into systems — frame systems concepts with web-dev analogies; match senior-IC framing). Created backlog for Tier B/C stretch goals (Prometheus + Grafana, SIGHUP reload, flowsentinel-cli unix socket, DNS amplification detector, eBPF/XDP fast-path, adaptive sampling). These extend the project well past the mentor's spec for portfolio strength.
- Built `decoder/protocol_decoder` — the daemon now actually understands the packets it's capturing. Six headers (`byteorder.hpp` shared big-endian readers; `ip_header.hpp`, `tcp_header.hpp`, `udp_header.hpp`, `icmp_header.hpp`, `sctp_header.hpp` each defining a small View struct and a noexcept `parse_*` inline function) plus a single `decode()` in `src/decoder/protocol_decoder.cpp` that orchestrates Ethernet → IPv4 → transport and returns `std::optional<PacketInfo>` (nullopt = malformed, drop it). No exceptions on the hot path. Every read is bounds-checked against `cap_len`.
- 16 new GoogleTest cases (53 total): happy paths for ICMP / TCP-SYN / UDP / SCTP-with-INIT / SCTP-with-DATA / GRE-as-unknown, bounds rejection for empty / 13-byte / non-IPv4 ethertype / truncated IP / bad IP version / impossible IHL / truncated TCP / truncated UDP / truncated ICMP / truncated SCTP / SCTP common-header-only-no-init / IPv4-with-options correctly offsetting transport.
- Rewired `main.cpp`: `CountingHandler` → `DecodingHandler`. The summary log line now shows per-protocol counts:
  `captured 250 packets (10500 bytes) icmp=250 tcp=0 udp=0 sctp=0 unknown=0 malformed=0`
- Extended `tests/system/smoke.sh` to assert on `icmp=250` and `malformed=0` — system test now proves the decoder is wired into the pipeline, not just present.
- ADR DD-013 captures the design (std::optional return, per-protocol headers, manual byte reads, why no payload-length cross-check).
- **Next**: detection. `detection/base_detector` interface; first concrete detector `detection/icmp_flood` using `utils/sliding_window` per source IP with a bounded LRU map.

## 2026-06-04 — Day 3 (Week 1, very end of day)
- Reality check on testing methodology. Pushed back to think through how this whole thing actually gets tested, especially given Jio integration uncertainty.
- Added `--pcap-file <path>` flag to `main.cpp`: same daemon, but reads from an offline pcap savefile instead of a live interface. No `CAP_NET_RAW` needed; deterministic input. Unlocks tier-3 testing without root.
- Added `tests/system/` directory with the first tier-3 test:
  - `make_test_pcap.cpp`: tiny C++ helper using `pcap_dump_open` to synthesise N copies of a fixed ICMP-echo packet. No binary fixtures in git.
  - `smoke.sh`: bash script that generates a 250-packet pcap, writes a minimal config to /tmp, runs `./flowsentinel --config ... --pcap-file ...`, and asserts on log content. Registered with ctest via `add_test()`.
- Rewrote `docs/testing_guide.md` with the explicit four-tier pyramid (unit / integration / system / perf+soak), what goes where, the exact pattern for writing tier-3 tests, and the Week 8 mentor demo flow.
- 35/35 tests now passing (was 34 — added SystemSmoke). End-to-end verified: `bash tests/system/smoke.sh ./build/flowsentinel ./build/tests/make_test_pcap` shows generation → ingestion → assertion all succeed.
- **Why this matters more than another module**: when Jio integration questions land, the *adapters* may swap, but the *testing pattern* won't. The tier-3 shape (synth input → real binary → log assertion) is what we'll demo to the mentor in Week 8, and it stays the same whether the daemon ships standalone or embedded.
- **Next**: now safe to build `decoder/protocol_decoder` — pure logic, zero new external deps, immediately testable at tier 1 and (once wired in) at tier 3 by extending make_test_pcap with a few more packet shapes.

## 2026-06-04 — Day 3 (Week 1, end of day)
- Integration-risk audit. We're building against the mentor's standalone-daemon spec without knowing Jio's actual conventions (build system, style guide, logging library, config system, deployment shape, observability stack, threading model). Real risk; documenting and bounding it now is much cheaper than catching it later.
- Wrote `docs/integration_notes.md` — table of every external dependency, where it touches our code, and what an integration swap costs. Foundation rule: every dep is concentrated in one module; no module other than the owning one references the dep's symbols.
- Wrote `docs/questions_for_mentor.md` — copy-paste-ready list to send. Covers build system, language standard, style, logging, config delivery, observability, packaging, capability model, existing infra (libpcap / nftables / alert bus), threading targets, CI/security review.
- Added `core/log.hpp` — thin templated facade (`flowsentinel::log::{trace,debug,info,warn,error}`). Migrated `main.cpp` (5 callsites) and `test_logger.cpp` (3 callsites) so the only file outside the logger module that references `spdlog::` is `core/logger.cpp` itself. Verified by `grep -rn 'spdlog::' src include tests` — clean.
- ADR DD-012 captures the facade choice (header-only templates, not macros, not virtual interface).
- 34/34 tests still passing after the facade migration.
- **Next**: `decoder/protocol_decoder` + per-protocol headers (Ethernet → IP → {TCP, UDP, ICMP, SCTP}). Bounds-check every header before reading. Output `PacketInfo`. Wire into main so the daemon understands what it's capturing.

## 2026-06-04 — Day 3 (Week 1, late night)
- Wrote `capture/packet_capture` — first module that actually opens the network. RAII pcap handle, static factories `open_live` and `open_offline` returning `unique_ptr`, `PacketHandler` virtual interface with one `noexcept` method on the hot path. `stop()` calls `pcap_breakloop` (async-signal-safe).
- Wired into `main.cpp`: `CountingHandler` placeholder counts packets + samples a log line every 100; global atomic pointer lets the SIGTERM handler call `capture->stop()`; idle sleep loop replaced with `capture->run()`.
- 6 new GoogleTest cases (34 total): offline reads N packets and delivers identical bytes, empty-file delivers zero, timestamps match savefile, open_offline throws on missing file, open_live throws on unknown interface, stop-after-run is safe. Test packets are hand-rolled minimal Ethernet+IPv4+ICMP-echo bytes and written via `pcap_dump` so the suite has no binary fixtures.
- End-to-end smoke: `sudo ./build/flowsentinel --config <lo-config>` with concurrent `ping -c 250 -i 0.005 127.0.0.1` captured all 500 packets (request + reply), sampled logging worked, SIGTERM cleanly broke the loop, summary log line shows total count + bytes.
- ADR DD-011 captures the factory + virtual-handler + offline-mode + breakloop choices.
- **Operational note**: `pcap_open_live` needs `CAP_NET_RAW` actually present on the running process — the dev container has the cap but the non-root `dev` user doesn't inherit it. Use `sudo` (NOPASSWD set in Dockerfile) or `sudo setcap cap_net_raw,cap_net_admin=eip ./build/flowsentinel` once. Production deployment will use systemd `AmbientCapabilities=` or file caps.
- **Next**: `decoder/protocol_decoder` + per-protocol headers — parse Ethernet → IP → {TCP, UDP, ICMP, SCTP} from raw bytes into `PacketInfo`. Bounds-check every header. Wire it into the handler so the daemon actually understands what it's capturing.

## 2026-06-04 — Day 3 (Week 1, night)
- Wrote `utils/sliding_window` — bucketed time-windowed counter, the per-source-IP rate primitive used by every flood detector. `std::array<uint32_t, 32>` storage, no heap, no exceptions, trivially copyable.
- 11 GoogleTest cases (28 total now): empty, single-bucket burst, cross-bucket, eviction by age, recent-survives-while-old-evicts, rate-matches-count, reset, long-quiet fast-clear path, num_buckets clamping, introspection, and a static_assert that the type stays trivially copyable.
- Bug caught by tests: used "epoch==0" as the "uninitialised" sentinel; collided with the legitimate test input `at(0ms)` and broke eviction. Replaced with explicit `bool started_` flag. Lesson worth a code comment + ADR note — "the sentinel value you chose is part of your input domain."
- ADR DD-010 captures the bucketed-counter choice vs the alternatives (timestamp log, token bucket, EWMA), and the started_-flag fix.
- **Next**: `capture/packet_capture` — first module that actually opens a libpcap handle and emits PacketInfo into a callback. RAII for the pcap handle, BPF filter from config, no allocs in the callback path.

## 2026-06-04 — Day 3 (Week 1, late evening)
- Retrofit pass for Jio context on prior work: added DD-008 codifying hot-path vs cold-path rules (no allocs / no exceptions / bounded state / no blocking I/O on the hot path; allocs and exceptions fine on the cold path). Updated `architecture.md` with the same classification, plus an explicit Bounded State Policy section. Foundation and `config_manager` reviewed — both fine as-is (config_manager is cold path).
- Wrote `core/types.hpp` (header-only): `PacketInfo` trivially-copyable struct, `Protocol` enum with IANA values, `TcpFlag` bitmask constants, `IpV4Addr` alias (host byte order), `Timestamp` alias (`system_clock::time_point`), inline `to_string(Protocol)` returning `std::string_view`.
- `static_assert`s in the test file lock in two compile-time guarantees: `std::is_trivially_copyable_v<PacketInfo>` and `sizeof(PacketInfo) <= 64`. Any future field addition that breaks either fails the build before it can break the hot path.
- 5 new GoogleTest cases (17 total now): default-init zeroes, to_string covers all protocol values, to_string handles bogus enum, TCP flag IANA values, TCP flag bitmask combine/test.
- ADR DD-009 captures the design choices (trivially copyable, host byte order, IPv4-only for v1, IPv6 migration path).
- Rewrote `SESSION_NOTES.md` with full handoff: commits to date, Jio context, production rules, daily workflow, modules done, pending modules, open design questions.
- **Next**: `utils/sliding_window` (bounded time-windowed counter primitive reused by every detector) or `capture/packet_capture` (first module to touch the network). Lean toward sliding_window first since detectors depend on it and it's pure-data-structure (very testable, hot-path-safe).

## 2026-06-04 — Day 3 (Week 1, evening)
- Learned this is a Jio-bound project — will be integrated into their production codebase at national/telecom scale. Adjusted production-grade rules accordingly (no allocs in hot path, no exceptions in capture/detect, bounded state with eviction, backpressure-never-block, dry-run mitigation mode).
- Implemented `core/logger`: spdlog async mode, 8192-entry bounded queue, `overrun_oldest` overflow policy (drops oldest log lines under pressure rather than stalling the capture loop). Sinks: stdout + rotating file + syslog.
- Extended `LoggingConfig` with `max_file_size_mb` and `max_files` so ops can tune rotation without code changes.
- Rewired `main.cpp` to require `--config <path>`, load config, init logger, and call `shutdown_logger()` on clean exit so the async queue drains.
- 4 new GoogleTest cases (12 total now): file logging end-to-end, reinit-after-shutdown, log-level filtering, unwritable-file-throws. All passing.
- End-to-end smoke: ran `./flowsentinel --config config/flowsentinel.json.example` — config loads, logs appear in both stdout and rotating file with identical structured format, SIGTERM drains async queue cleanly.
- ADR DD-007 added (async + overrun-oldest reasoning).
- **Next**: `capture/packet_capture` (libpcap loop with bounded buffer between capture and decode), or `core/types` first to lock down `PacketInfo` shape — decide at start of next session.

## 2026-06-04 — Day 3 (Week 1, afternoon)
- Implemented `core/config_manager`: typed `Config` struct hierarchy mirroring `flowsentinel.json.example`; `load_config(path)` free function throwing `ConfigError` on parse/structure/range failures.
- Validation: rejects unknown top-level keys, unknown per-section keys, missing required `capture.interface`, invalid `logging.level`, negative thresholds (only when the relevant detector is enabled).
- Refactored `CMakeLists.txt` to introduce `flowsentinel_core` static library so main exe and tests link against the same artifact.
- 7 new GoogleTest cases (8 total now): valid load, missing required key, bad type, unknown top-level key, negative threshold, missing file, malformed JSON. All passing.
- ADR DD-006 added (free function over class).
- **Next**: `core/logger` — spdlog wrapper that consumes `LoggingConfig` and configures sinks (stdout + file + syslog) once at startup.

## 2026-06-04 — Day 3 (Week 1)
- Set up Docker-based Ubuntu 24.04 dev environment (libpcap, nftables, spdlog, nlohmann_json, gtest, clang tooling).
- Wrote production `CMakeLists.txt` (C++17, strict warnings as errors, ASan/UBSan in Debug).
- Minimal `flowsentinel` daemon with spdlog logging and clean SIGTERM shutdown.
- First GoogleTest smoke test passing under `ctest`.
- Scaffolded README, LICENSE (MIT), `docs/`, `config/flowsentinel.json.example`, `scripts/simulate_attack.sh`.
- Added GitHub Actions CI: build + ctest + clang-format check on every push.
- **Next**: start Week 2 work — `core/config_manager` (JSON config loader) and `core/logger` wrapper around spdlog.

## 2026-06-02 — Day 1 (Week 1)
- Reviewed mentor's project guide.
- Created empty repository skeleton (directories + empty header/source stubs for every planned module).
- **Next**: paste README, scaffold docs, start build environment.
