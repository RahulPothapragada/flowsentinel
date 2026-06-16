# Design Decisions

Lightweight ADR-style log. One decision per heading. Newest at the top.

---

## DD-029: eBPF/XDP fast-path data plane, libbpf userspace control plane

- **Decision**: We split the daemon into two cooperating planes. The **data plane** is a BPF program (`bpf/flowsentinel_filter.c`) that runs at the NIC driver level via XDP — it inspects every packet, does a single hash-map lookup against the source IP, and either `XDP_DROP`s blacklisted sources or `XDP_PASS`es everything else into the kernel network stack. The **control plane** is the existing userspace daemon: it observes (via libpcap), decides (via the detectors), and writes into the BPF blacklist map when a detection trips. The two communicate only through BPF maps; neither knows the other's internals.
- **Why XDP at all** (the big architectural argument): libpcap is fine for monitoring at low Gbps but the kernel network stack cost per dropped packet (allocation, conntrack lookup, sk_buff plumbing) dominates at 10/40/100 Gbps. Modern DDoS systems at Cloudflare, Facebook, AWS Shield all run at XDP level — drop at the NIC driver before any kernel stack cost is incurred. This is the architectural shift that turns FlowSentinel from "monitoring tool" into "enforcement tool" at telecom-scale rates.
- **Why XDP_DROP at the driver, not nftables**: the nftables blacklist sits in the netfilter input hook, which runs AFTER the kernel has allocated an sk_buff and routed the packet up the stack. Per-packet cost is in the hundreds of nanoseconds. XDP_DROP runs BEFORE sk_buff allocation; per-packet cost is tens of nanoseconds. nftables remains as the fallback for environments without XDP support (DD-025 already covers shell vs netlink backends; XDP is a third option).
- **Why BPF C, not Rust or restricted-C++**: BPF C is the only language whose compiler (clang with `-target bpf`) emits BPF bytecode the kernel verifier will accept. Rust has experimental BPF backends; eBPF for Rust (Aya) exists but is for application-side userspace code, not the BPF program itself. Going with the standard pattern keeps us aligned with kernel docs and Cloudflare-style production deployments.
- **Why LRU_HASH for the blacklist (not regular HASH)**: an attacker spraying unique sources would otherwise be able to fill the map and cause `bpf_map_update_elem` failures in userspace. LRU eviction means the map self-cleans under attack. 65536 entries gives enough headroom for the userspace daemon to catch up during a burst; userspace separately keeps the authoritative blacklist bounded to ~100 (DD-016) and GCs stale entries.
- **Why PERCPU_ARRAY for counters**: lock-free per-CPU counters are the standard XDP pattern. Userspace reads all per-CPU slots via `bpf_map_lookup_elem` and sums them — atomic from the kernel side, no synchronisation cost on the data path. Regular array maps would need atomic-add helpers which serialise across cores.
- **Why skb-mode XDP attach is the default in our code (not native/driver-mode)**: skb-mode works on any interface including loopback and virtual NICs, at the cost of some performance vs native mode. Production deploys would set `use_native=true` after confirming the NIC driver supports it (Mellanox ConnectX, Intel E810, etc.). Falling back to skb-mode means operators can deploy without per-NIC compatibility audits.
- **Why CMake builds the BPF object via a custom command, not via cmake's C target**: BPF objects use a totally different toolchain (clang `-target bpf`) and aren't linked into the daemon — they're loaded at runtime by libbpf. CMake's C/C++ pipeline assumes hosted-target codegen with the system linker; a custom command sidesteps that entirely. The output `.bpf.o` is delivered alongside the binary as a data file.
- **Why tests use `BPF_PROG_TEST_RUN`**: the standard kernel-side BPF testing interface. It runs the BPF program against caller-supplied synthetic packet bytes WITHOUT attaching to any interface, returns the verdict. Lets us exercise the entire fast-path logic from unit tests on any host that has CAP_BPF or CAP_SYS_ADMIN. Tests skip gracefully (no failure) when the kernel won't load the program — typical in Docker-on-Mac where the LinuxKit VM restricts BPF. On real Linux CI runners the tests execute.
- **What's not in this commit (deferred)**: actually wiring XDP into NftablesController so detections automatically push into the BPF blacklist (architecturally trivial — controller adds an `XdpBackend` option similar to ShellNftBackend / NetlinkNftBackend). And a system test that attaches the program to loopback inside a privileged container and runs a flood pcap through it. Both follow-up commits once we've validated the build + skel works end-to-end on a real Linux CI runner.
- **XdpBackend follow-up (now landed)**: `action::XdpBackend` implements `NftBackend` by wrapping an `XdpProgram&` and translating `add_element(ip /* host order */, ttl)` into `blacklist_add(htonl(ip), ttl)`. `NftablesController` gains a second public constructor `(MitigationConfig&, XdpProgram&)` and a `make_backend_xdp` dispatch helper, so `cfg.backend == "xdp"` resolves to the XDP backend while other values still pick shell/netlink. `MitigationConfig.xdp_object_path` is the new required config field for this mode. `main.cpp` instantiates the program when backend is xdp and passes it into the controller; NIC attach stays deferred to the live-attach system test. This closes the detection → BPF blacklist control loop; the data plane (BPF program + map) was already in place.
- **Live-attach system test (now landed)**: `tests/test_xdp_live_attach.cpp` exercises the path that `BPF_PROG_TEST_RUN` cannot reach — actually attaching the program to a NIC and watching real packets traverse the XDP hook. It loads the BPF object, attaches it to `lo` in generic (skb-mode) XDP, opens an `AF_PACKET` raw socket, and `sendto`'s hand-constructed Ethernet+IPv4+ICMP frames with synthetic source IPs onto the loopback. Some are sourced from a blacklisted IP, some from an allowed IP. The test then reads the kernel's PERCPU_ARRAY counters and asserts the blacklisted source's packets all show up in `packets_dropped` and the allowed source's packets all show up in `packets_passed`. Verified locally in a `--privileged --user 0:0` Docker container: `dropped=10 passed=10 non_ipv4=0 short=0`. The test gracefully GTEST_SKIPs when any of CAP_BPF / CAP_NET_ADMIN / CAP_NET_RAW are missing, so CI runners that can't grant those caps still pass. This is the first non-synthetic end-to-end proof that the XDP fast path actually drops traffic at the kernel hook.

## DD-028: Prometheus exporter — pull-model HTTP /metrics with snapshot-callback decoupling

- **Decision**: `observability::PrometheusExporter` is a minimal HTTP/1.1 server that listens on a TCP port and serves GET /metrics. Metrics are pulled on every scrape: the exporter calls a `MetricsSource` callback that returns a `MetricsSnapshot` struct, then renders it as Prometheus text format. Wired into main.cpp via a closure that walks every component (per-worker handlers, detectors, controller, threshold manager, traffic_anomaly) and populates the snapshot — exporter has no internal coupling to any specific class.
- **Why a tiny hand-rolled HTTP server, not prometheus-cpp or microhttpd**: the protocol surface we actually need is "parse one request line, dispatch by path, write one response with Connection: close." That's ~200 lines including comments. Pulling in prometheus-cpp adds 1500 lines of header-only template code, libprotobuf as a transitive dep, and a more complex runtime model (counter registries, label cardinality management) that the daemon doesn't currently need. The minimal server matches HealthEndpoint's pattern (DD-016) — one thread, blocking accept, no keep-alive.
- **Why a snapshot callback, not direct component pointers**: the exporter would otherwise need to know about RateBasedFloodDetector<icmp>, RateBasedFloodDetector<syn>, ..., NftablesController, TrafficAnomalyDetector, ThresholdManager. That's seven cross-module dependencies. The callback decouples it: main.cpp owns the knowledge of "what counters to walk," the exporter owns "how to render Prometheus text." Adding a new counter means extending MetricsSnapshot and the render function; the exporter doesn't grow new dependencies.
- **Why default bind_address is 127.0.0.1, not 0.0.0.0**: a fat-fingered `"enabled": true` in config must not expose internal counters to the network unintentionally. Operators bind to a management interface IP (or 0.0.0.0 inside a private container network) explicitly. Same defensive default as the health endpoint.
- **Why Connection: close on every response**: keep-alive requires state-machine handling for pipelined requests, idle timeouts, and connection reuse. Prometheus scrapes are infrequent (15s default) and use fresh connections each time anyway — keep-alive would be wasted machinery.
- **What we expose (full list in `MetricsSnapshot`)**: per-protocol packet counters, per-detector alert counters, per-detector tracked-source gauges, per-detector untracked-overflow counters, mitigation outcome counters (dry-run / block / whitelisted / block-failed), SIGHUP reload counters by result, malformed-packet counter, TCP RST counter, byte counter, process uptime.
- **What we do NOT expose**: per-source IPs (sensitive, high-cardinality), whitelist contents (sensitive), thresholds (read the config), individual alert JSONs (read alerts.jsonl). The exporter is for OPERATIONAL visibility; SIEM ingestion is alerts.jsonl's job.
- **Grafana dashboard** ships under `deploy/observability/grafana_dashboard.json` with seven panels — packet rate by protocol, alerts per 5m, tracked-sources gauge (with the 100-source cap from DD-016 colour-banded), untracked-overflow rate (operator signal to raise the cap), mitigation outcomes per 5m, malformed-packets stat, reload history. docker-compose `--profile observability` brings up Prometheus + Grafana wired to the exporter for local demo.

## DD-027: Security hardening via systemd unit, not programmatic dropping

- **Decision**: The daemon's security policy lives entirely in `deploy/systemd/flowsentinel.service`. No `setuid()` calls, no programmatic `cap_set_proc()`, no `libseccomp` filter compiled into the binary. The binary runs with whatever capabilities + filesystem isolation systemd hands it.
- **Why systemd, not in-binary**: replicating the systemd security profile in C code would add ~300 lines of libcap + libseccomp boilerplate, two extra build deps, and (worst) a SECOND place where the security policy lives. When the unit and the in-binary code disagree, which wins? Operators reading the unit would have a false sense of what's enforced. Defence-in-depth fails if the depth contradicts itself.
- **What the unit enforces** (full list in `docs/threat_model.md`):
  - **Identity**: `User=flowsentinel` (system user, no shell, no home).
  - **Capabilities**: `CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN` — everything else dropped at exec. `NoNewPrivileges=yes` prevents setuid escalation.
  - **Filesystem**: `ProtectSystem=strict` + `ReadWritePaths=/var/log/flowsentinel /run/flowsentinel /var/lib/flowsentinel`. The daemon cannot write its own binary, can't read `/etc/shadow`, can't reach SSH keys.
  - **Process**: `MemoryDenyWriteExecute=yes` (no JIT shellcode), `LockPersonality=yes`, `RestrictRealtime=yes`, `TasksMax=512` (no fork bomb).
  - **Network**: `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET` — no Bluetooth, no CAN, no obscure sockets to pivot through.
  - **Syscalls**: `SystemCallFilter=@system-service` as the base, then `~@privileged @resources @mount @clock @cpu-emulation @debug @raw-io @reboot @swap @obsolete @module`. Errors return EPERM rather than SIGSYS so the daemon logs sink failures instead of crashing on unexpected library calls.
- **What this does NOT defend against**: a root-equivalent attacker on the same host (kernel game over), supply-chain compromise of libnftnl that abuses CAP_NET_ADMIN to modify unrelated firewall rules, hardware-level attacks. These are explicitly out of scope and documented in the threat model so operators know where the boundary is.
- **Non-systemd deployments** (Docker, custom init) are responsible for replicating the policy. `deploy/README.md` maps each systemd directive to its Docker equivalent (`--cap-drop=ALL --cap-add=NET_RAW --cap-add=NET_ADMIN`, `--security-opt=no-new-privileges:true`, `--read-only`, etc.). We don't ship a Docker image; that's a downstream packaging concern.
- **Regression guard**: `tests/system/systemd_unit.sh` greps for the presence of every required hardening directive. If a future refactor of the unit drops `NoNewPrivileges=yes` (or any other directive in the required-list), the system test fails and the change cannot land green. Catches accidental security regression without needing systemd to be installed on the CI host.
- **The threat model document** (`docs/threat_model.md`) grades threats by `likelihood × blast_radius` and ties each mitigation back to a systemd directive or DD entry. Read it before tightening or loosening any single policy choice — context matters.

## DD-026: Multi-worker capture via PACKET_FANOUT + per-thread detector state

- **Decision**: `capture::CapturePool` owns N `PacketCapture` instances on the same interface. The underlying AF_PACKET socket of each is configured with `PACKET_FANOUT` against a shared group ID, so the kernel distributes incoming packets among the workers. Each worker runs on its own `std::thread`; workers can be CPU-pinned via `cfg.capture.cpu_affinity`. Each worker has its own `PacketHandler` (in our case, `DetectingHandler`) holding its own per-protocol detector instances. Offline mode (`--pcap-file`) forces a single worker because pcap files are sequential.
- **Why per-thread detector state, not shared-with-locking**: shared maps would need a lock per packet. At Mpps that's the difference between "scales linearly with cores" and "scales to one core then plateaus." Per-thread state is lock-free on the hot path; the cost is per-source state duplicated across threads. With the bounded 100-source cap per detector that's 100 × N source entries total — utterly negligible memory at any reasonable N.
- **Why PACKET_FANOUT_HASH (and what the operator must know)**: kernel hashes on (saddr, daddr, sport, dport) by default. Same SOURCE may land on different workers if dst ports vary, so per-source rate is divided across workers. This is fine for our threshold semantics as long as the operator tunes per-worker thresholds (or sets the NIC's RSS hash to source-IP-only for source-IP-consistent distribution). FANOUT_HASH was chosen over FANOUT_CPU and FANOUT_QM because it's the most portable across NIC vendors. Tuning guidance goes in the deployment runbook.
- **Why a HandlerFactory closure rather than passing pre-built handlers**: each worker needs its own fresh detector instances. The factory is called once per worker at pool construction; it lives in main.cpp and knows how to assemble that worker's state. The pool owns the handlers via `unique_ptr<PacketHandler>`, the factory's closure owns the per-detector instances. Lifetimes are walk-able and obvious.
- **Why ThresholdManager grew to a vector-per-detector registration**: SIGHUP must reload thresholds on every worker's detector instance, not just one. `register_icmp_detector(IcmpFloodDetector*)` is now append-style; main.cpp loops over all workers and registers each. `apply()` iterates and reconfigures all of them with one atomic store each.
- **Why offline mode is single-worker even when worker_threads is set**: pcap files are read sequentially by libpcap; multiple readers would all consume the same stream and we'd see duplicate packets in the per-worker counters. Easier to clamp to 1 worker than to artificially split the file. The system test `SystemMultiWorker` pins this — operators can set worker_threads in config and offline-mode test runs still work.
- **Why CPU pinning is best-effort, not required**: container environments often restrict `pthread_setaffinity_np`. Failing the pin shouldn't fail the daemon — the kernel scheduler still places the thread reasonably. We log the failure so operators see they didn't get NUMA-locality, and document the fix (give the daemon CAP_SYS_NICE or run it on the host).
- **Why a random fanout group ID per process**: two concurrent flowsentinel daemons on the same host (e.g. one in dry-run on one interface and one in enforce on another) must not share a fanout group, otherwise the kernel would mix their packet streams. The 16-bit group id is time+pid-seeded; collisions are statistically rare and would only cause cross-daemon packet sharing, not a crash.
- **What this does NOT yet do**: alert aggregation across workers (if the same source IP lands on two workers, each sees a fraction of the total rate and may not cross threshold). DD-029-future will add cross-worker source aggregation via an SPSC ring when XDP-side counting lands. For now the operator-tuning lever is enough.

## DD-025: NftBackend abstraction — policy/mechanism split, dual backends (shell + libmnl netlink)

- **Decision**: `NftablesController` is now pure policy (dry-run vs enforce gate, whitelist, counters, error translation). Mechanism — actually talking to nftables — lives behind the `NftBackend` interface. Two implementations ship:
  - **`ShellNftBackend`**: pipes nft scripts through `popen("nft -f - 2>&1")`. Portable, easy to debug (`echo $SCRIPT | nft -f -` reproduces what the daemon does), straightforward to test by intercepting the `nft` binary on PATH.
  - **`NetlinkNftBackend`**: speaks libmnl + libnftnl directly to the kernel for the per-alert `add_element` hot path. Avoids fork+execve. Returns structured kernel error codes via netlink ACK messages. Removes `nft` as a runtime dependency for the recurring path.
- **Why bootstrap stays shell-based even in the netlink backend**: the drop-rule expression (`ip saddr @set drop`) requires constructing a payload-load + set-lookup + immediate-verdict expression sequence through libnftnl — mechanical but verbose (~200 lines). Bootstrap runs once at daemon start; the popen cost is irrelevant. Per-alert `add_element` is the path that benefits from skipping the fork. We use the right tool for each: `nft` for "translate a complex rule expression to netlink," libmnl for "send a single set-element add directly to the kernel."
- **Why backend selectable via config, not build flag**: same binary deploys everywhere. Operators on a hardened host without libnftnl set `backend: "shell"`. Operators on a normal Linux distro stay with the default `backend: "netlink"`. No #ifdef forest, no per-distro builds.
- **Why default is netlink, not shell**: in production at sustained alert rates the fork tax of popen is the wrong default. The architectural target is "production daemon at telecom scale" — at that scale popen-per-alert isn't acceptable even if our test workloads don't show it. The "right default for production" is the one that scales.
- **Why thread-safety is mutex-around-the-socket, not per-thread sockets**: capture is currently single-threaded; we'd already have to make capture multi-threaded (DD-026 coming) before a per-thread socket pays off. Mutex around the netlink socket is correct for v1; revisit when capture splits.
- **Why we treat EEXIST on add_element as success**: the kernel reports EEXIST when an element is already in the set. nftables actually refreshes the timeout on a re-add — which is exactly what we want when a flooder keeps tripping the detector every window. Operationally "the entry is in the set with a fresh timeout" is success, not failure.
- **Why NftBackend methods aren't noexcept**: real implementations (libnftnl, std::string operations) can throw on bad_alloc. The controller's `try_block` IS noexcept and catches any throw from the backend as `kFailed`. Pretending the backend can't throw would just push us toward `terminate()` on the first allocation failure.
- **System test split**: `SystemEnforceMode` uses `backend: "shell"` so the fake-nft trick still works. New `SystemNetlinkBackend` test exercises the real netlink path against the kernel; it skips gracefully (`exit 0`) when CAP_NET_ADMIN isn't in the ambient capability set so CI on hosts without privileges still passes. On a properly-permissioned RHEL host the netlink test creates a real (uniquely-named) table, runs the daemon against a flood pcap in enforce mode, then verifies via `nft list set` that the flooder source landed in the blacklist.

## DD-024: ThresholdManager — SIGHUP live reload, atomic threshold updates, fail-safe on parse errors

- **Decision**: `engine::ThresholdManager` watches an atomic `reload_requested_` flag on its own thread. The SIGHUP signal handler does the minimum amount of work — one atomic store — and the watcher thread picks up the work next time it wakes (500 ms poll interval). On wake, the manager re-parses the config file via `core::load_config()` and applies only the runtime-mutable fields to each registered component. State (per-source tracking maps, sliding windows, kernel blacklist) is preserved across reload.
- **What's reloadable**: per-detector `threshold_pps` (RateBasedFloodDetector atomic store), traffic_anomaly thresholds (mutex-guarded swap), mitigation whitelist (mutex-guarded swap). **What's NOT reloadable**: interface, BPF filter, snaplen, logging file/level, health socket path, mitigation enforce mode, nft table/set names, alerting json_output. Changing these requires tearing down a thread, which is unsafe during a live capture loop. Operators see-and-ignore the changed fields on reload — they get the same behaviour as before until they restart.
- **Why a watcher thread + 500ms poll, not direct signal handler work**: SIGHUP handlers can only call async-signal-safe functions. `std::ifstream`, `nlohmann::json::parse`, `std::mutex::lock`, `log::info` — none of those qualify. The handler MUST defer real work to a regular thread. 500 ms is the cadence systemd uses for its own SIGHUP wiring; sub-second responsiveness is unnecessary for operational signalling.
- **Why thresholds become atomic in RateBasedFloodDetector**: `on_packet` is the hot path. Reading a mutex-protected threshold per packet would be ~10 ns of lock acquire + release at Mpps. An `std::atomic<uint32_t>` load with `memory_order_relaxed` is single-digit nanoseconds and inlines into one MOV instruction. The threshold-write side only runs at SIGHUP cadence — cost there is irrelevant.
- **Why a mutex for traffic_anomaly's config, not atomics**: `poll_once` runs at most every `window_seconds` (typically 1-10 seconds). A mutex lock-snapshot-unlock at that cadence costs nothing. Atomic fields per threshold would require std::atomic<int> for ints + std::atomic<double> for the spike multiplier — more types, more failure modes, no measurable win.
- **Why parse failure preserves state**: a config typo at 3am during an attack is the worst-case input. Refusing to apply a bad config and leaving the daemon running on the previous (working) thresholds is the safest behaviour. `reload_failure_count_` increments and a loud error log fires so operators see the failure in metrics + logs. The daemon does NOT exit on bad reload.
- **Why whitelist reload is atomic-or-bust**: we parse all IP strings into a temporary `unordered_set` first; a bad entry throws before we touch the live set. Half-applied whitelists ("oops, only 3 of the 5 trusted partners are now whitelisted") are operationally far worse than no change.
- **What reload doesn't try to fix**: sources that are currently in the "alerting" edge-triggered state keep their state. If you tighten the threshold during an attack, that source's NEXT packet re-evaluates against the new threshold and may trigger a re-alert via the normal flow. If you loosen the threshold, currently-alerting sources stop alerting as soon as their rate drops below the new value. This is the right semantic — the alternative (resetting all per-source state on every reload) would create alert storms on routine threshold tuning.

## DD-023: TrafficAnomalyDetector — poll-based, bypasses controller, four threshold types

- **Decision**: `detection::TrafficAnomalyDetector` runs on its own thread, wakes every `window_seconds`, snapshots `/proc/net/dev` for the configured interface plus atomic counters from the capture path, and emits an alert when any of four thresholds trip: rx+tx drop delta, rx+tx error delta, TCP RST delta, or packet-rate vs rolling baseline (spike multiplier). Each fires its own named detector ("traffic_anomaly_drops", "traffic_anomaly_errors", "traffic_anomaly_conn_failures", "traffic_anomaly_spike").
- **Why poll-based, not hot-path**: NIC counter deltas are inherently periodic. Asking the kernel for them per packet would be useless. The TCP RST counter IS hot-path (one atomic inc per RST observed by the decoder), but everything else is read once per window.
- **Why bypass the controller**: interface-level anomalies have no per-source IP to blacklist. A "your NIC is dropping" alert doesn't translate to "block X.X.X.X". The action string in the JSON is `"alert-only"` — SIEM rules pivot on it to distinguish observation from mitigation. Same alert schema, different consumer pattern.
- **Why first poll is silent**: deltas need two snapshots. The first poll just records baseline. If the proc reader fails (interface vanished, /proc not readable), baseline resets so the next successful read becomes the new starting point — prevents huge fake deltas.
- **Why a rolling baseline of 10 samples for spike, with 3 minimum**: smoothing. Single-sample baselines fire false positives on natural traffic bursts. Three samples is the minimum for any statistical claim; ten gives enough history without lagging too far behind on legit ramp-ups.
- **Why test-injectable proc reader**: unit tests can't depend on the host's `/proc/net/dev` and we don't want CI flakes from interface name mismatches. Same testability pattern as `NftablesController::NftRunner` and `AlertManager`'s explicit-empty-path mode.
- **Why one thread, not shared with health endpoint**: clean lifecycle. Each long-lived background actor owns its own thread + stop primitive. Joining them is independent in `main()`. The cost of a second thread on a daemon that already has two (capture + health) is irrelevant; the simplicity win is real.

## DD-022: NftablesController — dry-run by default, idempotent bootstrap, injectable runner for tests

- **Decision**: `action::NftablesController` translates a detection into an nftables blacklist entry with a per-element timeout. Defaults to **dry-run mode** (DD-008); enforce mode is opted into via `mitigation.enforce: true` in the config. Whitelist short-circuits both modes — a whitelisted IP is never blocked, real or simulated. Outcome is a `BlockOutcome` enum (kDryRun, kEnforced, kWhitelisted, kFailed) whose string form lands in the alert JSON's `action` field.
- **Why nftables sets with per-element `timeout`** (over iptables, over our own expiry tracker): the kernel auto-removes entries when the timeout fires. We never have to track or re-prove that expiry, and a daemon crash doesn't leave permanent blocks. Same property DD-001 chose nftables for in the first place.
- **Why dry-run is the default**: the operator cost of a wrong block at telecom scale is enormous (DD-008 — "False positive cost is asymmetric"). The first deployment cycle runs threshold tuning against the dry-run log; only after that does enforce go on. The flag is a config field, not a build flag, so flipping it doesn't require a redeploy.
- **Why shell out to `nft` (not libmnl/libnftnl)**: nftables-from-userspace via netlink is ~10x the code and requires distro packages we'd have to vendor on locked-down RHEL hosts. Forking `nft -f -` per alert is ~50 µs; at our edge-triggered alert rate (≤ 1/s/source) the cost is irrelevant. If measurements ever show this is hot, we'd switch to netlink — but only if measurements show it.
- **Why injectable `NftRunner` (std::function)**: lets unit tests exercise dry-run, whitelist, enforce-success, and enforce-failure paths without needing root or a real kernel. Production constructor binds the runner to the default popen-based implementation. One construction-time allocation is acceptable.
- **Why bootstrap uses `flush chain` + `add rule`**: `add table` and `add set` are idempotent in nft, but `add rule` is not — every call appends another copy. Flushing the chain immediately before re-adding the rule keeps bootstrap idempotent under restarts, and the chain belongs exclusively to our table so nothing else is harmed.
- **Why the alert `action` field is now caller-supplied** (instead of hardcoded): with mitigation in the loop the field is no longer just "dry-run" — it can be "block", "whitelisted", or "block-failed". `AlertManager::emit` takes the action string as a parameter; `DetectingHandler` calls `controller.try_block()` first, then `alert_manager.emit(..., to_string(outcome), alert)`. Downstream SIEM rules pivot on this field without any other schema change.
- **Why a "block" never propagates an exception**: `try_block` is noexcept. Any throw from the runner is caught and translated to `kFailed`. The hot path (capture loop) must not stall on a sink failure (DD-007 backpressure rule). `failed_count()` ticks so operators see the failure in metrics; nftables/kernel issues don't take down the daemon.
- **System test SystemEnforceMode**: replaces the real `nft` binary with a fake shell script earlier on PATH that logs every invocation. Daemon runs against the existing ICMP flood pcap with `mitigation.enforce=true`, then we assert the fake nft saw the bootstrap script (table/chain/set/rule lines) AND at least one `add element ... timeout 300s` for the flooder source. Alerts.jsonl shows `"action":"block"` and the summary log shows `enforced > 0`. End-to-end proof of the enforce path without touching the host firewall.

## DD-021: AlertManager — JSON-lines file for SIEM ingest, human warn line stays on main logger

- **Decision**: A dedicated `action::AlertManager` owns persistence of `Alert` structs. Two sinks per emission:
  1. A JSON-lines file (`logs/alerts.jsonl` by default). One complete JSON object per line, newline-terminated. Schema is fixed: `timestamp` (ISO-8601 UTC ms), `detector`, `detector_protocol`, `source_ip`, `dest_ip`, `observed_rate_pps`, `threshold_pps`, `action`.
  2. A human-readable warn-level line via the main logger. The main logger already forwards to stdout + rotating file + syslog (DD-007), so the operator-facing notification path is unchanged.
- **Why JSON-lines (not a single JSON array, not pretty-printed JSON, not Protobuf)**:
  - JSON-lines is the de-facto SIEM-ingest format (Splunk, Elastic, Datadog, Vector, fluent-bit all consume it natively). A single growing array would require parsing the whole file to read one alert; pretty-printed JSON breaks line-based shippers.
  - Protobuf would require schema distribution and a binary toolchain on the SIEM side. Text JSON works through every shell, every grep, every test assertion. The bytes-per-alert cost (~250 B) is irrelevant at our rate (edge-triggered, ≤ 1/s/source typical).
- **Why a dedicated spdlog logger, not the main one**:
  - We need the file to contain raw JSON, no log prefix. The main logger's pattern (`[timestamp] [name] [level] [thread] ...`) would corrupt every line.
  - A dedicated logger with `set_pattern("%v")` and `basic_file_sink_mt` writes the JSON straight through. Sync by design — alerts are rare; the one disk write per alert is acceptable on the hot path. If measurements show pressure later, swapping in `async_logger` wrapping the same sink is a one-line change.
- **Why both sinks fire from a single emit() call**:
  - Avoids the failure mode where one sink is updated and the other isn't (counter divergence, missing alerts on one path).
  - Caller (`DetectingHandler`) calls `alert_manager.emit("icmp_flood", "ICMP_FLOOD", alert)` and is done. No conditional on which sink is active; AlertManager handles "no JSON path configured" internally.
- **Why noexcept emit() with a try/catch around the sink call**:
  - Hot path. spdlog can throw on disk-full or permission-changed mid-run. We do NOT want that exception to climb into the capture loop and stall packet processing — DD-007's "backpressure never blocks" rule.
  - Counter `emitted_count` still increments even on a swallow, so the operator sees alerts firing in metrics; if the file isn't growing in parallel, that's the signal something is wrong with the sink.
- **Why we removed `format_ipv4` from main.cpp**:
  - Was a 4-line helper duplicated by main.cpp's `log_alert`. With AlertManager owning all alert formatting, the helper lives in `alert_manager.cpp` and main.cpp gets thinner. Same logic, single owner.
- **System test extension**: `tests/system/icmp_flood.sh` now asserts `alerts.jsonl` is non-empty AND contains `"detector":"icmp_flood"` AND `"action":"dry-run"`. Proves the JSON sink works end-to-end in a real daemon run, not just in unit tests.

## DD-020: Collapse the four flood detectors into RateBasedFloodDetector<Predicate>

- **Decision**: All four per-source rate-based flood detectors (ICMP, SYN, UDP, SCTP-INIT) share a single class template `RateBasedFloodDetector<Predicate>`. The `Predicate` is a stateless type carrying three things: the per-packet gate (`static bool matches(const PacketInfo&)`), the protocol stamped on emitted Alerts (`static constexpr Protocol kProtocol`), and the human-readable detector name (`static constexpr const char* kName`). Existing user-facing class names — `IcmpFloodDetector`, `SynFloodDetector`, `UdpFloodDetector`, `SctpFloodDetector` — are preserved as `using` aliases so `main.cpp` and every test file are untouched.
- **Why now**: The fourth concrete instance arrived in DD-019. DD-018 had already pre-committed to the refactor at the third. Holding off any longer would have meant copy-pasting the body again for the next detector class (e.g. DNS amplification), at which point the abstraction would be obvious in hindsight and the bug surface (did I copy the gate correctly? did I update *all four* when the alert struct changed?) would already have grown teeth.
- **Why a stateless type parameter, not std::function or a function pointer**:
  - `std::function` allocates on construction (small-object optimisation isn't guaranteed) and prevents inlining the gate into `on_packet`. Both violate DD-008.
  - A function pointer prevents inlining the gate. Measurable at Mpps.
  - A stateless type with static methods inlines fully — the generated assembly for `RateBasedFloodDetector<IcmpFloodPredicate>::on_packet` is identical to the hand-written `IcmpFloodDetector::on_packet` it replaced.
- **Why a class template per predicate, not a runtime-configured single class**: A runtime-configured single class would route the gate through an indirect call per packet *and* needs to store the alert protocol / name in member variables — still allocation-free but slower than constexpr substitution. The template version pays its cost at compile time and runs at the same speed as the manual inlined version.
- **Cost paid**: All test files now instantiate template specialisations, which slightly inflates compile time (~50 ms / TU on the dev box) and produces four full copies of the body in the binary (~3 KB extra `.text`). Both negligible.
- **Net diff**: −461 lines (509 deletions, 48 insertions). Four `.cpp` files removed. Four headers reduced from ~70 lines each to ~20. The new `rate_based_flood_detector.hpp` is ~120 lines including doc comments.

## DD-019: SCTP-INIT flood detector — gate on (kSctp ∧ sctp_has_init), fourth concrete instance

- **Decision**: `SctpFloodDetector` counts only SCTP packets whose first chunk is INIT (the connection-setup chunk, analogue of TCP SYN). DATA / SACK / HEARTBEAT chunks on established associations are not counted. The decoder already exposes `pi.sctp_has_init` (DD-013); the detector just trusts that flag.
- **Why INIT only**: A flood of SCTP DATA against an established association is "noisy customer" traffic, not an attack — and treating it as one would block legitimate Diameter/SIGTRAN signalling flows in Jio's core network, which is exactly the false-positive class DD-008 warns against. The INIT chunk is what consumes association-setup state on the gateway and is the actual abuse vector.
- **System test**: `tests/system/sctp_flood.sh` — 36-byte Ethernet+IPv4+SCTP-common+INIT-chunk frame at 1 ms stride, 100 pps threshold, asserts `SCTP_FLOOD` in the log. Same shape as the prior three.
- **All four flood detectors now share ~95% of their bodies.** The shared template refactor (flagged in DD-017/DD-018) lands next: a `RateBasedFloodDetector<Predicate>` where the predicate is the per-protocol gate. Holds off only to keep this commit focused.

## DD-018: UDP flood detector — third instance triggers the planned refactor (next commit)

- **Decision**: Add `UdpFloodDetector` as a third near-identical copy of the icmp/syn flood detectors. Gate on `pi.protocol == Protocol::kUdp`; no flag check.
- **Why now**: This is the third instance of the same shape (per-source SlidingWindow + edge-trigger + refuse-new bounded map + emit Alert). DD-017 noted three instances is where a shared template earns its keep. Land UDP first to lock in the system-test pattern (offline pcap of pure UDP datagrams), then a follow-up refactor folds icmp/syn/udp/sctp into a single `RateBasedFloodDetector<Predicate>` (or template parameter for the protocol+flag gate). Doing the refactor *after* the third concrete instance keeps the abstraction grounded in real usage.
- **System test**: `tests/system/udp_flood.sh` — same shape as the others. New helper variant `make_test_pcap ... udp` emits a 28-byte Ethernet+IPv4+UDP datagram (DNS-shaped: src=40000, dst=53). 2000 packets at 1ms stride, threshold 100 pps, asserts `UDP_FLOOD` in the log.

## DD-017: SYN flood detector — gate on (SYN ∧ ¬ACK), reuse icmp_flood structure

- **Decision**: SynFloodDetector counts only TCP segments where the SYN flag is set AND the ACK flag is clear. Everything else (SYN+ACK, ACK-only, RST, payload-carrying segments, non-TCP packets) returns immediately at zero cost. Per-source state, edge-trigger semantics, sliding window, and bounded-map refuse-new behaviour are identical to IcmpFloodDetector (DD-014).
- **Why**: The attack vector is the half-open SYN — a fresh connection attempt the server must queue. SYN+ACK is the server's own reply; counting it would mean alerting on someone *else's* SYN flood reflecting back at us, which is a separate analysis. ACK-only and data segments belong to established flows and aren't the SYN-flood signal. The single-line flag check `(flags & (SYN|ACK)) == SYN` keeps the dispatch zero-allocation and branch-predictable.
- **Why not a shared `RateBasedDetector<Protocol>` template now**: Three flood detectors with near-identical bodies is the threshold where a template starts to earn its keep, not two. UDP and SCTP-INIT come next; if their per-protocol gates stay one-liners the template lands then. Premature now, justified after the third instance — same rule from the broader codebase.
- **System test**: extended `make_test_pcap` with a `kind` argument so the same helper emits either an ICMP echo or a TCP SYN at a configurable stride. `tests/system/syn_flood.sh` runs the daemon offline against a 1000-pps SYN burst with `syn_flood.threshold_pps=100` and asserts a `SYN_FLOOD` line appears in the log. Same shape as `icmp_flood.sh`.

## DD-016: Two mentor-driven simplifications — blacklist cap 100, Unix-socket health endpoint

Mentor confirmed two operational facts about Jio's target environment, and both translate to focused code changes:

1. **Blacklist set size is expected to stay below 100 distinct source IPs.** That means our DD-008 worry about an attacker spraying millions of unique sources to OOM the detector tracking map is essentially moot in the deployment target. The detector's tracking map is tightened to match.
2. **A health/readiness endpoint is required.** Jio's monitoring expects to be able to probe the daemon.

### Cap reduction (`IcmpFloodDetector::kDefaultMaxSources`: 10000 → 100)

- One-line change; `untracked_count` remains the safety valve. If real traffic exceeds 100 concurrent sources the operator sees the counter climb in the health response and decides whether to raise the cap or investigate.
- Bumps memory budget from `100 × ~170 B ≈ 17 KB` (negligible) — the cap is now sized for the workload, not a paranoid upper bound.
- DD-008's broader rule still applies: every IP-keyed map must be bounded. We just picked a tighter bound that matches the deployment.

### Health endpoint design

- **Unix domain socket over TCP** for v1. File-system permissions, no port allocation, no firewall rules. `nc -U /tmp/flowsentinel.sock` is the entire client. If Jio later needs remote probing, the bind code is one substitution away (TCP listener bound to localhost).
- **One thread, blocking accept**. The hot path (capture → decode → detect) stays single-threaded. The health thread does almost nothing — accept, read a few atomics, snprintf, write, close, loop. No locks, no condition variables. Stops cleanly by setting an atomic flag and shutting down the listen fd from another thread (causes the blocking accept to return EINVAL / EBADF and the loop exits).
- **Atomic counters with `memory_order_relaxed`**. The hot path does `stats_.packets.fetch_add(1, relaxed)`; the health thread does `.load(relaxed)`. One uncontended atomic increment per packet costs ~5 ns on modern CPUs — acceptable at our target rates. The snapshot the health endpoint emits is not a perfect point-in-time consistent view across the three counters (they update independently), and that is fine for a health probe.
- **Tiny text response** (a single JSON object, max ~200 bytes). No HTTP, no framing, no version negotiation. Reader is `nc -U` or `curl --unix-socket`. Simplicity beats power for a stub.
- **Non-fatal start failure**. If the socket can't be bound (path collision, permissions), the daemon logs the error and keeps running without the endpoint. A monitoring layer that requires the endpoint will surface the missing socket; the daemon itself stays useful for capture/detection.
- **Reconsider if/when**: Jio wants remote probes (→ TCP + auth), or wants Prometheus-format metrics (→ add a `/metrics` style format alongside the existing JSON), or wants two endpoints (`/healthz` vs `/readyz` in K8s convention — currently we conflate them).

## DD-015: Migrated to C++11 per mentor's directive (production code; tests stay at C++14)

- **Decision**: production code (`flowsentinel_core` static library and the `flowsentinel` binary) now compiles strictly against `-std=c++11`. Test code stays at `-std=c++14` because GoogleTest 1.14 requires it transitively. Tests don't ship, so this split is operationally fine.
- **Why**: the mentor told us Jio's target codebase is on C++11 and we have to match. The compiler on RHEL 9.4 (gcc 11.4) supports any standard, so this is a policy choice — likely codebase-wide consistency. Either way, we comply.
- **What changed in code** (about 25 files touched):
  - **`std::optional<T>` → bool + out-param.** `decoder::decode()` and `Detector::on_packet()` now take a reference output parameter and return `bool`. Matches the style we were already using for `parse_ipv4`, `parse_tcp`, etc. — actually more consistent across the codebase than before.
  - **`std::string_view` → `const char*`.** `to_string(Protocol)` and `Detector::name()` return string literals. No allocation, same hot-path properties.
  - **`std::filesystem` → `std::string` + POSIX.** `load_config(path)` takes a string. `init_logger` uses a small in-house `mkdir_p()` helper around POSIX `mkdir(2)`. Tests use `::unlink()` directly. We're Linux-only so portability cost is zero.
  - **Nested namespaces `foo::bar` → `namespace foo { namespace bar {`.** C++17 syntactic sugar removed. Bulk perl substitution across all 21 files. Closing braces become `}}  // namespace foo::bar`.
  - **`std::make_unique<T>(...)` → `std::unique_ptr<T>(new T(...))`.** Manual smart-ptr construction. Same RAII semantics, slightly more verbose at the call site.
  - **`inline constexpr` at namespace scope → plain `constexpr`.** The `inline` keyword on variables is C++17; remove it. Plain `constexpr` at namespace scope already has internal linkage in C++11, so no ODR issues.
  - **Static `constexpr` class members now need out-of-class definitions** for ODR-use (passing by reference). Added in `sliding_window.cpp` and `icmp_flood.cpp`.
  - **`constexpr` function bodies must be a single return statement.** `clamp_buckets` in `sliding_window.cpp` rewritten using a ternary chain instead of if-else.
  - **`std::is_trivially_copyable_v<T>`** (C++17 variable template) → `std::is_trivially_copyable<T>::value`.
  - **Digit separators (`1'000'000`)** and **chrono literals (`5000ms`)** are C++14; replaced with plain decimal literals and `std::chrono::milliseconds(N)` constructors.
- **What this didn't change**: every design decision DD-001 through DD-014 still holds. Hot-path discipline (no allocations, no exceptions), bounded state, edge-triggered alerts, RAII for libpcap, async logger with overrun-oldest — all language-version-agnostic. The architecture survives the standard change unscathed.
- **Verification**: 61/61 tests pass. End-to-end ICMP-flood detection on a 2000-packet pcap produces the same `alerts=1` summary as before. The `flowsentinel` binary and `libflowsentinel_core.a` build with `-std=c++11` (verified via `compile_commands.json`); test executables use `-std=c++14` because GoogleTest's transitive `cxx_std_14` feature requirement bumps them.
- **Reconsider if/when**: Jio's team turns out to use a newer standard than C++11, or the GoogleTest version available there forces C++17. Re-bumping to C++17 would let us go back to `std::optional` and `std::filesystem` at the call sites — straightforward but uninteresting work.

## DD-014: First detector — virtual interface, per-source SlidingWindow, edge-triggered alerts, bounded map (refuse-new policy for v1)

- **Decision**: `detection::Detector` is a single-method virtual interface (`std::optional<Alert> on_packet(PacketInfo) noexcept`). `IcmpFloodDetector` implements it by holding a `std::unordered_map<IpV4Addr, SourceState>` where `SourceState` is a `{SlidingWindow, bool is_alerting}` pair. Alerts are **edge-triggered**: emit once when the rate first crosses up through threshold, suppress while sustained above, re-arm when the rate drops below.
- **Why edge-triggered**: a sustained flood at 1000 pps over a 100 pps threshold would otherwise produce one alert per packet (900+ alerts per second per source). Operators ignore noisy detectors. Real-world IDS / IPS systems are edge-triggered for exactly this reason. The cost is one extra bool per source.
- **Why per-source `SlidingWindow`**: a single global rate counter would let one chatty source mask another quiet one and vice-versa. The whole point of source-based mitigation is to distinguish good sources from bad. We pay one SlidingWindow per source (≈170 B); at the cap of 10K sources that's ≈1.7 MB — acceptable.
- **Why `std::unordered_map` with a hard cap + refuse-new (v1), not full LRU eviction**: full LRU on the hot path requires either a doubly-linked list (extra allocations per source) or a custom open-addressing structure. For a v1 detector that is correct and passes tests, the simpler "cap and refuse new sources, expose `untracked_count` as a counter" suffices. An attacker spraying ≥10K unique sources hits the cap; the operator sees the counter rising in metrics and either raises the cap or accepts the bound. The full LRU upgrade is its own future change.
- **Allocation profile**: lookups are alloc-free hash probes. Inserts happen once per new source until the cap is reached, then never again. Non-ICMP packets short-circuit before any allocation. Steady-state hot path is alloc-free, matching DD-008.
- **Why a *minimal* `Alert` struct in `core/types.hpp` rather than something fuller**: the v1 Alert carries only what this PR's logger needs (timestamp, src/dst IP, observed rate, threshold, detector protocol). Severity / action / block_duration_seconds will be added when `action/alert_manager` lands — when we'll know exactly what shape JSON the alert needs.

## DD-013: Protocol decoder — std::optional return, per-protocol header files, manual byte reads

- **Decision**: `decoder::decode(ts, data, cap_len) -> std::optional<PacketInfo>` is a single free function in `src/decoder/protocol_decoder.cpp` that dispatches to small per-protocol inline parsers (`ip_header.hpp`, `tcp_header.hpp`, `udp_header.hpp`, `icmp_header.hpp`, `sctp_header.hpp`). Each parser is `noexcept` and bounds-checks against an `available` length before any read. A shared `detail::read_u16_be / read_u32_be` lives in `byteorder.hpp` and is the single endian conversion path.
- **Why `std::optional` return, not throw**: the decoder is on the hot path. Throwing on every malformed packet is unacceptable at Mpps — exception throw costs hundreds of nanoseconds. `nullopt` is a zero-cost branch the compiler can predict. Hot-path discipline (DD-008) forbids exceptions here; this is how it's implemented.
- **Why one inline header per protocol**: the mentor's spec calls for modular separation, and per-protocol parsing is the natural axis. Splitting per file lets a reader open `icmp_header.hpp` and see exactly what we extract from ICMP without scrolling past unrelated TCP code. Inline functions keep them in headers (no extra .cpp files, no link-time cost) since each is under 30 lines. Adding IPv6 or DNS-amplification detection later means adding a new header next to the existing ones, not editing a god-class.
- **Why manual byte reads, not Linux kernel structs**: `<linux/ip.h>` etc. expose packed structs with bitfields whose layout depends on `__BYTE_ORDER__`, and including them transitively pulls in a lot of kernel-side defines. Doing `(data[0] << 8) | data[1]` is unambiguous on any platform, is constant-foldable, and produces the same machine code as `ntohs` for a typical compiler. We pay a few extra lines for zero portability surprises.
- **Why no payload-length validation against IP total_length**: pcap can truncate (snaplen). The decoder uses `cap_len` — what the buffer actually has — for bounds checks. If a real wire packet is longer than what was captured, that's the capture stage's problem to surface, not the decoder's to second-guess. Detectors that need the on-the-wire length use `pi.length`.

## DD-012: Thin logging facade so spdlog stays behind a seam

- **Decision**: All log calls outside `core/logger.cpp` go through `flowsentinel::log::{trace,debug,info,warn,error}` defined in `include/flowsentinel/core/log.hpp`. The facade is a header-only set of inline templates that forward to spdlog while preserving compile-time format-string checking. Application code never writes `spdlog::*`.
- **Why**: This project will be integrated into Jio's production codebase, and we do not yet know whether they use spdlog. If they use a different backend, swapping spdlog out should be a change to two files (`core/logger.cpp` and `core/log.hpp` bodies) — not a sweep through every module. Catching the leak now (five callsites in main.cpp) is much cheaper than catching it after detectors and alerts have spread it everywhere.
- **Why a header-only facade and not a virtual interface**: virtual dispatch on every log call adds overhead and an indirection per call site. Templated inline wrappers cost zero at the call site (the spdlog call is inlined through) and still give us the single edit point we need. The spdlog header transitively leaks at compile time, but no caller writes spdlog names — the seam is logical, sufficient for our refactor goal.
- **Trade-off**: `spdlog.h` is still included by callers (transitively). If Jio bans spdlog as a build-time dependency too (not just as an API surface), we would need to put the facade bodies in a `.cpp` file and trade compile-time format checking for ABI isolation. Not worth doing pre-emptively. Documented in `docs/integration_notes.md`.
- **Why not a macro façade** (`#define FS_LOG_INFO(...) ...`): macros bypass argument-dependent lookup, fight clang-tidy, and look ugly in stack traces. Templates do the same job with none of those costs.

## DD-011: PacketCapture — virtual handler interface, factory + RAII, offline mode for tests

- **Decision**: `PacketCapture` is a non-copyable, non-movable class that owns a `pcap_t*` via RAII. Two static factories — `open_live(cfg, handler)` and `open_offline(path, handler)` — return `unique_ptr<PacketCapture>`. The hot path delivers each packet to a `PacketHandler` interface with one virtual method, `on_packet(ts, data, cap_len) noexcept`.
- **Why a virtual interface (not `std::function`)**: `std::function` copy/move can allocate, and the call has type-erased overhead. A virtual method is one indirect call per packet — identical cost to a function pointer — and unlike `std::function` it is allocation-free at the call site. It also makes mock handlers trivial in tests.
- **Why a static factory rather than a public ctor**: opening a libpcap handle has multiple failure modes (interface, permissions, BPF filter); doing this in a constructor body forces partial-construction handling. Factories return `unique_ptr<>` on success or throw `CaptureError` on failure — the caller never sees a half-built capture.
- **Why an offline-mode factory in production code (not test-only)**: tests need to drive the capture loop with deterministic input, and `pcap_open_offline()` is the cleanest way. Hiding it behind an internal "test hook" would either expose private state or duplicate the loop machinery. Keeping it as a first-class factory also has operational value — replaying a captured incident pcap against the daemon offline is a reasonable debugging workflow.
- **Why a C-linkage thunk for `pcap_loop`**: `pcap_loop` takes a C function pointer. We pass `&handler` (not `this`) as the opaque cookie and dispatch directly; one fewer indirection per packet.
- **Why `pcap_breakloop` for stop**: libpcap explicitly documents `pcap_breakloop` as async-signal-safe. `stop()` is callable from a SIGTERM handler without locking. Compare to the alternative — setting an atomic flag we check between packets — which would require restructuring the loop and adds polling latency.

## DD-010: SlidingWindow — bucketed counter over fixed-size array

- **Decision**: `utils::SlidingWindow` is a bucketed counter: window divided into N equal-sized buckets in a `std::array<uint32_t, kMaxBuckets>`. `record(now)` ages out expired buckets then increments the head bucket. `count(now)` ages out and sums all buckets.
- **Why this and not the alternatives**:
  - *Log of timestamps* (deque of every event time): O(1) record, but unbounded under attack — exactly the failure mode this daemon exists to prevent. Rejected.
  - *Token bucket / leaky bucket*: continuous-time rate limiter. Different semantics — designed for enforcement, not measurement. Doesn't naturally answer "how many events in the last T seconds."
  - *EWMA*: smooths history exponentially. Useful for trend detection, but we want sharp "more than N events in the last T seconds" decisions for flood thresholds. EWMA would smear the threshold across history.
  - *Bucketed counter*: bounded memory (`sizeof(SlidingWindow)` is constant), O(1) amortized record, O(num_buckets) count. Accuracy is one bucket-width — fine for flood detection at 10 buckets per 5-second window (500ms resolution).
- **Trivially copyable, fixed-size array**: every detector will hold a map of `SlidingWindow` per source IP. The map itself will be bounded with LRU eviction (DD-008). The per-source SlidingWindow value must be trivially copyable so the eviction-and-replacement path doesn't allocate, and so the future SPSC ring buffer can move state by `memcpy`.
- **Why `bool started_` and not "epoch == 0" sentinel**: the obvious sentinel for "uninitialized" — a default-constructed `time_point` whose `time_since_epoch().count() == 0` — collides with a legitimate input value `Timestamp(0ms)`. Trips immediately in tests that pass `at(0ms)` and silently re-anchors on every call, never advancing. Cost of `bool started_` is one byte with padding; correctness gain is full. (This was caught by the eviction test, not by the happy-path test — useful reminder that "edge of input domain" includes "the sentinel value you chose.")

## DD-009: PacketInfo design — trivially copyable, host byte order, IPv4-only v1

- **Decision**: `PacketInfo` is a trivially-copyable POD-like struct holding source/dest IPv4 (host byte order), source/dest port, length, protocol enum, TCP flag bitmask, SCTP-INIT flag, and a `system_clock::time_point` timestamp. Total layout ≤ 64 bytes, enforced by `static_assert`. IPv6 support is deferred.
- **Why trivially copyable**: detection may later read from capture through an SPSC ring buffer (DD-005, DD-008 escape hatch). A trivially copyable struct can travel through that buffer via `memcpy` without invoking constructors or allocators, which is the only design that meets the hot-path no-alloc rule.
- **Why host byte order**: detectors compare `source_ip` against whitelist entries that came from config (already host-order after parsing). Keeping PacketInfo in host order avoids per-packet `ntohl` calls on the detection side; conversion happens once, in the decoder, at the boundary.
- **Why one cache line**: hot-path code reads PacketInfo per packet at Mpps. Crossing a cache line would double memory bandwidth at line rate.
- **Why IPv4-only for v1**: Jio is IPv6 dual-stack in production, so IPv6 support is required eventually — but baking IPv6 in now would either (a) double the struct size by carrying 16-byte addresses for every packet or (b) introduce a variant type that's harder to keep trivially copyable. We defer this to v2 with a planned migration path: `using IpAddr = std::variant<IpV4Addr, IpV6Addr>` or a tagged union sized at 16 bytes. The `IpV4Addr` alias today is the seam we'll change.
- **Why a free `to_string(Protocol)`** returning `std::string_view`: it returns a compile-time literal, so it's allocation-free and hot-path safe (e.g. for adding the protocol name to a structured log line).

## DD-008: Hot-path / cold-path discipline at telecom rates

This project will be integrated into Reliance Jio's production codebase and run against subscriber-scale traffic. The following rules apply to every module we write from here on. They are not aspirational — code that violates them does not ship.

### Hot path (everything from libpcap callback through detection decision)

- **No heap allocations.** No `new`, no `make_shared`, no `std::string` construction, no `std::map`/`std::unordered_map` insert. Pre-allocate at startup; reuse buffers; prefer value types and small POD-like structs.
- **No exceptions.** Errors flow through return codes or `std::optional`/`tl::expected`-style values. Exception throwing in the packet path costs hundreds of nanoseconds per throw and inflates code size; both are unacceptable at Mpps.
- **No unbounded data structures.** Every map/set keyed by an attacker-controlled value (source IP, flow tuple, port) gets a hard cap with an eviction policy. Otherwise a single source spraying unique tuples can OOM the daemon — the same failure mode we exist to prevent.
- **No blocking I/O.** Logs go to the async queue (overrun_oldest, DD-007). Metrics are atomics. nftables writes happen on a separate dispatch path with their own backpressure.

### Cold path (config load, daemon init, periodic admin)

- Allocations and exceptions are fine. Code clarity wins.
- One-time failures should be loud (throw `ConfigError`, fail-fast, exit non-zero with a clear message).

### Cross-cutting

- **Backpressure never blocks.** If a downstream stage can't keep up, drop oldest events; never stall the producer. Stalling the capture loop converts log pressure into dropped packets, which is exactly the symptom we are trying to alert on.
- **Mitigation has a dry-run mode.** Detection emits "would block X for Y seconds" decisions to logs and metrics before any nftables write is performed. Dry-run vs. enforce is a runtime config switch. This is how we validate threshold tuning on real traffic without risking false-positive blocks of legitimate subscribers.
- **False positive cost is asymmetric.** Blocking a /24 by mistake = thousands of real customers offline. Detector defaults must be conservative; every threshold change is reviewed against the dry-run logs first.

### How to apply

When writing a new module, name which path each function belongs to in its header doc comment. If a function is on the hot path, the no-alloc / no-exception rules are enforced. If you can't keep them, escalate the design before implementing.

## DD-007: Async logging with bounded queue and overrun-oldest overflow

- **Decision**: The logger uses spdlog's async mode with a fixed-size thread-pool queue (8192 entries, 1 worker thread) and `overrun_oldest` overflow policy. When the queue is full, the OLDEST queued log message is discarded, not the producer.
- **Why**: At telecom packet rates (Mpps) a synchronous logger would stall the capture loop on every disk write. Blocking-on-full would convert log pressure into dropped packets, which is exactly what we are trying to detect. Dropping the oldest log line is the least-bad failure: alerts and recent events survive, ancient backlog is lost.
- **Trade-off**: Under sustained log storms we lose visibility into the earliest events of the storm. Acceptable — the *recent* state is what operators need during an incident. If we ever need lossless audit logging, that's a separate sink with its own backpressure (e.g., a syslog-relay with disk spool), not a change to this policy.
- **Implications for callers**: Never assume a log line has been written when `spdlog::info(...)` returns. `shutdown_logger()` is what drains the queue, and must be called before exit.

## DD-006: Config loader as a free function returning a value, not a class

- **Decision**: `load_config(path) -> Config` is a free function that returns a fully-populated `Config` value. No `ConfigManager` class, no singleton, no internal state.
- **Why**: Loading is a pure transformation: file in, struct out. A class would add no behavior beyond what a function provides, and would tempt future code to grow a global accessor. Returning a value forces callers to be explicit about ownership and makes the loader trivially unit-testable.
- **Reconsider when**: We add live config reload (SIGHUP, file watcher). At that point a class with internal mutable state and a refresh path earns its keep.

## DD-005: Strict CMake warnings + sanitizers in Debug

- **Decision**: Build with `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wnon-virtual-dtor -Wold-style-cast -Wcast-align -Woverloaded-virtual -Wnull-dereference -Wdouble-promotion -Wformat=2 -Werror`. Debug builds additionally enable AddressSanitizer and UndefinedBehaviorSanitizer.
- **Why**: Network code reads attacker-controlled bytes. Most subtle bugs (signed/unsigned mixing, integer truncation, uninitialized reads) are caught by `-Wconversion` + ASan/UBSan long before they hit a test case.
- **Trade-off**: Some third-party headers may not pass these warnings. We use `target_link_libraries` against pre-built distro packages, so this hasn't bitten us yet.

## DD-004: Dependencies via distro packages (apt), not vendored

- **Decision**: Use Ubuntu 24.04's `libpcap-dev`, `nlohmann-json3-dev`, `libspdlog-dev`, `libgtest-dev`. No `FetchContent`, no submodules.
- **Why**: Lower surface area, faster builds, no version drift between dev and CI. Distro versions on 24.04 (spdlog 1.12, nlohmann_json 3.11, gtest 1.14) are all recent enough.
- **Reconsider when**: We hit a feature we need that requires a newer version.

## DD-003: Docker-based dev environment

- **Decision**: All development happens inside an Ubuntu 24.04 container defined in `Dockerfile` and `docker-compose.yml`. No host toolchain.
- **Why**: Project uses `libpcap` and `nftables` — both Linux-only. The Mac dev host can't run either natively. Container also guarantees parity between local dev and CI.
- **Trade-off**: Slight friction (must `docker compose exec` for every command). Accepted in exchange for environment reproducibility.

## DD-002: C++17 baseline

- **Decision**: Use C++17. No C++20/23 features even if compiler supports them.
- **Why**: Mentor's guide requires C++11 or later. C++17 is the sweet spot — `std::optional`, structured bindings, `if constexpr`, `std::filesystem` — all of which we'll use. C++20 modules and concepts would add toolchain risk without proportionate benefit for a single daemon binary.

## DD-001: nftables over iptables

- **Decision**: Use nftables exclusively for blacklist enforcement.
- **Why**: nftables sets support per-element timeouts natively (`timeout 300s`). With iptables we'd have to track expiry ourselves in userspace and remove rules on a timer — strictly more code and more failure modes.

---

## How to add a new entry

Append a new section at the **top** of this file (newest first). Use the format:

```
## DD-NNN: Short title

- **Decision**: What we chose.
- **Why**: The reasoning, including alternatives considered.
- **Trade-off** / **Reconsider when**: When this choice might become wrong.
```
