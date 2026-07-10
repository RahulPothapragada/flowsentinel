# FlowSentinel

FlowSentinel is a Linux network threat-detection and automated-mitigation daemon.
It captures live traffic, detects flood-based attacks and traffic anomalies,
raises structured alerts, and applies temporary, auto-expiring blocks through a
pluggable mitigation layer (nftables, XDP/eBPF, or an external HTTP endpoint).

It is built for a security context: dry-run by default, a fail-open whitelist,
bounded per-source state, and no allocations on the packet hot path. Design
rationale for every non-obvious choice lives in [`docs/design_decisions.md`](docs/design_decisions.md)
(ADR-style, `DD-001`…).

## Features

**Detection**
- ICMP / TCP-SYN / UDP / SCTP-INIT flood detection (per-source sliding windows)
- Traffic-anomaly monitoring: packet drops, packet errors, traffic spikes, connection failures
- Bounded per-source state with overflow telemetry (no unbounded memory under attack)

**Mitigation** — pluggable `mitigation.backend`
- `netlink` (default) — libmnl/libnftnl straight to the kernel
- `shell` — `nft` scripts
- `xdp` — drop at the NIC driver via eBPF/XDP
- `http` — POST ban/unban to an external endpoint (Cloudflare/AWS-WAF/BGP-Flowspec adapter base)
- **Dry-run by default** (log would-block decisions before touching the kernel)
- Auto-expiring blocks; **ban-state persistence** across restarts
- Whitelist with **exact IPs and CIDR blocks**, plus opt-in **DNS-name** whitelisting
- **Threat-intel ingestion** — proactively block IPs from local files and/or HTTP feeds

**Alerting & observability**
- JSON-lines alerts (SIEM-ready) + syslog
- **Webhooks** — async POST of alerts to Slack/Discord/Teams-compatible endpoints
- **Prometheus** `/metrics` endpoint + Grafana dashboard (`deploy/observability/`)
- **GeoIP/ASN enrichment** of alerts (MaxMind GeoLite2)
- **pcap-on-alert forensics** — a rolling ring buffer dumps the packets around each detection

**Operations**
- **REST control API** and an **`fsctl`** CLI (`status` / `list` / `ban` / `unban` / `reload` / `health`)
- Live config reload on `SIGHUP` (thresholds + whitelist, no packet loss)
- Multi-worker capture via `AF_PACKET` `PACKET_FANOUT` with optional NUMA/CPU pinning
- Hardened `systemd` unit; JSON-Schema (`config/schema.json`) for editor validation

## Technology stack

C++11 · Linux · libpcap · nftables (libmnl/libnftnl) · eBPF/XDP (libbpf, clang) ·
libmaxminddb · nlohmann_json · spdlog · GoogleTest · CMake/Ninja

## Architecture

```
        JSON config ── (SIGHUP live-reload) ──► ThresholdManager
             │                                        │
   AF_PACKET capture (N workers, PACKET_FANOUT)       │ thresholds/whitelist
             ▼                                        ▼
      Protocol decoder ─► Detection engines ─► NftablesController (policy)
             │              (flood/anomaly)          │  whitelist · dry-run/enforce
             │                                        ▼
      Rolling pcap ring                        NftBackend (mechanism)
      (forensics)                          netlink · shell · xdp · http
             │                                        │
             ▼                                        ▼
      AlertManager ─► JSONL · syslog · webhooks   kernel / NIC / edge
             │                                    + BanRegistry (persist)
             ▼
   GeoIP enrichment                    Control plane: REST API + fsctl
                                       Observability: Prometheus + Grafana
```

The controller splits **policy** (whitelist, dry-run vs enforce, counters, ban
registry) from **mechanism** (the `NftBackend` that actually enforces), so a new
enforcement target is a drop-in backend, not a rewrite (see `DD-025`, `DD-041`).

## Building and running

Development uses a Docker-based Ubuntu 24.04 container with all dependencies
pre-installed. The dev container is granted `CAP_NET_ADMIN` + `CAP_NET_RAW`.

```bash
docker compose up -d dev
docker compose exec dev bash

# inside the container:
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug   # Debug adds ASan/UBSan
cmake --build build
ctest --test-dir build --output-on-failure

# run against a live interface (needs CAP_NET_RAW + CAP_NET_ADMIN):
./build/flowsentinel --config config/flowsentinel.json.example

# or replay a pcap offline (no privileges required):
./build/flowsentinel --config config/flowsentinel.json.example --pcap-file capture.pcap
```

`fsctl` (built alongside the daemon) drives the REST control API when
`control.enabled`:

```bash
./build/fsctl status         # uptime, packets, alerts, mitigation counters
./build/fsctl list           # active bans + time remaining
./build/fsctl ban 198.51.100.42
./build/fsctl unban 198.51.100.42
```

## Configuration

The daemon reads a single JSON file; `config/flowsentinel.json.example` is a
working template and `config/schema.json` is a JSON Schema that mirrors the
loader's validation (point your editor at it via the `"$schema"` key for
autocomplete + inline errors). Every key is documented in
[`docs/configuration_guide.md`](docs/configuration_guide.md).

## Documentation

- [`docs/user_guide.md`](docs/user_guide.md) — install, configure, run, operate, troubleshoot
- [`docs/configuration_guide.md`](docs/configuration_guide.md) — every config key
- [`docs/architecture.md`](docs/architecture.md) — component walkthrough
- [`docs/design_decisions.md`](docs/design_decisions.md) — ADR-style decision log (`DD-001`…)
- [`docs/threat_model.md`](docs/threat_model.md) — threat model + hardening
- [`docs/testing_guide.md`](docs/testing_guide.md) — test tiers and how to run them

## Testing

GoogleTest unit tests plus shell-driven system tests that replay attack pcaps
through the full pipeline and assert detection + (dry-run) mitigation. A
`libFuzzer` harness (`-DFLOWSENTINEL_BUILD_FUZZERS=ON`) fuzzes the decoder. The
build runs under `-Werror` with a strict warning set (`-Wconversion`,
`-Wsign-conversion`, `-Wold-style-cast`, …) and ASan/UBSan in Debug.

> **Status:** functionally complete and passing its automated + offline
> attack-simulation suite in the dev container. Live-interface capture, real
> nftables/XDP enforcement, and sustained-load performance are pending
> validation on the target server.

## License

MIT. See [LICENSE](LICENSE).
