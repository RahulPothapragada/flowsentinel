# FlowSentinel User Guide

How to build, configure, run, and operate FlowSentinel. After reading this you should be able to
go from a clean checkout to a running daemon — either replaying a pcap on your laptop, or installed
as a hardened service on a Linux host.

For *how it works* internally, see [`architecture.md`](architecture.md). For the full config field
reference, see [`configuration_guide.md`](configuration_guide.md).

---

## 1. Prerequisites

FlowSentinel is a Linux daemon (libpcap + nftables + eBPF/XDP). It does not build or run on macOS
or Windows natively — use a Linux host, VM, or the bundled Docker container.

**Toolchain & libraries:**

| Need | Why |
|---|---|
| C++11 compiler (gcc ≥ 11 / clang) | the daemon |
| CMake ≥ 3.22 | build system |
| `clang` | **required** — compiles the eBPF/XDP object at build time |
| libpcap, libmnl, libnftnl, libbpf, libmaxminddb | capture, nftables, XDP, GeoIP |
| spdlog, nlohmann-json | logging, config |
| GoogleTest | tests |
| nftables (`nft`) | runtime mitigation |

### Option A — Docker (recommended for development)
The repo ships an Ubuntu 24.04 container with every dependency pre-installed:
```bash
docker compose up -d dev
docker exec -it flowsentinel-dev bash
```

### Option B — Ubuntu/Debian native
```bash
sudo apt-get install -y build-essential cmake clang pkg-config \
  libpcap-dev libmnl-dev libnftnl-dev libbpf-dev libmaxminddb-dev \
  nlohmann-json3-dev libspdlog-dev libgtest-dev nftables
```

### Option C — RHEL 9.4 native  *(⚠️ pending verification on the test server)*
```bash
sudo dnf install -y epel-release       # several -devel packages live in EPEL
sudo dnf install -y gcc gcc-c++ make pkgconf-pkg-config cmake clang \
  libpcap-devel libmnl-devel libnftnl-devel libbpf-devel libmaxminddb-devel \
  kernel-headers nftables spdlog-devel nlohmann-json-devel gtest-devel gmock-devel
cmake --version   # must be >= 3.22 (RHEL 9 base ships 3.20 — upgrade if needed)
```
> Confirm with infra that the internal mirror carries EPEL. `spdlog` and `nlohmann_json` are
> header-only fallbacks if it doesn't.

---

## 2. Build

Out-of-tree build (works from any directory layout):

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
```

- **Release** — optimized; what you run in production.
- **Debug** (`-DCMAKE_BUILD_TYPE=Debug`) — adds AddressSanitizer + UndefinedBehaviorSanitizer; use
  it while developing.

The build produces the `build/flowsentinel` binary and the `build/flowsentinel_filter.bpf.o`
eBPF object.

### Run the tests
```bash
ctest --test-dir build
```
Expect **171/171 passing**. 8 XDP tests report *Skipped* when the kernel/environment can't load a
real BPF program (e.g. inside an unprivileged container) — this is expected, not a failure.

---

## 3. Configure

Copy the example config and edit it:
```bash
cp config/flowsentinel.json.example config/flowsentinel.json
```

Minimum sections (see `configuration_guide.md` for every field):
- `capture` — `interface`, `snaplen`, `bpf_filter`.
- `detection` — per-detector `enabled` / `threshold_pps` / `window_seconds` for
  `icmp_flood`, `syn_flood`, `udp_flood`, `sctp_flood`, plus `traffic_anomaly`.
- `mitigation` — `nft_table`, `nft_set`, `block_duration_seconds`, and a `whitelist` of IPs that
  are never blocked.
- `alerting` — `json_output` path (JSON-lines) and `syslog_facility`.
- `logging`, `health` — log destination and the health socket.

Optional sections (`prometheus`, `control`, `forensics`, `enrichment`) default off/empty if omitted.

---

## 4. Run

```
Usage: flowsentinel --config <path> [--pcap-file <path>]
       flowsentinel --help

  --config      Path to JSON config (required).
  --pcap-file   Read packets from an offline pcap instead of the live
                interface. No CAP_NET_RAW required — for tests & replay.
```

### Offline replay — the no-privilege path
The simplest way to see it work (and how every system test runs). Needs no special privileges:
```bash
./build/flowsentinel --config config/flowsentinel.json --pcap-file capture.pcap
```
The daemon reads the pcap, runs the full detection pipeline, writes alerts to the configured
JSON-lines file, and exits at end-of-file. Mitigation stays in **dry-run** (it logs what it *would*
block; it touches no kernel state).

### Live capture
```bash
sudo ./build/flowsentinel --config config/flowsentinel.json
```
Live capture reads from `capture.interface`. It needs `CAP_NET_RAW` (capture) and, to actually
enforce blocks, `CAP_NET_ADMIN` (nftables). See §6.

---

## 5. Install as a service

The `deploy/` directory has a hardened systemd unit. Summary (full steps in `deploy/README.md`):

```bash
# Binary + config
sudo install -m 0755 build/flowsentinel /opt/flowsentinel/bin/flowsentinel
sudo install -d /etc/flowsentinel
sudo install -m 0644 config/flowsentinel.json.example /etc/flowsentinel/flowsentinel.json

# systemd unit + user + dirs
sudo install -m 0644 deploy/systemd/flowsentinel.service  /etc/systemd/system/flowsentinel.service
sudo install -m 0644 deploy/systemd/flowsentinel.sysusers /etc/sysusers.d/flowsentinel.conf
sudo install -m 0644 deploy/systemd/flowsentinel.tmpfiles /etc/tmpfiles.d/flowsentinel.conf
sudo systemd-sysusers && sudo systemd-tmpfiles --create

# start
sudo systemctl daemon-reload
sudo systemctl enable --now flowsentinel.service
sudo journalctl -u flowsentinel.service -f
```
The unit runs as an unprivileged `flowsentinel` user with only `CAP_NET_RAW`/`CAP_NET_ADMIN`,
`ProtectSystem=strict`, a syscall allow-list, and `MemoryDenyWriteExecute` — see the table in
`deploy/README.md` and `docs/threat_model.md`.

---

## 6. Privileges & SELinux

| Capability | Needed for | Without it |
|---|---|---|
| `CAP_NET_RAW` | live packet capture (libpcap) | use `--pcap-file` offline mode |
| `CAP_NET_ADMIN` | writing nftables / XDP blocks | runs detection-only (dry-run) |

**Privilege-free demo path:** `--pcap-file` + dry-run mitigation needs *no* capabilities and writes
nothing to the kernel — ideal for a shared test server or a quick demo.

On RHEL with **SELinux enforcing**, the daemon writing to its log dir, opening its `/run` socket, or
invoking `nft` may need an SELinux policy exception from infra. Check `getenforce` and
`journalctl`/`ausearch` for AVC denials.

---

## 7. Operate

- **Alerts:** appended to the `alerting.json_output` file as JSON-lines (one event per line, for
  SIEM ingest) and emitted to syslog under `alerting.syslog_facility`.
- **Webhooks** (if `alerting.webhooks.enabled`): each alert is POSTed asynchronously to the
  configured HTTP endpoints (`format: generic` = raw alert JSON; `format: slack` = `{"text": …}`
  for Slack/Discord/Teams). Plain HTTP only — put a TLS-terminating relay/proxy in front of an
  HTTPS endpoint.
- **Health:** the `health` Unix socket answers liveness checks.
- **REST control API** (if `control.enabled`): `GET /v1/health`, `GET /v1/status`,
  `GET /v1/blacklist`, `POST /v1/blacklist`, `POST /v1/unblacklist`, `POST /v1/reload`.
- **`fsctl` CLI** (talks to the REST control API — needs `control.enabled`):
  ```bash
  fsctl status                 # uptime, packets, alerts, mitigation counters
  fsctl list                   # active bans and time remaining
  fsctl ban 198.51.100.42      # block an IP now
  fsctl unban 198.51.100.42    # remove a ban
  fsctl reload                 # reload thresholds/whitelist (SIGHUP-equivalent)
  fsctl health                 # liveness probe
  fsctl --host 10.0.0.5 --port 9091 status   # remote / non-default bind
  ```
- **Ban persistence** (if `mitigation.state_file` set): active bans are written to
  the state file and re-applied on restart, so a daemon restart or reboot does not
  drop in-flight blocks.
- **Threat-intel feeds** (if `threat_intel.enabled`): IPv4 blocklists from
  `threat_intel.sources` (local files and/or `http://` feeds) are loaded at startup and
  every `refresh_seconds`, and each address is blocked through the normal pipeline
  (whitelist still applies). CIDR lines are skipped. Use a local file path for air-gapped
  boxes; sync the feed out-of-band.
- **Metrics** (if `prometheus.enabled`): `GET /metrics` in Prometheus format; a Grafana dashboard
  ships in `deploy/observability/`.
- **Live threshold reload:** edit the config and send `SIGHUP` — the daemon re-reads thresholds and
  the whitelist without dropping packets or restarting:
  ```bash
  sudo systemctl reload flowsentinel    # or: kill -HUP <pid>
  ```

---

## 8. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `config error: ...` on start | Malformed JSON or out-of-range value | Validate JSON; check the field against `configuration_guide.md` |
| Exits immediately, no alerts | Offline pcap consumed (this is normal at EOF) | Use live mode, or a pcap that actually contains the attack |
| `permission denied` opening interface | Missing `CAP_NET_RAW` | Run via the systemd unit, or `sudo`, or use `--pcap-file` |
| Blocks logged but traffic still flows | Running in dry-run / missing `CAP_NET_ADMIN` | Grant `CAP_NET_ADMIN`; confirm enforcement is enabled |
| `clang` not found at build | eBPF object can't compile | Install `clang` (it is a hard build dependency) |
| CMake errors on `cmake_minimum_required` | CMake < 3.22 (common on RHEL 9 base) | Install CMake ≥ 3.22 (EPEL / pip) |
| 8 tests show *Skipped* | No BPF-capable kernel (e.g. container) | Expected — not a failure |
| Writes/sockets fail on RHEL | SELinux enforcing | Add an SELinux policy exception with infra |
