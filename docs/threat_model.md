# FlowSentinel — Threat Model

This document captures what FlowSentinel assumes, what it explicitly does
NOT defend against, and the rationale behind each hardening directive in
`deploy/systemd/flowsentinel.service`. Read it before tightening or
loosening any single security policy choice.

---

## Scope

FlowSentinel is a Linux daemon that observes packet captures, detects
volumetric DDoS patterns, and installs short-lived blacklist entries in
nftables. It runs on edge / aggregation nodes at a telecom operator,
processing real subscriber traffic at Mbps–Gbps rates.

The threats below are graded by **likelihood × blast-radius**. We invest
in mitigations proportionally.

---

## In-scope threats

### T1 — Attacker-controlled packet bytes

**What**: a remote attacker sends a malformed or adversarial packet that
exploits a bug in the decoder (the part of the daemon that reads raw
bytes off `pcap_loop`).

**Why we care**: this is the only attack surface that takes
attacker-controlled bytes at all. Network code without fuzz-hardening is
historically the #1 source of CVEs in this class of software (CVE-2017-
13089 BIND, CVE-2017-1000253 Suricata).

**Mitigations**:
- Decoder operates on a strict struct view (see `decoder/`), bounded by
  the snaplen the capture handle reports — no unbounded reads.
- All decoder paths are noexcept and return false on any oversize /
  malformed header (DD-008 hot-path rules).
- `bool decode(...)` is fuzz-tested via libFuzzer (Week 4 — work item).
- Per-source state is bounded by `kDefaultMaxSources` so a flood of
  unique source IPs cannot OOM the daemon (DD-014, DD-016).

**Residual risk**: a memory-safety bug not caught by fuzz could still
land. Hardening below (T5) limits the blast radius.

### T2 — Daemon CPU exhaustion via "noisy customer" traffic

**What**: legitimate traffic patterns (e.g. a flash sale spike) push
the daemon's per-source map to its bound and cause `untracked_count` to
climb, hiding a real attack within the displaced sources.

**Mitigations**:
- `untracked_count` is exposed via the health endpoint and in periodic
  log lines — operators see the bound being hit and can raise it
  (DD-014) or move to LRU eviction (planned, DD-032).
- Edge-triggered alert semantics mean the daemon doesn't generate an
  alert storm under sustained pressure (DD-014).
- Multi-worker capture (DD-026) spreads load across CPUs.

### T3 — Operator misconfiguration triggering false-positive block

**What**: a config typo sets `icmp_flood.threshold_pps: 10` instead of
`1000` and the daemon starts blocking legitimate ICMP traffic at the
Jio edge, knocking thousands of subscribers offline.

**Mitigations**:
- Dry-run is the DEFAULT mitigation mode (DD-008, DD-022). Enforce mode
  is an explicit opt-in that operators flip only after validating
  thresholds against the dry-run log.
- Whitelist short-circuits both modes — known-good peering partners
  and management IPs are never blocked (DD-022).
- SIGHUP live reload (DD-024) is fail-safe: a malformed reload keeps
  the previous-known-good thresholds in place.
- Mentor-spec'd thresholds + 100-source cap (DD-016) bound the impact
  of any single misconfig.

### T4 — Compromised dependency (libpcap, libnftnl, spdlog)

**What**: a supply-chain attack ships a backdoored version of one of
our distro packages.

**Mitigations** (partial):
- Distro packages from RHEL 9.4 / Ubuntu 24.04 (DD-004) come through
  signed repos; the integrity check is the distro's, not ours.
- Capability bounding (T5) prevents a compromised dependency from
  reaching beyond CAP_NET_RAW + CAP_NET_ADMIN.

**Residual risk**: a compromised libnftnl can directly call netlink
with CAP_NET_ADMIN, which means modifying ANY netfilter rule, not
just ours. Mitigation here would require a separate userspace policy
agent (out of scope for v1).

### T5 — Post-exploit lateral movement from a compromised daemon

**What**: an attacker successfully exploits T1 or T4 and now controls
the FlowSentinel process. We want them to be unable to escalate to
root, open arbitrary files, load kernel modules, or pivot to other
services on the same host.

**Mitigations** (this is where the systemd unit earns its keep):

| Vector | Block |
|---|---|
| `setuid()` to root | `NoNewPrivileges=yes` + non-root `User=` |
| Open `/etc/shadow` / read SSH keys | `ProtectHome=yes`, `ProtectSystem=strict`, no `CAP_DAC_OVERRIDE` |
| Load kernel module to escalate | No `CAP_SYS_MODULE`, `ProtectKernelModules=yes` |
| Mount a malicious filesystem | No `CAP_SYS_ADMIN`, `ProtectKernelTunables=yes` |
| Spawn shell, drop malware in `/tmp` | `PrivateTmp=yes`, `LockPersonality=yes`, restricted syscall filter |
| Modify boot config | `ProtectSystem=strict`, no write outside `ReadWritePaths` |
| Read kernel logs for ASLR leaks | `ProtectKernelLogs=yes`, `ProtectProc=invisible` |
| Pivot via raw sockets (BT, CAN, etc.) | `RestrictAddressFamilies=` allow-list |
| Cgroup escape | `ProtectControlGroups=yes` |
| Mmap RWX page → JIT shellcode | `MemoryDenyWriteExecute=yes` |
| Fork bomb | `TasksMax=512`, `LimitNPROC=512` |
| `ptrace()` other processes | No `CAP_SYS_PTRACE`, default seccomp filter |
| Realtime priority abuse | `RestrictRealtime=yes` |

The attacker still has CAP_NET_ADMIN — they can flush nftables, modify
firewall rules, install drop rules against arbitrary traffic. That's
the residual capability we accept; it's the daemon's job to have it.
Defence-in-depth means another control plane (e.g. file integrity
monitoring on `/etc/sysconfig/nftables` snapshots) catches abuse there.

### T6 — Local attacker abuses Unix socket health endpoint

**What**: the health endpoint at `/run/flowsentinel/flowsentinel.sock`
is readable by any local process that can `nc -U` to it. We expose
basic stats — packets, alerts, malformed counters. An attacker can
learn the daemon is running and roughly how loaded it is.

**Mitigations**:
- `RuntimeDirectoryMode=0750` makes the socket only accessible to
  `flowsentinel:flowsentinel` and root, not world-readable.
- Operators who need broader access add the consumer to the
  `flowsentinel` group via standard sysadmin practice.

**Residual risk**: a process in the flowsentinel group can read the
endpoint. The fields exposed are intentionally non-sensitive (counters
only); no per-source data, no whitelist contents, no thresholds.

---

## Explicitly out of scope

We do NOT defend against:

1. **A root-equivalent attacker on the same host.** Anyone with root
   already controls the kernel — our systemd hardening doesn't help.
   The operator's job is to keep root off the box; ours is to behave
   well as a non-root daemon.
2. **Cryptographic guarantees on alerts.** `alerts.jsonl` is plain
   text with no per-line signature. Downstream SIEM is responsible
   for log integrity (rsyslog over TLS, signed pipelines, etc.).
3. **Network-side compromise of nftables.** If an attacker has CAP_NET_
   ADMIN through some other means (a misconfigured `iptables` wrapper,
   a sudo rule), they can already modify the firewall. We don't add
   protection there.
4. **Hardware-level attacks** (Rowhammer, Spectre exfiltration). The
   systemd hardening doesn't claim to mitigate any of these.
5. **Targeted CPU starvation by an operator.** An operator setting
   `cpu_affinity: [0, 0, 0, 0]` to point all workers at one CPU is
   not a security failure; it's an operational mistake.

---

## How to extend this document

Add a new T-section for any new threat that warrants explicit
discussion. Reference the relevant DD entry in `docs/design_decisions.md`
for the technical mitigation. Keep the threats graded by
likelihood × blast-radius so the document doubles as a prioritisation
guide for future hardening work.
