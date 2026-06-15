# FlowSentinel — Deployment

This directory contains everything needed to install FlowSentinel as a
hardened systemd-managed daemon on RHEL 9.4 / Ubuntu 24.04 / any
systemd ≥ 247 host.

## Layout

```
deploy/
├── README.md                          # this file
└── systemd/
    ├── flowsentinel.service           # hardened systemd unit
    ├── flowsentinel.sysusers          # creates the flowsentinel user
    └── flowsentinel.tmpfiles          # creates /var/log + /run + /var/lib dirs
```

## Quick install (assumes the binary is already built and placed)

```bash
# 1. Install the binary and a starter config.
sudo install -m 0755 build/flowsentinel /opt/flowsentinel/bin/flowsentinel
sudo install -d /etc/flowsentinel
sudo install -m 0644 config/flowsentinel.json.example /etc/flowsentinel/flowsentinel.json

# 2. Drop the systemd files.
sudo install -m 0644 deploy/systemd/flowsentinel.service \
    /etc/systemd/system/flowsentinel.service
sudo install -m 0644 deploy/systemd/flowsentinel.sysusers \
    /etc/sysusers.d/flowsentinel.conf
sudo install -m 0644 deploy/systemd/flowsentinel.tmpfiles \
    /etc/tmpfiles.d/flowsentinel.conf

# 3. Create the user + directories.
sudo systemd-sysusers
sudo systemd-tmpfiles --create

# 4. Start the daemon.
sudo systemctl daemon-reload
sudo systemctl enable --now flowsentinel.service

# 5. Verify.
sudo systemctl status flowsentinel.service
sudo journalctl -u flowsentinel.service -n 50
```

## What the hardened unit gives you

The systemd unit applies defence-in-depth so a daemon compromise has
the smallest possible blast radius. Highlights:

| Layer | Mechanism | Why |
|---|---|---|
| Identity | `User=flowsentinel` (system user, no shell) | No root, no interactive login surface |
| Capabilities | `CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN` | Only what libpcap + nftables actually need |
| Filesystem | `ProtectSystem=strict`, `ReadWritePaths=/var/log/flowsentinel /run/flowsentinel /var/lib/flowsentinel` | Cannot write anywhere else, including its own binary |
| Process | `NoNewPrivileges=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes` | Cannot setuid, cannot mmap +x, cannot personality-change |
| Sockets | `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET` | Cannot open BT, CAN, or other obscure sockets |
| Syscalls | `SystemCallFilter=@system-service ~@privileged @resources @mount @clock @cpu-emulation @debug @raw-io @reboot @swap @obsolete @module` | Wide-open systemd "service" baseline minus everything privileged |
| Resources | `TasksMax=512`, `LimitNOFILE=65536`, `LimitCORE=0` | Bounds blast radius, no core dumps leaking memory |

The threat model and rationale behind every choice are documented in
`docs/threat_model.md`. Read that before tightening or loosening any
single directive.

## Running outside systemd

The hardened defaults live entirely in the systemd unit. If you ship
in a non-systemd environment (a container, an init.d script, a custom
supervisor), you are responsible for replicating the security policy.
Minimum equivalents:

| systemd directive | Container / non-systemd equivalent |
|---|---|
| `User=` | Run with `--user flowsentinel:flowsentinel` (Docker) or `USER` in Dockerfile |
| `AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN` | `--cap-drop=ALL --cap-add=NET_RAW --cap-add=NET_ADMIN` |
| `NoNewPrivileges=yes` | `--security-opt=no-new-privileges:true` |
| `ReadOnlyPaths=/` | `--read-only` |
| `ReadWritePaths=…` | `--tmpfs /run/flowsentinel`, mount log/state dirs RW |
| `SystemCallFilter=…` | seccomp profile (custom JSON) |

A pre-built Docker example is in `docker-compose.yml` at the project
root — useful for local development, NOT a substitute for the systemd
unit in production.

## Upgrade workflow

The daemon does not currently support fd-passing graceful restart, so
upgrade is "stop, replace binary, start." Per-source tracking state is
lost during the gap; the kernel-side nftables blacklist is NOT (kernel
holds it, set-element timeouts are independent of the daemon's
lifecycle — DD-001).

```bash
sudo systemctl stop flowsentinel.service
sudo install -m 0755 build/flowsentinel /opt/flowsentinel/bin/flowsentinel
sudo systemctl start flowsentinel.service
```

Expect a 1-2 second visibility gap. Live config changes (thresholds,
whitelist) go through SIGHUP without any restart — see DD-024.
