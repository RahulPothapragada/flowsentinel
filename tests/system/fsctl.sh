#!/usr/bin/env bash
#
# System-level test for the fsctl CLI (DD-036). Boots the daemon against
# an offline pcap with the REST control API enabled, then drives the
# control plane through the fsctl binary (not curl) and checks each
# subcommand's output and exit code.
#
# Usage: fsctl.sh <flowsentinel_path> <make_test_pcap_path> <fsctl_path>

set -euo pipefail

FLOWSENTINEL=${1:?flowsentinel binary path required as arg 1}
MAKE_PCAP=${2:?make_test_pcap binary path required as arg 2}
FSCTL=${3:?fsctl binary path required as arg 3}

TMPDIR=$(mktemp -d -t flowsentinel-fsctl-XXXXXX)
cleanup() {
    if [[ -n "${FEED_PID:-}" ]]; then
        kill -KILL "$FEED_PID" 2>/dev/null || true
    fi
    if [[ -n "${DAEMON_PID:-}" ]]; then
        kill -TERM "$DAEMON_PID" 2>/dev/null || true
        wait "$DAEMON_PID" 2>/dev/null || true
    fi
    if [[ -n "${FEED_PID:-}" ]]; then
        wait "$FEED_PID" 2>/dev/null || true
    fi
    rm -rf "$TMPDIR"
}
trap cleanup EXIT

PCAP="$TMPDIR/flood.pcap"          # FIFO the daemon reads from
PCAP_DATA="$TMPDIR/flood.data"     # real pcap bytes fed into the FIFO
CONFIG="$TMPDIR/config.json"
LOG="$TMPDIR/flowsentinel.log"
ALERTS="$TMPDIR/alerts.jsonl"
PORT=$((18090 + RANDOM % 1000))

# Feed the pcap through a FIFO and hold the write end open so the daemon
# blocks in its capture loop and the control server stays up (same trick
# as rest_api.sh).
"$MAKE_PCAP" "$PCAP_DATA" 200 1000
mkfifo "$PCAP"
( cat "$PCAP_DATA"; exec sleep 60 ) > "$PCAP" &
FEED_PID=$!

cat > "$CONFIG" <<EOF
{
  "capture": {
    "interface": "ignored",
    "snaplen": 1500,
    "promiscuous": false,
    "bpf_filter": "",
    "read_timeout_ms": 100
  },
  "logging": {
    "level": "info",
    "file": "$LOG",
    "syslog": false,
    "max_file_size_mb": 10,
    "max_files": 2
  },
  "detection": {
    "icmp_flood": { "enabled": true, "threshold_pps": 100, "window_seconds": 1 },
    "syn_flood": { "enabled": false },
    "udp_flood": { "enabled": false },
    "sctp_flood": { "enabled": false },
    "traffic_anomaly": { "enabled": false }
  },
  "mitigation": { "block_duration_seconds": 300 },
  "alerting": { "json_output": "$ALERTS", "syslog_facility": "local0" },
  "control": { "enabled": true, "bind_address": "127.0.0.1", "port": $PORT }
}
EOF

"$FLOWSENTINEL" --config "$CONFIG" --pcap-file "$PCAP" >/dev/null 2>&1 &
DAEMON_PID=$!

# Wait for the control listener via `fsctl health`. Timeout after 5s.
for _ in {1..50}; do
    if "$FSCTL" --port "$PORT" health >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done

# health
if ! "$FSCTL" --port "$PORT" health | grep -q '^ok$'; then
    echo "FAIL: fsctl health did not report ok" >&2
    cat "$LOG" >&2
    exit 1
fi

# status — must render the counter block
if ! "$FSCTL" --port "$PORT" status | grep -q 'packets:'; then
    echo "FAIL: fsctl status missing 'packets:' line" >&2
    exit 1
fi

# ban — must echo an outcome from the controller
BAN=$("$FSCTL" --port "$PORT" ban 198.51.100.42)
if ! echo "$BAN" | grep -q 'outcome='; then
    echo "FAIL: fsctl ban missing outcome: $BAN" >&2
    exit 1
fi

# list — must run and produce valid output (dry-run mode records no bans)
if ! "$FSCTL" --port "$PORT" list | grep -qE 'no active bans|active bans'; then
    echo "FAIL: fsctl list produced unexpected output" >&2
    exit 1
fi

# unban — must run and confirm a removed= result
if ! "$FSCTL" --port "$PORT" unban 198.51.100.42 | grep -q 'removed='; then
    echo "FAIL: fsctl unban did not confirm" >&2
    exit 1
fi

# reload — must confirm
if ! "$FSCTL" --port "$PORT" reload | grep -q 'reload requested'; then
    echo "FAIL: fsctl reload did not confirm" >&2
    exit 1
fi

# friendly failure when nothing is listening (connection refused → non-zero)
if "$FSCTL" --port 1 status >/dev/null 2>&1; then
    echo "FAIL: fsctl status should exit non-zero when no daemon is listening" >&2
    exit 1
fi

echo "OK: fsctl drove health / status / list / ban / unban / reload against the control API"
