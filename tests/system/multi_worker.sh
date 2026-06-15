#!/usr/bin/env bash
#
# Smoke test for multi-worker capture against an offline pcap. The
# PACKET_FANOUT mechanism only applies to live capture; this test
# specifically verifies that worker_threads is correctly clamped to 1
# in offline mode and the daemon still produces the expected alerts.
# This guards the offline code path from accidental "multi-worker only
# works on live" regressions.
#
# Usage: multi_worker.sh <flowsentinel_path> <make_test_pcap_path>

set -euo pipefail

FLOWSENTINEL=${1:?flowsentinel binary path required as arg 1}
MAKE_PCAP=${2:?make_test_pcap binary path required as arg 2}

TMPDIR=$(mktemp -d -t flowsentinel-multiwk-XXXXXX)
cleanup() { rm -rf "$TMPDIR"; }
trap cleanup EXIT

PCAP="$TMPDIR/flood.pcap"
CONFIG="$TMPDIR/config.json"
LOG="$TMPDIR/flowsentinel.log"

echo ">>> generating 2000 ICMP packets at 1ms stride"
"$MAKE_PCAP" "$PCAP" 2000 1000

# worker_threads=4 in config; offline mode should clamp to 1 and still
# work correctly.
cat > "$CONFIG" <<EOF
{
  "capture": {
    "interface": "ignored-in-offline-mode",
    "snaplen": 1500,
    "promiscuous": false,
    "bpf_filter": "",
    "read_timeout_ms": 100,
    "worker_threads": 4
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
  "mitigation": { "block_duration_seconds": 300, "backend": "shell" },
  "alerting": {}
}
EOF

echo ">>> running daemon offline with worker_threads=4 (clamped to 1)"
"$FLOWSENTINEL" --config "$CONFIG" --pcap-file "$PCAP"

if ! grep -q 'ICMP_FLOOD' "$LOG"; then
    echo "FAIL: no ICMP_FLOOD alert line found in log:" >&2
    cat "$LOG" >&2
    exit 1
fi

if ! grep -E '1 worker thread' "$LOG" > /dev/null; then
    echo "FAIL: log does not confirm worker_threads was clamped to 1 for offline mode:" >&2
    grep 'worker' "$LOG" >&2 || true
    exit 1
fi

echo "OK: offline mode correctly runs with 1 worker thread; alerts still fire"
