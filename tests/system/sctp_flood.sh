#!/usr/bin/env bash
#
# System-level test for sctp_flood (INIT) detection.
# Generates a high-rate SCTP-INIT burst (1 packet per millisecond = 1000 pps),
# runs the daemon with a low SCTP threshold (100 pps), verifies an
# SCTP_FLOOD alert appears in the log.
#
# Usage: sctp_flood.sh <flowsentinel_path> <make_test_pcap_path>

set -euo pipefail

FLOWSENTINEL=${1:?flowsentinel binary path required as arg 1}
MAKE_PCAP=${2:?make_test_pcap binary path required as arg 2}

TMPDIR=$(mktemp -d -t flowsentinel-sctp-XXXXXX)
cleanup() { rm -rf "$TMPDIR"; }
trap cleanup EXIT

PCAP="$TMPDIR/sctp_flood.pcap"
CONFIG="$TMPDIR/config.json"
LOG="$TMPDIR/flowsentinel.log"

PACKET_COUNT=2000
STRIDE_US=1000
THRESHOLD=100

echo ">>> generating $PACKET_COUNT SCTP-INIT packets at ${STRIDE_US}us stride"
"$MAKE_PCAP" "$PCAP" "$PACKET_COUNT" "$STRIDE_US" sctp

cat > "$CONFIG" <<EOF
{
  "capture": {
    "interface": "ignored-in-offline-mode",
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
    "icmp_flood": { "enabled": false },
    "syn_flood": { "enabled": false },
    "udp_flood": { "enabled": false },
    "sctp_flood": { "enabled": true, "threshold_pps": $THRESHOLD, "window_seconds": 1 },
    "traffic_anomaly": { "enabled": false }
  },
  "mitigation": { "block_duration_seconds": 300 },
  "alerting": {}
}
EOF

echo ">>> running daemon against SCTP flood pcap"
"$FLOWSENTINEL" --config "$CONFIG" --pcap-file "$PCAP"

echo ">>> checking log for SCTP_FLOOD alert"
if ! grep -q 'SCTP_FLOOD' "$LOG"; then
    echo "FAIL: no SCTP_FLOOD alert line found in log:" >&2
    cat "$LOG" >&2
    exit 1
fi

if ! grep -E "alerts=[1-9][0-9]*" "$LOG" > /dev/null; then
    echo "FAIL: summary line does not show alerts > 0:" >&2
    cat "$LOG" >&2
    exit 1
fi

echo "OK: SCTP-INIT flood detection fired as expected ($PACKET_COUNT packets, threshold=$THRESHOLD pps)"
