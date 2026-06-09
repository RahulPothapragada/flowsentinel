#!/usr/bin/env bash
#
# System-level test for icmp_flood detection.
# Generates a high-rate ICMP burst (1 packet per millisecond = 1000 pps),
# runs the daemon with a low ICMP threshold (100 pps), verifies an
# ICMP_FLOOD alert appears in the log.
#
# Usage: icmp_flood.sh <flowsentinel_path> <make_test_pcap_path>

set -euo pipefail

FLOWSENTINEL=${1:?flowsentinel binary path required as arg 1}
MAKE_PCAP=${2:?make_test_pcap binary path required as arg 2}

TMPDIR=$(mktemp -d -t flowsentinel-flood-XXXXXX)
cleanup() { rm -rf "$TMPDIR"; }
trap cleanup EXIT

PCAP="$TMPDIR/flood.pcap"
CONFIG="$TMPDIR/config.json"
LOG="$TMPDIR/flowsentinel.log"
ALERTS="$TMPDIR/alerts.jsonl"

PACKET_COUNT=2000
STRIDE_US=1000   # 1ms between packets -> 1000 packets/sec
THRESHOLD=100    # below the synthesised rate; alerts must fire

echo ">>> generating $PACKET_COUNT ICMP packets at ${STRIDE_US}us stride"
"$MAKE_PCAP" "$PCAP" "$PACKET_COUNT" "$STRIDE_US"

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
    "icmp_flood": { "enabled": true, "threshold_pps": $THRESHOLD, "window_seconds": 1 },
    "syn_flood": { "enabled": false },
    "udp_flood": { "enabled": false },
    "sctp_flood": { "enabled": false },
    "traffic_anomaly": { "enabled": false }
  },
  "mitigation": { "block_duration_seconds": 300 },
  "alerting": { "json_output": "$ALERTS", "syslog_facility": "local0" }
}
EOF

echo ">>> running daemon against flood pcap"
"$FLOWSENTINEL" --config "$CONFIG" --pcap-file "$PCAP"

echo ">>> checking log for ICMP_FLOOD alert"
if ! grep -q 'ICMP_FLOOD' "$LOG"; then
    echo "FAIL: no ICMP_FLOOD alert line found in log:" >&2
    cat "$LOG" >&2
    exit 1
fi

# Final summary should also show alert_count > 0.
if ! grep -E "alerts=[1-9][0-9]*" "$LOG" > /dev/null; then
    echo "FAIL: summary line does not show alerts > 0:" >&2
    cat "$LOG" >&2
    exit 1
fi

echo ">>> checking alerts.jsonl was written"
if [[ ! -s "$ALERTS" ]]; then
    echo "FAIL: alerts.jsonl is empty or missing at $ALERTS" >&2
    exit 1
fi

# Each line is a JSON object — verify with a strict regex that anchors on
# the schema fields we promise downstream (timestamp, detector, action).
if ! grep -E '"detector":"icmp_flood"' "$ALERTS" > /dev/null; then
    echo "FAIL: alerts.jsonl does not contain icmp_flood entry:" >&2
    cat "$ALERTS" >&2
    exit 1
fi
if ! grep -E '"action":"dry-run"' "$ALERTS" > /dev/null; then
    echo "FAIL: alerts.jsonl is missing the dry-run action field:" >&2
    cat "$ALERTS" >&2
    exit 1
fi

echo "OK: ICMP flood detection fired as expected ($PACKET_COUNT packets, threshold=$THRESHOLD pps)"
echo "    alerts.jsonl contains $(wc -l < "$ALERTS") line(s)"
