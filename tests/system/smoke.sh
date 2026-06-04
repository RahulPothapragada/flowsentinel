#!/usr/bin/env bash
#
# System-level smoke test: run the actual flowsentinel binary against a
# synthesised pcap and verify the expected end-state in the log.
#
# Called from ctest with two arguments — the absolute paths of the
# flowsentinel binary and the make_test_pcap helper, injected by CMake
# via generator expressions.
#
# Usage: smoke.sh <flowsentinel_path> <make_test_pcap_path>

set -euo pipefail

FLOWSENTINEL=${1:?flowsentinel binary path required as arg 1}
MAKE_PCAP=${2:?make_test_pcap binary path required as arg 2}

TMPDIR=$(mktemp -d -t flowsentinel-smoke-XXXXXX)
cleanup() { rm -rf "$TMPDIR"; }
trap cleanup EXIT

PCAP="$TMPDIR/synth.pcap"
CONFIG="$TMPDIR/config.json"
LOG="$TMPDIR/flowsentinel.log"

PACKET_COUNT=250
echo ">>> generating $PACKET_COUNT-packet pcap at $PCAP"
"$MAKE_PCAP" "$PCAP" "$PACKET_COUNT"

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
    "sctp_flood": { "enabled": false },
    "traffic_anomaly": { "enabled": false }
  },
  "mitigation": { "block_duration_seconds": 300 },
  "alerting": {}
}
EOF

echo ">>> running daemon against pcap"
"$FLOWSENTINEL" --config "$CONFIG" --pcap-file "$PCAP"

echo ">>> checking log for expected end-state"
if ! grep -q "captured $PACKET_COUNT packets" "$LOG"; then
    echo "FAIL: expected 'captured $PACKET_COUNT packets' not found in log:" >&2
    cat "$LOG" >&2
    exit 1
fi
# Decoder pipeline check: all synthetic packets are ICMP, so the per-protocol
# counters in the summary line must show icmp=$PACKET_COUNT and zero
# malformed / unknown.
if ! grep -q "icmp=$PACKET_COUNT " "$LOG"; then
    echo "FAIL: expected 'icmp=$PACKET_COUNT' in summary line:" >&2
    cat "$LOG" >&2
    exit 1
fi
if ! grep -q "malformed=0" "$LOG"; then
    echo "FAIL: expected 'malformed=0' in summary line:" >&2
    cat "$LOG" >&2
    exit 1
fi
if ! grep -q "flowsentinel shutting down" "$LOG"; then
    echo "FAIL: expected clean-shutdown line not found in log:" >&2
    cat "$LOG" >&2
    exit 1
fi

echo "OK: system smoke test passed ($PACKET_COUNT packets, all ICMP, clean shutdown)"
