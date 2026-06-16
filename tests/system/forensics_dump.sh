#!/usr/bin/env bash
#
# System-level test for pcap-on-alert forensics. Replays an ICMP-flood
# pcap with forensics enabled and verifies a .pcap dump file is written
# to the configured output directory, with a valid libpcap magic.
#
# Usage: forensics_dump.sh <flowsentinel_path> <make_test_pcap_path>

set -euo pipefail

FLOWSENTINEL=${1:?flowsentinel binary path required as arg 1}
MAKE_PCAP=${2:?make_test_pcap binary path required as arg 2}

TMPDIR=$(mktemp -d -t flowsentinel-forensics-XXXXXX)
cleanup() { rm -rf "$TMPDIR"; }
trap cleanup EXIT

PCAP="$TMPDIR/flood.pcap"
CONFIG="$TMPDIR/config.json"
LOG="$TMPDIR/flowsentinel.log"
ALERTS="$TMPDIR/alerts.jsonl"
FORENSICS_DIR="$TMPDIR/forensics"

PACKET_COUNT=2000
STRIDE_US=1000
THRESHOLD=100

"$MAKE_PCAP" "$PCAP" "$PACKET_COUNT" "$STRIDE_US"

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
    "icmp_flood": { "enabled": true, "threshold_pps": $THRESHOLD, "window_seconds": 1 },
    "syn_flood": { "enabled": false },
    "udp_flood": { "enabled": false },
    "sctp_flood": { "enabled": false },
    "traffic_anomaly": { "enabled": false }
  },
  "mitigation": { "block_duration_seconds": 300 },
  "alerting": { "json_output": "$ALERTS", "syslog_facility": "local0" },
  "forensics": {
    "enabled": true,
    "output_dir": "$FORENSICS_DIR",
    "buffer_bytes_per_worker": 1048576,
    "snaplen": 1500,
    "max_files": 10,
    "max_queue": 8
  }
}
EOF

"$FLOWSENTINEL" --config "$CONFIG" --pcap-file "$PCAP"

# Daemon should have written at least one .pcap into the forensics dir.
DUMPS=$(find "$FORENSICS_DIR" -maxdepth 1 -name '*.pcap' 2>/dev/null | wc -l)
if [[ "$DUMPS" -lt 1 ]]; then
    echo "FAIL: no forensic pcap dumps in $FORENSICS_DIR" >&2
    echo "--- daemon log ---" >&2
    cat "$LOG" >&2
    exit 1
fi

# Pick the first dump and verify it starts with the libpcap magic
# (0xa1b2c3d4, little-endian on the platforms we target).
FIRST_DUMP=$(find "$FORENSICS_DIR" -maxdepth 1 -name '*.pcap' | head -n1)
MAGIC=$(od -An -tx1 -N4 "$FIRST_DUMP" | tr -d ' \n')
# Little-endian magic 0xa1b2c3d4 serializes as d4 c3 b2 a1
if [[ "$MAGIC" != "d4c3b2a1" ]]; then
    echo "FAIL: $FIRST_DUMP does not have libpcap magic; got '$MAGIC'" >&2
    exit 1
fi

# Filename should encode the detector reason and worker index.
if ! [[ "$(basename "$FIRST_DUMP")" =~ -w[0-9]+-.*-icmp_flood\.pcap$ ]]; then
    echo "FAIL: dump filename does not match expected pattern: $(basename "$FIRST_DUMP")" >&2
    exit 1
fi

echo "OK: forensics wrote $DUMPS dump(s); first = $(basename "$FIRST_DUMP")"
