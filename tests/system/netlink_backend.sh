#!/usr/bin/env bash
#
# Integration test for the NetlinkNftBackend. Unlike SystemEnforceMode
# (which intercepts the shell backend via a fake `nft` on PATH), this
# test exercises the real netlink path: bootstrap creates an nftables
# table + chain + set + rule in the kernel via libnftnl, and per-alert
# add_element calls the kernel directly to add a blacklist entry.
#
# Requires CAP_NET_ADMIN. Skips with exit 0 (success) if unavailable so
# CI on hosts without the cap still passes.
#
# Usage: netlink_backend.sh <flowsentinel_path> <make_test_pcap_path>

set -euo pipefail

FLOWSENTINEL=${1:?flowsentinel binary path required as arg 1}
MAKE_PCAP=${2:?make_test_pcap binary path required as arg 2}

# Quick capability probe: if we can't list nftables tables, skip.
if ! nft list tables > /dev/null 2>&1; then
    echo "SKIP: this test needs CAP_NET_ADMIN + the nft binary; environment doesn't have them"
    exit 0
fi

TMPDIR=$(mktemp -d -t flowsentinel-netlink-XXXXXX)
# Per-test unique table name so concurrent runs don't collide and so
# any previous failed run's state is invisible. PID + nanosecond stamp.
TABLE_NAME="flowsentinel_test_$$_$(date +%N)"
SET_NAME="blacklist_v4"

cleanup() {
    # Best-effort teardown of the test's table. The set entries have a
    # timeout already; cleaning the whole table is faster.
    nft delete table ip "$TABLE_NAME" 2>/dev/null || true
    rm -rf "$TMPDIR"
}
trap cleanup EXIT

PCAP="$TMPDIR/flood.pcap"
CONFIG="$TMPDIR/config.json"
LOG="$TMPDIR/flowsentinel.log"
ALERTS="$TMPDIR/alerts.jsonl"

PACKET_COUNT=2000
STRIDE_US=1000
THRESHOLD=100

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
  "mitigation": {
    "nft_table": "$TABLE_NAME",
    "nft_set": "$SET_NAME",
    "block_duration_seconds": 300,
    "enforce": true,
    "backend": "netlink",
    "whitelist": []
  },
  "alerting": { "json_output": "$ALERTS", "syslog_facility": "local0" }
}
EOF

echo ">>> running daemon with backend=netlink"
"$FLOWSENTINEL" --config "$CONFIG" --pcap-file "$PCAP"

echo ">>> verifying nftables table exists in the kernel"
if ! nft list table ip "$TABLE_NAME" > /dev/null 2>&1; then
    echo "FAIL: nftables table $TABLE_NAME does not exist after bootstrap" >&2
    exit 1
fi

echo ">>> verifying the flooder source landed in the blacklist set"
SET_DUMP=$(nft list set ip "$TABLE_NAME" "$SET_NAME")
if ! echo "$SET_DUMP" | grep -q "192.168.1.50"; then
    echo "FAIL: blacklist set does not contain the flooder source (192.168.1.50):" >&2
    echo "$SET_DUMP" >&2
    exit 1
fi

echo ">>> verifying alerts.jsonl recorded action=block"
if ! grep -q '"action":"block"' "$ALERTS"; then
    echo "FAIL: alerts.jsonl did not record action=block in enforce mode:" >&2
    cat "$ALERTS" >&2
    exit 1
fi

echo "OK: netlink backend bootstrap + add_element + alert wiring end-to-end"
echo "    blacklist set contents:"
echo "$SET_DUMP" | sed 's/^/      /'
