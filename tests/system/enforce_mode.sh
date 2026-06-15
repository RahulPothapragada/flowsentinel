#!/usr/bin/env bash
#
# System-level test for nftables_controller enforce mode.
# We don't actually want to touch the kernel firewall on a test box, so
# we put a fake `nft` script earlier on PATH that records every call to
# a log file. The daemon then runs against a real ICMP flood pcap with
# mitigation.enforce=true and we assert:
#   - bootstrap script reached nft (table/chain/set/rule lines present)
#   - per-source add element calls reached nft for the flooder
#   - alerts.jsonl shows action=block (not dry-run)
#
# Usage: enforce_mode.sh <flowsentinel_path> <make_test_pcap_path>

set -euo pipefail

FLOWSENTINEL=${1:?flowsentinel binary path required as arg 1}
MAKE_PCAP=${2:?make_test_pcap binary path required as arg 2}

TMPDIR=$(mktemp -d -t flowsentinel-enforce-XXXXXX)
cleanup() { rm -rf "$TMPDIR"; }
trap cleanup EXIT

PCAP="$TMPDIR/flood.pcap"
CONFIG="$TMPDIR/config.json"
LOG="$TMPDIR/flowsentinel.log"
ALERTS="$TMPDIR/alerts.jsonl"
NFT_LOG="$TMPDIR/nft_calls.log"
FAKE_NFT_DIR="$TMPDIR/bin"

mkdir -p "$FAKE_NFT_DIR"

# Fake `nft` — receives the script on stdin, appends it to a log file
# with a leading marker so we can count invocations, exits 0.
cat > "$FAKE_NFT_DIR/nft" <<EOF
#!/usr/bin/env bash
echo "=== nft invocation ===" >> "$NFT_LOG"
cat >> "$NFT_LOG"
exit 0
EOF
chmod +x "$FAKE_NFT_DIR/nft"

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
    "nft_table": "flowsentinel_test",
    "nft_set": "blacklist_v4_test",
    "block_duration_seconds": 300,
    "enforce": true,
    "backend": "shell",
    "whitelist": []
  },
  "alerting": { "json_output": "$ALERTS", "syslog_facility": "local0" }
}
EOF

echo ">>> running daemon with mitigation.enforce=true (PATH=$FAKE_NFT_DIR:\$PATH)"
PATH="$FAKE_NFT_DIR:$PATH" "$FLOWSENTINEL" --config "$CONFIG" --pcap-file "$PCAP"

echo ">>> checking the fake nft saw bootstrap and at least one add element"
if [[ ! -s "$NFT_LOG" ]]; then
    echo "FAIL: fake nft was never called" >&2
    exit 1
fi
if ! grep -q "add table ip flowsentinel_test" "$NFT_LOG"; then
    echo "FAIL: bootstrap did not create the test table:" >&2
    cat "$NFT_LOG" >&2
    exit 1
fi
if ! grep -q "add set ip flowsentinel_test blacklist_v4_test" "$NFT_LOG"; then
    echo "FAIL: bootstrap did not create the test set:" >&2
    cat "$NFT_LOG" >&2
    exit 1
fi
if ! grep -q "add element ip flowsentinel_test blacklist_v4_test" "$NFT_LOG"; then
    echo "FAIL: no add element calls reached nft:" >&2
    cat "$NFT_LOG" >&2
    exit 1
fi
if ! grep -q "timeout 300s" "$NFT_LOG"; then
    echo "FAIL: add element call did not carry the configured timeout:" >&2
    cat "$NFT_LOG" >&2
    exit 1
fi

echo ">>> checking alerts.jsonl marks action=block"
if ! grep -q '"action":"block"' "$ALERTS"; then
    echo "FAIL: alerts.jsonl does not record action=block in enforce mode:" >&2
    cat "$ALERTS" >&2
    exit 1
fi

echo ">>> checking summary line counts enforced blocks > 0"
if ! grep -E "mitigation\\[dry_run=0 enforced=[1-9]" "$LOG" > /dev/null; then
    echo "FAIL: summary line does not show enforced > 0:" >&2
    grep mitigation "$LOG" >&2 || true
    exit 1
fi

echo "OK: enforce-mode end-to-end (bootstrap + add element + JSON action=block + summary)"
