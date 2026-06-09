#!/usr/bin/env bash
#
# End-to-end demo of the detect -> alert -> block loop.
#
# Modes:
#   dryrun   (default) — detector fires, JSON alert written, no firewall touched
#   enforce  — same as dryrun PLUS a fake nft on PATH records what would have
#              been written to the kernel firewall (so you can run this safely
#              without root and without touching the host network state)
#
# Usage (inside the dev container):
#   bash /workspace/scripts/demo.sh
#   bash /workspace/scripts/demo.sh dryrun
#   bash /workspace/scripts/demo.sh enforce

set -euo pipefail

MODE="${1:-dryrun}"
DEMO="${DEMO_DIR:-/tmp/flowsentinel-demo}"
BIN_DIR="${BIN_DIR:-/workspace/build}"

if [[ "$MODE" != "dryrun" && "$MODE" != "enforce" ]]; then
    echo "Unknown mode '$MODE'. Use: dryrun | enforce" >&2
    exit 2
fi

if [[ ! -x "$BIN_DIR/flowsentinel" ]]; then
    echo "flowsentinel binary not found at $BIN_DIR/flowsentinel" >&2
    echo "Build first: cd /workspace/build && cmake --build . -j" >&2
    exit 1
fi

rm -rf "$DEMO"
mkdir -p "$DEMO/bin"

# 1. Generate a 2000-packet ICMP flood pcap (1ms stride -> 1000 pps).
echo ">>> generating /tmp/flowsentinel-demo/flood.pcap (2000 packets @ 1000 pps)"
"$BIN_DIR/tests/make_test_pcap" "$DEMO/flood.pcap" 2000 1000 icmp >/dev/null

# 2. Write the config for the chosen mode. printf is used instead of a
# heredoc so the script survives copy-paste through any kind of terminal.
write_config() {
    local enforce_flag="$1"
    local cfg="$DEMO/config.json"
    {
        printf '{\n'
        printf '  "capture": { "interface": "ignored", "snaplen": 1500, "promiscuous": false, "bpf_filter": "", "read_timeout_ms": 100 },\n'
        printf '  "logging": { "level": "info", "file": "", "syslog": false, "max_file_size_mb": 10, "max_files": 2 },\n'
        printf '  "detection": {\n'
        printf '    "icmp_flood": { "enabled": true, "threshold_pps": 100, "window_seconds": 1 },\n'
        printf '    "syn_flood":  { "enabled": false },\n'
        printf '    "udp_flood":  { "enabled": false },\n'
        printf '    "sctp_flood": { "enabled": false },\n'
        printf '    "traffic_anomaly": { "enabled": false }\n'
        printf '  },\n'
        printf '  "mitigation": {\n'
        printf '    "nft_table": "flowsentinel",\n'
        printf '    "nft_set":   "blacklist_v4",\n'
        printf '    "block_duration_seconds": 300,\n'
        printf '    "enforce": %s,\n' "$enforce_flag"
        printf '    "whitelist": ["8.8.8.8"]\n'
        printf '  },\n'
        printf '  "alerting": { "json_output": "%s/alerts.jsonl", "syslog_facility": "local0" }\n' "$DEMO"
        printf '}\n'
    } > "$cfg"
    echo "$cfg"
}

if [[ "$MODE" == "enforce" ]]; then
    # 2a. Install a fake `nft` earlier on PATH so we can record what the
    # daemon would have written to the kernel without touching real
    # firewall state.
    cat > "$DEMO/bin/nft" <<'NFT'
#!/usr/bin/env bash
echo "=== nft call ===" >> "${NFT_LOG:-/tmp/flowsentinel-demo/nft_calls.log}"
cat >> "${NFT_LOG:-/tmp/flowsentinel-demo/nft_calls.log}"
exit 0
NFT
    chmod +x "$DEMO/bin/nft"

    CONFIG=$(write_config true)
    echo ">>> running daemon in ENFORCE mode (fake nft on PATH)"
    PATH="$DEMO/bin:$PATH" NFT_LOG="$DEMO/nft_calls.log" \
        "$BIN_DIR/flowsentinel" --config "$CONFIG" --pcap-file "$DEMO/flood.pcap"

    echo
    echo "--- alerts.jsonl ---"
    cat "$DEMO/alerts.jsonl"
    echo
    echo "--- nft_calls.log (what the fake nft binary received on stdin) ---"
    cat "$DEMO/nft_calls.log"
else
    CONFIG=$(write_config false)
    echo ">>> running daemon in DRY-RUN mode (no firewall touched)"
    "$BIN_DIR/flowsentinel" --config "$CONFIG" --pcap-file "$DEMO/flood.pcap"

    echo
    echo "--- alerts.jsonl ---"
    cat "$DEMO/alerts.jsonl"
fi

echo
echo "OK: demo finished — all artefacts under $DEMO/"
