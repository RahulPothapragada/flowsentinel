#!/usr/bin/env bash
#
# System-level test for the REST control API. Boots the daemon against
# an offline pcap (so we don't need CAP_NET_RAW), waits for it to come
# up, then curls each endpoint and checks shape.
#
# Usage: rest_api.sh <flowsentinel_path> <make_test_pcap_path>

set -euo pipefail

FLOWSENTINEL=${1:?flowsentinel binary path required as arg 1}
MAKE_PCAP=${2:?make_test_pcap binary path required as arg 2}

if ! command -v curl >/dev/null 2>&1; then
    echo "SKIP: curl not available in this environment" >&2
    exit 0
fi

TMPDIR=$(mktemp -d -t flowsentinel-rest-XXXXXX)
cleanup() {
    # Close the FIFO writer first so the daemon hits EOF and unblocks its
    # capture loop, then make sure both processes are gone.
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
# Use a high random port so concurrent test runs don't collide.
PORT=$((19090 + RANDOM % 1000))

# Keep the daemon alive long enough to curl its control API. In offline
# mode the capture loop returns at pcap EOF and the daemon shuts down --
# and pcap replay is NOT time-paced, so a plain file is consumed in
# microseconds, leaving nothing to connect to. Instead we feed the pcap
# through a FIFO and hold the write end open: the daemon blocks waiting
# for more packets, so the REST server stays up until cleanup kills it.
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

# Wait for the listener to come up. Timeout after 5 seconds.
for i in {1..50}; do
    if curl -s -f "http://127.0.0.1:$PORT/v1/health" >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done

# /v1/health
HEALTH=$(curl -s "http://127.0.0.1:$PORT/v1/health")
if [[ "$HEALTH" != '{"status":"ok"}' ]]; then
    echo "FAIL: /v1/health unexpected body: $HEALTH" >&2
    cat "$LOG" >&2
    exit 1
fi

# /v1/status — must parse as JSON with the expected keys.
STATUS=$(curl -s "http://127.0.0.1:$PORT/v1/status")
if ! echo "$STATUS" | grep -q '"packets_total"'; then
    echo "FAIL: /v1/status missing packets_total: $STATUS" >&2
    exit 1
fi
if ! echo "$STATUS" | grep -q '"mitigation"'; then
    echo "FAIL: /v1/status missing mitigation block: $STATUS" >&2
    exit 1
fi

# POST /v1/blacklist — bad body
BAD=$(curl -s -o /dev/null -w '%{http_code}' \
       -X POST -d 'not json' "http://127.0.0.1:$PORT/v1/blacklist")
if [[ "$BAD" != "400" ]]; then
    echo "FAIL: malformed POST should be 400, got $BAD" >&2
    exit 1
fi

# POST /v1/blacklist — good body
GOOD=$(curl -s -X POST -H 'Content-Type: application/json' \
            -d '{"ip":"198.51.100.42"}' \
            "http://127.0.0.1:$PORT/v1/blacklist")
if ! echo "$GOOD" | grep -q '"outcome"'; then
    echo "FAIL: blacklist POST missing outcome: $GOOD" >&2
    exit 1
fi

# GET /v1/blacklist — must return a JSON object with a bans array
BLIST=$(curl -s "http://127.0.0.1:$PORT/v1/blacklist")
if ! echo "$BLIST" | grep -q '"bans"'; then
    echo "FAIL: /v1/blacklist missing bans array: $BLIST" >&2
    exit 1
fi

# POST /v1/unblacklist — good body must echo a removed flag
UNBAN=$(curl -s -X POST -H 'Content-Type: application/json' \
             -d '{"ip":"198.51.100.42"}' \
             "http://127.0.0.1:$PORT/v1/unblacklist")
if ! echo "$UNBAN" | grep -q '"removed"'; then
    echo "FAIL: /v1/unblacklist missing removed: $UNBAN" >&2
    exit 1
fi

# Unknown route → 404
NOT_FOUND=$(curl -s -o /dev/null -w '%{http_code}' \
                  "http://127.0.0.1:$PORT/v1/nope")
if [[ "$NOT_FOUND" != "404" ]]; then
    echo "FAIL: unknown route should be 404, got $NOT_FOUND" >&2
    exit 1
fi

echo "OK: REST control API responded correctly on /health /status /blacklist(GET,POST) /unblacklist /404"
