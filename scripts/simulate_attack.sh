#!/usr/bin/env bash
#
# simulate_attack.sh — controlled flood generators for FlowSentinel testing.
#
# Only run this against a loopback interface or inside an isolated container/VM
# whose network you fully own. Do not point this at any host you do not control.
#
# Usage:
#   ./scripts/simulate_attack.sh <attack> <target_ip> [packet_count]
#
# Attacks:
#   icmp       ICMP echo-request flood
#   syn        TCP SYN flood (port 80)
#   udp        UDP flood (port 53)
#   sctp       SCTP INIT flood (port 80)   -- requires kernel SCTP support
#
# Requires: hping3 (installed in the dev container).

set -euo pipefail

usage() {
    echo "Usage: $0 <icmp|syn|udp|sctp> <target_ip> [packet_count]" >&2
    exit 1
}

if [[ $# -lt 2 ]]; then
    usage
fi

ATTACK="$1"
TARGET="$2"
COUNT="${3:-10000}"

if ! command -v hping3 >/dev/null 2>&1; then
    echo "ERROR: hping3 is not installed." >&2
    exit 2
fi

case "$ATTACK" in
    icmp)
        echo "ICMP flood: $COUNT packets -> $TARGET"
        sudo hping3 --icmp --flood -c "$COUNT" "$TARGET"
        ;;
    syn)
        echo "TCP SYN flood: $COUNT packets -> $TARGET:80"
        sudo hping3 -S --flood -p 80 -c "$COUNT" "$TARGET"
        ;;
    udp)
        echo "UDP flood: $COUNT packets -> $TARGET:53"
        sudo hping3 --udp --flood -p 53 -c "$COUNT" "$TARGET"
        ;;
    sctp)
        echo "SCTP INIT flood: $COUNT packets -> $TARGET:80"
        sudo hping3 --sctp --flood -p 80 -c "$COUNT" "$TARGET"
        ;;
    *)
        usage
        ;;
esac
