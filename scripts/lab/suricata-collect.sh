#!/usr/bin/env bash
# Suricata lab capture: run a short IDS session and summarize what fired while an
# implant beaconed. Use on an isolated lab VM only.
#
#   sudo ./suricata-collect.sh -i eth0 -d 120 -o /tmp/suri
#
# Needs: suricata, jq. Rules: emerging-all (or your own) via -S.
set -euo pipefail

IFACE="eth0"
DURATION=120
OUT="/var/log/suricata-lab"
RULES="${SURICATA_RULES:-/etc/suricata/rules/emerging-all.rules}"
PCAP=""

usage() {
  echo "usage: $0 [-i iface] [-d seconds] [-o outdir] [-S rules.rules] [-r capture.pcap]" >&2
  exit 2
}

while getopts "i:d:o:S:r:h" opt; do
  case "$opt" in
    i) IFACE="$OPTARG" ;;
    d) DURATION="$OPTARG" ;;
    o) OUT="$OPTARG" ;;
    S) RULES="$OPTARG" ;;
    r) PCAP="$OPTARG" ;;
    *) usage ;;
  esac
done

command -v suricata >/dev/null || { echo "suricata not installed" >&2; exit 1; }
command -v jq >/dev/null || { echo "jq not installed" >&2; exit 1; }

mkdir -p "$OUT"
ARGS=(-l "$OUT" -k none)
if [[ -n "$PCAP" ]]; then
  ARGS+=(-r "$PCAP")
else
  ARGS+=(-i "$IFACE" -D)
fi
[[ -f "$RULES" ]] && ARGS+=(-S "$RULES")

echo "[suricata] starting ($DURATION s, iface=${IFACE}, rules=${RULES})"
if [[ -n "$PCAP" ]]; then
  suricata "${ARGS[@]}" || true
else
  suricata "${ARGS[@]}"
  sleep "$DURATION"
  PID="$(pgrep -f "suricata.*${IFACE}" | head -1 || true)"
  [[ -n "$PID" ]] && kill -TERM "$PID" 2>/dev/null || true
  sleep 2
fi

EVE="$OUT/eve.json"
if [[ ! -s "$EVE" ]]; then
  echo "[suricata] no eve.json produced ($EVE)" >&2
  exit 1
fi

echo
echo "[suricata] alerts by signature:"
jq -r 'select(.event_type=="alert") | .alert.signature' "$EVE" | sort | uniq -c | sort -rn | head -20

echo
echo "[suricata] TLS/flow metadata (JA3/JA4 when available):"
jq -r 'select(.event_type=="tls") | [.tls.ja3.hash // "-", .tls.ja4 // "-", .tls.sni // "-"] | @tsv' "$EVE" | sort -u | head -20

echo
echo "[suricata] raw log: $EVE"
