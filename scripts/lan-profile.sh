#!/usr/bin/env bash
# Write a LAN copy of an operator profile so a *second device* (another UI, or
# `sliver-client`) can dial the teamserver on this network.
#
#   scripts/lan-profile.sh              # -> docker/sliver-client/<name>-lan.json
#   scripts/lan-profile.sh 192.168.1.10  # explicit LAN IP
#
# The mTLS keys are unchanged; only lhost is rewritten to <lan-ip>, because the
# profiles in docker/sliver-client point at the compose service name and the
# container's first-start profile points at that same name. Sliver's client
# verifies the server with the shared CA, not the dial address, so the same
# operator certificate works from any address.
#
# Requirements on the teamserver side:
#   SLIVER_TEAMSERVER_BIND=0.0.0.0 in .env   (publish 31337 on the LAN)
#   docker compose --profile teamserver up -d sliver-teamserver
#
# Usage on the other device:
#   scp <name>-lan.json user@laptop:~/.sliver-client/configs/
#   then run the UI there (or: SLIVER_CLIENT_CONFIGS=~/.sliver-client/configs \
#   ./sliver-ui --addr 0.0.0.0:8080 --profile <name>-lan).
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
if [[ -f "$root/.env" ]]; then
	set -a
	# shellcheck disable=SC1091
	. "$root/.env"
	set +a
fi

lan_ip=${1:-${SLIVER_UI_LAN_IP:-}}
if [[ -z "$lan_ip" ]]; then
	lan_ip=$(ipconfig getifaddr en0 2>/dev/null ||
		ipconfig getifaddr en1 2>/dev/null ||
		hostname -I 2>/dev/null | awk '{print $1}' || true)
fi
[[ -n "$lan_ip" ]] || { echo "error: pass the LAN IP: scripts/lan-profile.sh 192.168.1.10" >&2; exit 1; }

ts_port=${SLIVER_TEAMSERVER_PORT:-31337}
configs_dir=${SLIVER_CONFIGS_DIR:-$root/docker/sliver-client}
[[ "$configs_dir" = /* ]] || configs_dir="$root/${configs_dir#./}"
name=${SLIVER_PROFILE:-}
if [[ -z "$name" ]]; then
	shopt -s nullglob
	profiles=("$configs_dir"/*.json)
	(( ${#profiles[@]} )) || { echo "error: no *.json profile in $configs_dir" >&2; exit 1; }
	name=$(basename "${profiles[0]}" .json)
fi
src="$configs_dir/$name.json"
[[ -f "$src" ]] || { echo "error: $src not found" >&2; exit 1; }

dst="$configs_dir/$name-lan.json"
python3 - "$src" "$dst" "$lan_ip" "$ts_port" <<'PY'
import json, os, sys
src, dst, host, port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
with open(src) as fh:
    cfg = json.load(fh)
cfg["lhost"], cfg["lport"] = host, port
with open(dst, "w") as fh:
    json.dump(cfg, fh, indent=2)
os.chmod(dst, 0o600)
PY
echo "wrote $dst  (lhost=$lan_ip lport=$ts_port)"

if command -v docker >/dev/null; then
	pub=$(docker port sliver-teamserver "$ts_port/tcp" 2>/dev/null | head -1 || true)
	case "$pub" in
	127.0.0.1:* | "[::1]":* | "")
		echo "warning: $ts_port is not published on the LAN." >&2
		echo "         set SLIVER_TEAMSERVER_BIND=0.0.0.0 in .env, then" >&2
		echo "         docker compose --profile teamserver up -d sliver-teamserver" >&2
		;;
	*)
		echo "teamserver reachable on $lan_ip:$ts_port (published as $pub)"
		;;
	esac
fi
cat <<EOF

On the other device:
  mkdir -p ~/.sliver-client/configs
  scp $(hostname -s):$dst ~/.sliver-client/configs/
  # then run the UI / client with that profile:
  SLIVER_CLIENT_CONFIGS=~/.sliver-client/configs sliver-ui --addr 0.0.0.0:8080 --profile $name-lan

Implants: generate with C2 address $lan_ip:$ts_port (and a listener whose port is
published, e.g. "- \\"0.0.0.0:8888:8888\\"" under the teamserver in docker-compose.yml).
EOF
