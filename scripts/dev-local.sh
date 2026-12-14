#!/usr/bin/env bash
# Run the UI from source against a running Sliver teamserver (no Docker UI).
#
#   scripts/dev-local.sh
#   SLIVER_UI_ADDR=127.0.0.1:8090 scripts/dev-local.sh   # another API port
#   LAN=1 scripts/dev-local.sh                           # bind 0.0.0.0, print the LAN URL
#
# Starts the Go backend (`go run .`, Vite proxies /api and /ws to it) and the
# Vite dev server, so UI edits hot-reload. Ctrl-C stops both.
#
# Why a temp profile dir: the profile in docker/sliver-client (and the one the
# teamserver container writes) points at the compose service name
# (lhost=sliver-teamserver), which does not resolve from the host. The profiles
# are copied to a temp dir with lhost/lport rewritten to the published port.
# mTLS auth does not depend on the dial address (CA verifies the client cert),
# so the same operator keys work from the host — and from another device when
# the teamserver port is published on the LAN (SLIVER_TEAMSERVER_BIND=0.0.0.0).
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

# .env is written for docker compose; reuse it so login / profile / port match
# the running stack. Compose-only values (SLIVER_UI_PORT) are ignored here.
if [[ -f "$root/.env" ]]; then
	set -a
	# shellcheck disable=SC1091
	. "$root/.env"
	set +a
fi

ts_host=${SLIVER_TEAMSERVER_HOST:-127.0.0.1}
ts_port=${SLIVER_TEAMSERVER_PORT:-31337}
api_addr=${SLIVER_UI_ADDR:-127.0.0.1:8080}
configs_dir=${SLIVER_CONFIGS_DIR:-$root/docker/sliver-client}
[[ "$configs_dir" = /* ]] || configs_dir="$root/${configs_dir#./}"

# LAN=1 (or SLIVER_UI_LAN=1) exposes the whole stack on the local network:
# the API binds 0.0.0.0 and the banner prints the address other devices use.
lan=${LAN:-${SLIVER_UI_LAN:-0}}
lan_ip=${SLIVER_UI_LAN_IP:-}
if [[ -z "$lan_ip" ]]; then
	lan_ip=$(ipconfig getifaddr en0 2>/dev/null ||
		ipconfig getifaddr en1 2>/dev/null ||
		hostname -I 2>/dev/null | awk '{print $1}' || true)
fi
case "$api_addr" in
0.0.0.0:*) lan=1 ;;
esac
if [[ "$lan" == "1" ]]; then
	api_addr="0.0.0.0:${api_addr##*:}"
	# Vite 5.4 rejects unknown Host headers; LAN clients send <lan-ip>:5173.
	export VITE_ALLOWED_HOSTS=true
fi


# :8080 is often taken on dev hosts (colima/Lima and Docker Desktop forward
# ports there). Without an explicit SLIVER_UI_ADDR, pick the first free port
# and point the Vite proxy at it. Keep the requested bind address (LAN mode
# binds 0.0.0.0; rewriting it to 127.0.0.1 would silently undo LAN access).
bind_host=${api_addr%%:*}
listen_port=${api_addr##*:}
taken_port=$listen_port
if [[ -z "${SLIVER_UI_ADDR:-}" ]] && (exec 3<>"/dev/tcp/127.0.0.1/$listen_port") 2>/dev/null; then
	for candidate in 8090 8091 8092 8093 8094 8095; do
		if ! (exec 3<>"/dev/tcp/127.0.0.1/$candidate") 2>/dev/null; then
			listen_port=$candidate
			break
		fi
	done
	api_addr="$bind_host:$listen_port"
	echo "note: 127.0.0.1:$taken_port is taken, using $api_addr" >&2
fi
export VITE_API_TARGET="http://$api_addr"
export VITE_WS_TARGET="ws://$api_addr"

command -v go >/dev/null || { echo "error: go not found in PATH" >&2; exit 1; }
command -v npm >/dev/null || { echo "error: npm not found in PATH" >&2; exit 1; }
[[ -d "$configs_dir" ]] || { echo "error: no profile dir: $configs_dir" >&2; exit 1; }

shopt -s nullglob
profiles=("$configs_dir"/*.json)
(( ${#profiles[@]} )) || { echo "error: no *.json sliver-client profile in $configs_dir" >&2; exit 1; }

if ! (exec 3<>"/dev/tcp/$ts_host/$ts_port") 2>/dev/null; then
	echo "warning: nothing listening on $ts_host:$ts_port — the UI will keep retrying." >&2
	echo "         start the teamserver first: docker compose up -d sliver-teamserver" >&2
fi

profile_dir=$(mktemp -d "${TMPDIR:-/tmp}/sliver-ui-profiles.XXXXXX")
python3 - "$ts_host" "$ts_port" "$profile_dir" "${profiles[@]}" <<'PY'
import json, os, sys
host, port, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
for src in sys.argv[4:]:
    with open(src) as f:
        cfg = json.load(f)
    cfg["lhost"], cfg["lport"] = host, port
    name = os.path.basename(src)
    dst = os.path.join(out, name)
    with open(dst, "w") as f:
        json.dump(cfg, f, indent=2)
    os.chmod(dst, 0o600)
    print(f"profile {name[:-5]!r} -> {host}:{port}")
PY

profile=${SLIVER_PROFILE:-$(basename "${profiles[0]}" .json)}
if [[ ! -f "$profile_dir/$profile.json" ]]; then
	profile=$(basename "${profiles[0]}" .json)
fi

export SLIVER_CLIENT_CONFIGS="$profile_dir${SLIVER_CLIENT_CONFIGS:+:$SLIVER_CLIENT_CONFIGS}"

# descends <pid> <ancestor>: true when <pid> is <ancestor> or one of its children.
descends() {
	local pid=$1 anc=$2
	while [[ -n "$pid" && "$pid" != "0" && "$pid" != "1" ]]; do
		[[ "$pid" == "$anc" ]] && return 0
		pid=$(ps -o ppid= -p "$pid" 2>/dev/null | tr -d ' ')
	done
	return 1
}

cleanup() {
	trap - EXIT INT TERM
	local pid port
	local own=()
	# Collect our listeners *before* killing anything: killing `go run` orphans
	# its compiled child (ppid becomes 1), after which it no longer descends
	# from us. npm/vite survive an untrapped kill the same way.
	for port in "$listen_port" 5173; do
		for pid in $(lsof -tnP -iTCP:"$port" -sTCP:LISTEN 2>/dev/null); do
			if descends "$pid" "$$"; then
				own+=("$pid")
			fi
		done
	done
	[[ -n "${vite_pid:-}" ]] && kill "$vite_pid" 2>/dev/null || true
	[[ -n "$backend_pid" ]] && kill "$backend_pid" 2>/dev/null || true
	if (( ${#own[@]} )); then
		kill "${own[@]}" 2>/dev/null || true
	fi
	rm -rf "$profile_dir"
}
trap cleanup EXIT INT TERM

backend_pid=""
( cd "$root/backend" && exec go run . --addr "$api_addr" --no-window --no-browser --profile "$profile" ) &
backend_pid=$!

api_url="http://${api_addr/0.0.0.0/127.0.0.1}"
up=""
for _ in $(seq 1 90); do
	# 401 is fine: it means the API is up but wants the login cookie.
	code=$(curl -s -o /dev/null -m 2 -w '%{http_code}' "$api_url/api/info" 2>/dev/null || true)
	if [[ -n "$code" && "$code" != "000" ]]; then
		up=1
		break
	fi
	kill -0 "$backend_pid" 2>/dev/null || { echo "error: backend exited (see backend/sliver-ui.log)" >&2; exit 1; }
	sleep 1
done
[[ -n "$up" ]] || { echo "error: backend did not answer on $api_url" >&2; exit 1; }

jar=$(mktemp "${TMPDIR:-/tmp}/sliver-ui-cookies.XXXXXX")
if [[ -n "${SLIVER_UI_USER:-}" && -n "${SLIVER_UI_PASS:-}" ]]; then
	body=$(python3 -c 'import json, os; print(json.dumps({"username": os.environ["SLIVER_UI_USER"], "password": os.environ["SLIVER_UI_PASS"]}))')
	curl -fsS -m 5 -c "$jar" -X POST "$api_url/api/auth/login" \
		-H 'content-type: application/json' -d "$body" -o /dev/null 2>/dev/null || true
fi
state=$(curl -fsS -m 5 -b "$jar" "$api_url/api/info" 2>/dev/null |
	python3 -c 'import json, sys; d = json.load(sys.stdin); print(d.get("state", "?"), "connected" if d.get("connected") else "disconnected")' 2>/dev/null ||
	echo "unknown")
rm -f "$jar"
echo
echo "  backend  $api_addr  (profile $profile, teamserver $ts_host:$ts_port)"
echo "  state    $state"
if [[ -n "${SLIVER_UI_USER:-}" ]]; then
	echo "  login    $SLIVER_UI_USER / (SLIVER_UI_PASS from .env)"
fi
echo "  UI       http://localhost:5173"

if [[ "$lan" == "1" ]]; then
	if [[ -n "$lan_ip" ]]; then
		echo "  LAN UI   http://$lan_ip:5173        (open this on another device)"
		echo "  LAN API  http://$lan_ip:$listen_port"
		# Published implant callback range (docker-compose SLIVER_LISTENER_PORTS).
		c2_port=${SLIVER_LISTENER_PORTS:-8888-8890}
		echo "  C2       create a listener on ${c2_port}, then generate implants with"
		echo "           $lan_ip:<listener-port>   (e.g. mtls://$lan_ip:${c2_port%%-*})"
	else
		echo "  LAN UI   http://<this-host-ip>:5173 (could not detect the LAN IP;" >&2
		echo "           set SLIVER_UI_LAN_IP=192.168.x.y)" >&2
	fi
	# Implants / a second operator on another device need a publish that listens
	# on more than loopback.
	if command -v docker >/dev/null; then
		pub=$(docker port sliver-teamserver "$ts_port/tcp" 2>/dev/null | head -1 || true)
		case "$pub" in
		127.0.0.1:* | "[::1]":*)
			echo "  note     teamserver is published on loopback only:" >&2
			echo "           set SLIVER_TEAMSERVER_BIND=0.0.0.0 in .env and re-run" >&2
			echo "           'docker compose --profile teamserver up -d sliver-teamserver'" >&2
			echo "           so implants / other devices can reach $ts_port." >&2
			;;
		esac
	fi
	if [[ -z "${SLIVER_UI_USER:-}" || -z "${SLIVER_UI_PASS:-}" ]]; then
		echo "  WARNING  login is disabled and the API listens on 0.0.0.0:" >&2
		echo "           anyone on this network can drive the teamserver." >&2
		echo "           Set SLIVER_UI_USER / SLIVER_UI_PASS in .env." >&2
	fi
	if [[ "$(uname -s)" == "Darwin" ]]; then
		echo "  note     macOS may ask to allow incoming connections for go/node;" >&2
		echo "           allow it, or the LAN URL will time out." >&2
	fi
fi
echo

cd "$root/frontend"
# Run in the background and `wait` for it: unlike a foreground child, `wait` is
# interrupted by a trapped signal, so Ctrl-C / `kill -TERM` runs the cleanup.
( exec npm run dev ) &
vite_pid=$!
wait "$vite_pid"
