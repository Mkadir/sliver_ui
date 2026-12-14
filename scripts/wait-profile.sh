#!/usr/bin/env bash
# Wait until the teamserver has written an operator profile.
#
# On first start the teamserver generates its CA and writes
# <configs>/<operator>.json. The UI needs that file (SLIVER_PROFILE) to dial, so
# `make up` waits here before starting/recreating the UI container.
#
#   scripts/wait-profile.sh [dir] [timeout-seconds]
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
if [[ -f "$root/.env" ]]; then
	set -a
	# shellcheck disable=SC1091
	. "$root/.env"
	set +a
fi

dir=${1:-${SLIVER_CONFIGS_DIR:-$root/docker/sliver-client}}
[[ "$dir" = /* ]] || dir="$root/${dir#./}"
timeout=${2:-${SLIVER_PROFILE_TIMEOUT:-300}}

echo "[*] waiting for an operator profile in $dir (up to ${timeout}s)" >&2
for _ in $(seq 1 "$timeout"); do
	shopt -s nullglob
	files=("$dir"/*.json)
	shopt -u nullglob
	if (( ${#files[@]} )); then
		for f in "${files[@]}"; do
			printf '%s\n' "$(basename "$f" .json)"
		done
		exit 0
	fi
	sleep 1
done

echo "error: no *.json operator profile appeared in $dir after ${timeout}s" >&2
echo "       check: docker compose --profile teamserver logs sliver-teamserver" >&2
exit 1
