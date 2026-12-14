#!/bin/sh
# Container entrypoint: always server mode (no native window / browser), with an
# optional sliver-client profile to connect at startup.
set -eu

set -- --addr "${SLIVER_UI_ADDR:-0.0.0.0:8080}" --no-window --no-browser

if [ -n "${SLIVER_PROFILE:-}" ]; then
  set -- "$@" --profile "${SLIVER_PROFILE}"
fi

log="${SLIVER_UI_LOG:-/data/sliver-ui.log}"
echo "[docker] sliver-ui $*" 
echo "[docker] profiles: ${SLIVER_CLIENT_CONFIGS:-$HOME/.sliver-client/configs}"
echo "[docker] log: ${log}"

exec /usr/local/bin/sliver-ui "$@"
