#!/bin/sh
# Teamserver entrypoint (lab):
#   1. create an operator profile for the UI if none exists (certs.SetupCAs runs
#      inside `sliver-server operator`, so no server start is needed),
#   2. start the daemon in the foreground.
set -eu

lhost="${SLIVER_TEAMSERVER_LHOST:-sliver-teamserver}"
lport="${SLIVER_TEAMSERVER_LPORT:-31337}"
bind="${SLIVER_TEAMSERVER_BIND:-0.0.0.0}"
op="${SLIVER_UI_OPERATOR:-sliverui}"
shared="${SLIVER_SHARED_DIR:-/shared}"
profile="$shared/$op.json"

mkdir -p "$shared" "$HOME/.sliver"

if [ ! -f "$profile" ]; then
  echo "[teamserver] generating operator profile for ${lhost}:${lport} -> ${profile}"
  # --save with a non-existent file path writes exactly that path.
  if sliver-server operator --name "$op" --lhost "$lhost" --lport "$lport" \
       --permissions all --save "$profile"; then
    # The UI runs as a different (unprivileged) uid, so the profile must be
    # group/world readable. Lab only: this file holds a private key.
    chmod 0644 "$profile" || true
    echo "[teamserver] profile ready: ${profile}"
  else
    echo "[teamserver] operator profile generation failed (continuing without it)"
  fi
fi

echo "[teamserver] starting daemon on ${bind}:${lport}"
exec sliver-server daemon --lhost "$bind" --lport "$lport"
