#!/usr/bin/env bash
# YARA lab scan: run the public Elastic protections-artifacts rule set (generic
# Go/loader rules + Sliver-specific ones) against a directory of implants.
#
#   ./yara-scan.sh /tmp/lite /tmp/full
#
# Needs: yara, git. Rules are cloned once into $RULES_DIR and reused.
set -euo pipefail

RULES_REPO="${YARA_RULES_REPO:-https://github.com/elastic/protections-artifacts}"
RULES_DIR="${YARA_RULES_DIR:-$HOME/.cache/sliver-ui/yara}"

if [[ $# -eq 0 ]]; then
  echo "usage: $0 <file-or-dir> [more...]" >&2
  exit 2
fi
command -v yara >/dev/null || { echo "yara not installed (brew install yara / apt install yara)" >&2; exit 1; }

if [[ ! -d "$RULES_DIR/yara/rules" ]]; then
  echo "[yara] cloning $RULES_REPO -> $RULES_DIR"
  mkdir -p "$(dirname "$RULES_DIR")"
  git clone --depth 1 "$RULES_REPO" "$RULES_DIR"
fi

echo "[yara] rules: $RULES_DIR/yara/rules"
status=0
for target in "$@"; do
  echo
  echo "== $target"
  # `-r` walks directories; `-w` hides warnings for unsupported modules.
  if out="$(yara -r -w "$RULES_DIR/yara/rules" "$target" 2>&1)"; then
    if [[ -z "$out" ]]; then
      echo "   no rule matched"
    else
      echo "$out" | sed 's/^/   /'
      status=1
    fi
  else
    echo "$out" | sed 's/^/   /'
  fi
done

echo
echo "[yara] done (exit $status: 1 = at least one rule matched)"
exit "$status"
