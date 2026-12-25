#!/usr/bin/env bash
# Regenerates desktop/assets/{icon.png,icon.icns,icon.ico} from the app favicon.
# macOS only (uses qlmanage/sips/iconutil); the outputs are committed, so this
# is only needed when the artwork changes.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
svg="$root/frontend/public/favicon.svg"
assets="$root/desktop/assets"
work=$(mktemp -d "${TMPDIR:-/tmp}/sliverui-icon.XXXXXX")
trap 'rm -rf "$work"' EXIT

qlmanage -t -s 1024 -o "$work" "$svg" >/dev/null
src="$work/favicon.svg.png"
[[ -f "$src" ]] || { echo "error: qlmanage did not render $svg" >&2; exit 1; }

mkdir -p "$work/icon.iconset"
for size in 16 32 128 256 512; do
	sips -z "$size" "$size" "$src" --out "$work/icon.iconset/icon_${size}x${size}.png" >/dev/null
	double=$((size * 2))
	sips -z "$double" "$double" "$src" --out "$work/icon.iconset/icon_${size}x${size}@2x.png" >/dev/null
done
sips -z 512 512 "$src" --out "$assets/icon.png" >/dev/null
iconutil -c icns "$work/icon.iconset" -o "$assets/icon.icns"
node "$root/desktop/scripts/make-ico.mjs" "$src" "$assets/icon.ico"
ls -l "$assets"
