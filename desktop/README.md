# Sliver UI desktop app

Electron shell around the existing operator console. There is no second UI to
maintain: the shell starts the bundled `sliver-ui` binary on `127.0.0.1:<free
port>` (UI + API + WebSocket in one Go process), opens a window on it, and wires
the native bits. Loopback means the page is a secure context, so WebCrypto,
clipboard and the terminal WebSocket work exactly as on `localhost`.

```
desktop/
  main.js               window, menu, downloads, profile import, crash recovery
  lib/backend.js        spawn the Go binary, wait for /api/info, restart, stop
  assets/               icon.png / icon.icns / icon.ico (from frontend favicon)
  electron-builder.yml  dmg+zip (mac), NSIS (win), AppImage (linux)
  scripts/              make-icons.sh, make-ico.mjs
```

## Run from source

```bash
make build          # frontend + Go backend -> ./sliver-ui (embedded UI)
make desktop-deps   # npm install in desktop/ (Electron, ~150 MB first time)
make desktop-run    # or: cd desktop && npm start
```

`SLIVER_UI_BIN=/path/to/sliver-ui` overrides the backend binary,
`SLIVER_UI_DEVTOOLS=1` enables DevTools, `SLIVER_UI_NO_AUTO_PROFILE=1` disables
auto-connect.

## Package

```bash
make desktop-dist   # = make build + electron-builder for the current OS
ls desktop/dist     # SliverUI-1.0.0-mac-arm64.dmg / .zip …
```

The Go binary is bundled as `resources/bin/sliver-ui(.exe)`; `electron-builder.yml`
picks `../sliver-ui(.exe)` at package time, so build the backend for the target
OS first. macOS/Windows builds are unsigned — Gatekeeper/SmartScreen warn once
(Right-click → Open, or "More info → Run anyway"). Signed builds just need the
usual `CSC_LINK` / `APPLE_ID` environment variables in electron-builder.

CI: `.github/workflows/desktop.yml` (manual dispatch, or tags `v*`) builds
macOS arm64, Windows amd64 and Linux amd64 installers and uploads them.

## What the shell does

- **Backend lifecycle**: free loopback port, `SLIVER_UI_DATA=<userData>/data`,
  profiles from `<userData>/configs` + `~/.sliver-client/configs`, logs to
  `<userData>/logs/backend.log` (rotated at 5 MB), stop on quit, restart up to
  3× if the backend crashes and reload the window.
- **Profiles**: `File → Add operator profile…` (multi-select, validates the
  sliver-client JSON, copies with 0600). With exactly one profile the app
  auto-connects on launch; with several, pick one in the UI.
- **Downloads** (implants, loaders, stages): saved to the OS Downloads folder
  with `(n)` de-duplication plus a click-to-reveal notification.
- **Security**: the page runs with `contextIsolation`, `sandbox`, no Node
  integration; navigation outside `127.0.0.1:<port>` is blocked and opened in
  the default browser. The API is loopback-only and UI login is disabled in
  desktop mode (`SLIVER_UI_USER`/`PASS` are stripped from the environment).
- **Menus**: File (profiles, folders), Edit (undo/copy/paste), View (reload,
  zoom, fullscreen), Window, Help (repo, backend log). DevTools only in dev or
  with `SLIVER_UI_DEVTOOLS=1`.
- **Window state** (size/position/maximized) is remembered and clamped to an
  existing display.

## Troubleshooting

- *"Sliver UI backend not found"* — run `make build` (or set `SLIVER_UI_BIN`).
- Backend failures open a dialog with the tail of the log; the full log is under
  `File → Open logs folder`.
- If the window is blank, `View → Reload`; the backend log shows whether the
  binary answered on its port.
