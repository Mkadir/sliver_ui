# AGENTS.md

Sliver UI: React + Vite frontend (`frontend/`) and Go backend (`backend/`, module `sliverui`) that acts as a Sliver C2 client (gRPC mTLS) and serves the built frontend via `go:embed`. There is no root `go.mod` or `package.json` — run commands from the correct subdirectory (or use the Makefile from the root).

## Commands (from repo root use `make`)
- `make dev` — backend `go run . --addr 0.0.0.0:8080` + Vite dev server on :5173. Vite proxies `/api` and `/ws` to :8080, so UI work uses the Vite server.
- `make dev-local` — same, but against the running teamserver: copies `docker/sliver-client/*.json` to a temp dir with `lhost/lport` rewritten to `127.0.0.1:31337`, reuses `.env` for login/profile, and picks a free API port when :8080 is taken (colima/Docker port forwarders) — the Vite proxy target follows via `VITE_API_TARGET`/`VITE_WS_TARGET` (`scripts/dev-local.sh`).
- `LAN=1 make dev-lan` — backend binds `0.0.0.0` and Vite allows LAN hosts, so another device opens `http://<lan-ip>:5173`; the banner prints the URL and warns when the teamserver port is loopback-only (`SLIVER_TEAMSERVER_BIND=0.0.0.0`) or login is disabled. `make lan-profile LAN_IP=<ip>` writes `docker/sliver-client/<name>-lan.json` (same keys, `lhost` rewritten) for a second device/UI; `.gitignore` covers that dir.
- Implant callbacks need the listener port published: `SLIVER_LISTENER_BIND=0.0.0.0` + `SLIVER_LISTENER_PORTS=8888-8890` (host == container). An mTLS listener is not HTTP — a browser/`openssl` probe on `:8888` always fails; the real check is an implant session. `nc -z` is meaningless with colima (its forwarder accepts before checking the container).
- `make build` — `npm ci && npm run build`, copy `frontend/dist` into `backend/web/dist`, then `go build`. This is the only path that produces the single binary with the real UI embedded.
- `make docker-build-loaders` — UI image + Go toolchain inside (Loaders → Build works in the container; the plain image is compiler-free). Switch with `SLIVER_UI_IMAGE=sliver-ui:loaders`. `GET /api/info` exposes `tools.go`/`tools.mingw` so the Loaders page can disable the button instead of failing.
- `make sliver-server` — clone BishopFox/sliver v1.7.3 into `third_party/sliver/`, apply generator patches, build `sliver-server` + `sliver-client`. `install.sh --with-server` (default) installs both.
- `make test` — frontend `vitest run` + backend `go test ./...`.
- `make desktop-deps` / `make desktop-run` / `make desktop-dist` — Electron shell in `desktop/` (spawns `./sliver-ui` on a free 127.0.0.1 port and opens a window on it; `make build` first). `desktop/electron-builder.yml` packages dmg+zip / NSIS / AppImage with the backend as `resources/bin/sliver-ui(.exe)`; `.github/workflows/desktop.yml` builds all three. `SLIVER_UI_BIN`, `SLIVER_UI_USERDATA`, `SLIVER_UI_DEVTOOLS=1` aid local testing.
- `make e2e` — live end-to-end smoke against a running UI (`scripts/e2e_smoke.py`, default `http://127.0.0.1:5173`; use `E2E_BASE`/`E2E_NO_TOOLCHAIN=1` for the container image). Generates an implant + loader and checks OPSEC/stage-0/HTTP-C2/spoof/stage/listener/manifest behaviour; exits 1 on any failure.
- `make vet` — `go vet ./...` in `backend/`.
- `make detect-scan DETECT_FILES="a.exe b.bin"` — offline static self-check (`scripts/av_selfcheck.py`).
- `make detect-diff OLD=old.exe NEW=new.exe` — static regression guard: exits 1 when branding returns, a trimmed library reappears, the file grows > 5 % or entropy climbs > 0.2.
- `python3 scripts/results.py seed|add|report` — lab result collector for the `docs/DETECTION_LAB.md` §6 matrix (`lab-results.csv`, gitignored). Python tests: `python3 -m unittest discover -s scripts/tests`.
- Backend single test: `go test ./internal/sliver -run <TestName>` (from `backend/`).
- Frontend single test: `npx vitest run <file>` (from `frontend/`).
- Frontend typecheck is part of `npm run build` (`tsc` with `noEmit`); there is no separate typecheck script. `tsconfig` is strict with `noUnusedLocals`/`noUnusedParameters`.

## Gotchas
- `backend/web/dist` is gitignored (only `.gitkeep` is committed) but `backend/web/web.go` embeds it (`//go:embed all:dist`), and Go requires the dir to contain at least one file. A fresh checkout builds (thanks to `.gitkeep`) but `go run .` serves an empty UI. For UI work always use `make dev`, never `go run .` alone.
- `backend/vendor/` is a local, untracked directory (not committed). Go will silently build against it. If you change dependencies, run `go mod tidy && go mod vendor` in `backend/`; do not commit `vendor/`.
- Backend tests need no live Sliver server: handlers without a client return 503 and tests assert on that (see `internal/api/handlers_test.go`, `routes_test.go`).
- i18n: every UI string must be added to both `frontend/src/i18n/locales/en.ts` and `zh.ts` — a vitest test (`i18n.test.ts`) fails if the key structures diverge.
- Terminal WebSocket (`/ws/sessions/{id}/terminal`) uses a custom binary frame `[msgType][4-byte BE len][payload]` with types 0x01 data / 0x02 resize / 0x03 close. Keep `backend/internal/api/terminal.go` and `frontend/src/lib/terminal.ts` in sync.
- RPC timeouts live in `internal/sliver/timeouts.go` (env-overridable budgets: `SLIVER_UI_EXEC_TIMEOUT`, `_LS_`, `_TRANSFER_`, …). Sliver's server ignores the gRPC context and uses `Request.Timeout` (default **30 s**), so `internal/sliver/request_timeout.go` copies the context deadline into the envelope via a unary interceptor — don't add a new RPC that bypasses the dialer's interceptor. `GET /api/info.timeouts` reports the effective values.
- A UI opened as `http://<lan-ip>:5173` is **not a secure context**: `crypto.subtle` and `navigator.clipboard` are undefined there (they exist on localhost/HTTPS). Never call them directly — use `frontend/src/lib/sha256.ts` (WebCrypto + pure-JS fallback) and `frontend/src/lib/clipboard.ts` (textarea + `execCommand` fallback). Skipping this shows up as `Cannot read properties of undefined (reading 'digest')` during a loader build.
- Windows builds are GUI-subsystem (no console); logs are mirrored to `sliver-ui.log`. The WebView2 window (`ui_windows.go`) is Windows-only — `ui_other.go` (`!windows`) serves via HTTP. Respect the build tags on these files.
- Sliver client profiles are read from `~/.sliver-client/configs/*.json` or the `SLIVER_CLIENT_CONFIGS` path list (`internal/sliver/client.go`).

## CI
- `.github/workflows/ci.yml` runs on push/PR to `main`: frontend `npm ci && npm run build && npm test`, backend `go vet ./... && go test ./...` (Node 20, Go version from `go.mod`).
- `.github/workflows/release.yml` runs on `v*` tags and cross-builds 5 OS/arch combos with `CGO_ENABLED=0` (`-H=windowsgui` on Windows).
