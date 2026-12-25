# Sliver UI

<p align="center">
  <strong>Modern web &amp; desktop console for Sliver C2</strong><br>
  <em>Built for authorized red teaming, penetration testing, and adversary simulation</em>
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="License"></a>
  <a href="./AUTHORIZED_USE.md"><img src="https://img.shields.io/badge/use-authorized%20only-important?style=flat-square" alt="Authorized use"></a>
  <a href="https://github.com/BishopFox/sliver"><img src="https://img.shields.io/badge/Sliver-v1.7.3-informational?style=flat-square" alt="Sliver"></a>
</p>

> **Authorized use only.** This project is an operator console for [Sliver](https://github.com/BishopFox/sliver), the open-source adversary-simulation framework. Use it only on systems you own or have **explicit written permission** to assess. See [AUTHORIZED_USE.md](./AUTHORIZED_USE.md).

Sliver UI connects to a Sliver teamserver over native gRPC (mTLS + token) and exposes day-to-day operations through a React web UI (or a Windows WebView2 window). The backend and frontend ship as a **single static Go binary** (`go:embed`).

```text
Browser / WebView2
        │  HTTP + WebSocket
        ▼
   Sliver UI (Go + embedded React)
        │  gRPC mTLS
        ▼
   Sliver teamserver
```

## Features (what is in this repo today)

### Operator console
- **Dashboard / overview** — connection status and high-level counts
- **Sessions & beacons** — list, open, kill; beacon tasking and detail views
- **Interactive terminal** — xterm.js over a binary WebSocket protocol
- **Hosts, loot, events, canaries, operators, websites, socks, tasks**
- **Armory** — extension browsing / install flows exposed in the UI

### Session / beacon tradecraft surfaces
- **Filesystem** — browse, upload/download (gzip payloads decoded like the official client), mkdir/mv/rm; the listing is **virtualised** (bounded DOM for 10k+ entries), searchable, sortable by name/size/time, long names ellipsized with the full value in the tooltip; a 20k server-side cap is reported with a **Load all** action (hard ceiling 200k)
- **Process / network / env** — `ps`, kill, netstat, ifconfig, env get/set
- **Terminal** — interactive shell with a **shell picker**: Windows → `cmd.exe` / Windows PowerShell / PowerShell 7 (`pwsh`), unix → `bash` / `sh` / `zsh`. The picker sends an allowlisted path as Sliver's `ShellReq.Path` (no arbitrary binaries from the browser).
- **Registry, services, tokens** — stay available. **Screenshots, pivots, portfwd / rportfwd are compiled out by the trim profile** (see `docs/IMPLANT_SIZE.md`); their tabs return "disabled in this implant build".
- **Advanced execution** — exec, sideload, spawn-dll, migrate, dumps, getsystem, psexec stay; .NET assembly + in-memory COFF/ELF extensions are trimmed out (with honest risk copy in the UI)

### Generation & packaging
- **Implant generate** — OS/arch/format, C2 URLs, limits, optional obfuscate/polymorph (default **off** for small hosts); builds table shows artifact **size** (see `docs/IMPLANT_SIZE.md`). The teamserver image picks the implant profile: `SLIVER_TRIM=lite` (default, 7.9 MB exe), `minimal` (no process dump / no debugger probe), `minimal+` (no AMSI/ETW patch strings either — 8 behaviour APIs) or `0`/`full` (11.8 MB, every feature).
- **Trim profile** — the patched teamserver compiles out Wasm/wazero, SSH/Kerberos, screenshot, .NET assembly, in-memory COFF/ELF extensions, SOCKS/portfwd/rportfwd and pivots (−32.9% size; no packer/obfuscation tricks; those tasks then return "disabled in this implant build")
- **HTTP C2 profiles** — list/edit/save; warn when a profile still looks like stock Sliver defaults. **Blend generator** (`POST /api/http-c2-profiles/blend`): pick a cover service (`updater` / `cdn` / `api`) plus a seed and get a non-stock profile (real UA, plausible path segments and extensions, 6–12 char nonce, matching headers/cookies) — deterministic per seed, so a build report can cite it. `POST /api/http-c2-profiles/validate` explains why a profile would still be detectable (structural problems + the "matches Sliver defaults" fingerprint). **Auto-blend on generate**: if the C2 is http/https and the profile is empty (the select's default "Auto-blend per build") the backend generates + saves a profile seeded with the implant name, so no two builds share a URI set — previously that combination was simply rejected.
- **Loaders** — host-compile PE/ELF wrappers (MinGW C on Windows amd64/386; Go wrap elsewhere), optional disk `LoadLibrary` path, startup persistence helpers, optional Authenticode signing when tooling is present
- **Shellcode helpers** — RDI / encoder utilities exposed for lab packaging workflows
- **PE metadata spoofing** — clone a donor's `.rsrc` (VERSIONINFO + manifest + icon) onto a build. The donor is **inspected first** (`POST /api/spoof/inspect`): company/description/version, manifest level, icon count and whether the donor is signed — with warnings when cloning would make the artifact *more* suspicious (elevation-forcing manifest, unsigned donor, no resources). Donor presets are listed in the UI; the bytes are never bundled. **Per-build version variance** (`POST /api/spoof/vary`, on by default): the donor's `FileVersion`/`ProductVersion` numeric tail is rewritten *in place* (same UTF-16 length, resource tree untouched), so two builds cloning one donor do not share identical version metadata.
- **OPSEC check** — the generate form is scored live (`POST /api/opsec/score`, offline): fast/low-jitter beacons, HTTP C2 on the stock profile, debug builds, reused artifact names, persistence by default, missing donor metadata, missing limits. Each finding carries a severity, the detection layer (see `docs/EVASION_REALITY.md`) and a fix hint. The score is a checklist, not a detection prediction.
- **Build manifest** — every successful generate is recorded on the UI host (`$SLIVER_UI_DATA/builds.jsonl`) with name, SHA-256, size, C2/transport settings and the score at build time; `GET /api/build-manifest` and the Implants page list the last builds, so a debrief can answer "which build went where" and artifact reuse is visible.
- **Stage listeners** — stage generation and listener management from the UI
- **Delivery check** — the Stage tab has a **Delivery check** panel (`POST /api/stage0/hardening`, offline): pick the primitive (signed-host sideload → installer → COM hijack → C#/Go stub → PowerShell → mshta/rundll32), the transport (share / installer / browser / email), whether it launches from `%TEMP%` and whether the payload is staged. It returns a risk level plus the concrete telemetry each choice creates (parent chain, MOTW/SmartScreen, Script Block Logging 4104, the Defender ASR rules that may block it) — ordered quietest-first, and explicitly a checklist, not a bypass.
- **Lab result collector** — `scripts/results.py` turns the §6 matrix in `docs/DETECTION_LAB.md` into `lab-results.csv`: `seed build/*.exe` fills the static columns from `av_selfcheck`, `add … --defender … --yara …` records a verdict, `report` prints a markdown table (latest row per SHA-256). Tested in CI (`scripts/tests/test_lab_results.py`).

### Distribution & ops
- **Single binary** — React UI embedded with `go:embed`
- **Optional UI auth** — `SLIVER_UI_USER` / `SLIVER_UI_PASS`
- **i18n** — English + Simplified Chinese (lockstep keys; CI-tested)
- **Offline bundle** — `./builder.sh pack` + `setup.sh` one-shot lab install (deps, clean reinstall, `0.0.0.0:8080`)
- **Bundled Sliver patches** — optional patched teamserver build scripts under `patches/` / `scripts/` (see `docs/BUNDLED_SLIVER.md`)

## Roadmap

Near-term focus (authorized operator UX — not “AV bypass” work):

- [ ] Richer generate progress / cancel and clearer failure messages on low-RAM hosts
- [ ] Hardening offline bundle for small VPS (memory guidance, healthier defaults)
- [ ] Session files UX polish (preview encodings, large-file download status)
- [ ] Broader automated tests around download/decode and loader build paths
- [ ] Accessibility and keyboard navigation passes on core operator pages
- [ ] Changelog + tagged releases with reproducible pack artifacts
- [ ] Contributor docs: architecture map of API ↔ Sliver RPC surfaces
- [ ] Optional read-only / auditor role for purple-team observation

Community PRs that advance these items are especially welcome.

## Quick start

### One command from a fresh clone (Docker)

Everything runs in containers, including a patched Sliver v1.7.3 teamserver —
nothing has to be installed on the host except Docker + Compose.

```bash
git clone https://github.com/Mkadir/sliver_ui && cd sliver_ui
make up
#  → builds the UI and teamserver images (Sliver is cloned + patched inside the
#    build), starts the teamserver, waits for the operator profile it writes,
#    sets SLIVER_PROFILE, starts the UI and prints:
#    [*] UI: http://localhost:8080  (login admin / SLIVER_UI_PASS from .env)
```

`make up` writes `.env` from `.env.example` on first run and generates a random
`SLIVER_UI_PASS` (printed once). Open the URL and generate an implant — the C2
address should be `mtls://<this-host-ip>:31337` (or a listener port you publish,
see [Access from another device](#access-from-another-device-on-the-same-network)).

First build downloads the Sliver source and Go/Node layers (~5–10 min, ~2 GB);
later runs reuse the cache. On a fresh host, `docker compose --profile teamserver
up -d --build` alone also works — the UI simply asks you to pick the profile that
the teamserver wrote into `docker/sliver-client/` (that is what `make up`
automates).

### Prerequisites

- Go (version in `backend/go.mod`) and Node 20+ for builds from source
- A running [Sliver](https://github.com/BishopFox/sliver) teamserver and operator client config (`~/.sliver-client/configs/`)
- For Windows amd64/386 loaders: MinGW (`x86_64-w64-mingw32-gcc`)

### Development

```bash
make dev-local
# UI: http://127.0.0.1:5173  (proxies /api and /ws to the backend)
```

`make dev-local` (`scripts/dev-local.sh`) is the quickest way to run the current
source against the teamserver from `docker compose`: it copies
`docker/sliver-client/*.json` to a temp dir with `lhost`/`lport` rewritten to the
published port (`127.0.0.1:31337`), reuses `.env` for the login credentials and
the profile name, starts the backend (`go run .`) and Vite, and picks a free API
port if `:8080` is already taken (colima/Docker port forwarders). Ctrl-C stops
both. Plain `make dev` still works but starts the backend without a profile and
assumes `:8080` is free.

### Access from another device on the same network

```bash
LAN=1 make dev-lan      # API on 0.0.0.0, banner prints http://<lan-ip>:5173
```

The Vite dev server already listens on all interfaces; `dev-lan` starts the Go
backend on `0.0.0.0` too (the fallback port pick keeps the bind address), sets
`VITE_ALLOWED_HOSTS=true` so Vite answers on the LAN hostname, and prints the URL
another device should open. The login cookie is `HttpOnly; SameSite=Lax` without
`Secure`, so plain-HTTP LAN access works; macOS may ask to allow incoming
connections for `go`/`node` — allow it.

The teamserver must also be published beyond loopback, otherwise a UI,
`sliver-client` or an implant on the LAN cannot reach it:

```bash
# .env
SLIVER_TEAMSERVER_BIND=0.0.0.0        # publish the operator gRPC port on the LAN
docker compose --profile teamserver up -d sliver-teamserver
```

Implant callbacks additionally need their *listener* port published. The
teamserver publishes one configurable range (host port == container port):

```bash
# .env
SLIVER_LISTENER_BIND=0.0.0.0        # publish callback ports on the LAN
SLIVER_LISTENER_PORTS=8888-8890      # range; listeners must be inside it
docker compose --profile teamserver up -d sliver-teamserver
```

Start the listener inside that range (`POST /api/listeners`, Loaders → Listeners,
or the session page) and generate implants with the LAN address, e.g.
`192.168.1.10:8888`. `docker port sliver-teamserver` must list the port.

**A listener is not a web server.** `http://192.168.1.10:8888` in a browser (or
`openssl s_client`) fails by design: the port speaks Sliver's mTLS C2 protocol
and drops connections that do not present an implant certificate. The only
honest check is a session: run an implant built with that C2 address (a
`linux/amd64` ELF in a container works) and watch it appear under Sessions. A
`nc -z` succeeds even for unpublished ports, because colima's forwarder accepts
the TCP connection before it knows whether anything listens inside.

To run the UI on a *second device* against this teamserver, write a LAN profile
(same mTLS keys, `lhost` rewritten) and copy it over:

```bash
LAN_IP=192.168.1.10 make lan-profile      # docker/sliver-client/<name>-lan.json
# on the other device:
#   mkdir -p ~/.sliver-client/configs && scp <name>-lan.json there
#   SLIVER_CLIENT_CONFIGS=~/.sliver-client/configs \
#     ./sliver-ui --addr 0.0.0.0:8080 --profile <name>-lan
```

Sliver's client verifies the server with the shared CA rather than the dial
address, so the operator certificate keeps working from any host. The Docker UI
image already publishes `8080` on all interfaces (`SLIVER_UI_PORT`).

### Desktop app (Electron)

A native wrapper over the same console — no second UI to maintain. The shell
starts the bundled `sliver-ui` binary on a free `127.0.0.1` port and shows the
window there (loopback = secure context, so WebCrypto, clipboard and the
terminal WebSocket behave exactly as on `localhost`).

```bash
make build          # ./sliver-ui with the embedded UI
make desktop-deps   # npm install in desktop/ (Electron, ~150 MB first time)
make desktop-run    # or: cd desktop && npm start

make desktop-dist   # installers in desktop/dist/ (dmg+zip / NSIS / AppImage)
```

- Bundles the backend as `resources/bin/sliver-ui(.exe)`; nothing to install on
  the target machine.
- **File → Add operator profile…** imports sliver-client JSONs (stored 0600
  under the app data dir); `~/.sliver-client/configs` is scanned too. With a
  single profile the app auto-connects on launch.
- Downloads (implants, loaders, stages) land in the OS Downloads folder with a
  click-to-reveal notification.
- Crash recovery: backend restarts up to 3× and reloads the window; the log
  lives in `File → Open logs folder`.
- Local builds are unsigned: macOS needs Right-click → Open once, Windows
  "More info → Run anyway". CI: `.github/workflows/desktop.yml` (workflow_dispatch
  or `v*` tags) produces macOS arm64, Windows amd64 and Linux amd64 installers.
- Details and troubleshooting: [`desktop/README.md`](desktop/README.md).

### Production binary

```bash
make build
./sliver-ui --addr 0.0.0.0:8080 --profile <operator-profile>
```

### Docker (local)

The image builds the patched Sliver v1.7.3 sources inside the build (the backend
imports the proto-morphed packages), so no `third_party/` checkout is needed on
the host.

```bash
cp .env.example .env                       # set SLIVER_UI_USER / SLIVER_UI_PASS
mkdir -p docker/sliver-client              # drop sliver-client *.json profiles here
docker compose up -d --build               # http://localhost:8080
docker compose logs -f sliver-ui           # follow logs
```

or `make docker-up` / `make docker-logs` / `make docker-down`.

The default image is compiler-free (~38 MB), so **Loaders → Build executable** in
a container needs a toolchain, otherwise it answers `Go toolchain not found`. Two
options:

```bash
# a) build loaders on the host instead (Go + optional mingw-w64)
make dev                     # UI on :5173, loaders compile on the host

# b) loader-enabled image (+~240 MB, Go inside the container)
make docker-build-loaders
SLIVER_UI_IMAGE=sliver-ui:loaders docker compose up -d --force-recreate sliver-ui
```

`GET /api/info` reports `tools: {go, mingw}` for the UI host; the Loaders page
disables the build button and explains the fix when `go` is false.

Base images are pinned (`golang:1.25.6-bookworm`, `node:20-bookworm-slim`); if a
tag is unavailable, override it: `docker build --build-arg GO_IMAGE=golang:1.25-bookworm -t sliver-ui:local .`

The UI is a gRPC **client** — it still needs a teamserver. The container dials
the `lhost` recorded in the profile, so:

- teamserver on the Docker host → generate the operator config with `--lhost
  host.docker.internal` (the compose file already maps `host.docker.internal` to
  the host gateway); `127.0.0.1` inside a container is the container itself.
- teamserver in another container → use that service name as `lhost`.
- the operator certificate is verified, so the profile must have been issued for
  the exact address the container dials.

Persistent state (`operator-store.json`, `sliver-ui.log`) lives in the
`sliver-ui-data` volume, not in the image.

#### Self-contained stack (optional teamserver)

No teamserver yet? Build the patched one into the stack (first build downloads
the Go/zig compiler assets — slow, and the `~/.sliver` volume grows to a few
hundred MB):

```bash
make docker-teamserver-up        # docker compose --profile teamserver up -d --build
docker compose --profile teamserver ps
```

On first start the teamserver creates `docker/sliver-client/sliverui.json` with
`lhost=sliver-teamserver` (the compose service name, which is also the cert SAN)
and starts `sliver-server daemon` on `127.0.0.1:31337`. Then either set
`SLIVER_PROFILE=sliverui` in `.env` and restart the UI, or connect from the UI
once:

```bash
sed -i '' 's/^SLIVER_PROFILE=.*/SLIVER_PROFILE=sliverui/' .env   # macOS
docker compose up -d sliver-ui
```

Implant notes for the containerised teamserver: `exe`, `service` and Donut
`shellcode` builds work (pure Go bundles its own toolchain). Windows `shared`
(DLL) needs MinGW inside the teamserver image — build it with
`make docker-teamserver-mingw` (`SLIVER_MINGW=1`, +~200 MB) and switch with
`SLIVER_TEAMSERVER_IMAGE=sliver-teamserver:mingw`.

**Lite vs full implants.** The default teamserver image applies the trim profile
(implants ~7.9 MB, wasm/ssh/screenshot/.NET/COFF-ELF/socks/portfwd/pivots compiled
out). For the upstream feature set build the full image and switch to it:

```bash
make docker-teamserver-full          # sliver-teamserver:full (~11.8 MB implants)
SLIVER_TEAMSERVER_IMAGE=sliver-teamserver:full docker compose --profile teamserver up -d
SLIVER_IMPLANT_PROFILE=full docker compose restart sliver-ui   # un-greys the tabs
```

`SLIVER_IMPLANT_PROFILE` (lite|full) tells the UI which surfaces the running
teamserver actually compiled into the implants: with `lite` the
Screenshot/Portfwd/Rportfwd/Wasm/Pivot tabs and the COFF/ELF (BOF) runner are
disabled with a tooltip, and the session page shows a banner. Keep it in sync with
`SLIVER_TRIM` (see `.env.example`).

See `docs/IMPLANT_SIZE.md` §2.2 for the details and hit counts, and
`docs/DETECTION_LAB.md` for the offline self-check (`make detect-scan`), the lab
scripts (`scripts/lab/`) and the Defender/Elastic/Suricata procedure.
`make detect-diff OLD=build/lite-old.exe NEW=build/lite-new.exe` is the
regression guard: it fails when branding comes back, a trimmed library
reappears, the file grows more than 5 % or entropy climbs more than 0.2.

**End-to-end check.** `make e2e` runs `scripts/e2e_smoke.py` against a running UI
(dev server by default; `E2E_BASE=http://127.0.0.1:8099 E2E_NO_TOOLCHAIN=1 make e2e`
for the container image, whose Alpine runtime has no Go toolchain for loader
builds). It logs in, builds a real implant and loader, and asserts the behaviour
of every added feature — OPSEC scorecard, stage-0 hardening, HTTP C2 blend /
validate / save, manifest + duplicate-name warnings, donor inspect / vary /
spoof-metadata, stage generation + duplicate-name error, listeners, shellcode
encoder, operator notes and the events WebSocket — printing `PASS`/`FAIL` per
check and exiting non-zero on any failure. Artifacts are kept in a temp dir (or
`--artifacts DIR`) so they can be fed to `make detect-scan` / `make detect-diff`.

**Delivery chain (stage-0).** Loaders → Stage tab can start a TCP stage listener
and generate/download the stage-2 blob (`POST /api/stage/generate`, patched: v1.7.3
rejected named stages) plus a staged **fetch stub** for PowerShell / C# / Go /
Bash: it downloads the blob from wherever you host it (Sliver Website, nginx,
CDN), strips Sliver's prepended IV, AES-decrypts with the raw ASCII key and
executes in memory. The implants page has a gzip download for the first drop
(−61%), so the multi-MB Go binary never has to land on disk.

**Loader size.** "Build executable" (shellcode → EXE) now deflates the payload and
inflates it in memory: a 8.3 MB shellcode drops from ~9.8 MB to **4.63 MB** (Go
engine) or **3.15 MB** (MinGW C engine, vendored tinfl). The MinGW stub defaults to
`embed_mode=section`: the XOR'd stream is packed into `.rdata` with `.incbin`, so
the file has **no PE overlay**, no EOF footer, and no `CreateFileW`/`ReadFile` in
its import table (`overlay` keeps the legacy trailer for the DLL-drop host).
`no_compress`, `force_go` and `embed_mode` are available on `POST /api/loaders/build`.
Loader builds need Go and/or MinGW on the UI host; without MinGW the Go engine is
used automatically.

**Connection resilience.** The UI keeps its own supervisor on the teamserver
link: it probes every 5 s, reports `state: reconnecting` (amber dot + banner, data
stays on screen) as soon as a probe fails, and after two failures re-dials from
the remembered profile with exponential backoff (2 s → 30 s). The profile is
remembered before the first dial, so starting the UI while the teamserver is down
just connects when it comes up — no manual click. Terminal and events WebSockets
reconnect with backoff as well (`GET /api/info` exposes `state`, `attempts`,
`error`).

### Offline install (lab VPS)

```bash
./builder.sh pack          # on a build machine → dist/sliver-ui-bundle-*.tar.gz
# on the lab host:
tar xzf sliver-ui-bundle-*.tar.gz && cd sliver-ui-bundle-* && sudo bash setup.sh
```

`setup.sh` installs dependencies, wires a local patched teamserver + UI, and listens on `0.0.0.0:8080`. Prefer hosts with **≥2 GB RAM** for implant generation.

## Configuration

| Variable / flag | Purpose |
|---|---|
| `SLIVER_UI_USER` / `SLIVER_UI_PASS` | UI login (env file `~/.config/sliver-ui/env`) |
| `--profile` | Sliver operator config name |
| `--addr` | Listen address (default often `0.0.0.0:8080` for installers) |
| `--no-auth` | Disable UI login |
| `SLIVER_CLIENT_CONFIGS` | Alternate client config search path |
| `SLIVER_UI_DATA` | Operator store location (Docker image: `/data`) |

### Timeouts (long searches, large transfers)

Every sliver-server RPC has a budget, overridable at runtime with a Go duration
(`10m`) or plain seconds (`600`):

| Env var | Default | Covers |
|---|---|---|
| `SLIVER_UI_QUICK_TIMEOUT` | `15s` | list jobs/sessions/beacons, kill, metadata |
| `SLIVER_UI_OP_TIMEOUT` | `60s` | ps, env, netstat, pwd / cd / mkdir / rm / mv |
| `SLIVER_UI_LS_TIMEOUT` | `3m` | directory listing (100k-entry dirs) |
| `SLIVER_UI_EXEC_TIMEOUT` | `10m` | session command (`find`, `dir /s`, `Get-ChildItem -Recurse`, `grep -r`), alias, runas, SSH command |
| `SLIVER_UI_HEAVY_TIMEOUT` | `10m` | execute-assembly, sideload, process dump, RDI, psexec, msf, spoof-metadata |
| `SLIVER_UI_TRANSFER_TIMEOUT` | `60m` | download / upload |
| `SLIVER_UI_CONNECT_TIMEOUT` | `30s` | dialing the teamserver (WAN links) |
| `SLIVER_UI_BUILD_TIMEOUT` | `30m` | implant / stage generation, regenerate |
| `SLIVER_UI_LOADER_TIMEOUT` | `10m` | compiling a loader (`go build`, cold cache) |
| `SLIVER_UI_WASM_TIMEOUT` | `5m` | wasm extension execution |
| `SLIVER_UI_EXTERNAL_BUILD_TIMEOUT` | `20m` | waiting for an external builder |

The session **Execute** tab takes a per-command timeout in seconds (5–7200);
empty means `SLIVER_UI_EXEC_TIMEOUT`. `GET /api/info` reports the effective
budgets as `timeouts` (seconds).

Why this exists: sliver's server reads `Request.Timeout` from the gRPC envelope
and **falls back to 30 s** when it is unset (`server/rpc/rpc.go: getTimeout`), so
the UI copies its own budget into that field for every call
(`internal/sliver/request_timeout.go`). Before that, any `ls`, exec or download
taking longer than 30 s died server-side with `implant timeout` regardless of
the client timeout. A dead budget now produces an actionable message instead of
`context deadline exceeded`.

## Honest OPSEC

Obfuscate / evasion flags and unique hashes change **some** static indicators. They do **not** guarantee bypass of antivirus, EDR, sandboxes, or memory scanners. The UI states this explicitly for default HTTP C2 fingerprints and loader wraps. Do not market this project as “FUD” or “undetectable.”

## Documentation

| Doc | Contents |
|---|---|
| [AUTHORIZED_USE.md](./AUTHORIZED_USE.md) | Scope and responsible use |
| [docs/BUNDLED_SLIVER.md](./docs/BUNDLED_SLIVER.md) | Bundled / patched teamserver build |
| [docs/DETECTION_LAB.md](./docs/DETECTION_LAB.md) | Offline self-check + real detection lab measurements |
| [docs/EVASION_REALITY.md](./docs/EVASION_REALITY.md) | What actually makes an implant detectable (7 layers, ROI ranking, myths, measurement protocol) |
| [docs/IMPLANT_SIZE.md](./docs/IMPLANT_SIZE.md) | Implant size levers, measured matrix, strip/garble patches |
| [docs/LOADER_AV_OPSEC_PLAN.md](./docs/LOADER_AV_OPSEC_PLAN.md) | Loader pipeline design notes |
| [docs/P1_OPERATOR_WORK.md](./docs/P1_OPERATOR_WORK.md) | Operator-console roadmap notes |
| [AGENTS.md](./AGENTS.md) | Notes for automated coding agents |

## Screenshots

| Dashboard | Sessions |
| :---: | :---: |
| ![Dashboard](Dashboard.png) | ![Sessions](Sessions.png) |
| **Implants** | **Terminal** |
| ![Implants](Implants.png) | ![Terminal](Terminal.png) |

## Development & CI

```bash
make test    # frontend vitest + backend go test
make vet     # go vet in backend/
```

GitHub Actions runs build and tests on push/PR. Releases can cross-compile with `CGO_ENABLED=0` (Windows GUI subsystem where applicable).

## Related projects

- [BishopFox/sliver](https://github.com/BishopFox/sliver) — C2 / adversary simulation framework this UI operates

## Contributing

Issues and pull requests that improve reliability, documentation, accessibility, and **authorized** operator workflows are welcome. Contributions that request covert malware distribution features or remove authorized-use warnings will be rejected.

## License

[MIT](./LICENSE)
