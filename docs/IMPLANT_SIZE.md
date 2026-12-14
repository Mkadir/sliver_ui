# Implant size — levers, measurement and what this repo changes

Goal: make generated implants smaller without breaking the operator flow. This
page is the honest record of **what actually changes size** in Sliver v1.7.3, what
this repo already does about it, and how to measure it. Numbers are filled in on
the lab (see the matrix below) — do not quote an estimate as a measurement.

## 1. Where size comes from (v1.7.3 facts)

| Lever | Where | Effect |
|---|---|---|
| Transport selection | `ImplantConfig.IncludeMTLS/HTTP/DNS/WG` (`backend/internal/sliver/implants.go`), gated in `implant/sliver/transports/session.go` with `{{if .Config.IncludeXXX}}` | **Biggest lever.** Only selected transports are compiled. WireGuard pulls gVisor netstack + wireguard-go (multi-MB); DNS pulls miekg/dns. A mtls-only build is far smaller than `mtls+http+dns+wg`. |
| `-s -w` strip | `server/generate/binaries.go` — 5 call sites | Garble adds `-s -w` on its own, but the **plain `go build` path passed `-ldflags ""`**, so non-obfuscated builds kept DWARF + the symbol table (~25–40% of the file). |
| garble flags | `server/gogo/go.go` → `garbleFlags` | `-tiny` strips DWARF/symtab and uses the tiny runtime; `-literals` additionally emits per-literal deobfuscation stubs (size + build RAM). |
| Obfuscate on/off | UI `Obfuscate`/`Polymorph` → `ImplantConfig.ObfuscateSymbols` | garble builds are stripped but slower and RAM-hungry (`-literals -tiny`). Before this change the generator patch forced garble for every build. |
| Output format | `exe` / `service` / `shared` (c-shared) / `shellcode` (Donut) | `shared` is `-buildmode=c-shared` (needs cgo/cross-compiler, usually larger than `exe`). `shellcode` wraps the same payload in a Donut loader (smaller than the exe, loses flexibility). |
| beacon vs session | `IsBeacon` | Beacon pulls the async task loop; session pulls the interactive loop. Small, but not zero. |
| Traffic encoders | `TrafficEncodersEnabled` + `.wasm` assets | Adds the embedded encoder runtime + assets to the implant. Off by default in the UI. |
| Debug | `Debug` | Off keeps `log` out of the implant. Keep it off unless triaging. |
| Always-on implant features | `handlers_<os>.go` / `tun.go` maps | SSH (gokrb5), screenshot, sideload (memmod/Binject/go-clr), socks/portfwd, pivots, english encoder asset. Compiled in regardless of config; **WASM (wazero) is now trimmed** (see 2.1), the rest is the next trim batch. |

## 2. What this repo changes (generator patches)

Applied by `make sliver-server` / `make sliverpatch` via
`backend/internal/sliverfork/generator.go` (patch files live in
`patches/sliver-v1.7.3/`):

1. **`strip-without-garble`** (`0007-strip-without-garble.patch`) — plain `go build`
   now gets `-ldflags "-s -w -buildid="` (5 call sites). Removes DWARF + symbol
   table from builds that do not go through garble, and blanks the Go build ID
   (a stable cluster key across rebuilds). NB: `server/gogo` appends every
   `ldflags` slice element as its own argv entry, so the flags must stay **one**
   space-separated string.
2. **`garble-tiny-no-literals`** (`0008-garble-tiny-no-literals.patch`) — garble
   runs `-seed=random -tiny` (dropped `-literals`): smaller and lighter builds.
3. **`rpc-polymorph-*` / `polymorph.go`** (`0006`) — module path + export
   randomization stays, but **garble is no longer forced**. Symbol obfuscation is
   the operator's explicit UI choice again (garble OOMs on ~1 GB hosts).
4. **`polymorph-descriptor-hex`** — the module path that v1.7.3 embeds as a raw
   `FileDescriptorProto` option (`github.com/bishopfox/sliver/protobuf/...`) is a
   hex byte array, so `goname.RenameModule`/`RenameImport` (AST based) never touch
   it. The patch rewrites it in-place after the rename. The polymorph module path
   is `github.com/<8>/<7>` = 26 bytes, exactly the stock length, because the
   descriptor's length prefix cannot change.
5. **`proto-pkg` on `commonpb`** — `sliverpb`/`dnspb`/`commonpb` package names are
   morphed with the same seed (8-char idents), including inside the descriptor and
   `.proto` imports. Trim stubs are morphed at write time for the same reason.
6. **proto file name morph** — `sliver.proto` → `<6-char>.proto` and
   `sliver.pb.go` → `<6-char>.pb.go` (names, `file_<pkg>_sliver_proto_*`
   identifiers and the name inside the descriptor). Same-length, so the serialized
   `FileDescriptorProto` stays valid. `runner.registerSliver` plus the transport
   client types (`SliverHTTPClient`, `SliverDNSClient`, `SliverName`) are morphed
   through `proto-idents.json` — without them a plain `Obfuscate=false` https
   implant keeps those symbol names. Net effect:
   `strings implant | grep -ci sliver` → 0 (exe mtls + https, darwin, linux).

`make sliver-server` reports hit counts in
`patches/sliver-v1.7.3/last-apply.json`; expected: `strip-without-garble: 5`,
`garble-tiny-no-literals: 1`, `polymorph-descriptor-hex: 1`. A hit count of 0
means the Sliver tag moved — the patches are v1.7.3-pinned.

UI defaults (frontend only, no fork change): Windows default format is `exe`
(was `shared`), and the builds table shows the artifact size (`size` field from
`POST /api/generate` / `POST /api/regenerate`). The generate form has a **Stealth
preset** button: garble on, polymorph on, debug off, 60 s interval with 20 %
jitter — one click for the "fewest readable symbols" build (see §3 for the cost).

### 2.1 Trim profile — code removal, not packing

Stubs are applied to every implant by the generator patch. Each is a whole-file
replacement of an upstream source with an API-compatible stub
(`sliverfork.generatorFileStubs`), plus a few runner replacements for the pivots
package (the last reference outside the handler map).

| Patch | What is compiled out | Operator surface that now errors |
|---|---|---|
| `trim-wasm` (`0009`) | wazero + `wasi_snapshot_preview1` | Wasm extension tasks |
| `trim-ssh` (`0010`) | crypto/ssh, ssh-agent, Kerberos (gokrb5/jcmturner) | `ssh` command |
| `trim-screenshot` (`0011`) | screen capture lib + X11 (xgb/shm) | Screen/Screenshot tab, beacon screenshot, `screenshot` reaction |
| `trim-assembly` (`0012`) | .NET CLR hosting | Advanced → .NET Assembly |
| `trim-coco-extensions` (`0013`) | in-memory COFF/ELF (memmod / Mach-O loader) | register/call extension |
| `trim-tunnels` (`0014`) | SOCKS5 server, TCP port forward, reverse port forward | SOCKS5 page, Portfwd/Rportfwd tabs |
| `trim-pivots` (`0015`) | pivot listeners (TCP / named pipe / peer) + runner calls | Pivot tab, pivot graph |

**Still working** (deliberately kept): file/exec/shell/process/registry/service
commands, `sideload`, `spawn-dll`, `migrate`, upload/download, reconfigure,
WG transport, jitter/beacon logic, tunnels-free C2. `sideload`/`spawn-dll` are
kept because they use `win32`/`syscalls` that many other commands already need —
removing them would save handler code only (a few KB), not a dependency.

Trimmed handlers answer with a normal error response (`"… is disabled in this
implant build"`), so operator RPCs fail cleanly instead of hanging. SOCKS start
is a tunnel-open RPC with no implant reply to wait for, so the implant simply
never opens the listener.

Why this is the *right* kind of size cut for detection:

- It removes code. No packer, no crypter, no runtime self-modification, no
  entropy spike — the binary layout stays that of a normal Go build, so AV/EDR
  heuristics that flag packing or high entropy do not fire.
- It removes **strings and imports that signatures key on**. Upstream implants
  carry `wazero`, `tetratelabs`, `wasi_snapshot_preview1`, `gvisor`, `gokrb5`,
  `jcmturner`, `sshkrb5`, `kbinani`, `memmod`, `Binject`, `go-clr`, `go-socks5`,
  `tcpproxy`, `go-winio` — all of them are YARA/cape-style signature material.
  Cutting a feature deletes its signature surface; it does not add any.

Measured (windows/amd64, `exe`, `mtls`, session, obfuscate off, same teamserver):

| Build | Size | Δ that step | Δ total |
|---|---|---|---|
| upstream features | 12,344,320 B (11.8 MB) | — | — |
| + `trim-wasm` | 10,214,400 B (9.7 MB) | −2,129,920 B (−17.3%) | −17.3% |
| + `trim-ssh` | 8,911,360 B (8.5 MB) | −1,303,040 B (−12.8%) | −27.8% |
| + screenshot, .NET assembly, COFF/ELF | 8,668,672 B (8.27 MB) | −242,688 B (−2.7%) | −29.8% |
| + tunnels (socks/portfwd/rportfwd) + pivots handlers | 8,519,168 B (8.13 MB) | −149,504 B (−1.7%) | −31.0% |
| + pivots runner removal | **8,283,136 B (7.90 MB)** | −236,032 B (−2.8%) | **−32.9%** |

String check on the final binary (`strings -a`): `wazero`, `tetratelabs`,
`wasi_snapshot`, `gokrb5`, `jcmturner`, `sshkrb5`, `kbinani`, `xgb`, `go-clr`,
`mscoree`, `memmod`, `Binject`, `cppgo`, `go-socks5`, `tcpproxy`, `go-winio` →
**absent**. Remaining `pivot`/`rportfwd` hits are protobuf *field/method names*
(`GetPivots`, `GetRportfwd`) from the session-register schema, not feature code.

Trade-offs, stated plainly: the whole operator UI stays, but the trimmed
features now return `"… is disabled in this implant build"` on tasking. Trim
applies to every build from the patched server — there is no per-implant switch
yet (that is the next step: `full`/`lite` profiles).

### 2.2 lite / minimal / full switch

`sliverpatch -trim=<profile>` writes the matching implant sources into the
checkout, so a teamserver built with it produces matching implants. The Docker
image exposes this as `ARG SLIVER_TRIM` (`1`/`lite` default, `0`/`full`, or
`minimal`):

| profile | drops | measured windows/amd64 exe (mtls, same seed) |
|---|---|---|
| `minimal+` | minimal + the AMSI/ETW patch call sites (so the linker drops `patchAmsi`/`patchEtw` and the `evasion` package) | **8,270,336 B**, **8** behaviour APIs |
| `minimal` | lite + process dump (minidump writer) + startup debugger probe | 8,273,408 B, 11 behaviour APIs |
| `lite` (default) | wasm, ssh, screenshot, execute-assembly, COFF/ELF extensions, tunnels, pivots | 8,281,600 B, 12 behaviour APIs |
| `full` | nothing (upstream) | 11,834,880 B |

`minimal+` removes `AmsiScanBuffer`, `EtwEventWrite`, `amsi.dll` and
`IsDebuggerPresent` from the binary entirely (`scripts/av_selfcheck.py --diff
lite.exe minimalplus.exe` reports them as removed). Trade-off: `execute-shellcode`
with an AMSI/ETW bypass flag no longer patches anything — for recon/exec work
that is the trade you want; for a demo that relies on patching it is not.
Still present at every profile: `MiniDumpWriteDump` (shared syscalls table),
`powershell`/`cmd.exe` (the shell feature), `VirtualAlloc/VirtualProtect/CreateThread`
(injection path that lite keeps).

`minimal` removes the `IsDebuggerPresent` probe from the implant (self-check:
`IsDebuggerPresent` string count 1 → **0**) and replaces the dump implementation,
so the dump RPC returns `process dump disabled in this implant build` instead of
writing a minidump. Honest caveat: the `MiniDumpWriteDump` **string** survives
because the shared `implant/sliver/syscalls` table still names the API (it is a
package-level `NewProc` initializer, so the linker keeps it); the size win is
only ~8 KB — this profile is about removing a behaviour, not about shrinking.


```bash
# lite (default): trim stubs applied
docker build -t sliver-teamserver:local -f Dockerfile.teamserver .
# minimal: lite + no process dump / no debugger probe
docker build --build-arg SLIVER_TRIM=minimal -t sliver-teamserver:minimal -f Dockerfile.teamserver .
# full: upstream implant sources
docker build --build-arg SLIVER_TRIM=0 -t sliver-teamserver:full -f Dockerfile.teamserver .
# or
make docker-teamserver-full

# switch a running stack to the full image (same ~/.sliver volume -> same CA)
SLIVER_TEAMSERVER_IMAGE=sliver-teamserver:full docker compose --profile teamserver up -d
docker compose restart sliver-ui
```

| Image | Implant | Feature set |
|---|---|---|
| `sliver-teamserver:local` (`SLIVER_TRIM=1`) | **7.90 MB** | wasm/ssh/screenshot/.NET/COFF-ELF/socks/portfwd/rportfwd/pivots compiled out |
| `sliver-teamserver:full` (`SLIVER_TRIM=0`) | **11.8 MB** | everything upstream |

Both images share the same patch seed / proto rename, so the operator profile
(`docker/sliver-client/sliverui.json`) keeps working when you switch — the CA and
operator cert live in the `sliver-server-data` volume.

The UI is told which profile it is talking to via `GET /api/config/implant-profile`
(env `SLIVER_IMPLANT_PROFILE=lite|full`, default `lite`): with `lite` the
Screenshot/Portfwd/Rportfwd/Wasm/Pivot session tabs and the COFF/ELF (BOF) runner
are disabled with a tooltip, and the session page shows a banner. Why the client
cannot detect it: the gRPC wire protocol is identical in both images (only the
implant is trimmed), so the profile has to be configured next to the teamserver
image. Keep `SLIVER_IMPLANT_PROFILE` in sync with `SLIVER_TRIM`.

The `make sliverpatch` hit counts tell you which profile a checkout has:
`trim-skipped: 1` means full; `trim-wasm`/`trim-ssh`/… means lite.

## 3. Measurement matrix

Measured on the Docker lab stack (`sliver-ui:local` + `sliver-teamserver:local`,
both built from this repo, patched v1.7.3, 2026-12-05). `Size` is the `size` field
from `POST /api/generate`; the byte count is what the API returns.

| OS/arch | Format | Transport | Beacon | Flags | Build time | Size |
|---|---|---|---|---|---|---|
| windows/amd64 | exe | mtls | no | — | 8.4 s | **11.8 MB** (12,344,320 B) |
| windows/amd64 | exe | mtls | no | **`trim-wasm`** | 8.2 s | **9.7 MB** (10,214,400 B) |
| windows/amd64 | exe | mtls | no | **`trim-wasm` + `trim-ssh`** | 8.1 s | **8.5 MB** (8,911,360 B) |
| windows/amd64 | exe | mtls | no | **all trims** | 8.1 s | **7.90 MB** (8,283,136 B) |
| windows/amd64 | exe | mtls | no | all trims + identity morphs¹ | ~8 s | **7.90 MB** (8,282,112 B) |
| windows/amd64 | exe | mtls | no | `obfuscate` | 24.1 s | **12.7 MB** (13,268,992 B) |
| windows/amd64 | exe | mtls | no | **`obfuscate` (lite)** | 16.5 s | **8.57 MB** (8,992,256 B) |
| windows/amd64 | exe | mtls | **yes** | — | ~9 s | **11.8 MB** (12,375,552 B) |
| windows/amd64 | **shellcode** | mtls | no | — | ~9 s | **11.8 MB** (12,363,892 B) |
| windows/amd64 | exe | mtls | no | **`debug`** | ~10 s | **19.0 MB** (19,922,944 B) |
| linux/amd64 | exe | mtls | no | — | ~10 s | **11.3 MB** (11,849,912 B) |
| windows/amd64 | **shared** (DLL) | mtls | no | lite + `SLIVER_MINGW=1` | — | **8.06 MB** (8,451,072 B) |
| windows/amd64 | exe | **https** | no | lite + `http_c2_profile=lab-https` | 6.8 s | **9.12 MB** (9,560,064 B) |

Optional (only if you actually use them): add `dns://` and `wg://` rows — expect
the largest jumps there (gVisor netstack / miekg-dns get linked in).

¹ identity morphs = module/package/`commonpb`/`.proto` file name + descriptor hex
rewrites (`strings implant | grep -ci sliver` → 0, `-i bishopfox` → 0). They do
not change the size — the ±0.5 KB against the row above is the renamed file name
and the per-build random module/export, nothing else.

The last two rows were measured on the v1.7.3-pinned stack on 2026-12-05:
`shared` (DLL) needs `x86_64-w64-mingw32-gcc` inside the teamserver container
(`make docker-teamserver-mingw`, `SLIVER_MINGW=1`); `https` needs a **saved
non-default** HTTP C2 profile (`POST /api/http-c2-profiles`, here `lab-https`) —
the default profile is refused on purpose so implants do not ship the public
Sliver paths. Both were built with the lite profile, so they compare against the
7.90 MB mtls/exe row: `shared` +0.16 MB, `https` **+1.22 MB** (the HTTP/2 + TLS
client stack).

**Reading the numbers:**

- **`debug=true` costs +61%** (19.0 vs 11.8 MB): the debug path keeps the log
  package and disables the optimisations/strip path. Never ship a debug build.
- **Beacon vs session is free** at this size (+31 KB): the async loop does not
  pull extra dependencies.
- **Donut `shellcode` ≈ `exe`** (12.36 vs 12.34 MB): the wrapper does not shrink
  the Go bundle — use staging/loaders for delivery size, not the format switch.
- **Garble makes it bigger, not smaller** (12.7 vs 11.8 MB on the full profile; 8.57
  vs 7.90 MB on lite) now that the plain
  path is stripped; it costs ~3x build time and much more RAM. Use `Obfuscate`
  for symbol hygiene only.
- Linux is ~0.5 MB smaller than Windows for the same feature set.
- What is left is the **core operator surface** (file/exec/shell/process/registry/
  service, `sideload`, `spawn-dll`, `migrate`) plus the protobuf runtime. Those
  are the C2's actual value and share the same `win32`/`syscalls` deps, so
  further cuts now cost capability, not just kilobytes.

## 4. Measuring from the API

```bash
# size is the raw byte length; data is base64 (~1.33x)
curl -s -b cookies.txt -X POST http://127.0.0.1:8080/api/generate \
  -H 'content-type: application/json' \
  -d '{"name":"size-lab.exe","os":"windows","arch":"amd64","format":"exe",
       "c2":[{"address":"1.2.3.4:8888","protocol":"mtls"}],
       "interval":60,"jitter":20,"obfuscate":false,"debug":false,
       "replace_existing":true}' | jq '{name,size,sha256}'
```
### 4.1 Delivery size (gzip)

The implants page has a **Download .gz** button next to Download: it calls the
same `POST /api/regenerate`, gzips the bytes client-side (`CompressionStream`,
no backend change) and saves `implant.exe.gz`. The implant is unchanged — only
the first drop is smaller:

| artifact | raw | gzip -9 | saving |
|---|---|---|---|
| lite windows/amd64 exe (mtls) | 8,281,600 B | 3,197,388 B | **−61.4%** |

That is the cheapest delivery win available (no stager, no OPSEC change); a
stage-0 stager on top of it is described in `LOADER_AV_OPSEC_PLAN.md` §4.3.

### 4.2 Loader (shellcode → EXE) size

The loader builds a small stub plus the payload. Historically the payload was
embedded raw, so a 8.3 MB shellcode produced a ~8.35 MB EXE. The payload is now
**deflated before embedding** (raw deflate, `compress/flate`) and inflated in
memory:

| engine (`engine` field) | payload | before | after | saving |
|---|---|---|---|---|
| MinGW C stub + vendored tinfl (**section**, no overlay) | 8,302,196 B shellcode | ~8.35 MB | **3,303,936 B** (3.15 MiB) | **−60%** |
| MinGW C stub, legacy **overlay** trailer | 8,302,196 B shellcode | ~8.35 MB | 3,305,413 B | −60% |
| Go loader + `compress/flate` | 8,302,196 B shellcode | 9,838,592 B | **4,855,296 B** (4.63 MB) | **−50.7%** |

- MinGW stub itself is only ~24.7 KB (tinfl adds ~15 KB); the deflated payload is
  3,279,277 B (39.5% of the shellcode).
- **`embed_mode`** (MinGW only): `section` (default) puts the XOR'd deflate stream
  in `.rdata` via `.incbin`, so the file ends exactly at the last section — no PE
  overlay, no EOF footer, and `CreateFileW`/`ReadFile`/`SetFilePointer` disappear
  from the import table (measured: overlay = 0, `.text` 13 KB, `.rdata` 3.28 MB).
  `overlay` keeps the legacy `pad || XOR(blob) || u64(cmp) || u64(raw) || magic`
  trailer (needed by the DLL-drop host, kept as a fallback).
- `no_compress: true` on `POST /api/loaders/build` keeps the payload raw.
  `force_go: true` picks the Go engine even when MinGW is installed.
- Loader builds need a toolchain on the **UI host**: Go for the Go engine, MinGW
  (`gcc-mingw-w64-x86-64`) for the C stub. Without MinGW the build falls back to
  the Go engine instead of failing.
- Verified end-to-end: the compiled MinGW EXE's `.rdata` blob (footer → XOR →
  tinfl) decodes back to the exact 8,302,196-byte shellcode
  (`TestMemSectionSourceHasNoOverlayPath`, `TestBuildMemSectionNoOverlay`,
  `TestTinflMatchesGoDeflate`, plus a container build of the dumped stub; overlay
  parse shows 0 appended bytes).



## 5. Honest notes

- Stripping is not evasion. `-s -w` / `-tiny` remove debug metadata; they do not
  change behavior, signatures or EDR detection.
- Dropping `-literals` changes the garble output shape slightly — it is not a
  claim about AV results either way.
- garble needs `git` on the teamserver host (it applies linker patches for
  `-tiny`). The Docker teamserver image installs it; a bare host build from
  `make sliver-server` needs `git` too.
- garble-off builds keep real symbol names. That is cheaper and smaller, but less
  OPSEC; the UI keeps `Obfuscate` off by default only because of RAM/time on small
  hosts.
- Delivery size ≠ disk size: gzip/zstd of the artifact and stage-0 stagers
  (see `LOADER_AV_OPSEC_PLAN.md` §4.3) shrink the first drop, not the implant.
- The "minimal profile" (compile out WASM/SSH/screenshot/sideload/tunnels/pivots)
  **is implemented** (§2.1) and is the default for the Docker teamserver image;
  `make docker-teamserver-full` builds the un-trimmed image for comparison.
- Branding/signature surface is measured separately from size:
  `python3 scripts/av_selfcheck.py <artifact>` (or `make detect-scan`) reports
  entropy, PE layout, trimmed libraries and branding strings — and exits 1 if
  `bishopfox`/`sliverpb`/`commonpb` survived. Real AV/EDR verdicts need a lab
  host: see `DETECTION_LAB.md`.
