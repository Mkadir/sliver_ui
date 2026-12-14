# Sliver v1.7.3 generator patches

`third_party/sliver/` is gitignored. **Read these files** — they are the compiler edits.

0001–0003 are one-time IOC cuts. **0004–0006 are the real idea:** every
`Generate` / `GenerateStage` mutates the implant **before** `go build`.

Applied by `go run ./backend/cmd/sliverpatch -root third_party/sliver -generator`
(or `make sliver-server`).

## 0001 `server/generate/donut.go` — Donut AMSI bypass off

Stock default is Donut **Continue** (3). That path is the well-known
`Win32/AMSI_Patch_T.B13` stub. We set the compiler default to **none** (1).

The UI already sends `shellcode_bypass=1` on generate. This patch covers CLI
`generate` and any RPC that leaves Bypass unset.

## 0002 `client/command/generate/commands.go` — exports StartW only

Stock CLI default exports:

`StartW,VoidFunc,DllInstall,DllRegisterServer,DllUnregisterServer`

`VoidFunc` / COM registration names are family IOCs (Fortbridge / Elastic).
Default becomes **StartW** (what disk LoadLibrary calls). The RPC path already
fills `Exports=["StartW"]` when empty (`server/rpc/rpc-generate.go`).

## 0003 `implant/sliver/runner/runner.go` — inline max-errors

Stock implant calls `transports.GetMaxConnectionErrors()`. Elastic rule
`Multi_Trojan_Sliver` matches that call-site bytecode. The three call sites
now use the compile-time template `{{.Config.MaxConnectionErrors}}` instead.

## 0004 `server/rpc/rpc-generate.go` — per-generate polymorph

Instead of hardcoding `Exports=["StartW"]`, `Generate` and `GenerateStage`
call `generate.PolymorphConfig`.

## 0005 `server/generate/binaries.go` — random import disguise

Stock always rewrites `implant/sliver` → `runc/cgroup` (a stable AV fingerprint).
Each compile now uses two random path segments.

## 0006 `server/generate/polymorph.go` — **per implant build**

Each generate (unless Debug):

- unique `GoPackage` `github.com/<8>/<7>` — 26 bytes, exactly the stock
  `github.com/bishopfox/sliver` length (the length prefix inside the embedded
  `FileDescriptorProto` cannot change)
- unique shared-lib export (8-letter ident, not `StartW`)
- **no forced garble**: `ObfuscateSymbols` stays the operator's UI choice
  (garble OOMs on small hosts and `-literals` grows the binary)

The UI wrap reads `ImplantConfig.Exports[0]` for disk LoadLibrary.

## 0016 `server/generate/binaries.go` — descriptor module path

`goname.RenameModule`/`RenameImport` are AST based, so the module path that
v1.7.3 embeds as a hex-encoded `FileDescriptorProto` option
(`github.com/bishopfox/sliver/protobuf/<pkg>`) survived in every implant — a
hardcoded `bishopfox` string that no module rename could remove. The patch calls
`rewriteDescriptorModule()` right after the import rename, which rewrites those
byte arrays in place (same length, otherwise the serialized descriptor breaks).
Verified: `strings implant.exe | grep -i bishopfox` → 0.

## Full proto family rename (`proto-idents.json` + `name-map.json`)

166 implant protobuf identifiers (sliverpb/dnspb, length ≥ 8) are rewritten
to **random same-length names** with a shared seed (`seed.hex`). The same map
is applied to sliver-server **and** this UI so sessions still open.

Example (seed `a1b2c3d4e5f60718a1b2c3d4e5f60718`):

| stock | random |
|---|---|
| GetJitter | WgzBgfnsl |
| ScreenshotReq | IaxwcbkpqzZew |
| HTTPSessionInit | ZXTFWukekelUfqv |
| InvokeSpawnDllReq | YnbicuEhswlZdvNkk |

`make sliver-server` applies this every time (stable seed unless you delete
`third_party/sliver/.sliverui-seed`). Per-generate still also randomizes
garble seed, Go package path, DLL export, and import disguise.

## Package path morph (`-proto-pkg`)

Same-length rename of protobuf **package path** identifiers `sliverpb` (8),
`dnspb` (5) and `commonpb` (8), plus the matching directories
(`protobuf/sliverpb`, `protobuf/dnspb`, `protobuf/commonpb`, and copies under
`implant/vendor`). Needles are always the stock names, so re-apply is
idempotent.

`commonpb` matters because the generated code embeds the Go type path
`github.com/bishopfox/sliver/protobuf/commonpb` as a *string* in the descriptor
blob; it was the last `bishopfox` string left after the module rename. Trim stubs
are written after the tree walk, so their stock import paths are morphed at write
time (otherwise the implant build fails with
`cannot find module providing package .../protobuf/commonpb`).

## 0017 `server/rpc/rpc-generate.go` — named stages work again

Upstream v1.7.3 `GenerateStage` validates the **local** `name` variable (still
empty at that point) instead of `req.Name`, so every explicitly named stage fails
with `InvalidArgument: name cannot be blank` — the whole stage-0 flow was blocked.

```diff
-	} else if err := util.AllowedName(name); err != nil {
+	} else if err := util.AllowedName(req.Name); err != nil {
```

Related fix in the same area: `PolymorphConfig` now treats `Exports=[""]` as
"unset" (`exportsUnset`). v1.7.3 profiles are saved with an empty export entry,
and rendering that produced `func  () {` in `main.go`, so `generate stage` failed
for `shared` profiles with `expected 'IDENT', found '{'`.

Verified: `POST /api/stage/generate {"profile":"stage-lab","name":"stage2"}`
returns an 8.06 MB DLL stage instead of an error, 0 `sliver`/`bishopfox` strings.

## Proto file name morph (`-proto-pkg`, part 2)

protoc-gen-go derives identifiers from the `.proto` file name
(`file_<pkg>_sliver_proto_init`, `File_<pkg>_sliver_proto`) and stores
`"sliver.proto"` inside the descriptor, so `sliver` survived even after the module
and package renames. The patch renames the stem with the same seed
(`sliver` → `<6 chars>`, same length) and rewrites:

- the file names themselves (`sliver.proto`, `sliver.pb.go`, `sliver_grpc.pb.go`),
- the identifier infix `_sliver_proto` → `_<stem>_proto`,
- the name inside the descriptor's hex byte array.

`runner.registerSliver` is added to `proto-idents.json`. Verified:
`strings implant.exe | grep -ci sliver` → **0**, and an implant still runs (the
descriptor must stay byte-length compatible or protobuf init panics).

## What this does **not** change

- Short names (`Ps`, `Cd`, `Rm`) and stdlib collisions (`FileInfo`).
- Garble: already `-seed=random` when Obfuscate is on.
- A running stock `sliver.service` on the machine. Rebuild/install the
  bundled `sliver-server` (`install.sh --with-server`) to generate from
  this compiler.
