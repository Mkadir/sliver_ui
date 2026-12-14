# Detection lab — what this repo can and cannot claim

> Companion doc: [`EVASION_REALITY.md`](./EVASION_REALITY.md) — the detection
> layers, what evades what, which popular ideas are myths, and the ROI ranking of
> the levers. This file stays the *how to measure* half.

Two separate things are often confused:

1. **Offline static self-check** — runs on any machine, no AV, no network. It proves
   *what is inside the artifact* (entropy, PE layout, trimmed libraries, branding
   strings, behaviour-shaped API names). This is reproducible evidence.
2. **Real detection verdicts** — Defender / Elastic / Suricata / YARA on a lab
   host. These are *not* reproducible from a Mac/Linux dev box and are therefore
   **not** claimed anywhere in this repo. A clean scan today is not a promise
   about tomorrow's signatures.

## 1. Offline self-check

```bash
# single artifact (exit 1 if a branding string survived)
python3 scripts/av_selfcheck.py implant.exe

# matrix, machine readable
python3 scripts/av_selfcheck.py --json build/*.exe > selfcheck.json

# make target (see Makefile): DETECT_FILES="a.exe b.bin"
make detect-scan
```

What it reports:

| field | why it matters |
|---|---|
| `entropy` / `packed` | proves the trim profile is **code removal**, not a packer (packed binaries sit ≥ 7.2). |
| `sections` | PE layout per section + entropy; a packer would show one high-entropy RWX blob. |
| `trimmed_present` | every library the lite profile compiles out (`wazero`, `gokrb5`, `kbinani`, `memmod`, `go-clr`, `go-socks5`, `go-winio`, …). Must be empty for lite. |
| `branding_present` | `bishopfox` / `sliverpb` / `commonpb` … — the only *hard fail* in the script. |
| `api_present` | behaviour-shaped names still linked (`VirtualProtect`, `AmsiScanBuffer`, `EtwEventWrite`, …). Informational, expected to be non-empty. |
| `sha256` | per-build uniqueness check (seed/CA + polymorph module path). |

### 1.1 Measured (2026-12-05, lab stack, same seed/CA)

| metric | full | lite | delta |
|---|---|---|---|
| size (windows/amd64 exe, mtls) | 11,834,880 B (11.8 MB) | **8,281,600 B (7.9 MB)** | −30.0% |
| entropy (whole file) | 6.25 | 6.27 | not packed |
| trimmed libraries present | 11+ (`wazero`, `gokrb5`, `kbinani`, `memmod`, `go-clr`, `go-socks5`, `go-winio`, …) | **0** | removed |
| branding strings (`bishopfox`, `sliverpb`, `commonpb`) | 2+ | **0** | removed |
| module path | `github.com/bishopfox/sliver` (descriptor) + randomized import prefix | randomized `github.com/<8>/<7>` **including the embedded protobuf descriptor** | removed |
| behaviour APIs | 12 | 12 | unchanged (see §4) |

Self-check across formats/transports (all lite, all `branding 0 / trimmed 0`):
windows `exe` mtls 8,281,600 B · windows `exe` https 9,560,576 B · windows
`shared` DLL 8,451,072 B · darwin/arm64 `exec` 7,525,090 B · linux/amd64 `exec`
7,827,640 B. Every build has a unique `sha256` (module path + export are per-build
random), and the descriptor rewrite keeps the implant runnable — verified by
executing a darwin/arm64 build for 6 s: no `proto: cannot parse` panic.

`make detect-scan` on the lite artifact prints:

```
   size     8281600 bytes  entropy 6.27 (not packed)
   section  .text    raw=  3733504 entropy=6.19 X-
   section  .rdata   raw=  4018688 entropy=5.66 --
   trimmed libs        0 present (none — lite profile as expected)
   branding strings    0 present (none)
   behaviour APIs     12 present: VirtualProtect, VirtualAlloc, CreateThread, ...
```

## 2. Real detection lab (the part this repo cannot do for you)

Minimum useful setup: one Windows VM (Defender, updated signatures) and one Linux
VM (Elastic Defend + Suricata) on an **isolated** network, with the C2 pointing at
a lab IP (`127.0.0.1`/`10.x`), never at a public host.

Helper scripts (copy the artifact folder over, nothing else needed):

```bash
# Windows VM (PowerShell): signature update + offline scan + detection report
powershell -ExecutionPolicy Bypass -File scripts/lab/defender-scan.ps1 -Path C:\lab\lite

# Linux VM: YARA with the public Elastic rule set (generic + Sliver rules)
./scripts/lab/yara-scan.sh /tmp/lite /tmp/full

# Linux VM: short Suricata session, alerts + JA3/JA4 summary
sudo ./scripts/lab/suricata-collect.sh -i eth0 -d 120 -o /tmp/suri
```

### 2.1 Microsoft Defender (static + AMSI)

```powershell
& "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" -SignatureUpdate
& "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" -Scan -ScanType 3 -File C:\lab\lite.exe -DisableRemediation
Get-MpThreatDetection | Select-Object -Last 10 | Format-List
```

Record: `ThreatName` (e.g. `Trojan:Win32/Wacatac`), `Severity`, `InitialDetectionTime`.
Repeat with the **full** artifact — the interesting signal is a *difference* between
lite and full, not a single verdict.

### 2.2 Elastic (runtime + YARA)

```bash
# 1) Elastic Defend: enable "Malware prevention: prevent", watch the alerts index
# 2) YARA rules (public, generic + Sliver-specific):
git clone --depth 1 https://github.com/elastic/protections-artifacts
yara -r protections-artifacts/yara/rules lite.exe | sort -u
```

Record the rule names that fire. Generic Go rules firing on any Go binary is
expected; a *Sliver-specific* rule firing on lite but not on full (or vice versa)
is actionable.

### 2.3 Suricata (network)

```bash
suricata -i eth0 -S /etc/suricata/rules/emerging-all.rules -l /var/log/suricata
jq -r '.alert.signature' /var/log/suricata/eve.json | sort | uniq -c | sort -rn | head
```

mTLS beacons hide the payload: only metadata is visible (JA3/JA4, SNI, cert
fields, beacon timing, packet sizes). An alert here means "the transport metadata
is signatured", which is exactly why the UI exposes `interval`/`jitter`.

### 2.4 Results table (fill per build, keep in your lab notes)

| build | Defender | Defender AMSI | Elastic Defend | Elastic YARA (named) | Suricata | VT hash only |
|---|---|---|---|---|---|---|
| lite exe mtls | | | | | | |
| full exe mtls | | | | | | |
| lite + obfuscate | | | | | | |

## 3. What would count as a win

- lite flags **fewer** rules than full while keeping the operator surface, and
- no branding/symbol rule (`bishopfox`, `sliverpb`, `commonpb`, `file_*_sliver_proto_*`) fires, and
- the file stays a normal Go build (entropy ~6.3, no RWX blob), so it is not a
  packer that a sandbox would trip on.

Everything else (Defender/Elastic generic Go heuristics, behaviour monitoring at
runtime) is expected to fire **for both** builds: this repo reduces *signature
surface*, it does not add evasion.

## 4. Known remaining artefacts (honest list)

- `.NET execute-assembly` is trimmed, but `task_windows.go` still links the
  `patchAmsi`/`patchEtw` helpers referenced by the Windows handler table, so
  `AmsiScanBuffer` / `EtwEventWrite` strings survive (informational in the script).
- `IsDebuggerPresent` comes from `limits_windows.go` (anti-debug check at start).
- `VirtualProtect`/`VirtualAlloc`/`CreateThread` are needed by the injection path
  (`migrate`, `spawn-dll`) that the lite profile keeps.
- The protobuf proto-file identity is morphed as well: `sliver.proto` →
  `<6-char>.proto`, `sliver.pb.go` → `<6-char>.pb.go` (names,
  `file_<pkg>_sliver_proto_*` identifiers and the name inside the descriptor),
  plus `runner.registerSliver`. Same-length rewrites, so the serialized
  `FileDescriptorProto` stays valid.
- The transport client type names are morphed as well: `SliverHTTPClient`,
  `SliverDNSClient` and `SliverName` are in `proto-idents.json`, because plain
  (`Obfuscate=false`) https/dns implants otherwise keep those symbol names
  (`.../transports/httpclient.(*SliverHTTPClient).DoPoll`). Verified:
  `strings | grep -ci sliver` → **0** for windows exe mtls **and** https, windows
  `shared` (DLL), darwin/arm64 and linux/amd64 builds; a darwin build was
  executed for 6 s to prove the descriptor still parses.
- What remains is behavioural, not textual: the injection/anti-debug API names
  above, and generic Go runtime strings that every Go binary carries.

## 5. Rules of the road

- Never test against production networks or public C2 addresses.
- Do not upload artifacts to VirusTotal from a shared account: hashes are public
  and correlate builds.
- Re-run the self-check on every build (`make detect-scan`); the branding check is
  a hard gate, everything else is a trend line.
- The detector itself is unit-tested (`scripts/tests/test_av_selfcheck.py`, run in
  CI): a synthetic artifact carrying a branding string must fail, a clean one must
  pass. Do not weaken that test when tuning the needle lists.

