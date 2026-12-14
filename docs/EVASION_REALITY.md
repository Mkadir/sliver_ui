# Detection reality — what makes an implant detectable, and what actually changes that

This is the research companion to `DETECTION_LAB.md` (how to *measure*) and
`LOADER_AV_OPSEC_PLAN.md` (what to *build*). It answers one question honestly:

> "How do we avoid AV detection — or ship something that simply cannot be
> detected?"

Short answer: **there is no such thing.** Not "it is hard" — it does not exist as a
property of an artifact. What does exist is *time-to-detection against a specific,
versioned sensor stack*, and the operational work of keeping that number larger
than the engagement window. Everything below is the reasoning behind that
statement, what actually moves the number, and which popular ideas are wasted
effort.

Scope: owned lab / authorized engagement only (`simulation` / `authorized-active`
mode). Nothing here is a crypter recipe; it is a map of the detection surface and
an ROI ranking of the levers this repo already exposes.

---

## 1. Why "undetectable" is structurally impossible

Six independent reasons. Any one of them is enough to kill a "FUD" claim.

1. **Detection is comparison, not inspection.** Signature-based detection asks
   "have I seen these bytes?" — that can be defeated by novelty. But behavioural
   detection asks "is this process unlike its peers?" A remote-control implant
   *is* unlike its peers by definition: it beacons, it reads process memory, it
   spawns children, it survives reboots. Novelty buys time; anomaly never goes
   away. See `DETECTION_LAB.md` §3 for what "a win" honestly means here.
2. **The telemetry is below userland.** Kernel callbacks (`PsSetCreateProcessNotifyRoutineEx`,
   image-load notify, `ObRegisterCallbacks` for handle stripping, minifilters),
   the `Microsoft-Windows-Threat-Intelligence` ETW provider (gated behind an
   anti-malware-PPL driver), AMSI providers, and WFP network events all sit under
   your process. You cannot `VirtualProtect` the kernel's view of you. EDR
   self-protection (PPL, ELAM, tamper protection) exists precisely to stop the
   userland half of this list from being edited.
3. **Anything that executes must eventually call the OS.** You can hide strings,
   compress the payload, encrypt memory, but the moment the implant creates a
   thread, opens a socket, or reads a file, normal-looking API calls happen with a
   normal-looking call stack — and the sensor is on the other end of them.
4. **Cloud + prevalence is the modern signature.** Defender's ASR rule *"Block
   executable files from running unless they meet a prevalence, age, or trusted
   list criterion"* and SmartScreen reputation invert the model: **unknown is
   guilty until proven popular.** A freshly built Go binary has one owner, zero
   prevalence, no signature, and a Mark-of-the-Web tag if it came from a browser.
   Nothing you do to the bytes changes that until other hosts run it.
5. **Time.** Signatures and ML features arrive on the vendor's schedule (hours to
   days after the first submission). FUD is a timestamp, not a state. Reported as
   a number it is meaningful ("clean against Defender platform 4.18.x / sig
   1.4xx.x on 2026-12-07"); reported as a claim it is a lie.
6. **Cost asymmetry.** Every layer you defeat costs engineering and adds risk;
   the defender adds one rule. This is why real tradecraft optimises *exposure*
   (what you drop, where, how often) rather than *undetectability*.

---

## 2. The seven layers (and what beats what)

| # | Layer | What the sensor sees | Typical evasion | What beats the evasion |
|---|---|---|---|---|
| 1 | File at rest | SHA-256, fuzzy hashes, imphash, Rich header, PE timestamp, section map, Go buildinfo/build-id, YARA | unique builds, trim (code removal), identifier morphs | anything unique still clusters via structure (Go layout, packer entropy), first-seen/prevalence rules, retro-hunting on new signatures |
| 2 | First execution | Defender emulator/sandbox, AMSI, script-block logging, cloud detonation | sleep skips, anti-VM, packer-free small stub | behavioural chains (alloc→write→execute), parent-child anomaly, cloud sandbox is *not* your host |
| 3 | Execution primitive | "who started it and is that normal?" | signed LOLBin, sideload, installer, trusted parent | ASR rules (Office/script/WMI/PSExec child-process rules), signature + time-of-day analysis |
| 4 | In-memory image | unbacked RWX/RX pages, image-vs-disk mismatch, thread start address outside modules, module stomping | sleep obfuscation, indirect syscalls, stack spoofing | periodic + trigger-based page scans, ETW-TI allocation/thread events, stack walks |
| 5 | Runtime behaviour | process/thread/file/registry/handle telemetry, LSASS handle opens, service & task creation | hygiene: do less, touch less | correlation across time and hosts (the thing humans do) |
| 6 | Network | JA3/JA4, SNI/cert, beacon periodicity, packet-size rhythm, DNS volume | jitter, real CDN/SaaS front, plausible profile | TLS-fingerprint + periodicity analytics, passive DNS/NRD scoring, ML on metadata |
| 7 | Cloud / human | VT + vendor telemetry, SOC hunting, purple-team rules | don't feed it (no public uploads, unique builds) | one operator uploading one sample destroys layer 7 for everyone |

Amplifier for every row: **signed, known-good, plausible**. A signed binary from a
reputable publisher running a normal parent-child chain from a normal path is the
cheapest evasion that exists — and it is why "sideload into a signed app" beats
"write a better crypter".

---

## 3. What actually moves the number (ROI order)

Ranked by (effect on detection) ÷ (engineering + operational risk). The "in repo"
column maps to what this UI/backend already exposes.

| Rank | Lever | Why it matters | In repo |
|---|---|---|---|
| 1 | **Execution primitive** (signed host, sideload, trusted installer, COM/WMI) | decides layer 3 *and* often layer 7 | partial: stage-0 templates, loaders, `ExternalBuilderName` |
| 2 | **Don't drop the real implant** (fetch-and-run stub, in-memory only) | deletes layer 1 for the payload entirely; the only artifact on disk is a tiny fetcher | **yes**: Stage tab + compressed loader (`IMPLANT_SIZE.md` §4.2) |
| 3 | **Network blending** (real CDN/SaaS, valid chain, plausible paths/headers, jitter ≥ 20 %, interval ≥ 30–60 s, per-build unique URIs) | C2 metadata is what most *hosted* detections actually catch | **yes**: `http_c2_profile`, traffic encoders, interval/jitter, mtls/https/dns/wireguard |
| 4 | **Identity hygiene** (unique seed/CA per build, no public VT uploads, trim symbols, no branding) | kills retro-signature + cross-build clustering | **yes**: trim profile, ident morphs, `obfuscate`, `polymorph`, canaries |
| 5 | **Behaviour hygiene** (never touch LSASS; no service creation from `%TEMP%`; no `cmd /c` chains from Office; no enumeration bursts; don't run as SYSTEM unless needed) | layers 5 and 7; also the difference between "alert" and "incident" | policy, partly UI-driven (`LimitDomainJoined`, `LimitHostname`, `ConnectionStrategy`) |
| 6 | **Memory-scan resistance** (sleep obfuscation, module stomping, indirect syscalls, stack spoofing) | only helps layer 4, costs a lot, and modern EDR moved to ETW-TI + scans triggered by behaviour | **no** (out of scope; Donut/SGN cover packaging only) |
| 7 | **Persistence minimalism** (none by default; if required, prefer a signed host + COM/task over a service) | service creation is one of the loudest single events (T1543.003) | partial: persistence toggle in loader/stub templates |

Rule of thumb from lab work: ranks 1–4 are where ~90 % of the achievable delta is.
Rank 6 is where operators burn weeks for a delta that a single behavioural rule
erases.

---

## 4. Layer deep-dives

### 4.1 File at rest

- **Exact hash** — dead on first change; irrelevant as a target, but a public VT
  upload *is* a hash IOC. Never upload engagement builds to a shared VT account.
- **Fuzzy/structural hashes** — SSDEEP, imphash (import table), Rich header
  (MSVC), PE `TimeDateStamp`, section names/sizes. Go binaries have their own
  cluster keys: `buildinfo` (`path`, `mod`, `build id`), the `go1.x` string,
  `gopclntab` function-name table, runtime type names. This is why the trim
  profile matters more than any string XOR: removing libraries removes
  *structure*, which is what clustering actually uses.
- **YARA** — rules are cheap and public (Elastic `protections-artifacts`). Generic
  Go rules fire on every Go binary; the interesting question is always "does the
  *named* rule fire, and does it fire on lite but not on full?"
  (`DETECTION_LAB.md` §2.2).
- **Entropy/packing heuristics** — a packer (whole-file ≥ 7.2 entropy, one RWX
  section, stub-only imports) is itself a detection. Hence the code-removal
  approach: lite sits at ~6.3 with a normal section map, i.e. "an unusually plain
  Go binary", not "a crypted blob".

### 4.2 First execution / emulation

- Defender's emulator and cloud detonation run the sample in a sandbox; sleeps are
  skipped, so sleep-based anti-analysis only buys time on *your* host, never in
  the cloud sandbox.
- AMSI is the gate for content that has no file: scripts are scanned at the point
  they are handed to the scripting engine in unobfuscated form (Microsoft's own
  AMSI page describes exactly this: deobfuscation → `AmsiScanBuffer` → verdict).
  Callers include PowerShell, WMI, Office VBA, JScript/VBScript, and .NET.
- Consequence: "AMSI bypass" is a *behavioural* signature in itself (patched
  provider prologue, `amsi.dll` mapped then modified, script-block-logging gap).
  In this repo `patchAmsi`/`patchEtw` still ship in the Windows handler table and
  the strings are visible to the self-check — that is the honest state, not a bug
  to hide.

### 4.3 Execution primitive

The most under-rated lever. ASR (Defender) targets the *chain*, not the payload:
Office/script child processes, PSExec/WMI-originated process creation, "copied or
impersonated system tools", "potentially obfuscated scripts". A pristine implant
started by `winword.exe → cmd.exe → powershell -enc` is caught at layer 3 no
matter how good layer 1 is; the same bytes started by a signed installer from
`Program Files` on a Tuesday at 10:00 are not.


### 4.4 In-memory image

What EDR actually looks for: private pages with `PAGE_EXECUTE_READWRITE` (or RX
that was never a file mapping), thread start addresses outside any module,
mapped-image-vs-disk mismatch (hollowing), stomped modules (a signed module's
`.text` replaced by shellcode), and .NET JIT regions that do not match metadata.
Counters (sleep obfuscation, module stomping, indirect syscalls, call-stack
spoofing) exist and work — against *userland hooks*. They do not work against
ETW-TI, which is fed from the kernel and can report the allocation and the thread
start address regardless of what your stack looks like.

### 4.5 Runtime behaviour and the OS telemetry you cannot reach

- Process creation with parent chain (the single most-used EDR signal).
- Image loads (unsigned DLL into a signed process = high signal).
- Handle opens to `lsass.exe` (blocked or alerted by `ObRegisterCallbacks`;
  Credential Guard + ASR "Block credential stealing from LSASS" make this a
  near-certain alert on a modern estate).
- Service creation (`CreateService`), scheduled tasks, WMI subscriptions
  (ASR "Block persistence through WMI event subscription").
- Driver loads (ASR "Block abuse of exploited vulnerable signed drivers"; HVCI +
  Microsoft's blocklist killed most BYOVD chains).
- File writes by unsigned binaries into `%TEMP%`/`%APPDATA%`, then execute.

Hygiene beats evasion here: fewer actions, from plausible contexts, with signed
hosts, at plausible times.

### 4.6 Network

- **TLS fingerprint**: Go's `crypto/tls` client hello is a stable, distinctive
  JA3/JA4 that does not match Chrome/Edge. Every Sliver build without uTLS-like
  fingerprint shaping looks like "a Go HTTP client" to a sensor that has seen one.
  This is a *structural* tell, independent of your payload.
- **Certificate + SNI**: self-signed or short-lived certs on a domain younger than
  a few weeks, with an SNI that never appears in passive DNS, score badly. A real
  CDN/SaaS front (with C2 profile paths blending in) scores well.
- **Periodicity**: beacon timing is a solved ML problem. Jitter ≥ 20 % and
  intervals ≥ 30–60 s break naive autocorrelation; sub-10 s intervals with 0 %
  jitter are trivially detectable — and, for an interactive operator, pointless
  anyway.
- **Volume asymmetry / paths**: unique high-entropy URIs per build look like C2;
  the HTTP C2 profile exists precisely to make paths and headers boring.

### 4.7 Cloud, reputation, humans

- Layer 7 is where most real engagements die: someone uploads one build to VT, or
  the SOC correlates three low-severity alerts from three hosts into one incident.
- Code signing is double-edged: a valid OV/EV cert raises trust a lot (and is the
  only way past some SmartScreen/prevalence gates), but a leaked or misused cert
  gets revoked and becomes an indicator; a self-signed "looks signed" stub is
  worse than unsigned.

---

## 5. Myths and wasted effort

| Claim | Reality |
|---|---|
| "Crypter/packer gives FUD" | Packing is itself a detection signal (entropy, RWX section, stub imports, unpacking behaviour) and destroys your own debuggability. |
| "Encrypt all strings → undetectable" | Helps only layer 1, and a generic "encrypted blob + decrypt loop" is a YARA/ML feature. |
| "0/70 on VT = safe" | VT is hash-based, static, unversioned in time, and blind to your target's EDR settings. |
| "`obfuscate=true` solves it" | garble-style symbol obfuscation removes names, not behaviour — and it creates a new structural fingerprint family. |
| "Change the icon / rename to `svchost.exe`" | Layer 3 (path+name impersonation) is an ASR rule: "Block use of copied or impersonated system tools". |
| "Disable Defender with a vulnerable driver" | HVCI + driver blocklist + ASR rule + PPL; turns a stealth problem into an incident. |
| "More jitter = invisible" | Jitter only helps periodicity analysis; TLS fingerprint and certificate remain. |
| "Reflectively load an 8 MB Go PE" | Larger allocations, longer RWX lifetime, more page-scan surface. Small staged blobs win. |

---

## 6. How to actually know (measurement protocol)

Anything you claim must be reproducible by someone else. Minimum protocol:

1. **Pin the stack** in the report: Windows build, Defender platform + signature
   version, EDR agent version and policy, YARA rule-set commit, Suricata version +
   ruleset date (`DETECTION_LAB.md` §2).
2. **Fresh VM snapshot per run**, isolated network, C2 on a lab IP.
3. **N ≥ 3 runs per artifact**, because behavioural verdicts are stochastic
   (cloud lookups, scan timing).
4. **Record the verdict matrix**, not a single word:

   | artifact | SHA-256 | file scan | on-exec verdict | time-to-verdict | alert/rule name | network alert | notes |
   |---|---|---|---|---|---|---|---|

5. **Separate the questions**: "flagged at rest?" / "flagged when executed?" /
   "flagged when *behaving* (beacon, migrate)?" — the answers differ per layer,
   and only the third one matters for the engagement.
6. **Report MTTD and coverage**, not FUD: "detected by 2 of 3 products within
   40 minutes of first beacon" is a usable finding; "undetectable" is not a
   finding, it is a claim that will be falsified.

Collect the table with `scripts/results.py` (CI-tested):

```bash
python3 scripts/results.py seed build/lite.exe build/minimal.exe   # static columns
python3 scripts/results.py add build/lite.exe \
    --defender "Trojan:Win32/Wacatac" --defender-time 42 \
    --yara "Elastic_Sliver" --notes "fresh VM, sig 1.4xx"          # one verdict row
python3 scripts/results.py report                                   # markdown for the debrief
```

`scripts/av_selfcheck.py` covers the reproducible, offline half (structure,
identity, behaviour-API surface) and is wired into CI; the online half lives in
`scripts/lab/`, and `scripts/results.py` is what records it.


---

## 7. What to build next in this repo (ordered)

| Priority | Item | Notes |
|---|---|---|
| P0 | ~~OPSEC pre-flight scorecard~~ **done** | `POST /api/opsec/score` (`internal/opsec`) scores the live form: stock HTTP profile, sub-15s interval, jitter < 20 %, debug build, `replace_existing`, persistence on, no donor metadata, no limits, full trim. Findings carry severity + layer + fix; the Implants page renders them next to the form. Also `GET /api/build-manifest` (`internal/manifest`) records every successful generate (SHA-256, size, C2, score) so "which build went where" is answerable. |
| P1 | ~~HTTP C2 profile editor~~ **done** | backend already had `SaveHTTPC2Profile`; now `POST /api/http-c2-profiles/blend` generates a non-stock profile per preset+seed (`internal/httpc2profile`: real UA, plausible segments/extensions, 6–12 char nonce, headers/cookies) and `POST /api/http-c2-profiles/validate` explains what would still be detectable. UI: Blend card → preview + warnings → Save & select. Attacks layer 6. |
| P1 | ~~Per-build unique HTTP profile~~ **done** | `generate` with http/https and an empty profile now auto-blends + saves a profile seeded with the implant name (`ensureHTTPC2Profile`), so two builds never share a URI set. The old behaviour was a hard `ErrDefaultHTTPC2` rejection. |
| P1 | ~~Per-build donor variant~~ **done** | `POST /api/spoof/vary` (`peinfo.VaryVersion`) rewrites `FileVersion`/`ProductVersion` numeric tails in place (same UTF-16 length, resource tree untouched), seeded by the build name; the Spoof card applies it before uploading the donor. |
| P1 | ~~Donor inspector for spoof metadata~~ **done** | `POST /api/spoof/inspect` (`internal/peinfo`) reports the donor's version info / manifest level / icons / Authenticode table and warns when cloning would make the artifact *more* suspicious (elevation manifest, unsigned donor, empty `.rsrc`). UI shows presets + disables Apply when there is nothing to clone. |
| P1 | **Build manifest / fingerprint record** | store SHA-256 + build-id + config per build (`/data` volume); prevents accidental reuse and makes "which build was on which host" answerable in the debrief. |
| P2 | ~~Stage-0 hardening presets~~ **done** | `POST /api/stage0/hardening` (`internal/stage0`) returns delivery presets (signed-host sideload → installer → COM → C#/Go stub → PowerShell → mshta) with risk, telemetry and the Defender ASR rules each triggers, plus an assessment of transport / `%TEMP%` / staged-fetch choices. Rendered in the Loaders → Stage tab. |
| P2 | ~~Lab harness automation~~ **done** | `scripts/results.py` (`seed` / `add` / `report`) writes the `docs/DETECTION_LAB.md` §6 matrix to `lab-results.csv`, pulling static columns from `av_selfcheck.py`; `report` emits markdown with the latest row per SHA-256. CI has `scripts/tests/test_lab_results.py`. |
| P2 | ~~Uniqueness guard~~ **done** | `opsec` warns `name-reused` when the build name already exists in the local manifest (checked pre-flight via `POST /api/opsec/score`), and a successful generate returns `manifest_warnings` when the same name or the same SHA-256 was already built on this host. |
| P2 | ~~Static-diff CI guard~~ **done** | `scripts/av_selfcheck.py --diff OLD NEW` (and `make detect-diff OLD=… NEW=…`): fails on branding coming back, trimmed libraries reappearing, size growth > 5 % or entropy +0.2; API/import changes are informational. Five tests in CI. |
| P2 | ~~High-noise audit tag~~ **done** | `withLogging` tags `process-dump`, `getsystem`, `psexec`, `make-token`, `migrate`, `spawn-dll`, … as `MUTATE HIGH-NOISE`, so the audit trail answers "why did this host light up". Destructive session actions already require confirmation in the UI. |
| P3 | ~~minimal+ trim~~ **done** (was out of scope) | `SLIVER_TRIM=minimal+` stops calling the AMSI/ETW patch routines so the linker drops them and the `evasion` package: implant goes from 12 to **8** behaviour APIs and loses `AmsiScanBuffer`/`EtwEventWrite`/`amsi.dll`/`IsDebuggerPresent` (measured: 8,270,336 B vs 8,281,600 B lite, `--diff` clean). |
| P2 | **Lab harness automation** | turn the §6 matrix into a CSV produced by `scripts/lab/*`, so every build gets a row automatically. |
| P3 | Memory-scan resistance (sleep obfuscation etc.) | explicitly **out of scope**: heavy, Go-hostile, and countered by ETW-TI. Document, don't chase. |
| — | Non-goals | crypter, BYOVD, AMSI/ETW patch improvements, "FUD" promises in UI copy. |

---

## 8. Blue-team side (for the debrief)

The same map read backwards; hand it over with the report:

- ASR (audit first, then block): Office/script child processes, PSExec/WMI-originated
  creation, obfuscated scripts, copied/impersonated system tools, LSASS credential
  theft, WMI persistence, vulnerable driver abuse, "prevalence/age/trusted list".
- ETW-TI subscriptions for executable allocation in non-image regions and for
  thread creation with start addresses outside modules.
- YARA for Go `buildinfo` anomalies + unbacked PE in memory; Elastic
  `protections-artifacts` as a baseline.
- Beacon analytics: interval regularity, JA3/JA4 inventory of "not-a-browser"
  clients, new-domain + self-signed-cert combinations, per-host egress asymmetry.
- Prevalence policy: allow only signed + aged + prevalent binaries in
  user-writable paths; that single rule retires a lot of loader tradecraft.

---

## 9. References

- Microsoft — [How AMSI helps you defend against malware](https://learn.microsoft.com/en-us/windows/win32/amsi/how-amsi-helps)
  (deobfuscation → `AmsiScanBuffer`; fileless limits).
- Microsoft — [ASR rules reference](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference)
  (rule list incl. prevalence/age/trusted-list, LSASS, WMI persistence, vulnerable
  drivers; last reviewed 2026-09-09).
- MITRE ATT&CK — T1027 (Obfuscated Files or Information), T1055 (Process
  Injection), T1059 (Command and Scripting Interpreter), T1573 (Encrypted
  Channel), T1071 (Application Layer Protocol), T1620 (Reflective Code Loading).
- Elastic — [`protections-artifacts`](https://github.com/elastic/protections-artifacts)
  (public YARA set used by `scripts/lab/yara-scan.sh`).
- In-repo: `docs/DETECTION_LAB.md` (measurement), `docs/LOADER_AV_OPSEC_PLAN.md`
  (delivery), `docs/IMPLANT_SIZE.md` (structure + loader size).

