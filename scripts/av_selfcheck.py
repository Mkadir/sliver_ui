#!/usr/bin/env python3
"""Static self-check for built Sliver implants (no AV/VT, no network).

This is the *offline* half of the detection work: it proves what a trimmed build
does and does not contain (entropy, PE layout, trimmed libraries, branding
strings, behaviour-ish APIs) so the numbers in docs/IMPLANT_SIZE.md and
docs/DETECTION_LAB.md can be reproduced by anyone.

The *online* half (Defender / Elastic / Suricata / YARA verdicts) needs a real
lab host, see docs/DETECTION_LAB.md.

Usage:
    python3 scripts/av_selfcheck.py implant.exe [more files...]
    python3 scripts/av_selfcheck.py --json implant.exe
    python3 scripts/av_selfcheck.py --diff old.exe new.exe

Exit code:
    0  no branding string found (diff: no regression)
    1  branding string (bishopfox / sliver module path) found (diff: regression)
    2  bad --diff arguments
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import struct
import sys
from collections import Counter

# Libraries/features the "lite" trim profile compiles out. In a trimmed build
# every one of these must be absent; in a "full" build they are expected.
TRIMMED = [
    "wazero", "tetratelabs", "wasi_snapshot", "gvisor",
    "gokrb5", "jcmturner", "sshkrb5",
    "kbinani", "BurntSushi",
    "memmod", "Binject", "cppgo",
    "go-clr", "mscoree", "ICorRuntimeHost",
    "go-socks5", "tcpproxy", "go-winio",
]

# Branding: must never survive into an implant.
BRANDING = ["bishopfox", "github.com/bishopfox", "sliverpb", "dnspb", "commonpb"]

# Behaviour-shaped API names. Informational: they are normal Go/Windows APIs,
# but they tell a reviewer which capability surface is still linked in.
APIS = [
    "VirtualProtect", "VirtualAlloc", "CreateThread", "NtCreateThreadEx",
    "LoadLibrary", "IsDebuggerPresent", "AmsiScanBuffer", "amsi.dll",
    "EtwEventWrite", "MiniDumpWriteDump", "winio", "\\\\pipe\\\\",
    "powershell", "cmd.exe", "RuntimeBroker", "NoExit",
]


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def pe_sections(data: bytes):
    """Return [(name, raw_size, entropy, executable, writable)] for PE files."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return []
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        return []
    coff = e_lfanew + 4
    nsections = struct.unpack_from("<H", data, coff + 2)[0]
    opt_size = struct.unpack_from("<H", data, coff + 16)[0]
    sect0 = coff + 20 + opt_size
    out = []
    for i in range(nsections):
        off = sect0 + i * 40
        if off + 40 > len(data):
            break
        name = data[off:off + 8].rstrip(b"\0").decode("latin1")
        _vsize, _vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, off + 8)
        chars = struct.unpack_from("<I", data, off + 36)[0]
        body = data[rawptr:rawptr + rawsize] if rawptr and rawsize else b""
        out.append((name, rawsize, entropy(body),
                    bool(chars & 0x20000000), bool(chars & 0x80000000)))
    return out


def scan(path: str) -> dict:
    with open(path, "rb") as fh:
        data = fh.read()
    low = data.lower()

    def hits(words):
        return [w for w in words if w.lower().encode() in low]

    sections = pe_sections(data)
    return {
        "path": path,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "entropy": round(entropy(data), 3),
        "sections": [
            {"name": n, "raw": sz, "entropy": round(e, 2),
             "exec": ex, "write": wr}
            for n, sz, e, ex, wr in sections
        ],
        # packed/obfuscated binaries show ~7.9+ entropy; a plain Go build ~6.2-6.5
        "packed": entropy(data) > 7.2,
        "trimmed_present": hits(TRIMMED),
        "branding_present": hits(BRANDING),
        "api_present": hits(APIS),
        "dll_strings": sorted({m.decode() for m in
                               re.findall(rb"([A-Za-z0-9_\-]{3,24}\.dll)", data, re.I)}),
        "ascii_strings": len(re.findall(rb"[ -~]{8,}", data)),
    }


def render(report: dict) -> None:
    state = "PACKED" if report["packed"] else "not packed"
    print(f"== {report['path']}")
    print(f"   sha256   {report['sha256']}")
    print(f"   size     {report['size']} bytes  entropy {report['entropy']:.2f} ({state})")
    for sec in report["sections"]:
        flags = ("X" if sec["exec"] else "-") + ("W" if sec["write"] else "-")
        print(f"   section  {sec['name']:8s} raw={sec['raw']:>9} entropy={sec['entropy']:.2f} {flags}")
    trimmed = report["trimmed_present"]
    print(f"   trimmed libs      {len(trimmed):>3} present"
          + (f": {', '.join(trimmed)}" if trimmed else " (none — lite profile as expected)"))
    branding = report["branding_present"]
    print(f"   branding strings  {len(branding):>3} present"
          + (f": {', '.join(branding)}" if branding else " (none)"))
    print(f"   behaviour APIs    {len(report['api_present']):>3} present"
          + (f": {', '.join(report['api_present'])}" if report["api_present"] else " (none)"))
    print(f"   dll-name strings  {len(report['dll_strings'])}: {', '.join(report['dll_strings'][:12]) or '—'}")
    print(f"   ascii strings     {report['ascii_strings']}")


def diff_vectors(old: dict, new: dict, max_size_growth: float = 5.0,
                  max_entropy_delta: float = 0.2) -> dict:
    """Compare two self-check reports and flag regressions.

    A regression is anything that makes an artifact *easier* to signature: a
    branding string coming back, a trimmed library reappearing, the file growing
    more than ``max_size_growth`` percent, or entropy climbing more than
    ``max_entropy_delta`` (a step toward "packed").
    """
    size_delta = new["size"] - old["size"]
    size_pct = (size_delta / old["size"] * 100) if old["size"] else 0.0
    entropy_delta = new["entropy"] - old["entropy"]
    regressions = []
    if new["branding_present"]:
        regressions.append(
            f"branding strings present: {', '.join(new['branding_present'])}")
    appeared = sorted(set(new["trimmed_present"]) - set(old["trimmed_present"]))
    if appeared:
        regressions.append(f"trimmed libraries reappeared: {', '.join(appeared)}")
    if size_pct > max_size_growth:
        regressions.append(
            f"size grew {size_pct:.1f}% ({old['size']} -> {new['size']} bytes), "
            f"limit {max_size_growth:.1f}%")
    if entropy_delta > max_entropy_delta:
        regressions.append(
            f"entropy climbed {entropy_delta:+.2f} ({old['entropy']:.2f} -> "
            f"{new['entropy']:.2f}), limit {max_entropy_delta:.2f}")
    return {
        "old": {"path": old["path"], "sha256": old["sha256"], "size": old["size"],
                "entropy": old["entropy"]},
        "new": {"path": new["path"], "sha256": new["sha256"], "size": new["size"],
                "entropy": new["entropy"]},
        "size_delta": size_delta,
        "size_pct": round(size_pct, 2),
        "entropy_delta": round(entropy_delta, 3),
        "api_added": sorted(set(new["api_present"]) - set(old["api_present"])),
        "api_removed": sorted(set(old["api_present"]) - set(new["api_present"])),
        "trimmed_added": sorted(set(new["trimmed_present"]) - set(old["trimmed_present"])),
        "trimmed_removed": sorted(set(old["trimmed_present"]) - set(new["trimmed_present"])),
        "dll_added": sorted(set(new["dll_strings"]) - set(old["dll_strings"])),
        "dll_removed": sorted(set(old["dll_strings"]) - set(new["dll_strings"])),
        "regressions": regressions,
        "ok": not regressions,
    }


def render_diff(d: dict) -> None:
    print(f"   old  {d['old']['path']}  {d['old']['size']} bytes  "
          f"entropy {d['old']['entropy']:.2f}  sha {d['old']['sha256'][:12]}")
    print(f"   new  {d['new']['path']}  {d['new']['size']} bytes  "
          f"entropy {d['new']['entropy']:.2f}  sha {d['new']['sha256'][:12]}")
    sign = "+" if d["size_delta"] >= 0 else ""
    print(f"   size {sign}{d['size_delta']} bytes ({d['size_pct']:+.2f}%)  "
          f"entropy {d['entropy_delta']:+.2f}")
    for label, added, removed in (
        ("behaviour APIs", d["api_added"], d["api_removed"]),
        ("trimmed libs", d["trimmed_added"], d["trimmed_removed"]),
        ("dll names", d["dll_added"], d["dll_removed"]),
    ):
        if added or removed:
            bits = []
            if added:
                bits.append(f"+{', '.join(added)}")
            if removed:
                bits.append(f"-{', '.join(removed)}")
            print(f"   {label:15} {'  '.join(bits)}")
    if d["regressions"]:
        print("   REGRESSIONS:")
        for r in d["regressions"]:
            print(f"     - {r}")
    else:
        print("   no regressions (branding 0, trim intact, size/entropy within limits)")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+", help="implant artifacts to inspect")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--allow-branding", action="store_true",
                    help="report branding strings but exit 0 (default: exit 1)")
    ap.add_argument("--diff", action="store_true",
                    help="first file = baseline, second = candidate; exit 1 on regression")
    ap.add_argument("--max-size-growth", type=float, default=5.0,
                    help="diff: allowed size growth in percent (default 5)")
    ap.add_argument("--max-entropy-delta", type=float, default=0.2,
                    help="diff: allowed entropy increase (default 0.2)")
    args = ap.parse_args(argv)

    if args.diff:
        if len(args.files) != 2:
            print("--diff needs exactly two files: OLD NEW", file=sys.stderr)
            return 2
        old, new = scan(args.files[0]), scan(args.files[1])
        d = diff_vectors(old, new, args.max_size_growth, args.max_entropy_delta)
        if args.json:
            print(json.dumps(d, indent=2))
        else:
            render_diff(d)
        return 0 if d["ok"] else 1

    reports = [scan(p) for p in args.files]
    if args.json:
        print(json.dumps(reports, indent=2))
    else:
        for r in reports:
            render(r)
    if not args.allow_branding and any(r["branding_present"] for r in reports):
        print("\nFAIL: branding string survived into an implant", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
