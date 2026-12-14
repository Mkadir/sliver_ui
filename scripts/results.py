#!/usr/bin/env python3
"""Lab result collector for the matrix in docs/DETECTION_LAB.md §6.

One CSV row per artifact × run: static facts from ``av_selfcheck.py`` plus the
verdicts an operator records on the lab host (Defender, Elastic, YARA,
Suricata). ``report`` renders the newest row per artifact as markdown for the
engagement debrief.

Usage::

    python3 scripts/results.py seed build/lite.exe build/minimal.exe
    python3 scripts/results.py add build/lite.exe \
        --defender "Trojan:Win32/Wacatac" --defender-time 42 \
        --yara "Elastic_Sliver" --notes "fresh VM, sig 1.4xx"
    python3 scripts/results.py report

The CSV is append-only; ``report`` shows the latest row per SHA-256 so a second
detection run never hides the first. Nothing here talks to a network or an AV
product — it only records what the operator observed.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import av_selfcheck  # noqa: E402

FIELDS = [
    "date", "artifact", "sha256", "size", "entropy", "branding", "trimmed",
    "defender", "defender_time_s", "elastic", "yara", "suricata", "notes",
]
DEFAULT_OUT = "lab-results.csv"


def static_columns(path: str) -> dict:
    """Static facts from av_selfcheck.scan(); missing files yield empty values."""
    try:
        rep = av_selfcheck.scan(path)
    except (OSError, ValueError):
        return {}
    return {
        "sha256": rep["sha256"],
        "size": str(rep["size"]),
        "entropy": f"{rep['entropy']:.3f}",
        "branding": ",".join(rep["branding_present"]),
        "trimmed": ",".join(rep["trimmed_present"]),
    }


def row_from_args(args: argparse.Namespace, verdicts: bool) -> dict:
    row = {k: "" for k in FIELDS}
    row["date"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    row["artifact"] = args.artifact
    row.update(static_columns(args.artifact))
    if verdicts:
        row["defender"] = args.defender or ""
        row["defender_time_s"] = str(args.defender_time) if args.defender_time else ""
        row["elastic"] = args.elastic or ""
        row["yara"] = args.yara or ""
        row["suricata"] = args.suricata or ""
    row["notes"] = args.notes or ""
    return row


def append(out: pathlib.Path, rows: list[dict]) -> None:
    new = not out.exists()
    with out.open("a", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        if new:
            w.writeheader()
        for row in rows:
            w.writerow(row)


def read_rows(out: pathlib.Path) -> list[dict]:
    if not out.exists():
        return []
    with out.open(newline="", encoding="utf-8") as fh:
        return [r for r in csv.DictReader(fh) if r.get("artifact")]


def latest_per_artifact(rows: list[dict]) -> list[dict]:
    """Keep the newest row per sha256 (falling back to the artifact name)."""
    out: dict[str, dict] = {}
    for row in rows:
        out[row.get("sha256") or row["artifact"]] = row
    return list(out.values())


def markdown(rows: list[dict]) -> str:
    head = ("| artifact | sha256 | size | entropy | Defender | Elastic | YARA | Suricata | notes |\n"
            "|---|---|---|---|---|---|---|---|---|\n")
    body = []
    for r in rows:
        body.append("| {a} | {s} | {z} | {e} | {d} | {el} | {y} | {su} | {n} |".format(
            a=r.get("artifact", ""), s=(r.get("sha256") or "")[:12],
            z=r.get("size", ""), e=r.get("entropy", ""),
            d=r.get("defender", "") or "—", el=r.get("elastic", "") or "—",
            y=r.get("yara", "") or "—", su=r.get("suricata", "") or "—",
            n=r.get("notes", ""),
        ))
    return head + "\n".join(body) + "\n"

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=DEFAULT_OUT, help=f"CSV path (default {DEFAULT_OUT})")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_add = sub.add_parser("add", help="append a row with verdicts")
    p_add.add_argument("artifact", help="artifact path (static columns are read from it)")
    p_add.add_argument("--defender", default="")
    p_add.add_argument("--defender-time", type=int, default=0, help="seconds to verdict")
    p_add.add_argument("--elastic", default="")
    p_add.add_argument("--yara", default="")
    p_add.add_argument("--suricata", default="")
    p_add.add_argument("--notes", default="")

    p_seed = sub.add_parser("seed", help="append static-only rows for artifacts")
    p_seed.add_argument("artifacts", nargs="+")

    p_rep = sub.add_parser("report", help="print markdown (latest row per artifact)")
    p_rep.add_argument("--all", action="store_true", help="every row, not just the newest")

    args = ap.parse_args(argv)
    out = pathlib.Path(args.out)

    if args.cmd == "add":
        row = row_from_args(args, verdicts=True)
        append(out, [row])
        print(f"appended {row['artifact']} sha256={(row.get('sha256') or '')[:12]}")
        return 0
    if args.cmd == "seed":
        rows = []
        for art in args.artifacts:
            ns = argparse.Namespace(artifact=art, defender="", defender_time=0,
                                    elastic="", yara="", suricata="", notes="")
            rows.append(row_from_args(ns, verdicts=False))
        append(out, rows)
        print(f"seeded {len(rows)} row(s) into {out}")
        return 0
    rows = read_rows(out)
    if not rows:
        print(f"no rows in {out}", file=sys.stderr)
        return 1
    print(markdown(rows if args.all else latest_per_artifact(rows)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

