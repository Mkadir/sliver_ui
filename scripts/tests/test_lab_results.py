"""Unit tests for scripts/results.py (run in CI).

The collector is what turns a lab session into a reproducible table, so the CSV
shape and the "latest row wins" rule are pinned here.
"""
from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import results  # noqa: E402


def write_artifact(path: pathlib.Path, marker: bytes = b"clean-binary") -> pathlib.Path:
    path.write_bytes(b"MZ" + marker + b"\x00" * 64)
    return path


class ResultsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.csv = self.dir / "lab-results.csv"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_seed_writes_static_columns(self) -> None:
        art = write_artifact(self.dir / "lite.exe")
        self.assertEqual(results.main(["--out", str(self.csv), "seed", str(art)]), 0)
        rows = results.read_rows(self.csv)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["artifact"], str(art))
        self.assertEqual(len(rows[0]["sha256"]), 64)
        self.assertEqual(rows[0]["size"], str(art.stat().st_size))
        self.assertEqual(rows[0]["defender"], "")
        # Header is written exactly once for a fresh file.
        self.assertTrue(self.csv.read_text().startswith("date,artifact,sha256"))

    def test_add_records_verdicts_and_latest_wins(self) -> None:
        art = write_artifact(self.dir / "lite.exe")
        args = ["--out", str(self.csv), "add", str(art)]
        self.assertEqual(results.main(args + ["--defender", "Trojan:Win32/A", "--defender-time", "42"]), 0)
        self.assertEqual(results.main(args + ["--defender", "Trojan:Win32/B"]), 0)
        rows = results.read_rows(self.csv)
        self.assertEqual(len(rows), 2, "append-only")
        latest = results.latest_per_artifact(rows)
        self.assertEqual(len(latest), 1, "same sha256 collapses")
        self.assertEqual(latest[0]["defender"], "Trojan:Win32/B")

    def test_report_markdown(self) -> None:
        art = write_artifact(self.dir / "lite.exe")
        results.main(["--out", str(self.csv), "add", str(art),
                      "--yara", "Elastic_Sliver", "--notes", "fresh VM"])
        md = results.markdown(results.read_rows(self.csv))
        self.assertIn("| artifact |", md)
        self.assertIn("Elastic_Sliver", md)
        self.assertIn("fresh VM", md)
        self.assertIn("—", md, "empty verdicts render as an em dash")

    def test_report_empty_is_an_error(self) -> None:
        self.assertEqual(results.main(["--out", str(self.csv), "report"]), 1)

    def test_missing_artifact_still_records_name(self) -> None:
        self.assertEqual(results.main(["--out", str(self.csv), "seed", "build/gone.exe"]), 0)
        rows = results.read_rows(self.csv)
        self.assertEqual(rows[0]["artifact"], "build/gone.exe")
        self.assertEqual(rows[0]["sha256"], "", "no file, no hash")


if __name__ == "__main__":
    unittest.main()
