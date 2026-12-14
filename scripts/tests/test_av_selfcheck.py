"""Unit tests for scripts/av_selfcheck.py (run in CI).

The branding check is a hard gate for every build, so the detector itself needs a
regression test: a synthetic artifact with a branding string must fail, a clean
one must pass.
"""
from __future__ import annotations

import io
import json
import pathlib
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import av_selfcheck  # noqa: E402


def minimal_pe(section_name: bytes, payload: bytes) -> bytes:
    """Build the smallest PE the section parser understands (one section)."""
    e_lfanew = 0x40
    coff = e_lfanew + 4
    sect = coff + 20  # sizeOfOptionalHeader = 0
    section = bytearray(40)
    section[0:8] = section_name.ljust(8, b"\0")
    raw_off = sect + 40
    struct.pack_into("<IIII", section, 8, len(payload), 0x1000, len(payload), raw_off)
    struct.pack_into("<I", section, 36, 0x60000020)  # code|execute|read

    head = bytearray(e_lfanew + 4 + 20 + 40)
    head[0:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, e_lfanew)
    head[e_lfanew:e_lfanew + 4] = b"PE\0\0"
    struct.pack_into("<H", head, coff + 2, 1)  # nsections
    struct.pack_into("<H", head, coff + 16, 0)  # sizeOfOptionalHeader
    head[sect:sect + 40] = section
    return bytes(head) + payload


class EntropyTest(unittest.TestCase):
    def test_empty_is_zero(self):
        self.assertEqual(av_selfcheck.entropy(b""), 0.0)

    def test_uniform_is_zero(self):
        self.assertEqual(av_selfcheck.entropy(b"A" * 4096), 0.0)

    def test_random_is_high(self):
        data = bytes(range(256)) * 64
        self.assertGreater(av_selfcheck.entropy(data), 7.9)


class PESectionTest(unittest.TestCase):
    def test_non_pe_has_no_sections(self):
        self.assertEqual(av_selfcheck.pe_sections(b"not a pe" * 32), [])

    def test_single_section_is_parsed(self):
        payload = b"\xcc" * 128
        sections = av_selfcheck.pe_sections(minimal_pe(b".text", payload))
        self.assertEqual(len(sections), 1)
        name, raw, _ent, exec_flag, write_flag = sections[0]
        self.assertEqual(name, ".text")
        self.assertEqual(raw, len(payload))
        self.assertTrue(exec_flag)
        self.assertFalse(write_flag)


class ScanTest(unittest.TestCase):
    def _write(self, data: bytes) -> str:
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
        tmp.write(data)
        tmp.close()
        self.addCleanup(pathlib.Path(tmp.name).unlink)
        return tmp.name

    def test_branding_is_a_hard_fail(self):
        path = self._write(minimal_pe(b".text", b"github.com/bishopfox/sliver/protobuf/x"))
        report = av_selfcheck.scan(path)
        self.assertIn("bishopfox", report["branding_present"])
        with redirect_stdout(io.StringIO()):
            self.assertEqual(av_selfcheck.main(["--json", path]), 1)

    def test_allow_branding_downgrades_to_warning(self):
        path = self._write(b"github.com/bishopfox/sliver")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(av_selfcheck.main(["--allow-branding", path]), 0)

    def test_clean_artifact_passes(self):
        path = self._write(minimal_pe(b".text", b"\x90" * 256))
        report = av_selfcheck.scan(path)
        self.assertEqual(report["branding_present"], [])
        with redirect_stdout(io.StringIO()):
            self.assertEqual(av_selfcheck.main([path]), 0)

    def test_trimmed_library_is_detected(self):
        path = self._write(b"github.com/tetratelabs/wazero/internal/engine")
        report = av_selfcheck.scan(path)
        self.assertIn("wazero", report["trimmed_present"])

    def test_json_output_is_parseable(self):
        path = self._write(minimal_pe(b".text", b"\x90" * 64))
        buf = io.StringIO()
        with redirect_stdout(buf):
            av_selfcheck.main(["--json", path])
        reports = json.loads(buf.getvalue())
        self.assertEqual(len(reports), 1)
        self.assertEqual(reports[0]["size"], pathlib.Path(path).stat().st_size)
        self.assertEqual(len(reports[0]["sha256"]), 64)


class DiffTest(unittest.TestCase):
    """--diff is the CI regression guard: a build must not quietly get worse."""

    def _artifact(self, name: bytes, payload: bytes) -> str:
        fh = tempfile.NamedTemporaryFile(delete=False, suffix=".exe")
        fh.write(minimal_pe(name, payload))
        fh.close()
        self.addCleanup(pathlib.Path(fh.name).unlink)
        return fh.name

    def test_identical_artifact_is_clean(self) -> None:
        a = self._artifact(b".text", b"hello world")
        d = av_selfcheck.diff_vectors(av_selfcheck.scan(a), av_selfcheck.scan(a))
        self.assertTrue(d["ok"], d["regressions"])
        self.assertEqual(d["size_delta"], 0)
        self.assertEqual(d["api_added"], [])

    def test_branding_return_is_a_regression(self) -> None:
        a = self._artifact(b".text", b"clean payload")
        b = self._artifact(b".text", b"clean payload bishopfox sliver")
        d = av_selfcheck.diff_vectors(av_selfcheck.scan(a), av_selfcheck.scan(b))
        self.assertFalse(d["ok"])
        self.assertTrue(any("branding" in r for r in d["regressions"]), d["regressions"])

    def test_size_growth_and_entropy_limits(self) -> None:
        small = self._artifact(b".text", b"x" * 100)
        big = self._artifact(b".text", bytes(range(256)) * 40)
        d = av_selfcheck.diff_vectors(av_selfcheck.scan(small), av_selfcheck.scan(big))
        self.assertFalse(d["ok"])
        joined = "\n".join(d["regressions"])
        self.assertIn("size grew", joined)

        # Higher limits make the same pair acceptable.
        ok = av_selfcheck.diff_vectors(av_selfcheck.scan(small), av_selfcheck.scan(big),
                                       max_size_growth=10_000, max_entropy_delta=99)
        self.assertTrue(ok["ok"], ok["regressions"])

    def test_api_changes_are_informational(self) -> None:
        a = self._artifact(b".text", b"clean payload")
        b = self._artifact(b".text", b"clean payload etweventwrite amsiscanbuffer")
        # Same length, same charset class as the baseline: only the API diff matters.
        d = av_selfcheck.diff_vectors(av_selfcheck.scan(a), av_selfcheck.scan(b),
                                      max_size_growth=10_000, max_entropy_delta=99)
        self.assertTrue(d["ok"], d["regressions"])
        self.assertIn("EtwEventWrite", d["api_added"])

    def test_cli_exit_codes(self) -> None:
        a = self._artifact(b".text", b"clean payload")
        b = self._artifact(b".text", b"clean payload bishopfox")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(av_selfcheck.main(["--diff", "--json", a, a]), 0)
            self.assertEqual(av_selfcheck.main(["--diff", a, b]), 1)
            self.assertEqual(av_selfcheck.main(["--diff", a]), 2)


if __name__ == "__main__":
    unittest.main()
