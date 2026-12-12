"""Tests for tools/config_backup.py (pure logic; no hardware)."""

from __future__ import annotations

import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))

import config_backup as cb  # noqa: E402


def make_backup(root: Path, blob: bytes, decoded: dict) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "profile_21.bin").write_bytes(blob)
    manifest = {
        "tool": "config_backup.py",
        "created_utc": "20260101T000000Z",
        "firmware": "2876",
        "profiles": {
            "0x21": {
                "status": "ok",
                "selected": {
                    "transport": "dongle",
                    "node": "/dev/hidraw1",
                    "blob": "profile_21.bin",
                    "length": len(blob),
                    "sha256": cb.sha256(blob),
                    "decoded": decoded,
                    "report": None,
                },
                "attempts": [],
            }
        },
        "complete": True,
        "missing_profiles": [],
        "unparsable_profiles": [],
        "coverage": {"warning": cb.COVERAGE_WARNING},
    }
    (root / "manifest.json").write_text(
        __import__("json").dumps(manifest, indent=2)
    )
    return root


class ConfigBackupTests(unittest.TestCase):
    def test_coverage_warning_states_the_limit(self):
        w = cb.COVERAGE_WARNING.lower()
        self.assertIn("key matrix", w)
        self.assertIn("macro", w)
        self.assertIn("not backed up", w)
        self.assertIn("not a full restore point", w)

    def test_diff_values_nested(self):
        a = {"dpi_x": [500, 1000], "led": [{"light": 1}, {"light": 2}]}
        b = {"dpi_x": [500, 2000], "led": [{"light": 1}, {"light": 3}],
             "extra": 1}
        out: list[tuple[str, object, object]] = []
        cb._diff_values(a, b, "general", out)
        paths = {p for p, _, _ in out}
        self.assertIn("general.dpi_x[1]", paths)
        self.assertIn("general.led[1].light", paths)
        self.assertIn("general.extra", paths)

    def _run_diff(self, a: Path, b: Path) -> tuple[int, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cb.cmd_diff(type("Args", (), {"a": str(a), "b": str(b)})())
        return rc, buf.getvalue()

    def test_diff_identical(self):
        with tempfile.TemporaryDirectory() as td:
            a = make_backup(Path(td) / "a", b"\x00" * 16, {"dpi_x": [500]})
            b = make_backup(Path(td) / "b", b"\x00" * 16, {"dpi_x": [500]})
            _, out = self._run_diff(a, b)
            self.assertIn("blobs identical", out)
            self.assertIn("IDENTICAL", out)

    def test_diff_missing_on_both_sides_is_not_a_difference(self):
        with tempfile.TemporaryDirectory() as td:
            # Only profile 0x21 exists on both; 0x11/0x31 absent everywhere.
            a = make_backup(Path(td) / "a", b"\x00" * 16, {"dpi_x": [500]})
            b = make_backup(Path(td) / "b", b"\x00" * 16, {"dpi_x": [500]})
            for root in (a, b):
                m = __import__("json").loads((root / "manifest.json").read_text())
                m["profiles"]["0x11"] = {"status": "missing", "selected": None,
                                        "attempts": []}
                m["profiles"]["0x31"] = {"status": "missing", "selected": None,
                                        "attempts": []}
                (root / "manifest.json").write_text(
                    __import__("json").dumps(m))
            _, out = self._run_diff(a, b)
            self.assertIn("not present on either side", out)
            self.assertIn("IDENTICAL", out)
            self.assertNotIn("DIFFERENT", out)

    def test_diff_reports_blob_and_decoded_changes(self):
        with tempfile.TemporaryDirectory() as td:
            a = make_backup(Path(td) / "a", b"\x00" * 16, {"dpi_x": [500]})
            b = make_backup(Path(td) / "b", b"\x01" * 16, {"dpi_x": [1000]})
            _, out = self._run_diff(a, b)
            self.assertIn("blobs differ", out)
            self.assertIn("decoded general block", out)
            self.assertIn("general.dpi_x", out)
            self.assertIn("DIFFERENT", out)


if __name__ == "__main__":
    unittest.main()