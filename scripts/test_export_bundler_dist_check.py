"""Tests for scripts/export_bundler_dist_check.py. Run: python3 -m unittest discover -s scripts -p 'test_export_bundler_dist_check.py'"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "export_bundler_dist_check.py"
PIN = "664ef25ffa3c4dbc5b5d727e8113ce5d110c923f"


def write(root: Path, name: str, data: bytes) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


class CompareTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.rebuilt = self.root / "rebuilt"
        self.vendored = self.root / "vendored"
        for d in (self.rebuilt, self.vendored):
            write(d, "cli.js", b"console.log(1)\n")
            write(d, "sub/archive.js", b"export {}\n")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_compare(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", str(SCRIPT), "compare", str(self.rebuilt), str(self.vendored)],
            capture_output=True,
            text=True,
        )

    def test_identical_trees_pass(self) -> None:
        result = self.run_compare()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_one_byte_change_fails(self) -> None:
        write(self.rebuilt, "cli.js", b"console.log(2)\n")
        result = self.run_compare()
        self.assertEqual(result.returncode, 1)
        self.assertIn("bytes differ: cli.js", result.stdout)

    def test_added_and_missing_files_fail(self) -> None:
        write(self.rebuilt, "new.js", b"x")
        (self.vendored / "sub" / "archive.js").unlink()
        result = self.run_compare()
        self.assertEqual(result.returncode, 1)
        self.assertIn("only in rebuilt: new.js", result.stdout)
        self.assertIn("only in rebuilt: sub/archive.js", result.stdout)

    def test_empty_rebuild_fails(self) -> None:
        for p in self.rebuilt.rglob("*"):
            if p.is_file():
                p.unlink()
        result = self.run_compare()
        self.assertEqual(result.returncode, 1)
        self.assertIn("empty", result.stderr)


class PinTests(unittest.TestCase):
    def test_reads_the_pin_from_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            defaults = Path(tmp) / "main.yml"
            defaults.write_text(f"export_bundler_source_sha: {PIN}\nother: 1\n", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-I", str(SCRIPT), "pin", str(defaults)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), PIN)

    def test_refuses_a_missing_or_short_pin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            defaults = Path(tmp) / "main.yml"
            defaults.write_text("export_bundler_source_sha: 664ef25\n", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-I", str(SCRIPT), "pin", str(defaults)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
