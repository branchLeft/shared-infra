"""Every pattern's unit suite is run by some step, so no test of a pattern goes unrun.

The lint job's units leg runs every role's tests/unit and the typed_module pattern's. The
"Test the checks" step runs each module of ansible/checks. A pattern's suite that neither
reaches is named in RUN_BY with the file that runs it, and this module runs the two that
have no other runner: restart_stamp and secrets_and_no_log.
"""

from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECKS = ROOT / "ansible" / "checks"
WORKFLOW = ROOT / ".github" / "workflows" / "ansible.yml"
RUN_SUITES = ("restart_stamp", "secrets_and_no_log")

# Each pattern with a tests/unit, and the file that runs its suite. The file must name the pattern.
RUN_BY: dict[str, Path] = {
    "owned_paths": CHECKS / "test_owned_paths_pattern.py",
    "restart_stamp": CHECKS / "test_pattern_unit_suites.py",
    "secrets_and_no_log": CHECKS / "test_pattern_unit_suites.py",
    "typed_module": WORKFLOW,
}


def unrun_suites(root: Path) -> list[str]:
    """Return the patterns whose unit tests no file in RUN_BY runs, or no file that names them."""
    unrun: list[str] = []
    for suite in sorted((root / "ansible" / "patterns").glob("*/tests/unit")):
        if not any(suite.glob("test_*.py")):
            continue
        name = suite.parent.parent.name
        runner = RUN_BY.get(name)
        if runner is None or not runner.is_file() or name not in runner.read_text(encoding="utf-8"):
            unrun.append(name)
    return unrun


class PatternUnitSuitesTest(unittest.TestCase):
    def test_the_restart_stamp_and_secrets_and_no_log_unit_tests_pass(self) -> None:
        for name in RUN_SUITES:
            with self.subTest(pattern=name):
                result = subprocess.run(  # noqa: S603 - fixed argument list, no shell
                    [
                        sys.executable,
                        "-m",
                        "unittest",
                        "discover",
                        "-b",
                        "-s",
                        "tests/unit",
                        "-p",
                        "test_*.py",
                    ],
                    cwd=ROOT / "ansible" / "patterns" / name,
                    env={**os.environ, "PYTHONPATH": "library"},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertRegex(result.stderr, r"Ran [1-9][0-9]* tests")

    def test_every_pattern_unit_suite_is_run_by_some_step(self) -> None:
        self.assertEqual([], unrun_suites(ROOT))
