"""Tests for demo_gate_pr.py: the carry's changed files are collected, and nothing else is.

The collect step must accept the carry's six files and ignore the ghost-platform checkout the
workflow makes beside the repository; any other changed path refuses. git is answered by a fake.
"""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path
from typing import Final
from unittest import mock

TOOLS: Final = Path(__file__).resolve().parent
_SPEC = importlib.util.spec_from_file_location("demo_gate_pr", TOOLS / "demo_gate_pr.py")
assert _SPEC is not None and _SPEC.loader is not None
pr = importlib.util.module_from_spec(_SPEC)
sys.modules["demo_gate_pr"] = pr
_SPEC.loader.exec_module(pr)

CARRY_WRITES: Final = (
    "ansible/owner_vars/demo1.yml",
    "ansible/images/carried_images.json",
    "ansible/roles/demo1_gate/vars/main.yml",
    "ansible/roles/demo1_gate/files/ghost-platform/demo-host/provision/demo_gate.py",
    "ansible/roles/demo1_gate/files/ghost-platform/demo-host/provision/branchleft-demo-gate.service",
    "ansible/roles/demo1_gate/files/ghost-platform/demo-host/provision/branchleft-demo-gate.tmpfiles",
)


def porcelain(*lines: str) -> str:
    """Return git status --porcelain output for the given paths."""
    return "".join(f" M {line}\n" if not line.endswith("/") else f"?? {line}\n" for line in lines)


class ChangedPathsTests(unittest.TestCase):
    """changed_paths returns the allowed changes and refuses any other."""

    def run_with(self, output: str) -> list[str]:
        """Run changed_paths with git's status output replaced by the given text."""
        with mock.patch.object(pr, "run", return_value=output):
            return pr.changed_paths()

    def test_the_allowed_six_are_all_collected(self) -> None:
        """Every path the carry writes is accepted and returned in allowed order."""
        self.assertEqual(sorted(CARRY_WRITES), sorted(pr.ALLOWED_PATHS))
        self.assertEqual(list(pr.ALLOWED_PATHS), self.run_with(porcelain(*CARRY_WRITES)))

    def test_git_status_leaves_the_source_checkout_out_of_its_pathspec(self) -> None:
        """git status is limited to the repository but not the checkout, so it never lists it."""
        with mock.patch.object(pr, "run", return_value="") as run:
            pr.changed_paths()
        self.assertEqual(
            ["--", ".", f":(exclude){pr.SOURCE_CHECKOUT}"], run.call_args.args[0][4:]
        )

    def test_any_other_changed_path_refuses(self) -> None:
        """A change outside the six is refused, whatever the allowed paths hold."""
        with self.assertRaises(pr.Refused):
            self.run_with(porcelain(CARRY_WRITES[0], "ansible/roles/other/tasks/main.yml"))


if __name__ == "__main__":
    unittest.main()
