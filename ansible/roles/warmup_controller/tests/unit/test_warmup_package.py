"""The package pins of the warm-up controller: one full commit, a digest per module, no drift.

The role fetches each module from ghost-platform at the pinned commit and checks it. These tests
fail when the commit is not a full sha, when a module has no digest or a digest is malformed, or
when a module is listed in one place and not the other.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parents[2]
VARS = yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
TASKS = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")


class PinTests(unittest.TestCase):
    def test_the_commit_is_a_full_sha(self) -> None:
        self.assertRegex(VARS["warmup_controller_ghost_commit"], r"^[0-9a-f]{40}$")

    def test_every_module_has_a_full_sha256_digest_and_no_extra_digest(self) -> None:
        digests = VARS["warmup_controller_module_sha256"]
        self.assertEqual(sorted(digests), sorted(VARS["warmup_controller_modules"]))
        for name, digest in digests.items():
            self.assertRegex(digest, r"^[0-9a-f]{64}$", name)

    def test_the_fetch_checks_each_module_and_writes_into_the_current_directory(self) -> None:
        self.assertIn("checksum: 'sha256:{{ warmup_controller_module_sha256[item] }}'", TASKS)
        self.assertIn("{{ warmup_controller_current_dir }}/warmup_controller/{{ item }}", TASKS)


if __name__ == "__main__":
    unittest.main()
