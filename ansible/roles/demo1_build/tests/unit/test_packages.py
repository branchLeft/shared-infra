"""The role installs exactly sudo, before the sudoers grant check.

sudo holds visudo, which the grant check runs. xz-utils is broker_deploy's: it unpacks the
Node tarball, and broker_deploy runs earlier in the play. This test reads the task text and
holds the install to the one package name, the apt module and state present, and to its place
in main.yml: included before the grant check.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parent.parent.parent
TASKS = ROLE / "tasks"
PACKAGES = TASKS / "_packages.yml"
MAIN = TASKS / "main.yml"


class NotATaskListError(TypeError):
    """A role tasks file that is not a list of task mappings."""


def load_tasks(path: Path) -> list[dict[str, object]]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list) or not all(isinstance(t, dict) for t in raw):
        raise NotATaskListError(path.name)
    return raw


class PackagesTest(unittest.TestCase):
    def test_the_install_task_names_exactly_sudo(self) -> None:
        installs = [t for t in load_tasks(PACKAGES) if "ansible.builtin.apt" in t]
        self.assertEqual(len(installs), 1)
        apt = installs[0]["ansible.builtin.apt"]
        if not isinstance(apt, dict):
            raise NotATaskListError(PACKAGES.name)
        self.assertEqual(apt["name"], ["sudo"])
        self.assertEqual(apt["state"], "present")

    def test_main_includes_the_packages_before_the_grant_check(self) -> None:
        includes = [
            str(t["ansible.builtin.include_tasks"])
            for t in load_tasks(MAIN)
            if "ansible.builtin.include_tasks" in t
        ]
        self.assertIn("_packages.yml", includes)
        self.assertIn("_sudoers_check.yml", includes)
        self.assertLess(includes.index("_packages.yml"), includes.index("_sudoers_check.yml"))


if __name__ == "__main__":
    unittest.main()
