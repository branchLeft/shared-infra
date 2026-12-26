"""The slot wrapper imports PyYAML, so the host's distro Python must provide it.

This role installs the Debian package python3-yaml with an apt task, the same way the other
roles in this repository install their Python libraries (host_tls_identity,
storage_gateway). The wrapper refuses to start without it. This test holds the package name,
the task and its ordering to that declaration.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parent.parent.parent
TASKS = ROLE / "tasks"
LIBRARY_TASKS = TASKS / "_library.yml"
MAIN = TASKS / "main.yml"
VARS = ROLE / "vars" / "main.yml"


class NotTaskListError(TypeError):
    """Raised when a task file is not a list of task mappings."""

    def __init__(self, name: str) -> None:
        super().__init__(f"{name} is not a list of task mappings")


def load(path: Path) -> list[dict[str, object]]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list) or not all(isinstance(t, dict) for t in raw):
        raise NotTaskListError(path.name)
    return raw


class YamlLibraryTest(unittest.TestCase):
    def test_the_package_name_is_declared_in_vars(self) -> None:
        text = VARS.read_text(encoding="utf-8")
        self.assertIn("demo1_build_yaml_package: python3-yaml", text)

    def test_the_library_file_installs_the_package_with_apt(self) -> None:
        self.assertTrue(LIBRARY_TASKS.is_file(), "tasks/_library.yml is missing")
        apt = [t["ansible.builtin.apt"] for t in load(LIBRARY_TASKS) if "ansible.builtin.apt" in t]
        self.assertEqual(len(apt), 1, "_library.yml must have exactly one apt task")
        if not isinstance(apt[0], dict):
            self.fail("the apt task's arguments are not a mapping")
        self.assertEqual(apt[0].get("name"), "{{ demo1_build_yaml_package }}")
        self.assertEqual(apt[0].get("state"), "present")

    def test_the_library_is_installed_before_the_programs_that_run_it(self) -> None:
        key = "ansible.builtin.include_tasks"
        names = [t[key] for t in load(MAIN) if key in t]
        self.assertIn("_library.yml", names)
        self.assertLess(names.index("_library.yml"), names.index("_programs.yml"))


if __name__ == "__main__":
    unittest.main()
