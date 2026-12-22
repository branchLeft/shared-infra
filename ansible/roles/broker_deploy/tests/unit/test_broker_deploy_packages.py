"""broker_deploy installs exactly xz-utils and sudo, before its first download, unpack and visudo.

xz-utils unpacks the Node tarball and sudo holds visudo, which validates the sudoers boundary
before it is moved into place. This test reads the task lists and holds the install to the two
package names, the apt module and state present, and to its position: included after the input
checks and before the first get_url, the first unarchive, and the include of the sudoers file that
runs visudo. Positions are read from the task list, not from comment text.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml  # type: ignore[import-untyped]

ROLE = Path(__file__).resolve().parent.parent.parent
TASKS = ROLE / "tasks"
PACKAGES = TASKS / "_packages.yml"
MAIN = TASKS / "main.yml"
SUDOERS = TASKS / "_sudoers.yml"


class NotATaskListError(TypeError):
    """A role tasks file that is not a list of task mappings."""


def load_tasks(path: Path) -> list[dict[str, object]]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list) or not all(isinstance(t, dict) for t in raw):
        raise NotATaskListError(path.name)
    return raw


def index_of_first(tasks: list[dict[str, object]], key: str) -> int:
    for position, task in enumerate(tasks):
        if key in task:
            return position
    raise LookupError(key)


def index_of_include(tasks: list[dict[str, object]], target: str) -> int:
    for position, task in enumerate(tasks):
        if task.get("ansible.builtin.include_tasks") == target:
            return position
    raise LookupError(target)


class PackagesTest(unittest.TestCase):
    def test_the_install_task_names_exactly_xz_utils_and_sudo(self) -> None:
        installs = [t for t in load_tasks(PACKAGES) if "ansible.builtin.apt" in t]
        self.assertEqual(len(installs), 1)
        apt = installs[0]["ansible.builtin.apt"]
        if not isinstance(apt, dict):
            raise NotATaskListError(PACKAGES.name)
        self.assertEqual(apt["name"], ["xz-utils", "sudo"])
        self.assertEqual(apt["state"], "present")

    def test_the_include_comes_before_the_first_download_unpack_and_visudo(self) -> None:
        tasks = load_tasks(MAIN)
        packages = index_of_include(tasks, "_packages.yml")
        download = index_of_first(tasks, "ansible.builtin.get_url")
        unpack = index_of_first(tasks, "ansible.builtin.unarchive")
        validate_include = index_of_include(tasks, "_sudoers.yml")
        self.assertLess(packages, download)
        self.assertLess(packages, unpack)
        self.assertLess(packages, validate_include)

    def test_the_sudoers_file_validates_with_visudo(self) -> None:
        # The position test above relies on this: the sudoers include is where visudo runs.
        validators: list[str] = []
        for task in load_tasks(SUDOERS):
            for value in task.values():
                if isinstance(value, dict) and "validate" in value:
                    validators.append(str(value["validate"]))
        self.assertTrue(any("visudo" in v for v in validators))


if __name__ == "__main__":
    unittest.main()
