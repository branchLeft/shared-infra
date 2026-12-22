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


# The one condition the install may carry: install only when a wanted package is missing.
INSTALL_WHEN = (
    "['xz-utils', 'sudo'] | ansible.builtin.difference(ansible_facts['packages'] | "
    "ansible.builtin.list) | ansible.builtin.length > 0"
)
VERIFY = ROLE / "molecule" / "default" / "verify.yml"


def play_tasks(path: Path) -> list[dict[str, object]]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list) or not all(isinstance(p, dict) for p in raw):
        raise NotATaskListError(path.name)
    tasks: list[dict[str, object]] = []
    for play in raw:
        play_list = play.get("tasks", [])
        if not isinstance(play_list, list):
            raise NotATaskListError(path.name)
        tasks.extend(t for t in play_list if isinstance(t, dict))
    return tasks


class PackagesTest(unittest.TestCase):
    def test_the_install_task_names_exactly_xz_utils_and_sudo(self) -> None:
        installs = [t for t in load_tasks(PACKAGES) if "ansible.builtin.apt" in t]
        self.assertEqual(len(installs), 1)
        apt = installs[0]["ansible.builtin.apt"]
        if not isinstance(apt, dict):
            raise NotATaskListError(PACKAGES.name)
        self.assertEqual(apt["name"], ["xz-utils", "sudo"])
        self.assertEqual(apt["state"], "present")

    def test_the_install_task_has_exactly_its_one_condition(self) -> None:
        # A task-level when: false, or any other condition, would silently skip the install;
        # the install task must carry only the missing-package condition the file uses today.
        installs = [t for t in load_tasks(PACKAGES) if "ansible.builtin.apt" in t]
        self.assertEqual(len(installs), 1)
        self.assertEqual(set(installs[0]), {"name", "ansible.builtin.apt", "when"})
        self.assertEqual(installs[0]["when"], INSTALL_WHEN)

    def test_the_task_order_is_gather_install_gather_again_assert(self) -> None:
        # The assert reads the package list, so the list must be read again after the install.
        # Checked by position in the file: the first read, the install, the second read, the assert.
        tasks = load_tasks(PACKAGES)
        kinds: list[str] = []
        for task in tasks:
            if "ansible.builtin.package_facts" in task:
                kinds.append("gather")
            elif "ansible.builtin.apt" in task:
                kinds.append("install")
            elif "ansible.builtin.assert" in task:
                kinds.append("assert")
        self.assertEqual(kinds, ["gather", "install", "gather", "assert"])
        second_gather = [t for t in tasks if "ansible.builtin.package_facts" in t][1]
        self.assertEqual(second_gather["when"], INSTALL_WHEN)

    def test_the_verify_play_runs_xz_and_visudo(self) -> None:
        # Each package must run after the role, not only be listed.
        commands: list[object] = []
        for task in play_tasks(VERIFY):
            command = task.get("ansible.builtin.command")
            if isinstance(command, dict):
                commands.append(command.get("argv"))
        self.assertIn(["/usr/bin/xz", "--version"], commands)
        self.assertIn(["/usr/sbin/visudo", "-V"], commands)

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
