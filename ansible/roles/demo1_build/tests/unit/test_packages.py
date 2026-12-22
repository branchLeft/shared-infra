"""The role installs exactly sudo, before the grant check, and the Molecule proof of xz-utils holds.

sudo holds visudo, which the grant check runs. xz-utils is broker_deploy's: it unpacks the
Node tarball, and broker_deploy runs earlier in the play. This test reads the task text and
holds the install to the one package name, the apt module and state present, and to its place
in main.yml: included before the grant check. It also reads the Molecule files that prove the
xz-utils install: the fresh-host prepare removes xz-utils and then refreshes the index, and no
prepare installs xz-utils. Each verify play must run the tools it relies on.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parent.parent.parent
TASKS = ROLE / "tasks"
PACKAGES = TASKS / "_packages.yml"
MAIN = TASKS / "main.yml"
MOLECULE = ROLE / "molecule"
BROKER_MOLECULE = ROLE.parent / "broker_deploy" / "molecule"
FRESH_PREPARE = MOLECULE / "fresh_host" / "prepare.yml"
FRESH_VERIFY = MOLECULE / "fresh_host" / "verify.yml"
DEFAULT_VERIFY = MOLECULE / "default" / "verify.yml"


class NotATaskListError(TypeError):
    """A role tasks file that is not a list of task mappings."""


def load_tasks(path: Path) -> list[dict[str, object]]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list) or not all(isinstance(t, dict) for t in raw):
        raise NotATaskListError(path.name)
    return raw


def play_tasks(path: Path) -> list[dict[str, object]]:
    """Return every task of every play in a playbook file, in order.

    Raises:
        NotATaskListError: the file is not a list of play mappings with task lists.
    """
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


def apt_tasks(tasks: list[dict[str, object]]) -> list[dict[str, object]]:
    """Return the apt arguments of each apt task, in order."""
    found: list[dict[str, object]] = []
    for task in tasks:
        args = task.get("ansible.builtin.apt")
        if isinstance(args, dict):
            found.append(args)
    return found


def names_of(args: dict[str, object]) -> list[str]:
    name = args.get("name")
    if isinstance(name, str):
        return [name]
    if isinstance(name, list):
        return [str(n) for n in name]
    return []


def every_prepare() -> list[Path]:
    """Return every Molecule prepare file of both roles."""
    return sorted(MOLECULE.glob("*/prepare.yml")) + sorted(BROKER_MOLECULE.glob("*/prepare.yml"))


def argv_of_commands(path: Path) -> list[list[object]]:
    found: list[list[object]] = []
    for task in play_tasks(path):
        command = task.get("ansible.builtin.command")
        if isinstance(command, dict) and isinstance(command.get("argv"), list):
            found.append(command["argv"])
    return found


class PackagesTest(unittest.TestCase):
    def test_the_install_task_names_exactly_sudo(self) -> None:
        installs = [t for t in load_tasks(PACKAGES) if "ansible.builtin.apt" in t]
        self.assertEqual(len(installs), 1)
        apt = installs[0]["ansible.builtin.apt"]
        if not isinstance(apt, dict):
            raise NotATaskListError(PACKAGES.name)
        self.assertEqual(apt["name"], ["sudo"])
        self.assertEqual(apt["state"], "present")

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
        install = next(t for t in tasks if "ansible.builtin.apt" in t)
        second_gather = [t for t in tasks if "ansible.builtin.package_facts" in t][1]
        self.assertEqual(second_gather["when"], install["when"])

    def test_main_includes_the_packages_before_the_grant_check(self) -> None:
        includes = [
            str(t["ansible.builtin.include_tasks"])
            for t in load_tasks(MAIN)
            if "ansible.builtin.include_tasks" in t
        ]
        self.assertIn("_packages.yml", includes)
        self.assertIn("_sudoers_check.yml", includes)
        self.assertLess(includes.index("_packages.yml"), includes.index("_sudoers_check.yml"))


class MoleculeProofTest(unittest.TestCase):
    def test_the_fresh_host_prepare_removes_xz_utils_then_refreshes_the_index(self) -> None:
        applies = apt_tasks(play_tasks(FRESH_PREPARE))
        removals = [i for i, a in enumerate(applies) if names_of(a) == ["xz-utils"]]
        refreshes = [i for i, a in enumerate(applies) if a.get("update_cache") is True]
        self.assertEqual(len(removals), 1)
        self.assertEqual(applies[removals[0]]["state"], "absent")
        self.assertEqual(len(refreshes), 1)
        self.assertLess(removals[0], refreshes[0])

    def test_no_prepare_installs_xz_utils(self) -> None:
        for path in every_prepare():
            for args in apt_tasks(play_tasks(path)):
                if "xz-utils" in names_of(args):
                    self.assertEqual(args.get("state"), "absent", path.as_posix())

    def test_no_prepare_removes_sudo(self) -> None:
        # The harness may need sudo to become, so no prepare takes it away.
        for path in every_prepare():
            for args in apt_tasks(play_tasks(path)):
                if "sudo" in names_of(args):
                    self.assertNotEqual(args.get("state"), "absent", path.as_posix())

    def test_the_fresh_host_prepare_installs_no_package(self) -> None:
        for args in apt_tasks(play_tasks(FRESH_PREPARE)):
            self.assertNotEqual(args.get("state"), "present", names_of(args))

    def test_the_verify_plays_run_the_tools_they_rely_on(self) -> None:
        visudo = ["/usr/sbin/visudo", "-V"]
        xz = ["/usr/bin/xz", "--version"]
        self.assertIn(visudo, argv_of_commands(DEFAULT_VERIFY))
        self.assertIn(xz, argv_of_commands(FRESH_VERIFY))
        self.assertIn(visudo, argv_of_commands(FRESH_VERIFY))


if __name__ == "__main__":
    unittest.main()
