"""The slot directories /opt/branchleft/demo-<n> are made by this role as root:broker 0770.

The slot wrapper's reset makes a missing slot directory as root with root's umask
(root:root 0755). The broker then cannot create the temporary file it writes its
artefacts through, and fails with EACCES on demo-0 (demo1, 30 Nov 2026). A reset keeps a
directory that already exists, so this role makes each one first. This test reads the
task text and holds the owner, group, mode and link handling to the values that let the
broker create and rename within a slot directory, and no more.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parent.parent.parent
TASKS = ROLE / "tasks"
SLOT_TASKS = TASKS / "_slot_dirs.yml"
MAIN = TASKS / "main.yml"
VARS = ROLE / "vars" / "main.yml"
LOOP = "{{ demo1_build_slot_dirs }}"
BROKER_GROUP = "{{ demo1_build_broker_group }}"


class NotATaskListError(TypeError):
    """A role tasks file that is not a list of task mappings."""


def load(path: Path) -> list[dict[str, object]]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list) or not all(isinstance(t, dict) for t in raw):
        raise NotATaskListError(path.name)
    return raw


def file_tasks(tasks: list[dict[str, object]]) -> list[dict[str, object]]:
    found: list[dict[str, object]] = []
    for task in tasks:
        args = task.get("ansible.builtin.file")
        if isinstance(args, dict):
            found.append(args)
    return found


class SlotDirsTest(unittest.TestCase):
    def test_slot_dirs_are_root_broker_0770_and_never_followed(self) -> None:
        files = file_tasks(load(SLOT_TASKS))
        self.assertEqual(len(files), 1, "_slot_dirs.yml must have exactly one file task")
        args = files[0]
        self.assertEqual(args.get("state"), "directory")
        self.assertEqual(args.get("path"), "{{ item }}")
        self.assertEqual(args.get("owner"), "root")
        self.assertEqual(args.get("group"), BROKER_GROUP)
        self.assertEqual(args.get("mode"), "0770")
        self.assertIs(args.get("follow"), False)

    def test_the_loop_is_the_slot_directories_only(self) -> None:
        tasks = load(SLOT_TASKS)
        looped = [t for t in tasks if t.get("loop") is not None]
        self.assertTrue(looped, "_slot_dirs.yml has no loop")
        for task in looped:
            self.assertEqual(task["loop"], LOOP, f"{task.get('name')!r} loops over the wrong list")

    def test_the_list_is_under_opt_branchleft_one_per_slot(self) -> None:
        text = VARS.read_text(encoding="utf-8")
        self.assertIn("demo1_build_slot_dirs:", text)
        self.assertIn("demo1_build_slot_dir_base ~ '/demo-' ~ slot", text)
        self.assertIn("demo1_build_slot_dir_base: /opt/branchleft", text)

    def test_the_file_runs_after_the_broker_account_and_before_the_units(self) -> None:
        key = "ansible.builtin.include_tasks"
        names = [t[key] for t in load(MAIN) if key in t]
        self.assertIn("_slot_dirs.yml", names)
        self.assertLess(names.index("_accounts.yml"), names.index("_slot_dirs.yml"))
        self.assertLess(names.index("_slot_dirs.yml"), names.index("_units.yml"))


if __name__ == "__main__":
    unittest.main()
