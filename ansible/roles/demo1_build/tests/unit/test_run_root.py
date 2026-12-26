"""The root-only run directory /run/branchleft/slots is declared by this role as root:root 0700.

The slot wrapper (ghost-platform PR 1839) keeps root's own checked copy of each slot's two
files under /run/branchleft/slots/demo-<n> and starts the colour unit from there. That
directory must be root-only, so the broker cannot write into it. This test reads the task
text and holds the path, owner, group and mode to those values, and the link handling to
follow: false.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parent.parent.parent
TASKS = ROLE / "tasks"
RUN_TASKS = TASKS / "_run_root.yml"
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


class RunRootTest(unittest.TestCase):
    def test_the_run_root_path_is_declared_in_vars(self) -> None:
        text = VARS.read_text(encoding="utf-8")
        self.assertIn("demo1_build_run_root: /run/branchleft/slots", text)

    def test_the_run_root_file_exists_with_one_file_task(self) -> None:
        self.assertTrue(RUN_TASKS.is_file(), "tasks/_run_root.yml is missing")
        files = [t["ansible.builtin.file"] for t in load(RUN_TASKS) if "ansible.builtin.file" in t]
        self.assertEqual(len(files), 1, "_run_root.yml must have exactly one file task")

    def test_the_run_root_is_root_only_and_never_followed(self) -> None:
        files = [t["ansible.builtin.file"] for t in load(RUN_TASKS) if "ansible.builtin.file" in t]
        args = files[0]
        if not isinstance(args, dict):
            self.fail("the file task's arguments are not a mapping")
        self.assertEqual(args.get("path"), "{{ demo1_build_run_root }}")
        self.assertEqual(args.get("state"), "directory")
        self.assertEqual(args.get("owner"), "root")
        self.assertEqual(args.get("group"), "root")
        self.assertEqual(args.get("mode"), "0700")
        self.assertIs(args.get("follow"), False)

    def test_the_file_runs_after_the_directories_and_before_the_units(self) -> None:
        key = "ansible.builtin.include_tasks"
        names = [t[key] for t in load(MAIN) if key in t]
        self.assertIn("_run_root.yml", names)
        self.assertLess(names.index("_dirs.yml"), names.index("_run_root.yml"))
        self.assertLess(names.index("_run_root.yml"), names.index("_units.yml"))


if __name__ == "__main__":
    unittest.main()
