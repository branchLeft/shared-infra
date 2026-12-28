"""Unit tests for the directory tasks the role makes without an owner.

A directory task that states no owner is the one whose path a link could redirect, so each must
say `follow: false`: a link at that path is refused rather than followed. The gauge directories
the role makes without an owner are such tasks. A test reads the task file and fails by name.
"""

import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parents[2]
TASKS = ROLE / "tasks" / "_node_exporter.yml"


def ownerless_directory_tasks() -> list[dict[str, object]]:
    """The file tasks that make a directory and state no owner."""
    tasks = yaml.safe_load(TASKS.read_text(encoding="utf-8"))
    found: list[dict[str, object]] = []
    for task in tasks:
        module = task.get("ansible.builtin.file")
        if isinstance(module, dict) and module.get("state") == "directory":
            if "owner" not in module:
                found.append(task)
    return found


class DirectoryTaskTests(unittest.TestCase):
    """Every ownerless directory task refuses a link at its path."""

    def test_there_are_ownerless_directory_tasks_to_check(self) -> None:
        names = [str(t.get("name")) for t in ownerless_directory_tasks()]
        self.assertIn("Create the hold gauge directory the exporter also reads, if absent", names)

    def test_every_ownerless_directory_task_sets_follow_false(self) -> None:
        for task in ownerless_directory_tasks():
            module = task["ansible.builtin.file"]
            with self.subTest(task=task.get("name")):
                self.assertIs(
                    module.get("follow"),
                    False,
                    f"{task.get('name')!r} has no `follow: false`",
                )


if __name__ == "__main__":
    unittest.main()
