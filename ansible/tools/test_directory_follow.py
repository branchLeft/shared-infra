"""Directory tasks do not follow links in folders that a service account owns.

Every `file` task with `state: directory` and an owner other than root must say `follow: false`.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml  # type: ignore[import-untyped]

ROOT = Path(__file__).resolve().parents[2]
ROLES = (
    "provisioning_controller_host",
    "mail_collector",
    "ring_controller_host",
    "node_exporter",
    "safety_service",
    "control_plane",
    "control_plane_db",
)
FILE_MODULES = ("ansible.builtin.file", "file")


NESTED_SECTIONS = ("block", "rescue", "always")


def _walk_tasks(tasks: list[object]) -> list[dict[str, object]]:
    # Tasks inside block/rescue/always are tasks too: walk them all, at any depth.
    found: list[dict[str, object]] = []
    for task in tasks:
        if not isinstance(task, dict):
            continue
        found.append(task)
        for section in NESTED_SECTIONS:
            inner = task.get(section)
            if isinstance(inner, list):
                found.extend(_walk_tasks(inner))
    return found


def _directory_tasks_without_follow(tasks_file: Path) -> list[str]:
    tasks = yaml.safe_load(tasks_file.read_text()) or []
    found: list[str] = []
    for task in _walk_tasks(tasks):
        for key in FILE_MODULES:
            module = task.get(key)
            if not isinstance(module, dict) or module.get("state") != "directory":
                continue
            owner = module.get("owner")
            if owner is None or owner == "root":
                continue
            if module.get("follow") is not False:
                found.append(f"{tasks_file.relative_to(ROOT)}: {task.get('name', '<unnamed>')}")
    return found


class DirectoryTasksFollowNoLinks(unittest.TestCase):
    def test_every_service_owned_directory_task_refuses_links(self) -> None:
        missing: list[str] = []
        for role in ROLES:
            for tasks_file in sorted((ROOT / "ansible" / "roles" / role / "tasks").rglob("*.yml")):
                missing.extend(_directory_tasks_without_follow(tasks_file))
        self.assertEqual(
            missing,
            [],
            "these directory tasks under a service-owned folder lack `follow: false`:\n"
            + "\n".join(missing),
        )


if __name__ == "__main__":
    unittest.main()
