"""The metrics task in tasks/main.yml reads only the backup worker's own textfiles.

The directory is shared: another role on the same host writes its own .prom file there,
so a glob over *.prom would run the checker before the worker has run at all.
"""

import fnmatch
import unittest
from pathlib import Path
from typing import cast

import yaml

ROLE = Path(__file__).resolve().parents[2]
TASK_NAME = "Find the backup worker's metric files"
WORKER_FILES = [
    "backup_worker.prom",
    "backup_worker_lock_wait.prom",
    "backup_worker_lock_bound.prom",
]
# Written by another role into the same directory on the same host.
SHARED_NEIGHBOUR = "control_plane_backup_enabled.prom"


def find_patterns() -> list[str]:
    tasks = cast(
        list[dict[str, object]],
        yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")),
    )
    matches = [task for task in tasks if task.get("name") == TASK_NAME]
    if len(matches) != 1:
        raise AssertionError(f"expected one task named {TASK_NAME!r}, found {len(matches)}")
    find_args = cast(dict[str, object], matches[0]["ansible.builtin.find"])
    return cast(list[str], find_args["patterns"])


class MetricFilesTests(unittest.TestCase):
    def test_the_find_names_only_the_workers_own_files(self) -> None:
        self.assertEqual(sorted(WORKER_FILES), sorted(find_patterns()))

    def test_no_pattern_matches_the_file_another_role_writes(self) -> None:
        matched = [p for p in find_patterns() if fnmatch.fnmatch(SHARED_NEIGHBOUR, p)]
        self.assertEqual([], matched)


if __name__ == "__main__":
    unittest.main()
