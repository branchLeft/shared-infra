"""Holds the order of the ledger writer key move in the role's tasks.

An existing host has an environment file that names the old key path. The restart that runs the
controller on the new path must come after the environment file naming the new path is written,
and the old copy of the key goes only after a run that succeeded. Both are order facts in
`tasks/main.yml`, so they are read from the file: the old order fails here.
"""

import unittest
from pathlib import Path
from typing import cast

from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
ENV_WRITE = "Write the environment file of public values"
FLUSH = "Flush the restart of the ring controller before its exit status is read"
STATUS = "Read the exit status of the last ring controller run"
REMOVE_OLD = "Remove the copy of the ledger writer key the controller read before the move"


def tasks() -> list[dict[str, object]]:
    """Return the role's tasks, in file order."""
    return cast(
        "list[dict[str, object]]", YAML(typ="safe").load((ROLE / "tasks" / "main.yml").read_text())
    )


def task_names() -> list[str]:
    """Return the names of the role's tasks, in file order."""
    return [str(task.get("name", "")) for task in tasks()]


def task_at(name: str) -> dict[str, object]:
    """Return the task with this name; a missing name raises KeyError."""
    by_name = {str(task.get("name", "")): task for task in tasks()}
    return by_name[name]


class KeyOrderTests(unittest.TestCase):
    """The environment file, the restart and the removal, in the order they run."""

    def test_the_environment_file_is_written_before_the_restart_is_flushed(self) -> None:
        names = task_names()
        self.assertLess(names.index(ENV_WRITE), names.index(FLUSH))

    def test_the_old_key_is_removed_after_the_status_of_the_restart_is_read(self) -> None:
        names = task_names()
        self.assertLess(names.index(FLUSH), names.index(STATUS))
        self.assertLess(names.index(STATUS), names.index(REMOVE_OLD))

    def test_the_old_key_is_removed_only_after_a_successful_run_of_this_apply(self) -> None:
        when = str(task_at(REMOVE_OLD).get("when", ""))
        self.assertIn("ring_controller_host_exit_status.status.Result == 'success'", when)
        self.assertIn("ring_controller_host_env_write is changed", when)

    def test_the_old_exit_status_test_is_gone(self) -> None:
        when = str(task_at(REMOVE_OLD).get("when", ""))
        self.assertNotIn("!= '78'", when)


if __name__ == "__main__":
    unittest.main()
