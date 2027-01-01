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

    def test_the_old_key_is_removed_only_on_an_accepted_run_that_was_not_skipped(self) -> None:
        when = cast("list[str]", task_at(REMOVE_OLD).get("when", []))
        self.assertTrue(any("ExecMainStatus" in c and "'69'" in c for c in when))
        self.assertTrue(any("ConditionResult" in c and "'yes'" in c for c in when))

    def test_the_old_exit_status_test_is_gone(self) -> None:
        when = str(task_at(REMOVE_OLD).get("when", ""))
        self.assertNotIn("!= '78'", when)


def removal_gate(status: dict[str, str] | None) -> bool:
    """Evaluate the removal's conditions with the controller's status, as Ansible would.

    None stands for the status read having been skipped (no key set): the register then has no
    status attribute. The conditions are plain Jinja expressions, joined by and, stopping at the
    first false one, as Ansible's when list does.
    """
    from jinja2 import Environment

    env = Environment(autoescape=True)
    context: dict[str, object] = {
        "ring_controller_host_ledger_writer_key": "AKIAFAKE x",
        "ansible_check_mode": False,
    }
    if status is not None:
        context["ring_controller_host_exit_status"] = {"status": status}
    conditions = cast("list[str]", task_at(REMOVE_OLD).get("when", []))
    for condition in conditions:
        if condition.startswith("not "):
            ok = not env.compile_expression(condition[4:])(**context)
        else:
            ok = bool(env.compile_expression(condition)(**context))
        if not ok:
            return False
    return True


class RemovalGateTests(unittest.TestCase):
    """The removal's gate, run on the status an accepted, a refused and a skipped run leave."""

    def run_status(self, main: str, condition: str = "yes") -> dict[str, str]:
        return {"ExecMainStatus": main, "ConditionResult": condition, "Result": "exit-code"}

    def test_an_accepted_run_exiting_69_removes_the_old_copy(self) -> None:
        self.assertTrue(removal_gate(self.run_status("69")))

    def test_a_run_exiting_0_removes_the_old_copy(self) -> None:
        self.assertTrue(removal_gate(self.run_status("0")))

    def test_a_refused_run_exiting_78_keeps_the_old_copy(self) -> None:
        self.assertFalse(removal_gate(self.run_status("78")))

    def test_a_run_the_condition_skipped_keeps_the_old_copy(self) -> None:
        self.assertFalse(removal_gate(self.run_status("0", condition="no")))

    def test_no_status_read_keeps_the_old_copy(self) -> None:
        self.assertFalse(removal_gate(None))


if __name__ == "__main__":
    unittest.main()
