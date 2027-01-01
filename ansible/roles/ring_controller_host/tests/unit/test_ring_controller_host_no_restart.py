"""Holds the role to never restarting the ring controller unit.

The unit is a one-shot run started by its timer. A restart from an apply stops a tick already
running, starts another, and holds the apply until that tick ends. New keys and config are read by
the next tick, at its start, so no task or handler of the role may restart or reload the unit. The
scan reads the real task and handler files, and it must first find the unit's own status read, so
an empty scan cannot pass.
"""

import unittest
from pathlib import Path
from typing import cast

from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
UNIT_VARIABLE = "ring_controller_host_service_unit"
SERVICE_MODULES = frozenset(
    {"ansible.builtin.systemd_service", "ansible.builtin.systemd", "ansible.builtin.service"}
)
RESTARTING_STATES = frozenset({"restarted", "reloaded"})


def task_files() -> list[Path]:
    """Return every task and handler file of the role, in path order."""
    files: list[Path] = []
    for folder in ("tasks", "handlers"):
        files.extend(sorted((ROLE / folder).rglob("*.yml")))
    return files


def service_tasks() -> list[tuple[str, str, str]]:
    """Return (where, unit, state) for each service task or handler in the role's files."""
    found: list[tuple[str, str, str]] = []
    for path in task_files():
        loaded = YAML(typ="safe").load(path.read_text(encoding="utf-8")) or []
        for task in cast("list[dict[str, object]]", loaded):
            for module in SERVICE_MODULES:
                if module not in task:
                    continue
                arguments = cast("dict[str, object]", task[module])
                where = f"{path.relative_to(ROLE)}: {task.get('name', '')}"
                found.append(
                    (where, str(arguments.get("name", "")), str(arguments.get("state", "")))
                )
    return found


class NoRestartTests(unittest.TestCase):
    """No task or handler restarts or reloads the ring controller unit."""

    def test_the_scan_finds_the_units_status_read(self) -> None:
        # The status read names the unit by its variable and sets no state: the scan must see it.
        units = [unit for _, unit, _ in service_tasks()]
        self.assertTrue(any(UNIT_VARIABLE in unit for unit in units))

    def test_no_task_or_handler_restarts_or_reloads_the_ring_unit(self) -> None:
        offending = [
            where
            for where, unit, state in service_tasks()
            if UNIT_VARIABLE in unit and state in RESTARTING_STATES
        ]
        self.assertEqual(offending, [])


if __name__ == "__main__":
    unittest.main()
