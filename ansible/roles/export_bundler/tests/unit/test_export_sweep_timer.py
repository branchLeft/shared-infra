"""The seven-day sweep's systemd units and their switch: off by default, installed only while the
send verb is on, and the program's own `--sweep` entry they run.

The timer is the role's; the sweep it starts is the program's (`test_send_bundle.py`). Here the
role's files and tasks are read, and the program's entry is run with no host paths touched.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

import export_entry as entry
import jinja2
import yaml

ROLE = Path(__file__).resolve().parents[2]


def _vars() -> dict[str, object]:
    merged: dict[str, object] = {}
    for name in ("defaults/main.yml", "vars/main.yml"):
        loaded = yaml.safe_load((ROLE / name).read_text(encoding="utf-8"))
        merged.update(loaded)
    return merged


def _render(name: str, values: dict[str, object]) -> str:
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True)  # noqa: S701
    return env.from_string((ROLE / "templates" / name).read_text(encoding="utf-8")).render(values)


def _sweep_tasks() -> dict[str, dict[str, object]]:
    """Every task in _sweep.yml, block members included, keyed by name."""
    tasks = yaml.safe_load((ROLE / "tasks" / "_sweep.yml").read_text(encoding="utf-8"))
    found: dict[str, dict[str, object]] = {}

    def walk(items: list[dict[str, object]], inherited: object) -> None:
        for task in items:
            if "block" in task:
                walk(task["block"], task.get("when", inherited))  # type: ignore[arg-type]
                continue
            found[str(task["name"])] = {**task, "when": task.get("when", inherited)}

    walk(tasks, None)
    return found


class SweepSwitch(unittest.TestCase):
    def test_the_sweep_is_off_by_default(self) -> None:
        self.assertIs(False, _vars()["export_bundler_send_enabled"])

    def test_the_units_are_installed_only_when_the_send_verb_is_on(self) -> None:
        tasks = _sweep_tasks()
        installing = [t for n, t in tasks.items() if n.startswith(("Write", "Enable"))]
        self.assertEqual(3, len(installing))
        for task in installing:
            self.assertEqual("export_bundler_send_enabled | bool", task["when"])

    def test_the_units_are_removed_while_the_send_verb_is_off(self) -> None:
        tasks = _sweep_tasks()
        removing = [t for n, t in tasks.items() if n.startswith(("Stop", "Remove"))]
        self.assertEqual(2, len(removing))
        for task in removing:
            self.assertEqual("not (export_bundler_send_enabled | bool)", task["when"])

    def test_the_timer_is_only_enabled_by_the_install_block(self) -> None:
        tasks = _sweep_tasks()
        enable = [t for n, t in tasks.items() if n.startswith("Enable")]
        self.assertEqual(1, len(enable))
        self.assertIs(True, enable[0]["ansible.builtin.systemd"]["enabled"])  # type: ignore[index]


class SweepUnits(unittest.TestCase):
    def test_the_service_runs_the_programs_own_sweep_as_root(self) -> None:
        values = _vars()
        text = _render("export-sweep.service.j2", values)
        self.assertIn(f"ExecStart={values['export_bundler_entry_program_path']} --sweep\n", text)
        self.assertIn("User=root", text)
        self.assertIn("Type=oneshot", text)

    def test_the_timer_runs_daily_and_after_a_missed_run(self) -> None:
        text = _render("export-sweep.timer.j2", _vars())
        self.assertIn("OnCalendar=daily", text)
        self.assertIn("Persistent=true", text)
        self.assertIn("WantedBy=timers.target", text)

    def test_the_program_sweep_entry_runs_with_no_host_path_touched(self) -> None:
        with mock.patch.object(sys, "argv", ["export_entry.py", "--sweep"]):
            self.assertEqual(entry.EXIT_EXPORTED, entry.main())


if __name__ == "__main__":
    unittest.main()
