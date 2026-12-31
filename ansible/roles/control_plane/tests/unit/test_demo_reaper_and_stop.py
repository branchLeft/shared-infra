"""Unit tests for the demo stop worker and the demo reaper units (tasks/_demo_reaper_and_stop.yml).

Each unit runs one pass of a worker from the control plane's image, with the same inputs and mounts as
the demo lifecycle worker. The reaper's timer runs only when its switch is on; the stop worker's timer
runs under the lifecycle worker's condition. Each check is first shown to pass on the shipped files, then
shown to fail on a copy with that one mechanism broken.
"""

import re
import unittest
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]
from sink_support import ROLE, MAIN_TASKS

TASKS = ROLE / "tasks" / "_demo_reaper_and_stop.yml"
FILES = ROLE / "files"
LIFECYCLE_SERVICE = FILES / "branchleft-demo-lifecycle.service"
REAPER_SERVICE = FILES / "branchleft-demo-reaper.service"
REAPER_TIMER = FILES / "branchleft-demo-reaper.timer"
STOP_SERVICE = FILES / "branchleft-demo-stop.service"
STOP_TIMER = FILES / "branchleft-demo-stop.timer"

REAPER_ENABLE = "Enable and start the demo reaper's timer when its switch is on and its inputs and files are there"
REAPER_HOLD = "Hold the demo reaper's timer stopped and disabled unless its switch is on and its inputs are there"
STOP_ENABLE = "Enable and start the demo stop timer when the lifecycle worker's inputs and files are all there"
SWITCH = "    - control_plane_reaper_enabled | ansible.builtin.bool\n"
MODULE = "ansible.builtin.systemd_service"


def _tasks(text: str) -> dict[str, dict[str, Any]]:  # type: ignore[explicit-any]
    return {task["name"]: task for task in yaml.safe_load(text) if "name" in task}


def _when(task: dict[str, Any]) -> list[str]:  # type: ignore[explicit-any]
    value = task.get("when", [])
    return [value] if isinstance(value, str) else list(value)


def _reaper_runs_only_when_switched_on(tasks: dict[str, dict[str, Any]]) -> list[str]:  # type: ignore[explicit-any]
    found = []
    task = tasks.get(REAPER_ENABLE)
    if task is None:
        return ["the reaper's start task is missing"]
    if task[MODULE].get("enabled") is not True or task[MODULE].get("state") != "started":
        found.append("the reaper's start task does not enable and start the timer")
    when = _when(task)
    if not any("control_plane_reaper_enabled" in item for item in when):
        found.append("the reaper's timer runs without its switch")
    if not any("control_plane_lifecycle_ready" in item for item in when):
        found.append("the reaper's timer runs without the lifecycle inputs and files")
    return found


def _reaper_held_otherwise(tasks: dict[str, dict[str, Any]]) -> list[str]:  # type: ignore[explicit-any]
    task = tasks.get(REAPER_HOLD)
    if task is None:
        return ["the reaper's hold task is missing"]
    found = []
    if task[MODULE].get("enabled") is not False or task[MODULE].get("state") != "stopped":
        found.append("the reaper's hold task does not stop and disable the timer")
    if not any("control_plane_reaper_enabled" in item for item in _when(task)):
        found.append("the reaper's hold task ignores its switch")
    return found


def _stop_runs_under_lifecycle_condition(tasks: dict[str, dict[str, Any]]) -> list[str]:  # type: ignore[explicit-any]
    task = tasks.get(STOP_ENABLE)
    if task is None:
        return ["the stop worker's start task is missing"]
    found = []
    if task[MODULE].get("enabled") is not True or task[MODULE].get("state") != "started":
        found.append("the stop worker's start task does not enable and start the timer")
    if not any("control_plane_lifecycle_ready" in item for item in _when(task)):
        found.append("the stop worker's timer runs without the lifecycle inputs and files")
    return found


def _unit_lines(text: str) -> list[str]:
    """The lines that decide what a pass may read, mount and reach; names and comments excluded."""
    keep = ("ConditionPathExists=", "EnvironmentFile=", "Type=", "TimeoutStartSec=", "--mount ",
            "--network ", "--user ", "--read-only", "--cap-drop", "--security-opt", "--no-healthcheck",
            "--pids-limit", "--memory", "--env-file", "--pull never", "ExecStartPre=/usr/bin/docker network")
    worker = re.sub(r"branchleft-demo-(lifecycle|reaper|stop)", "WORKER", text)
    return [line.strip() for line in worker.splitlines() if line.strip().startswith(keep)]


class DemoReaperAndStopTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = TASKS.read_text(encoding="utf-8")
        self.main = MAIN_TASKS.read_text(encoding="utf-8")

    def test_the_shipped_tasks_pass(self) -> None:
        tasks = _tasks(self.text)
        self.assertEqual(_reaper_runs_only_when_switched_on(tasks), [])
        self.assertEqual(_reaper_held_otherwise(tasks), [])
        self.assertEqual(_stop_runs_under_lifecycle_condition(tasks), [])

    def test_the_tasks_are_imported_after_the_lifecycle_worker(self) -> None:
        lifecycle = self.main.index("import_tasks: _demo_lifecycle_worker.yml")
        reaper = self.main.index("import_tasks: _demo_reaper_and_stop.yml")
        self.assertGreater(reaper, lifecycle)

    def test_sabotage_the_reaper_loses_its_switch(self) -> None:
        self.assertIn(SWITCH, self.text)
        red = self.text.replace(SWITCH, "", 1)
        self.assertIn("the reaper's timer runs without its switch",
                      _reaper_runs_only_when_switched_on(_tasks(red)))

    def test_sabotage_the_stop_timer_loses_its_enable(self) -> None:
        old = (
            "    enabled: true\n    state: started\n  when:\n    - control_plane_start_units | ansible.builtin.bool\n"
            "    - control_plane_stop_timer_stat.stat.exists\n    - control_plane_lifecycle_ready"
        )
        self.assertEqual(self.text.count(old), 1)
        red = self.text.replace(old, old.replace("enabled: true", "enabled: false"), 1)
        self.assertIn("the stop worker's start task does not enable and start the timer",
                      _stop_runs_under_lifecycle_condition(_tasks(red)))

    def test_sabotage_the_hold_task_ignores_the_switch(self) -> None:
        tasks = _tasks(self.text)
        tasks[REAPER_HOLD]["when"] = [w for w in _when(tasks[REAPER_HOLD]) if "reaper_enabled" not in w]
        self.assertIn("the reaper's hold task ignores its switch", _reaper_held_otherwise(tasks))

    def test_the_units_are_the_lifecycle_units_with_their_own_entry_point(self) -> None:
        lifecycle = _unit_lines(LIFECYCLE_SERVICE.read_text(encoding="utf-8"))
        self.assertTrue(lifecycle)
        for path, entry in ((REAPER_SERVICE, "reaperMain.js"), (STOP_SERVICE, "stopMain.js")):
            text = path.read_text(encoding="utf-8")
            self.assertEqual(_unit_lines(text), lifecycle, path.name)
            self.assertIn(f"node dist/lifecycle/{entry}", text)
            self.assertNotIn("node dist/lifecycle/main.js", text)

    def test_each_unit_has_its_own_container_name(self) -> None:
        for path, name in ((REAPER_SERVICE, "branchleft-demo-reaper"), (STOP_SERVICE, "branchleft-demo-stop")):
            text = path.read_text(encoding="utf-8")
            self.assertIn(f"--name {name} ", text)
            self.assertIn(f"docker rm --force {name}\n", text)

    def test_the_timers_start_their_own_units(self) -> None:
        self.assertIn("Unit=branchleft-demo-reaper.service", REAPER_TIMER.read_text(encoding="utf-8"))
        self.assertIn("Unit=branchleft-demo-stop.service", STOP_TIMER.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
