"""Unit tests for the demo reaper and the owner's stop worker units on this host.

The reaper (dist/lifecycle/reaperMain.js) frees a demo slot when a trial's term has passed or the
prospect has ended it. The stop worker (dist/lifecycle/stopMain.js) carries out the owner's stop.
Neither had a unit on the host, so no slot was ever freed. Each now has a service and a timer
copied from the lifecycle worker's pair, with the same account, mounts, environment file and gate.

The tests below read the shipped files and the role's tasks as text. They hold the units to the
lifecycle pair's controls, so a unit that drifts from them fails here.
"""

import re
import unittest
from pathlib import Path

ROLE = Path(__file__).resolve().parents[2]
FILES = ROLE / "files"
TASKS = ROLE / "tasks" / "_demo_lifecycle_worker.yml"
VARS = ROLE / "vars" / "main.yml"
HANDLERS = ROLE / "handlers" / "main.yml"

LIFECYCLE_SERVICE = FILES / "branchleft-demo-lifecycle.service"
LIFECYCLE_TIMER = FILES / "branchleft-demo-lifecycle.timer"

REAPER_SERVICE = FILES / "branchleft-demo-reaper.service"
REAPER_TIMER = FILES / "branchleft-demo-reaper.timer"
STOP_SERVICE = FILES / "branchleft-demo-stop.service"
STOP_TIMER = FILES / "branchleft-demo-stop.timer"

# (service file, timer file, entry point, container name, service name, timer name)
WORKERS = (
    (
        REAPER_SERVICE,
        REAPER_TIMER,
        "dist/lifecycle/reaperMain.js",
        "branchleft-demo-reaper",
        "branchleft-demo-reaper.service",
        "branchleft-demo-reaper.timer",
    ),
    (
        STOP_SERVICE,
        STOP_TIMER,
        "dist/lifecycle/stopMain.js",
        "branchleft-demo-stop",
        "branchleft-demo-stop.service",
        "branchleft-demo-stop.timer",
    ),
)

# The mounts the lifecycle worker is given. A new unit may be given no more than these.
LIFECYCLE_MOUNTS = (
    "/var/lib/branchleft/mail-sink",
    "/var/lib/branchleft/demo-lifecycle",
    "/etc/branchleft/demo-lifecycle/database-url",
    "/etc/branchleft/demo-lifecycle/broker-signing-key",
    "/etc/branchleft/demo-lifecycle/estate.json",
    "/etc/branchleft/demo-lifecycle/smtp-password",
    "/etc/branchleft/demo-lifecycle/arrival-accounts",
)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _service_run(text: str) -> str:
    """The docker run command of a unit, with its line continuations joined."""
    start = text.index("ExecStart=/usr/bin/docker run")
    return re.sub(r"\\\n\s*", " ", text[start:])


class ReaperUnitFilesTest(unittest.TestCase):
    def test_each_unit_file_exists(self) -> None:
        for path in (REAPER_SERVICE, REAPER_TIMER, STOP_SERVICE, STOP_TIMER):
            with self.subTest(path=path.name):
                self.assertTrue(path.is_file(), f"{path.name} is missing from files/")

    def test_each_service_runs_its_entry_point_under_the_worker_account(self) -> None:
        for service, _timer, entry, container, _svc, _tmr in WORKERS:
            with self.subTest(unit=service.name):
                run = _service_run(_read(service))
                self.assertIn(f"node {entry}", run)
                self.assertIn(f"--name {container}", run)
                self.assertIn("--user 10102:10100", run)
                self.assertIn("--read-only", run)
                self.assertIn("--cap-drop ALL", run)
                self.assertIn("no-new-privileges:true", run)
                self.assertIn("--env-file /etc/branchleft/demo-lifecycle/lifecycle.env", run)

    def test_each_service_mounts_only_what_the_lifecycle_worker_mounts(self) -> None:
        lifecycle_run = _service_run(_read(LIFECYCLE_SERVICE))
        for service, _timer, _entry, _container, _svc, _tmr in WORKERS:
            with self.subTest(unit=service.name):
                run = _service_run(_read(service))
                sources = re.findall(r"source=([^,\s]+)", run)
                self.assertTrue(sources, "the unit mounts nothing")
                for source in sources:
                    self.assertIn(f"source={source}", lifecycle_run)
                    self.assertIn(source, LIFECYCLE_MOUNTS)

    def test_each_service_is_gated_like_the_lifecycle_worker(self) -> None:
        lifecycle = _read(LIFECYCLE_SERVICE)
        for service, _timer, _entry, _container, _svc, _tmr in WORKERS:
            with self.subTest(unit=service.name):
                text = _read(service)
                conditions = re.findall(r"^ConditionPathExists=\S+$", text, re.MULTILINE)
                self.assertEqual(
                    conditions,
                    re.findall(r"^ConditionPathExists=\S+$", lifecycle, re.MULTILINE),
                )
                self.assertIn("Requires=docker.service", text)

    def test_each_timer_starts_its_own_service(self) -> None:
        for _service, timer, _entry, _container, svc, tmr in WORKERS:
            with self.subTest(unit=timer.name):
                text = _read(timer)
                self.assertIn(f"Unit={svc}", text)
                self.assertIn("OnUnitInactiveSec=60s", text)
                self.assertIn("WantedBy=timers.target", text)
                self.assertEqual(tmr, timer.name)


class ReaperUnitTasksTest(unittest.TestCase):
    def test_tasks_install_both_units_and_their_timers(self) -> None:
        tasks = _read(TASKS)
        names = {"branchleft-demo-reaper": "reaper", "branchleft-demo-stop": "stop"}
        for service, timer, _entry, _container, _svc, _tmr in WORKERS:
            label = names[service.stem]
            with self.subTest(unit=service.name):
                self.assertIn(f"src: {service.name}", tasks)
                self.assertIn(f"src: {timer.name}", tasks)
                self.assertIn(f"control_plane_{label}_service_name", tasks)
                self.assertIn(f"control_plane_{label}_timer_name", tasks)

    def test_each_timer_has_its_own_default_off_switch(self) -> None:
        defaults = _read(ROLE / "defaults" / "main.yml")
        self.assertIn("control_plane_reaper_timer_enabled: false", defaults)
        self.assertIn("control_plane_stop_timer_enabled: false", defaults)

    def test_each_timer_is_enabled_only_when_its_switch_and_the_gate_hold(self) -> None:
        for label, prefix in TIMER_TASKS.items():
            with self.subTest(timer=label):
                enable = _task_block(f"Enable and start the {prefix}")
                self.assertIn(f"control_plane_{label}_timer_enabled | ansible.builtin.bool", enable)
                self.assertIn("control_plane_lifecycle_ready | ansible.builtin.bool", enable)
                self.assertIn("control_plane_start_units | ansible.builtin.bool", enable)

    def test_each_timer_is_held_unless_its_switch_and_the_gate_hold(self) -> None:
        for label, prefix in TIMER_TASKS.items():
            with self.subTest(timer=label):
                hold = _task_block(f"Hold the {prefix}")
                self.assertIn(
                    f"not (control_plane_{label}_timer_enabled | ansible.builtin.bool"
                    " and control_plane_lifecycle_ready | ansible.builtin.bool)",
                    hold,
                )

    def test_each_timer_is_touched_only_once_its_unit_file_is_installed(self) -> None:
        for label, prefix in TIMER_TASKS.items():
            with self.subTest(timer=label):
                for block in (
                    _task_block(f"Enable and start the {prefix}"),
                    _task_block(f"Hold the {prefix}"),
                ):
                    self.assertIn(f"control_plane_{label}_timer_stat.stat.exists", block)


# The task names of each new timer's enable and hold tasks, after
# "Enable and start the" / "Hold the".
TIMER_TASKS = {
    "reaper": "demo reaper's timer",
    "stop": "owner's stop worker's timer",
}


class _TaskNotFoundError(AssertionError):
    """A task-name prefix that does not match exactly one task."""

    def __init__(self, prefix: str, found: int) -> None:
        super().__init__(f"expected one task starting {prefix!r}, found {found}")


def _task_block(prefix: str) -> str:
    """The text of the one task whose name starts with prefix.

    Raises:
        _TaskNotFoundError: when no task or more than one task has that prefix.
    """
    chunks = [c for c in _read(TASKS).split("\n- name: ") if c.startswith(prefix)]
    if len(chunks) != 1:
        raise _TaskNotFoundError(prefix, len(chunks))
    return chunks[0]


class ReaperVarsTest(unittest.TestCase):
    def test_vars_name_both_units(self) -> None:
        vars_text = _read(VARS)
        for name in (
            "control_plane_reaper_service_name: branchleft-demo-reaper.service",
            "control_plane_reaper_timer_name: branchleft-demo-reaper.timer",
            "control_plane_stop_service_name: branchleft-demo-stop.service",
            "control_plane_stop_timer_name: branchleft-demo-stop.timer",
        ):
            with self.subTest(line=name):
                self.assertIn(name, vars_text)


class ReaperHandlersTest(unittest.TestCase):
    def test_handlers_restart_each_timer_only_when_its_switch_and_the_gate_hold(self) -> None:
        handlers = _read(HANDLERS)
        for label in ("reaper", "stop"):
            with self.subTest(timer=label):
                self.assertIn(f"name: '{{{{ control_plane_{label}_timer_name }}}}'", handlers)
                self.assertIn(
                    f"control_plane_{label}_timer_enabled | ansible.builtin.bool", handlers
                )


if __name__ == "__main__":
    unittest.main()
