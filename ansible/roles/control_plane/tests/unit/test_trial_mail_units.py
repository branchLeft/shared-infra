"""Unit tests for the trial reminder and the trial ended notice units on this host.

The reminder (dist/lifecycle/reminderMain.js) and the ended notice (dist/lifecycle/endedMain.js) are
two passes of the platform's lifecycle code. Their entry points name their timers outside the
platform repository, and nothing on the host ran them. Each now has a service and a timer copied
from the demo reaper's pair: the same account, sink mount, environment file and gate, and its own
switch. Neither joins the trial broker network, gets the broker signing key or mounts the state
directory: neither pass needs them. The tests read the shipped files and the role's tasks as text.
"""

import re
import unittest

from test_demo_reaper_units import (
    HANDLERS,
    LIFECYCLE_MOUNTS,
    LIFECYCLE_SERVICE,
    ROLE,
    TASKS,
    VARS,
    _read,
    _service_run,
)

FILES = ROLE / "files"
DEFAULTS = ROLE / "defaults" / "main.yml"

# (service file, timer file, entry point, container name, service name, timer name, switch name)
TRIAL_WORKERS = (
    (
        FILES / "branchleft-trial-reminder.service",
        FILES / "branchleft-trial-reminder.timer",
        "dist/lifecycle/reminderMain.js",
        "branchleft-trial-reminder",
        "branchleft-trial-reminder.service",
        "branchleft-trial-reminder.timer",
        "control_plane_trial_reminder_timer_enabled",
    ),
    (
        FILES / "branchleft-trial-ended.service",
        FILES / "branchleft-trial-ended.timer",
        "dist/lifecycle/endedMain.js",
        "branchleft-trial-ended",
        "branchleft-trial-ended.service",
        "branchleft-trial-ended.timer",
        "control_plane_trial_ended_timer_enabled",
    ),
)


class TrialMailUnitFilesTest(unittest.TestCase):
    def test_each_unit_file_exists(self) -> None:
        for service, timer, *_ in TRIAL_WORKERS:
            for path in (service, timer):
                with self.subTest(path=path.name):
                    self.assertTrue(path.is_file(), f"{path.name} is missing from files/")

    def test_each_service_runs_its_entry_point_under_the_worker_account(self) -> None:
        for service, _timer, entry, container, *_ in TRIAL_WORKERS:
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
        for service, *_ in TRIAL_WORKERS:
            with self.subTest(unit=service.name):
                run = _service_run(_read(service))
                sources = re.findall(r"source=([^,\s]+)", run)
                self.assertTrue(sources, "the unit mounts nothing")
                for source in sources:
                    self.assertIn(f"source={source}", lifecycle_run)
                    self.assertIn(source, LIFECYCLE_MOUNTS)

    def test_no_unit_joins_the_broker_network_or_is_given_the_signing_key(self) -> None:
        for service, *_ in TRIAL_WORKERS:
            with self.subTest(unit=service.name):
                text = _read(service)
                networks = re.findall(r"--network (\S+)", _service_run(text))
                self.assertEqual(networks, ["control-plane_default"])
                self.assertNotIn("network inspect", text)
                self.assertNotIn("broker-signing-key", text)
                self.assertNotIn("/var/lib/demo-lifecycle", text)

    def test_each_service_is_gated_like_the_lifecycle_worker(self) -> None:
        lifecycle = _read(LIFECYCLE_SERVICE)
        for service, *_ in TRIAL_WORKERS:
            with self.subTest(unit=service.name):
                text = _read(service)
                # The key is the one condition the trial units leave out: they are not given it.
                expected = [
                    line
                    for line in re.findall(r"^ConditionPathExists=\S+$", lifecycle, re.MULTILINE)
                    if "broker-signing-key" not in line
                ]
                found = re.findall(r"^ConditionPathExists=\S+$", text, re.MULTILINE)
                self.assertEqual(found, expected)
                self.assertIn("Requires=docker.service", text)

    def test_each_timer_starts_its_own_service(self) -> None:
        for _service, timer, _entry, _container, svc, _tmr, _switch in TRIAL_WORKERS:
            with self.subTest(unit=timer.name):
                text = _read(timer)
                self.assertIn(f"Unit={svc}", text)
                self.assertIn("OnUnitInactiveSec=60s", text)
                self.assertIn("WantedBy=timers.target", text)


class TrialMailUnitTasksTest(unittest.TestCase):
    def test_tasks_install_both_units_and_their_timers(self) -> None:
        tasks = _read(TASKS)
        for service, timer, *_ in TRIAL_WORKERS:
            with self.subTest(unit=service.name):
                self.assertIn(f"src: {service.name}", tasks)
                self.assertIn(f"src: {timer.name}", tasks)

    def test_each_timer_has_its_own_switch_in_defaults(self) -> None:
        defaults = _read(DEFAULTS)
        self.assertIn("control_plane_trial_reminder_timer_enabled: false", defaults)
        self.assertIn("control_plane_trial_ended_timer_enabled: false", defaults)

    def test_each_timer_is_enabled_only_when_its_switch_and_the_gate_hold(self) -> None:
        tasks = _read(TASKS)
        for *_, switch in TRIAL_WORKERS:
            with self.subTest(switch=switch):
                chunks = [
                    c
                    for c in tasks.split("\n- name: ")
                    if f"{switch} | ansible" in c and "enabled: true" in c
                ]
                self.assertEqual(len(chunks), 1)
                self.assertIn("control_plane_lifecycle_ready | ansible.builtin.bool", chunks[0])
                self.assertIn("control_plane_start_units | ansible.builtin.bool", chunks[0])

    def test_each_timer_is_held_unless_its_switch_and_the_gate_hold(self) -> None:
        tasks = _read(TASKS)
        for *_, switch in TRIAL_WORKERS:
            with self.subTest(switch=switch):
                gate = "control_plane_lifecycle_ready | ansible.builtin.bool"
                self.assertIn(f"not ({switch} | ansible.builtin.bool and {gate})", tasks)


class TrialMailVarsAndHandlersTest(unittest.TestCase):
    def test_vars_name_both_units(self) -> None:
        vars_text = _read(VARS)
        for name in (
            "control_plane_trial_reminder_service_name: branchleft-trial-reminder.service",
            "control_plane_trial_reminder_timer_name: branchleft-trial-reminder.timer",
            "control_plane_trial_ended_service_name: branchleft-trial-ended.service",
            "control_plane_trial_ended_timer_name: branchleft-trial-ended.timer",
        ):
            with self.subTest(line=name):
                self.assertIn(name, vars_text)

    def test_handlers_restart_each_timer_only_when_its_switch_and_the_gate_hold(self) -> None:
        handlers = _read(HANDLERS)
        for label in ("trial_reminder", "trial_ended"):
            with self.subTest(timer=label):
                self.assertIn(f"name: '{{{{ control_plane_{label}_timer_name }}}}'", handlers)
                self.assertIn(
                    f"control_plane_{label}_timer_enabled | ansible.builtin.bool", handlers
                )


if __name__ == "__main__":
    unittest.main()
