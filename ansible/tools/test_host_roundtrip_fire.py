"""Tests for firing the timers before a capture: every side is captured after each timer's unit ran.

A timer that fires only after the first capture leaves its output on a container that has been
applied three times, and not on the control that was applied once, though the two are equal hosts.
`Engine.fire_timers` runs the unit of every stopped timer on every side before the probe, so what a
timer writes is on both or on neither. It must not hide what a newer release adds: a file the
newer release's own unit writes is named when the return left that unit behind and the control has
none. Each guarantee has a check that fails saying what read as noisy (`fail-noisy`) or as clean
(`fail-open`), and a test that breaks the mechanism and expects that check to fail. The model is
the quiet capture's (`test_host_roundtrip_quiet`); nothing here starts a container.
"""

from __future__ import annotations

import time
import unittest
from collections.abc import Mapping
from dataclasses import dataclass, field
from unittest import mock

import host_roundtrip as rt
from test_host_roundtrip_quiet import (
    SCENARIO,
    Plan,
    SimHost,
    Unit,
    captured,
    named,
)

JOB_OUTPUT = "file:/var/lib/exporter/job.prom"
NEWER_OUTPUT = "file:/var/lib/exporter/newer.prom"
WRITTEN = "file 0644 0:0"


@dataclass(frozen=True)
class OutPlan(Plan):
    """A plan whose services write a file when they run."""

    # The file each service writes when it has run.
    writes: Mapping[str, str] = field(default_factory=lambda: {"job.service": JOB_OUTPUT})
    # The services that ran before this capture's container was first looked at: a timer fired
    # during an apply.
    ran_before: tuple[str, ...] = ()
    # The service that is run by hand never finishes, or exits non-zero.
    hangs: str = ""
    fails: str = ""
    # The timers set by the wall clock (`OnCalendar=`), whose unit is not run for a capture.
    calendar: tuple[str, ...] = ()


class OutHost(SimHost):
    """A container whose services leave a file behind once they have run, by timer or by hand."""

    def __init__(self, *plans: Plan) -> None:
        super().__init__(*plans)
        self.ran: set[str] = set()

    def start(self, name: str, image: str | None = None) -> None:
        super().start(name, image)
        plan = self.plan
        self.ran = set(plan.ran_before) if isinstance(plan, OutPlan) else set()

    def finish_job(self) -> None:
        super().finish_job()
        self.ran.add("job.service")

    def answer(self, command: tuple[str, ...]) -> tuple[int, str]:
        plan = self.plan
        if (
            command[:2] == ("systemctl", "show")
            and "--property=TimersCalendar" in command
            and isinstance(plan, OutPlan)
            and command[-1] in plan.calendar
        ):
            return 0, f"Id={command[-1]}\nTimersCalendar={{ OnCalendar=daily ; next_elapse=0 }}\n"
        if command[:2] == ("systemctl", "start") and command[2].endswith(".service"):
            self.events.append(f"run {command[2]}")
            if isinstance(plan, OutPlan) and command[2] == plan.hangs:
                return rt.TIMED_OUT, f"timed out after 1s: docker {command[2]}"
            if isinstance(plan, OutPlan) and command[2] == plan.fails:
                held = self.table.get(command[2], Unit("static", "inactive", "dead"))
                self.table[command[2]] = Unit(held.enabled, "failed", "failed")
                return 1, f"Job for {command[2]} failed"
            self.ran.add(command[2])
        return super().answer(command)

    def probe(self, name: str, policy: Mapping[str, object]) -> rt.State:
        state = super().probe(name, policy)
        writes = self.plan.writes if isinstance(self.plan, OutPlan) else {}
        state |= {path: WRITTEN for service, path in writes.items() if service in self.ran}
        return state


class NeverFires(OutHost):
    """Sabotage: the timers are stopped and their units are not run, as before this change."""

    def fire_timers(self, name: str, quiet: rt.Quiet) -> None:
        return None


class HidesWhatFiringWrote(OutHost):
    """Sabotage: what a unit writes when it is run for the capture is left out of the capture."""

    def probe(self, name: str, policy: Mapping[str, object]) -> rt.State:
        state = super().probe(name, policy)
        return {
            key: value for key, value in state.items() if not key.startswith("file:/var/lib/exp")
        }


class RunsCalendarTimersToo(OutHost):
    """Sabotage: a timer set by the wall clock is run as well, as one set by time elapsed is."""

    def timer_kinds(self, name: str, timer: str) -> tuple[bool, bool]:
        return False, True


class FiresOnlyTheFirstTimer(OutHost):
    """Sabotage: only the first stopped timer's unit is run."""

    def fire_timers(self, name: str, quiet: rt.Quiet) -> None:
        super().fire_timers(name, rt.Quiet(quiet.timers[:1]))


def check_two_equal_sides_agree_whether_or_not_the_timer_fired_earlier(
    test: unittest.TestCase, engine_class: type[SimHost]
) -> None:
    """The returned container's timer fired during an apply; the control's never got the time."""
    _, returned = captured(engine_class, OutPlan(ran_before=("job.service",)))
    _, control = captured(engine_class, OutPlan())
    found = named(returned, control)
    if found:
        test.fail(
            f"fail-noisy: a timer that fired earlier on one side only made equal sides differ: "
            f"{found}"
        )


def check_a_file_the_newer_release_added_is_still_named(
    test: unittest.TestCase, engine_class: type[SimHost]
) -> None:
    """The return left the newer release's timer and unit; the control has neither."""
    left = OutPlan(
        extra_units={
            "newer.service": Unit("static", "inactive", "dead"),
            "newer.timer": Unit("enabled", "active", "waiting"),
        },
        writes={"job.service": JOB_OUTPUT, "newer.service": NEWER_OUTPUT},
        ran_before=("job.service",),
    )
    _, returned = captured(engine_class, left)
    _, control = captured(engine_class, OutPlan())
    found = named(returned, control)
    if NEWER_OUTPUT not in found:
        test.fail(f"fail-open: what the newer release's unit wrote read as clean: {found}")


def check_every_armed_timer_is_run_once_before_the_probe(
    test: unittest.TestCase, engine_class: type[SimHost]
) -> None:
    """On a returned side and the control alike, each stopped timer's unit runs before the read."""
    plan = OutPlan(extra_units={"other.timer": Unit("enabled", "active", "waiting")})
    for side in ("returned", "control"):
        engine, _ = captured(engine_class, plan)
        runs = [event for event in engine.events if event.startswith("run ")]
        if sorted(runs) != ["run job.service", "run other.service"]:
            test.fail(f"fail-noisy: the {side} side ran {runs}, not each armed timer's unit once")
        after = [i for i, event in enumerate(engine.events) if event == "capture"]
        last_run = max(i for i, event in enumerate(engine.events) if event.startswith("run "))
        if not after or last_run > after[0]:
            test.fail(f"fail-noisy: a unit ran after the {side} side was read: {engine.events}")


def check_a_timer_set_by_the_calendar_is_not_run(
    test: unittest.TestCase, engine_class: type[SimHost]
) -> None:
    """The package index refresh and the like are left to the clock: their units are not run."""
    plan = OutPlan(
        extra_units={"apt.timer": Unit("enabled", "active", "waiting")}, calendar=("apt.timer",)
    )
    engine, _ = captured(engine_class, plan)
    if "run apt.service" in engine.events:
        test.fail(
            f"fail-unsafe: the unit of a timer set by the wall clock was run: {engine.events}"
        )
    if "run job.service" not in engine.events:
        test.fail(
            f"fail-noisy: the unit of a timer set by time elapsed was not run: {engine.events}"
        )


def check_a_unit_that_never_finishes_is_not_proven(
    test: unittest.TestCase, engine_class: type[SimHost]
) -> None:
    """A unit that runs out of time refuses the capture, naming it, and the timers start again."""
    engine = engine_class(OutPlan(hangs="job.service"))
    engine.start("c")
    with mock.patch.object(time, "sleep", lambda seconds: None):
        try:
            rt.capture(engine, "c", SCENARIO)
        except rt.CaptureError as error:
            if "job.service" not in str(error):
                test.fail(f"the refusal does not name the unit that never finished: {error}")
            if engine.table["job.timer"].active != "active":
                test.fail("fail-open: a refusal left the timers stopped")
            return
    test.fail("fail-open: a capture was read though a timer's unit never finished")


def check_a_unit_that_fails_is_captured_as_failed(
    test: unittest.TestCase, engine_class: type[SimHost]
) -> None:
    """A unit that exits non-zero is state: the capture goes on and names it failed."""
    _, state = captured(engine_class, OutPlan(fails="job.service"))
    if "active=failed" not in state.get("unit:job.service", ""):
        test.fail(f"fail-open: a unit that failed was not captured as failed: {state}")


class FireTest(unittest.TestCase):
    def test_two_equal_sides_agree_whether_or_not_the_timer_fired_earlier(self) -> None:
        check_two_equal_sides_agree_whether_or_not_the_timer_fired_earlier(self, OutHost)

    def test_sabotage_units_not_run_before_the_capture_make_equal_sides_differ(self) -> None:
        # Red: without the firing, the control lacks the file the returned side's timer wrote.
        with self.assertRaisesRegex(AssertionError, "fail-noisy: a timer that fired earlier"):
            check_two_equal_sides_agree_whether_or_not_the_timer_fired_earlier(self, NeverFires)

    def test_a_file_the_newer_release_added_is_still_named(self) -> None:
        check_a_file_the_newer_release_added_is_still_named(self, OutHost)

    def test_sabotage_output_hidden_by_the_firing_reads_clean(self) -> None:
        with self.assertRaisesRegex(AssertionError, "fail-open: what the newer release's unit"):
            check_a_file_the_newer_release_added_is_still_named(self, HidesWhatFiringWrote)

    def test_every_armed_timer_is_run_once_before_the_probe_on_every_side(self) -> None:
        check_every_armed_timer_is_run_once_before_the_probe(self, OutHost)

    def test_sabotage_one_timer_run_and_the_other_not(self) -> None:
        with self.assertRaisesRegex(AssertionError, "fail-noisy: the returned side ran"):
            check_every_armed_timer_is_run_once_before_the_probe(self, FiresOnlyTheFirstTimer)

    def test_sabotage_no_timer_run_at_all(self) -> None:
        with self.assertRaisesRegex(AssertionError, "fail-noisy: the returned side ran"):
            check_every_armed_timer_is_run_once_before_the_probe(self, NeverFires)

    def test_a_timer_set_by_the_calendar_is_not_run(self) -> None:
        check_a_timer_set_by_the_calendar_is_not_run(self, OutHost)

    def test_sabotage_a_calendar_timer_run_too(self) -> None:
        with self.assertRaisesRegex(
            AssertionError, "fail-unsafe: the unit of a timer set by the wall"
        ):
            check_a_timer_set_by_the_calendar_is_not_run(self, RunsCalendarTimersToo)

    def test_a_unit_that_never_finishes_is_not_proven(self) -> None:
        check_a_unit_that_never_finishes_is_not_proven(self, OutHost)

    def test_a_unit_that_fails_is_captured_as_failed(self) -> None:
        check_a_unit_that_fails_is_captured_as_failed(self, OutHost)


if __name__ == "__main__":
    unittest.main()
