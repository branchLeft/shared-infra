"""Tests for the guards around firing the timers before a capture.

`Engine.fire_timers` reads, from systemd, which unit a timer starts and what sets the timer, and
then runs the unit. Each read fails closed, and what it reads decides what runs. These tests give
the model container (`test_host_roundtrip_fire`) the answers that exercise them: a timer whose
`Unit=` is not its name, a unit name that is not a unit name, a timer whose definition cannot be
read, a timer set by both the wall clock and time elapsed, a unit that takes minutes, and timers
listed out of order. Each guarantee has a check that fails saying what ran that should not
(`fail-unsafe`), what read as clean (`fail-open`) or what read as noisy (`fail-noisy`), and a test
that breaks the mechanism and expects that check to fail. Nothing here starts a container.
"""

from __future__ import annotations

import time
import unittest
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from unittest import mock

import host_roundtrip as rt
import host_roundtrip_probe as probe
from test_host_roundtrip_fire import OutHost, OutPlan
from test_host_roundtrip_quiet import SCENARIO, SimHost, Unit

ODD = "odd.timer"
WAITING = Unit("enabled", "active", "waiting")


@dataclass(frozen=True)
class GuardPlan(OutPlan):
    """A plan whose systemd answers what the guards read in an unusual way."""

    # What `show --property=Unit` prints for a timer, and the timers for which it fails.
    unit_of: Mapping[str, str] = field(default_factory=dict)
    unit_unreadable: tuple[str, ...] = ()
    # The timers set by both the wall clock and time elapsed; those whose parse cannot be read at
    # all; those for which only one of the two properties is printed.
    both: tuple[str, ...] = ()
    kinds_unreadable: tuple[str, ...] = ()
    kinds_partial: tuple[str, ...] = ()
    # The timers whose empty kind is printed as an empty value, as a systemd may print it.
    empty_printed: tuple[str, ...] = ()
    # How many seconds of the model's clock one unit run by hand takes.
    run_seconds: int = 0


class GuardHost(OutHost):
    """A container whose systemd answers as the plan says, on a clock the tests can read."""

    def __init__(self, *plans: GuardPlan) -> None:
        super().__init__(*plans)
        self.now = 0.0

    def answer(self, command: tuple[str, ...]) -> tuple[int, str]:
        plan = self.plan
        if isinstance(plan, GuardPlan):
            timer = command[-1]
            if command[:3] == ("systemctl", "show", "--property=Unit"):
                if timer in plan.unit_unreadable:
                    return 1, "Failed to get properties: Access denied"
                if timer in plan.unit_of:
                    return 0, plan.unit_of[timer] + "\n"
            if command[:2] == ("systemctl", "show") and "--property=TimersCalendar" in command:
                if timer in plan.kinds_unreadable:
                    return 1, "Failed to get properties: Access denied"
                if timer in plan.kinds_partial:
                    # Properties and no `Id`: nothing says which timer was read.
                    return 0, "TimersCalendar=\nTimersMonotonic=\n"
                if timer in plan.both:
                    return (
                        0,
                        f"Id={timer}\n"
                        "TimersMonotonic={ OnBootUSec=1min ; next_elapse=0 }\n"
                        "TimersCalendar={ OnCalendar=daily ; next_elapse=0 }\n",
                    )
                if timer in plan.empty_printed:
                    return (
                        0,
                        f"Id={timer}\nTimersMonotonic={{ OnBootUSec=1min ; next_elapse=0 }}\n"
                        "TimersCalendar=\n",
                    )
            if command[:2] == ("systemctl", "start") and command[2].endswith(".service"):
                self.now += plan.run_seconds
        return super().answer(command)


def captured_on_a_clock(engine_class: type[SimHost], *plans: GuardPlan) -> tuple[SimHost, rt.State]:
    """Capture a model container as the harness does, on the model's clock: a sleep and a unit
    run by hand move it, so a bound in seconds can be read without waiting."""
    engine = engine_class(*plans)
    engine.start("c")

    def sleep(seconds: float) -> None:
        engine.now += seconds  # type: ignore[attr-defined]

    with (
        mock.patch.object(time, "sleep", sleep),
        mock.patch.object(time, "monotonic", lambda: engine.now),  # type: ignore[attr-defined]
    ):
        return engine, rt.capture(engine, "c", SCENARIO)


def refused(engine_class: type[SimHost], plan: GuardPlan) -> tuple[SimHost, rt.CaptureError | None]:
    """Capture, and return the engine with the refusal if there was one."""
    engine = engine_class(plan)
    engine.start("c")
    with mock.patch.object(time, "sleep", lambda seconds: None):
        try:
            rt.capture(engine, "c", SCENARIO)
        except rt.CaptureError as error:
            return engine, error
    return engine, None


def runs(engine: SimHost) -> list[str]:
    """The units the harness ran by hand, in order."""
    return [event[4:] for event in engine.events if event.startswith("run ")]


def check_a_timer_with_another_unit_runs_the_named_unit(
    test: unittest.TestCase, engine_class: type[SimHost]
) -> None:
    """A timer whose `Unit=` is not its name runs the unit systemd names, and not a guess."""
    plan = GuardPlan(extra_units={ODD: WAITING}, unit_of={ODD: "worker.service"})
    engine, _ = captured_on_a_clock(engine_class, plan)
    ran = runs(engine)
    if "worker.service" not in ran or "odd.service" in ran:
        test.fail(f"fail-unsafe: the unit a timer starts was guessed from its name: {ran}")


def check_a_name_that_is_not_a_unit_is_refused(
    test: unittest.TestCase, engine_class: type[SimHost]
) -> None:
    """What systemd prints for `Unit=` is a unit name or the capture is refused, naming it."""
    plan = GuardPlan(extra_units={ODD: WAITING}, unit_of={ODD: "../etc/shadow; reboot"})
    engine, error = refused(engine_class, plan)
    if error is None:
        test.fail(f"fail-unsafe: a name that is no unit was started: {runs(engine)}")
    elif ODD not in str(error) or any("shadow" in ran for ran in runs(engine)):
        test.fail(f"the refusal does not name the timer, or the name was started: {error}")


def check_an_unreadable_unit_is_refused(
    test: unittest.TestCase, engine_class: type[SimHost]
) -> None:
    """A timer whose unit cannot be read refuses the capture and the timers start again."""
    engine, error = refused(
        engine_class, GuardPlan(extra_units={ODD: WAITING}, unit_unreadable=(ODD,))
    )
    if error is None or ODD not in str(error):
        test.fail(f"fail-open: a timer whose unit could not be read was captured: {error}")
    elif engine.table["job.timer"].active != "active":
        test.fail("fail-open: a refusal left the timers stopped")


def check_an_unreadable_definition_is_refused(
    test: unittest.TestCase, engine_class: type[SimHost], **unreadable: tuple[str, ...]
) -> None:
    """A timer whose parse cannot be read, or is partly printed, refuses the capture and runs
    nothing for it; the timers start again."""
    plan = GuardPlan(extra_units={ODD: WAITING}, **unreadable)  # type: ignore[arg-type]
    engine, error = refused(engine_class, plan)
    if error is None or ODD not in str(error):
        test.fail(f"fail-unsafe: a timer that could not be read was captured: {error}")
    elif "odd.service" in runs(engine):
        test.fail(
            f"fail-unsafe: the unit of a timer that could not be read was run: {runs(engine)}"
        )
    elif engine.table["job.timer"].active != "active":
        test.fail("fail-open: a refusal left the timers stopped")


def check_an_empty_kind_printed_empty_is_not_set(
    test: unittest.TestCase, engine_class: type[SimHost]
) -> None:
    """A kind printed with an empty value is not a kind the timer has: the timer is set by time
    elapsed only, and its unit is run."""
    engine, error = refused(
        engine_class, GuardPlan(extra_units={ODD: WAITING}, empty_printed=(ODD,))
    )
    if error is not None or "odd.service" not in runs(engine):
        test.fail(f"fail-noisy: an empty kind read as a kind: {error} {runs(engine)}")


def check_a_timer_set_by_both_is_not_proven_and_named(
    test: unittest.TestCase, engine_class: type[SimHost]
) -> None:
    """A timer set by the wall clock and by time elapsed is neither run nor ignored."""
    engine, error = refused(engine_class, GuardPlan(extra_units={ODD: WAITING}, both=(ODD,)))
    if error is None:
        test.fail(f"fail-unsafe: a timer set by both kinds was captured: {runs(engine)}")
    elif ODD not in str(error) or "wall clock" not in str(error):
        test.fail(f"the refusal does not name the timer and why: {error}")
    elif "odd.service" in runs(engine):
        test.fail("fail-unsafe: the unit of a timer set by both kinds was run")
    elif engine.table["job.timer"].active != "active":
        test.fail("fail-open: a refusal left the timers stopped")


def check_a_slow_unit_leaves_the_container_its_time_to_go_quiet(
    test: unittest.TestCase, engine_class: type[SimHost]
) -> None:
    """A unit that takes most of FIRE_SECONDS does not use up the time to go quiet."""
    seconds = rt.FIRE_SECONDS - 50
    if seconds <= rt.QUIET_SECONDS:
        test.fail("the test needs a unit slower than the time a container has to go quiet")
    try:
        captured_on_a_clock(engine_class, GuardPlan(run_seconds=seconds))
    except rt.CaptureError as error:
        test.fail(f"fail-noisy: a unit that took {seconds}s left no time to go quiet: {error}")


def check_the_units_run_in_the_order_of_the_timers_names(
    test: unittest.TestCase, engine_class: type[SimHost]
) -> None:
    """The order the units run in is the sorted names, whatever order systemd lists them in."""
    plan = GuardPlan(extra_units={"b.timer": WAITING, "a.timer": WAITING})
    engine, _ = captured_on_a_clock(engine_class, plan)
    if runs(engine) != ["a.service", "b.service", "job.service"]:
        test.fail(f"fail-noisy: the units ran in the listing's order: {runs(engine)}")


class GuessesTheUnit(GuardHost):
    """Sabotage: the unit a timer starts is taken from the timer's name."""

    def timer_target(self, name: str, timer: str) -> str:
        return timer.removesuffix(".timer") + ".service"


class TakesAnyName(GuardHost):
    """Sabotage: whatever `show` prints is started, a unit name or not."""

    def timer_target(self, name: str, timer: str) -> str:
        return (
            super()
            .docker("exec", name, "systemctl", "show", "--property=Unit", "--value", timer)[1]
            .strip()
        )


class IgnoresAnUnreadableUnit(GuardHost):
    """Sabotage: a timer whose unit cannot be read is passed over and the capture goes on."""

    def timer_target(self, name: str, timer: str) -> str:
        try:
            return super().timer_target(name, timer)
        except rt.CaptureError:
            return "job.service"


class TreatsUnreadableAsElapsed(GuardHost):
    """Sabotage: a timer whose parse cannot be read is taken to be set by time elapsed."""

    def timer_kinds(self, name: str, timer: str) -> tuple[bool, bool]:
        try:
            return super().timer_kinds(name, timer)
        except rt.CaptureError:
            return False, True


class ReadsAPrintedNameAsAKind(GuardHost):
    """Sabotage: a kind is set when its line is printed, whatever value it has."""

    def timer_kinds(self, name: str, timer: str) -> tuple[bool, bool]:
        _, out = self.docker(
            "exec", name, "systemctl", "show", "--all", "--property=Id",
            "--property=TimersCalendar", "--property=TimersMonotonic", timer,
        )  # fmt: skip
        return "TimersCalendar=" in out, "TimersMonotonic=" in out


class RunsTimersSetByBoth(GuardHost):
    """Sabotage: a timer set by both kinds is run like one set by time elapsed."""

    def timer_kinds(self, name: str, timer: str) -> tuple[bool, bool]:
        calendar, elapsed = super().timer_kinds(name, timer)
        return False, elapsed or calendar


class DeadlineBeforeFiring(GuardHost):
    """Sabotage: the time to go quiet starts before the units run, as it once did."""

    def quiesce(self, name: str, docker_mode: str = probe.MODE_AUTO) -> rt.Quiet:
        quiet = self.stop_timers(name)
        deadline = time.monotonic() + rt.QUIET_SECONDS
        self.fire_timers(name, quiet)
        polls = 0
        while True:
            reasons, marks = self.poll(name, docker_mode)
            polls = 0 if reasons else polls + 1
            if polls >= rt.QUIET_POLLS:
                return replace(quiet, containers=tuple(sorted(marks.items())))
            if time.monotonic() >= deadline:
                self.resume(name, quiet)
                late = f"{name} went quiet too late to be read twice"
                raise rt.CaptureError(late)
            time.sleep(rt.QUIET_POLL_SECONDS)


class RunsInListingOrder(GuardHost):
    """Sabotage: each timer's unit is run in the order systemd lists the timers."""

    def fire_timers(self, name: str, quiet: rt.Quiet) -> None:
        for timer in quiet.timers:
            super().fire_timers(name, rt.Quiet((timer,)))


class GuardTest(unittest.TestCase):
    def test_a_timer_with_another_unit_runs_the_named_unit(self) -> None:
        check_a_timer_with_another_unit_runs_the_named_unit(self, GuardHost)

    def test_sabotage_the_unit_guessed_from_the_timers_name(self) -> None:
        with self.assertRaisesRegex(AssertionError, "fail-unsafe: the unit a timer starts"):
            check_a_timer_with_another_unit_runs_the_named_unit(self, GuessesTheUnit)

    def test_a_name_that_is_not_a_unit_is_refused(self) -> None:
        check_a_name_that_is_not_a_unit_is_refused(self, GuardHost)

    def test_sabotage_any_name_is_started(self) -> None:
        with self.assertRaisesRegex(AssertionError, "fail-unsafe: a name that is no unit"):
            check_a_name_that_is_not_a_unit_is_refused(self, TakesAnyName)

    def test_an_unreadable_unit_is_refused(self) -> None:
        check_an_unreadable_unit_is_refused(self, GuardHost)

    def test_sabotage_an_unreadable_unit_is_passed_over(self) -> None:
        with self.assertRaisesRegex(AssertionError, "fail-open: a timer whose unit could not"):
            check_an_unreadable_unit_is_refused(self, IgnoresAnUnreadableUnit)

    def test_an_unreadable_definition_is_refused(self) -> None:
        check_an_unreadable_definition_is_refused(self, GuardHost, kinds_unreadable=(ODD,))

    def test_a_definition_with_a_property_missing_is_refused(self) -> None:
        check_an_unreadable_definition_is_refused(self, GuardHost, kinds_partial=(ODD,))

    def test_sabotage_an_unreadable_definition_is_taken_as_elapsed(self) -> None:
        with self.assertRaisesRegex(AssertionError, "fail-unsafe: a timer that could not be read"):
            check_an_unreadable_definition_is_refused(
                self, TreatsUnreadableAsElapsed, kinds_unreadable=(ODD,)
            )

    def test_an_empty_kind_printed_empty_is_not_set(self) -> None:
        check_an_empty_kind_printed_empty_is_not_set(self, GuardHost)

    def test_sabotage_a_printed_empty_kind_is_taken_as_set(self) -> None:
        with self.assertRaisesRegex(AssertionError, "fail-noisy: an empty kind read as a kind"):
            check_an_empty_kind_printed_empty_is_not_set(self, ReadsAPrintedNameAsAKind)

    def test_a_timer_set_by_both_is_not_proven_and_named(self) -> None:
        check_a_timer_set_by_both_is_not_proven_and_named(self, GuardHost)

    def test_sabotage_a_timer_set_by_both_is_run(self) -> None:
        with self.assertRaisesRegex(AssertionError, "fail-unsafe: a timer set by both kinds"):
            check_a_timer_set_by_both_is_not_proven_and_named(self, RunsTimersSetByBoth)

    def test_a_slow_unit_leaves_the_container_its_time_to_go_quiet(self) -> None:
        check_a_slow_unit_leaves_the_container_its_time_to_go_quiet(self, GuardHost)

    def test_sabotage_the_deadline_started_before_the_units_ran(self) -> None:
        with self.assertRaisesRegex(AssertionError, "fail-noisy: a unit that took"):
            check_a_slow_unit_leaves_the_container_its_time_to_go_quiet(self, DeadlineBeforeFiring)

    def test_the_units_run_in_the_order_of_the_timers_names(self) -> None:
        check_the_units_run_in_the_order_of_the_timers_names(self, GuardHost)

    def test_sabotage_the_units_run_in_the_listing_order(self) -> None:
        with self.assertRaisesRegex(AssertionError, "fail-noisy: the units ran in the listing"):
            check_the_units_run_in_the_order_of_the_timers_names(self, RunsInListingOrder)


if __name__ == "__main__":
    unittest.main()
