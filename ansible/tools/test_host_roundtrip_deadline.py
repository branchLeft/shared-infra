# ruff: noqa: TRY003, DOC501
"""Tests that the canary pass's deadline cannot be swallowed or disturb another timer.

The deadline is one signal. Two things could make it fail quietly: a `contextlib.suppress` that
catches the error it raises (so the pass goes on past its time, or ends for another reason than
the deadline), and a timer of an enclosing caller that it replaces and never gives back. So the
error is not a `RoundTripError`, and the deadline refuses to start inside another running timer.
Nothing here starts a container; each check says what went wrong (`fail-open`) and a test breaks
the mechanism and expects that check to fail.
"""

from __future__ import annotations

import signal
import time
import unittest
from collections.abc import Mapping, Sequence
from unittest import mock

import host_roundtrip as rt
import host_roundtrip_probe as probe
from test_host_roundtrip_canary import ModelEngine, run_model, states
from test_host_roundtrip_quiet import Plan, SimHost

DEADLINE = 0.2
HANG = 30
SITES = ("stop_timers", "quiesce_after_capture_error", "quiesce_not_quiet")


class HangsInResume(SimHost):
    """A model container whose command to start the timers again hangs, as a daemon can."""

    def resume(self, name: str, quiet: rt.Quiet) -> None:
        self.events.append("resume")
        time.sleep(HANG)


class FailsToFire(HangsInResume):
    """Sabotage-free variant: firing the timers fails, so quiesce takes its `except` path."""

    def fire_timers(self, name: str, quiet: rt.Quiet) -> None:
        raise rt.CaptureError("the timers would not fire")


def exercise(site: str) -> None:
    """Call, on a container whose `resume` hangs, the code that holds the suppressed `resume`."""
    if site == "stop_timers":
        engine: SimHost = HangsInResume(Plan(refuse_stop=True))
    elif site == "quiesce_after_capture_error":
        engine = FailsToFire()
    else:
        engine = HangsInResume(Plan(stuck=("slow.service",)))
    engine.start("c")
    with mock.patch.object(rt, "QUIET_SECONDS", 0):
        if site == "stop_timers":
            engine.stop_timers("c")
        else:
            engine.quiesce("c")


def check_a_deadline_in_a_suppressed_block_comes_out(test: unittest.TestCase, site: str) -> None:
    """The deadline that fires while `resume` hangs inside a `suppress` ends the call, as itself."""
    started = time.monotonic()
    try:
        with rt.pass_deadline(DEADLINE):
            exercise(site)
    except rt.PassDeadlineError:
        if time.monotonic() - started > HANG / 3:
            test.fail(f"the deadline did not interrupt the hung command at {site}")
        return
    except rt.RoundTripError as error:
        test.fail(f"fail-open: a deadline raised at {site} was swallowed and read as: {error}")
    test.fail(f"fail-open: a deadline raised at {site} left the call running to its end")


class Swallowed(rt.RoundTripError):
    """Sabotage: the deadline's error is one of the errors the cleanup sites suppress."""


class SuppressedBlockTest(unittest.TestCase):
    def test_a_deadline_inside_a_suppressed_block_ends_the_call(self) -> None:
        for site in SITES:
            with self.subTest(site=site):
                check_a_deadline_in_a_suppressed_block_comes_out(self, site)

    def test_sabotage_a_deadline_that_is_a_round_trip_error_is_swallowed(self) -> None:
        for site in SITES:
            with (
                self.subTest(site=site),
                mock.patch.object(rt, "PassDeadlineError", Swallowed),
                self.assertRaisesRegex(AssertionError, "fail-open: a deadline raised at"),
            ):
                check_a_deadline_in_a_suppressed_block_comes_out(self, site)

    def test_the_deadline_is_not_a_round_trip_error(self) -> None:
        self.assertFalse(issubclass(rt.PassDeadlineError, rt.RoundTripError))
        self.assertTrue(issubclass(rt.PassDeadlineError, Exception))


class InPass(ModelEngine):
    """An engine whose captures in the canary pass go through a cleanup site that hangs."""

    def __init__(self, engine_states: Sequence[rt.State], site: str) -> None:
        super().__init__(engine_states)
        self.site = site

    def quiesce(self, name: str, docker_mode: str = probe.MODE_AUTO) -> rt.Quiet:
        if self.planted:
            exercise(self.site)
        return super().quiesce(name, docker_mode)


def run_in_pass(site: str, leftover: bool) -> rt.Result:
    with mock.patch.object(rt, "CANARY_PASS_SECONDS", DEADLINE):
        return run_model(InPass(states(leftover=leftover), site))


def check_the_pass_ends_with_the_deadline(test: unittest.TestCase, site: str) -> None:
    """A real clean whose pass hangs in a suppressed block is not proven, naming the deadline."""
    result = run_in_pass(site, leftover=False)
    named = f"canary pass: ran past its deadline of {DEADLINE:g}s"
    problems = [
        (result.verdict, "not proven"),
        (result.exit_code, 3),
        (named in result.reason, True),
    ]
    for got, wanted in problems:
        if got != wanted:
            test.fail(
                f"fail-open: a deadline at {site} did not end the pass as a deadline: "
                f"{problems} {result.reason!r}"
            )


class PassTest(unittest.TestCase):
    def test_a_deadline_inside_each_suppressed_block_still_ends_the_pass(self) -> None:
        for site in SITES:
            with self.subTest(site=site):
                check_the_pass_ends_with_the_deadline(self, site)

    def test_sabotage_a_swallowed_deadline_ends_the_pass_as_something_else(self) -> None:
        for site in SITES:
            with (
                self.subTest(site=site),
                mock.patch.object(rt, "PassDeadlineError", Swallowed),
                self.assertRaisesRegex(AssertionError, "fail-open: a deadline at"),
            ):
                check_the_pass_ends_with_the_deadline(self, site)

    def test_a_real_leftover_stays_one_when_the_deadline_hits_a_suppressed_block(self) -> None:
        for site in SITES:
            with self.subTest(site=site):
                result = run_in_pass(site, leftover=True)
                self.assertEqual((result.verdict, result.exit_code), ("leftover", 1))
                self.assertIn("ran past its deadline", result.canary_reason)


def outer_alarm(signum: int, frame: object) -> None:
    """The handler of a timer the caller of the pass started."""


def check_the_deadline_refuses_to_nest(test: unittest.TestCase) -> None:
    """Started inside another running timer, the deadline refuses and touches nothing of it."""
    previous = signal.signal(signal.SIGALRM, outer_alarm)
    signal.setitimer(signal.ITIMER_REAL, HANG)
    try:
        ran: list[str] = []
        try:
            with rt.pass_deadline(1):
                ran.append("body")
        except rt.RoundTripError as error:
            if "timer" not in str(error):
                test.fail(f"the refusal does not say why: {error}")
        else:
            test.fail("fail-open: a deadline inside a running timer replaced it and went on")
        if ran:
            test.fail("fail-open: the body ran though the deadline was refused")
        remaining = signal.getitimer(signal.ITIMER_REAL)[0]
        if not 0 < remaining <= HANG:
            test.fail(f"the caller's timer was disturbed by the refusal: {remaining}")
        if signal.getsignal(signal.SIGALRM) is not outer_alarm:
            test.fail("the caller's handler was replaced by the refusal")
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


class OldDeadline:
    """Sabotage: the deadline as it was, which replaced any timer and gave back only the handler."""

    def __init__(self, seconds: float) -> None:
        self.seconds = seconds
        self.previous: object = None

    def __enter__(self) -> None:
        def expired(signum: int, frame: object) -> None:
            raise rt.PassDeadlineError(f"ran past its deadline of {self.seconds:g}s")

        self.previous = signal.signal(signal.SIGALRM, expired)
        signal.setitimer(signal.ITIMER_REAL, self.seconds)

    def __exit__(self, *exc: object) -> None:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, self.previous)  # type: ignore[arg-type]


class NestingTest(unittest.TestCase):
    def test_a_deadline_inside_a_running_timer_refuses_and_leaves_it_alone(self) -> None:
        check_the_deadline_refuses_to_nest(self)

    def test_sabotage_a_deadline_that_replaces_the_outer_timer_is_red(self) -> None:
        with (
            mock.patch.object(rt, "pass_deadline", OldDeadline),
            self.assertRaisesRegex(AssertionError, "fail-open: a deadline inside a running timer"),
        ):
            check_the_deadline_refuses_to_nest(self)

    def test_a_deadline_inside_a_deadline_refuses(self) -> None:
        with (
            self.assertRaisesRegex(rt.RoundTripError, "timer"),
            rt.pass_deadline(5),
            rt.pass_deadline(1),
        ):
            self.fail("the inner deadline ran")
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))

    def test_a_pass_run_inside_a_running_timer_is_a_canary_failure_not_a_clean(self) -> None:
        previous = signal.signal(signal.SIGALRM, outer_alarm)
        signal.setitimer(signal.ITIMER_REAL, HANG)
        try:
            clean = run_model(ModelEngine(states()))
            leftover = run_model(ModelEngine(states(leftover=True)))
            remaining = signal.getitimer(signal.ITIMER_REAL)[0]
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)
        self.assertEqual((clean.verdict, clean.exit_code), ("not proven", 3))
        self.assertIn("timer", clean.reason)
        self.assertEqual((leftover.verdict, leftover.exit_code), ("leftover", 1))
        self.assertTrue(0 < remaining <= HANG)

    def test_the_refusal_names_what_it_would_have_disturbed(self) -> None:
        mapping: Mapping[str, int] = {"outer": HANG}
        signal.setitimer(signal.ITIMER_REAL, mapping["outer"])
        try:
            with self.assertRaisesRegex(rt.RoundTripError, "already running"), rt.pass_deadline(1):
                pass
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)


if __name__ == "__main__":
    unittest.main()
