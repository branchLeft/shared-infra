"""Tests for exporter_down_check.py: every path restarts the exporter after a stop attempt."""

import contextlib
import io
import unittest
from collections.abc import Callable

import exporter_down_check as edc


class FakeControl(edc.Control):
    def __init__(
        self,
        active: bool = True,
        stop_rc: int = 0,
        start_rcs: list[int] | None = None,
        stop_takes: bool = True,
        start_takes: bool = True,
    ) -> None:
        self.active = active
        self.stop_rc = stop_rc
        self.start_rcs = list(start_rcs) if start_rcs is not None else [0]
        self.stop_takes = stop_takes
        self.start_takes = start_takes
        self.calls: list[str] = []

    def stop(self) -> int:
        self.calls.append("stop")
        if self.stop_takes and self.stop_rc == 0:
            self.active = False
        return self.stop_rc

    def start(self) -> int:
        self.calls.append("start")
        rc = self.start_rcs.pop(0) if self.start_rcs else 1
        if rc == 0 and self.start_takes:
            self.active = True
        return rc

    def is_active(self) -> bool:
        return self.active


def no_sleep(_: float) -> None:
    return None


def fake_clock() -> tuple[Callable[[], float], Callable[[float], None]]:
    now = [0.0]

    def clock() -> float:
        return now[0]

    def pause(seconds: float) -> None:
        now[0] += seconds

    return clock, pause


def run(control: edc.Control, fired: Callable[[], bool], window: float = 100.0) -> int:
    clock, pause = fake_clock()
    with contextlib.redirect_stdout(io.StringIO()):
        return edc.run_check(control, fired, window, 10.0, clock, pause)


class ExporterDownCheckTests(unittest.TestCase):
    def test_alert_fires_then_exporter_restarted(self) -> None:
        c = FakeControl()
        self.assertEqual(run(c, lambda: True), edc.EXIT_FIRED)
        self.assertEqual(c.calls, ["stop", "start"])
        self.assertTrue(c.active)

    def test_alert_never_fires_still_restarts(self) -> None:
        c = FakeControl()
        self.assertEqual(run(c, lambda: False), edc.EXIT_NOT_FIRED)
        self.assertEqual(c.calls[-1], "start")
        self.assertTrue(c.active)

    def test_not_active_before_stop_touches_nothing(self) -> None:
        c = FakeControl(active=False)
        self.assertEqual(run(c, lambda: True), edc.EXIT_NOT_ACTIVE)
        self.assertEqual(c.calls, [])

    def test_stop_failure_still_restarts(self) -> None:
        c = FakeControl(stop_rc=1)
        self.assertEqual(run(c, lambda: True), edc.EXIT_STOP_FAILED)
        self.assertEqual(c.calls[-1], "start")

    def test_restart_retries_then_succeeds(self) -> None:
        c = FakeControl(start_rcs=[1, 0])
        self.assertEqual(run(c, lambda: True), edc.EXIT_FIRED)
        self.assertEqual(c.calls, ["stop", "start", "start"])

    def test_restart_failure_is_loud_exit_four(self) -> None:
        c = FakeControl(start_rcs=[1, 1, 1])
        self.assertEqual(run(c, lambda: True), edc.EXIT_RESTART_FAILED)
        self.assertEqual(c.calls.count("start"), edc.RESTART_ATTEMPTS)
        self.assertFalse(c.active)

    def test_interrupt_during_watch_still_restarts(self) -> None:
        c = FakeControl()

        def boom() -> bool:
            raise KeyboardInterrupt

        self.assertEqual(run(c, boom), edc.EXIT_INTERRUPTED)
        self.assertEqual(c.calls[-1], "start")
        self.assertTrue(c.active)

    def test_watch_query_error_is_retried_until_window(self) -> None:
        clock, pause = fake_clock()
        attempts: list[int] = []

        def flaky() -> bool:
            attempts.append(1)
            if len(attempts) < 3:
                raise OSError("down")
            return True

        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(edc.watch(flaky, 100.0, 10.0, clock, pause))
        self.assertEqual(len(attempts), 3)


if __name__ == "__main__":
    unittest.main()
