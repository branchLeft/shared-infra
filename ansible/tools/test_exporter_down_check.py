"""Tests for exporter_down_check.py: every path restarts the exporter after a stop attempt."""

import contextlib
import io
import signal
import subprocess
import unittest
from collections.abc import Callable
from unittest import mock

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
        self.sigint_during_start: object | None = None

    def stop(self) -> int:
        self.calls.append("stop")
        if self.stop_takes and self.stop_rc == 0:
            self.active = False
        return self.stop_rc

    def start(self) -> int:
        self.calls.append("start")
        self.sigint_during_start = signal.getsignal(signal.SIGINT)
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


def run(
    control: edc.Control,
    fired: Callable[[], bool],
    window: float = 100.0,
    ready: Callable[[], bool] = lambda: True,
) -> int:
    clock, pause = fake_clock()
    with contextlib.redirect_stdout(io.StringIO()):
        return edc.run_check(control, ready, fired, window, 10.0, clock, pause)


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

    def test_refused_stop_and_start_says_still_running(self) -> None:
        # M2: sudo refuses the stop and the start, so the exporter never stopped.
        c = FakeControl(stop_rc=1, start_rcs=[1, 1, 1])
        self.assertEqual(run(c, lambda: True), edc.EXIT_STOP_FAILED)
        self.assertTrue(c.active)

    def test_interrupt_during_watch_still_restarts(self) -> None:
        c = FakeControl()

        def boom() -> bool:
            raise KeyboardInterrupt

        self.assertEqual(run(c, boom), edc.EXIT_INTERRUPTED)
        self.assertEqual(c.calls[-1], "start")
        self.assertTrue(c.active)

    def test_restart_ignores_interrupts(self) -> None:
        # H3: a second Ctrl-C during the restart must not abort it.
        c = FakeControl()
        before = signal.getsignal(signal.SIGINT)
        run(c, lambda: True)
        self.assertEqual(c.sigint_during_start, signal.SIG_IGN)
        self.assertIs(signal.getsignal(signal.SIGINT), before)

    def test_precheck_failure_stops_nothing(self) -> None:
        # H4: the host is not up, or the alert is already firing: nothing is stopped.
        c = FakeControl()
        self.assertEqual(run(c, lambda: True, ready=lambda: False), edc.EXIT_PRECHECK_FAILED)
        self.assertEqual(c.calls, [])

    def test_precheck_query_error_stops_nothing(self) -> None:
        # M1: Prometheus unreachable before the stop must not stop the exporter.
        c = FakeControl()

        def unreachable() -> bool:
            raise ConnectionRefusedError

        self.assertEqual(run(c, lambda: True, ready=unreachable), edc.EXIT_PRECHECK_FAILED)
        self.assertEqual(c.calls, [])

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

    def test_timed_out_ssh_is_a_failed_attempt_not_a_crash(self) -> None:
        # H2: a hung ssh must count as a failed attempt, then exit 4 after the retries.
        def hung(*args: object, **kwargs: object) -> None:
            raise subprocess.TimeoutExpired(cmd="ssh", timeout=1)

        control = edc.ssh_control("host", "node_exporter.service")
        with mock.patch.object(edc.subprocess, "run", side_effect=hung) as run_mock:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertFalse(edc.restart(control, no_sleep))
        self.assertEqual(run_mock.call_count, edc.RESTART_ATTEMPTS)


class ControlSignalTests(unittest.TestCase):
    def test_main_installs_hangup_handler(self) -> None:
        # H1: a dropped session (SIGHUP) during the watch is handled like SIGTERM.
        previous = signal.getsignal(signal.SIGHUP)
        try:
            with mock.patch.object(edc, "run_check", return_value=0):
                edc.main(
                    [
                        "--control",
                        "docker",
                        "--container",
                        "x",
                        "--instance-host",
                        "h",
                        "--prometheus-url",
                        "http://127.0.0.1:9090",
                    ]
                )
            self.assertIs(signal.getsignal(signal.SIGHUP), edc._on_terminate)
        finally:
            signal.signal(signal.SIGHUP, previous)


if __name__ == "__main__":
    unittest.main()
