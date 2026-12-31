"""Tests for exporter_down_check.py: every path restarts the exporter once the stop was
attempted."""

import contextlib
import io
import os
import signal
import subprocess
import unittest
from collections.abc import Callable
from unittest import mock

import exporter_down_check as edc


def _play(step: object) -> None:
    """A script step: an exception to raise, a callable to run, or None for the normal path."""
    if isinstance(step, BaseException):
        raise step
    if callable(step):
        step()


class FakeControl(edc.Control):
    def __init__(
        self,
        active: bool = True,
        stop_rc: int = 0,
        start_rcs: list[int] | None = None,
        stop_takes: bool = True,
        start_takes: bool = True,
        stop_exc: BaseException | None = None,
        start_script: list[object] | None = None,
        is_active_script: list[object] | None = None,
    ) -> None:
        self.active = active
        self.stop_rc = stop_rc
        self.start_rcs = list(start_rcs) if start_rcs is not None else [0]
        self.stop_takes = stop_takes
        self.start_takes = start_takes
        self.stop_exc = stop_exc
        self.start_script: list[object] = list(start_script or [])
        self.is_active_script: list[object] = list(is_active_script or [])
        self.calls: list[str] = []

    def stop(self) -> int:
        self.calls.append("stop")
        if self.stop_exc is not None:
            raise self.stop_exc
        if self.stop_takes and self.stop_rc == 0:
            self.active = False
        return self.stop_rc

    def start(self) -> int:
        self.calls.append("start")
        if self.start_script:
            _play(self.start_script.pop(0))
        rc = self.start_rcs.pop(0) if self.start_rcs else 1
        if rc == 0 and self.start_takes:
            self.active = True
        return rc

    def is_active(self) -> bool:
        if self.is_active_script:
            _play(self.is_active_script.pop(0))
        return self.active


def fake_clock() -> tuple[Callable[[], float], Callable[[float], None]]:
    now = [0.0]

    def clock() -> float:
        return now[0]

    def pause(seconds: float) -> None:
        now[0] += seconds

    return clock, pause


def after_precheck(then: Callable[[], bool]) -> Callable[[], bool]:
    """The alert is read once before the stop (not firing); later reads run `then`."""
    calls: list[int] = []

    def fired() -> bool:
        calls.append(1)
        if len(calls) == 1:
            return False
        return then()

    return fired


def run(
    control: edc.Control,
    fired: Callable[[], bool],
    window: float = 100.0,
    is_up: Callable[[], bool] = lambda: True,
) -> int:
    clock, pause = fake_clock()
    with contextlib.redirect_stdout(io.StringIO()):
        return edc.run_check(control, fired, window, 10.0, clock, pause, is_up=is_up)


class BrokenStream(io.StringIO):
    """A stdout whose reader has gone: every write raises, as after a hang-up or a closed pipe."""

    def write(self, s: str) -> int:
        raise BrokenPipeError(32, "Broken pipe")


def self_signal(*signums: int) -> Callable[[], None]:
    def send() -> None:
        for signum in signums:
            os.kill(os.getpid(), signum)

    return send


class SignalHandlersInstalled(unittest.TestCase):
    """Real signals are sent to this process, so the test's handlers must be the check's own."""

    def setUp(self) -> None:
        self.previous = edc.install_signal_handlers()

    def tearDown(self) -> None:
        edc.restore_signal_handlers(self.previous)


class ExporterDownCheckTests(SignalHandlersInstalled):
    def test_alert_fires_then_exporter_restarted(self) -> None:
        c = FakeControl()
        self.assertEqual(run(c, after_precheck(lambda: True)), edc.EXIT_FIRED)
        self.assertEqual(c.calls, ["stop", "start"])
        self.assertTrue(c.active)

    def test_alert_never_fires_still_restarts(self) -> None:
        c = FakeControl()
        self.assertEqual(run(c, after_precheck(lambda: False)), edc.EXIT_NOT_FIRED)
        self.assertEqual(c.calls[-1], "start")
        self.assertTrue(c.active)

    def test_not_active_before_stop_touches_nothing(self) -> None:
        c = FakeControl(active=False)
        self.assertEqual(run(c, lambda: True), edc.EXIT_NOT_ACTIVE)
        self.assertEqual(c.calls, [])

    def test_stop_failure_still_restarts(self) -> None:
        c = FakeControl(stop_rc=1)
        self.assertEqual(run(c, after_precheck(lambda: True)), edc.EXIT_STOP_FAILED)
        self.assertEqual(c.calls[-1], "start")

    def test_restart_retries_then_succeeds(self) -> None:
        c = FakeControl(start_rcs=[1, 0])
        self.assertEqual(run(c, after_precheck(lambda: True)), edc.EXIT_FIRED)
        self.assertEqual(c.calls, ["stop", "start", "start"])

    def test_restart_failure_is_loud_exit_four(self) -> None:
        c = FakeControl(start_rcs=[1, 1, 1])
        self.assertEqual(run(c, after_precheck(lambda: True)), edc.EXIT_RESTART_FAILED)
        self.assertEqual(c.calls.count("start"), edc.RESTART_ATTEMPTS)
        self.assertFalse(c.active)

    def test_interrupt_during_watch_still_restarts(self) -> None:
        c = FakeControl()

        def boom() -> bool:
            raise KeyboardInterrupt

        self.assertEqual(run(c, after_precheck(boom)), edc.EXIT_INTERRUPTED)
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

    # High 1: an exception from a restart attempt is a failed attempt, never a skipped restart.

    def test_start_timeout_is_a_failed_attempt_and_retried(self) -> None:
        c = FakeControl(start_script=[subprocess.TimeoutExpired("ssh", 120), None])
        self.assertEqual(run(c, after_precheck(lambda: True)), edc.EXIT_FIRED)
        self.assertEqual(c.calls, ["stop", "start", "start"])
        self.assertTrue(c.active)

    def test_is_active_error_during_restart_is_a_failed_attempt(self) -> None:
        c = FakeControl(start_rcs=[0, 0], is_active_script=[None, None, OSError("ssh gone")])
        self.assertEqual(run(c, after_precheck(lambda: True)), edc.EXIT_FIRED)
        self.assertEqual(c.calls.count("start"), 2)
        self.assertTrue(c.active)

    def test_restart_always_raising_ends_exit_four_without_traceback(self) -> None:
        c = FakeControl(start_script=[OSError("a"), OSError("b"), OSError("c")])
        self.assertEqual(run(c, after_precheck(lambda: True)), edc.EXIT_RESTART_FAILED)
        self.assertEqual(c.calls.count("start"), edc.RESTART_ATTEMPTS)
        self.assertFalse(c.active)

    # High 2: SIGHUP and SIGQUIT (and SIGTERM) interrupt the watch, which still restarts.

    def test_sighup_during_watch_still_restarts(self) -> None:
        c = FakeControl()
        send = self_signal(signal.SIGHUP)
        self.assertEqual(run(c, after_precheck(lambda: (send(), False)[1])), edc.EXIT_INTERRUPTED)
        self.assertEqual(c.calls[-1], "start")
        self.assertTrue(c.active)

    def test_sigquit_during_watch_still_restarts(self) -> None:
        c = FakeControl()
        send = self_signal(signal.SIGQUIT)
        self.assertEqual(run(c, after_precheck(lambda: (send(), False)[1])), edc.EXIT_INTERRUPTED)
        self.assertEqual(c.calls[-1], "start")
        self.assertTrue(c.active)

    def test_sigterm_during_watch_still_restarts(self) -> None:
        c = FakeControl()
        send = self_signal(signal.SIGTERM)
        self.assertEqual(run(c, after_precheck(lambda: (send(), False)[1])), edc.EXIT_INTERRUPTED)
        self.assertEqual(c.calls[-1], "start")
        self.assertTrue(c.active)

    # High 3: a second Ctrl-C or SIGTERM during the restart does not abort it.

    def test_second_signal_during_restart_does_not_abort_it(self) -> None:
        send = self_signal(signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        c = FakeControl(start_script=[send])
        self.assertEqual(run(c, after_precheck(lambda: True)), edc.EXIT_FIRED)
        self.assertEqual(c.calls, ["stop", "start"])
        self.assertTrue(c.active)

    def test_ctrl_c_during_restart_does_not_abort_it(self) -> None:
        c = FakeControl()

        def boom() -> bool:
            raise KeyboardInterrupt

        send = self_signal(signal.SIGINT)
        c.start_script = [send]
        self.assertEqual(run(c, after_precheck(boom)), edc.EXIT_INTERRUPTED)
        self.assertEqual(c.calls, ["stop", "start"])
        self.assertTrue(c.active)

    def test_check_runs_ssh_in_its_own_session(self) -> None:
        with mock.patch.object(subprocess, "run") as run_mock:
            run_mock.return_value = subprocess.CompletedProcess([], 0, "active\n", "")
            edc.ssh_control("host", "node_exporter.service").is_active()
        self.assertTrue(run_mock.call_args.kwargs.get("start_new_session"))

    # Medium 4: a stop that raises is a stop failure (exit 3), not a traceback.

    def test_stop_timeout_is_stop_failed_and_restarts(self) -> None:
        c = FakeControl(stop_exc=subprocess.TimeoutExpired("ssh", 120))
        self.assertEqual(run(c, after_precheck(lambda: True)), edc.EXIT_STOP_FAILED)
        self.assertEqual(c.calls[-1], "start")
        self.assertTrue(c.active)

    # Medium 5: the alert must be quiet before the stop, and is read for the node job only.

    def test_alert_already_firing_before_stop_touches_nothing(self) -> None:
        c = FakeControl()
        self.assertEqual(run(c, lambda: True), edc.EXIT_PRECHECK_FAILED)
        self.assertEqual(c.calls, [])

    def test_alert_unreadable_before_stop_touches_nothing(self) -> None:
        c = FakeControl()

        def unreadable() -> bool:
            raise OSError

        self.assertEqual(run(c, unreadable), edc.EXIT_PRECHECK_FAILED)
        self.assertEqual(c.calls, [])

    def test_alert_query_matches_node_job_only(self) -> None:
        seen: list[str] = []

        class Resp(io.BytesIO):
            def __enter__(self) -> "Resp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

        def fake_urlopen(url: str, timeout: float) -> Resp:
            seen.append(url)
            return Resp(b'{"status": "success", "data": {"result": []}}')

        with mock.patch("urllib.request.urlopen", fake_urlopen):
            self.assertFalse(edc.alert_firing("http://prom:9090", "ops1"))
        self.assertIn("job%3D%22node%22", seen[0])

    # High (review of 009b6abd9): a failing output stream must not stop the restart.

    def test_broken_stdout_still_retries_and_restarts(self) -> None:
        c = FakeControl(start_script=[OSError("first start fails")])
        clock, pause = fake_clock()
        with contextlib.redirect_stdout(BrokenStream()):
            code = edc.run_check(c, after_precheck(lambda: True), 100.0, 10.0, clock, pause)
        self.assertEqual(code, edc.EXIT_FIRED)
        self.assertEqual(c.calls.count("start"), 2)
        self.assertTrue(c.active)

    # Medium (review of 009b6abd9): the watched up series must read 1 before the stop.

    def test_watched_series_not_up_before_stop_touches_nothing(self) -> None:
        c = FakeControl()
        self.assertEqual(run(c, lambda: False, is_up=lambda: False), edc.EXIT_PRECHECK_FAILED)
        self.assertEqual(c.calls, [])

    def test_watched_series_unreadable_before_stop_touches_nothing(self) -> None:
        c = FakeControl()

        def unreadable() -> bool:
            raise OSError

        self.assertEqual(run(c, lambda: False, is_up=unreadable), edc.EXIT_PRECHECK_FAILED)
        self.assertEqual(c.calls, [])

    def test_watched_up_reads_one_for_this_host_only(self) -> None:
        class Resp(io.BytesIO):
            def __enter__(self) -> "Resp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

        def answer(body: bytes) -> Callable[[str, float], Resp]:
            def fake_urlopen(url: str, timeout: float) -> Resp:
                self.assertIn("expected_up%3D%22true%22", url)
                return Resp(body)

            return fake_urlopen

        up = b'{"status": "success", "data": {"result": [{"value": [1, "1"]}]}}'
        down = b'{"status": "success", "data": {"result": [{"value": [1, "0"]}]}}'
        empty = b'{"status": "success", "data": {"result": []}}'
        with mock.patch("urllib.request.urlopen", answer(up)):
            self.assertTrue(edc.watched_up("http://prom:9090", "app-t1"))
        with mock.patch("urllib.request.urlopen", answer(down)):
            self.assertFalse(edc.watched_up("http://prom:9090", "app-t1"))
        with mock.patch("urllib.request.urlopen", answer(empty)):
            self.assertFalse(edc.watched_up("http://prom:9090", "appt1"))


class SignalHandlerTests(unittest.TestCase):
    def test_install_and_restore_round_trip(self) -> None:
        before = {
            sig: signal.getsignal(sig) for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT)
        }
        previous = edc.install_signal_handlers()
        try:
            self.assertIs(signal.getsignal(signal.SIGHUP), edc._on_signal)
        finally:
            edc.restore_signal_handlers(previous)
        for sig, handler in before.items():
            self.assertEqual(signal.getsignal(sig), handler)


if __name__ == "__main__":
    unittest.main()
