#!/usr/bin/env python3
"""Owner-run check that the estate's "host down" alert fires when a tenant exporter stops.

Stops one node exporter on a tenant host, watches the live Prometheus for the
HostOrServiceDown alert (hetzner/monitoring/render.ts, for: 5m), then starts the
exporter again. The start runs in every path once the stop was attempted:
success, a missed alert, a stop that failed, an interrupt (Ctrl-C, SIGTERM).

Owner command (run on a machine with ssh to the host and HTTP to Prometheus):

    python3 ansible/tools/exporter_down_check.py \\
        --control ssh --host HOST --unit node_exporter.service \\
        --instance-host HOST_LABEL --prometheus-url http://127.0.0.1:9090

The exit codes and the signal rules are in ansible/tools/README.md.

Standard library only. The docker control is for a local rehearsal, never a host.
"""

import argparse
import contextlib
import json
import signal
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator, Sequence
from types import FrameType

ALERT_NAME = "HostOrServiceDown"
# Rule for: 5m, with the 30s scrape and 30s evaluation of the estate's Prometheus,
# so the alert can fire about 6 minutes after the stop. The window allows that.
DEFAULT_WINDOW_SECONDS = 360
DEFAULT_POLL_SECONDS = 15
RESTART_ATTEMPTS = 3
RESTART_PAUSE_SECONDS = 10
COMMAND_TIMEOUT_SECONDS = 120
# The node exporter's scrape job in hetzner/monitoring/render.ts.
NODE_JOB = "node"
# A signal disposition, as signal.signal takes and returns it.
Handler = Callable[[int, FrameType | None], object] | int | None

EXIT_FIRED = 0
EXIT_NOT_FIRED = 1
EXIT_NOT_ACTIVE = 2
EXIT_STOP_FAILED = 3
EXIT_RESTART_FAILED = 4
EXIT_INTERRUPTED = 5
EXIT_PRECHECK_FAILED = 6

# Signals that end the watch (and so run the restart). SIGINT is Python's KeyboardInterrupt.
_INTERRUPT_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT)


class Control:
    """Stops, starts and reads the state of one exporter."""

    def __init__(
        self,
        stop_argv: list[str],
        start_argv: list[str],
        status_argv: list[str],
        status_active: Callable[[str], bool],
    ) -> None:
        self._stop = stop_argv
        self._start = start_argv
        self._status = status_argv
        self._active = status_active

    @staticmethod
    def _run(argv: Sequence[str]) -> "subprocess.CompletedProcess[str]":
        # Own session: a terminal's Ctrl-C reaches this process, not the ssh child.
        return subprocess.run(  # noqa: S603 - fixed argv, no shell
            list(argv),
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
            start_new_session=True,
        )

    def stop(self) -> int:
        return self._run(self._stop).returncode

    def start(self) -> int:
        return self._run(self._start).returncode

    def is_active(self) -> bool:
        done = self._run(self._status)
        return self._active(done.stdout) if done.returncode in (0, 3) else False


def ssh_control(host: str, unit: str) -> Control:
    base = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", host]
    return Control(
        stop_argv=base + ["sudo", "-n", "systemctl", "stop", unit],
        start_argv=base + ["sudo", "-n", "systemctl", "start", unit],
        status_argv=base + ["systemctl", "is-active", unit],
        status_active=lambda out: out.strip() == "active",
    )


def docker_control(container: str) -> Control:
    """Rehearsal only: a local container stands in for a tenant host."""
    return Control(
        stop_argv=["docker", "stop", container],
        start_argv=["docker", "start", container],
        status_argv=["docker", "inspect", "-f", "{{.State.Running}}", container],
        status_active=lambda out: out.strip() == "true",
    )


def _prometheus_result(prometheus_url: str, query: str) -> list[object]:
    """The result list of one instant query. A reply that is not a success is an empty list."""
    url = prometheus_url.rstrip("/") + "/api/v1/query?" + urllib.parse.urlencode({"query": query})
    with urllib.request.urlopen(url, timeout=15) as resp:  # noqa: S310 - operator-set URL
        body = json.loads(resp.read().decode("utf-8"))
    if body.get("status") != "success":
        return []
    return list(body.get("data", {}).get("result", []))


def alert_firing(prometheus_url: str, instance_host: str) -> bool:
    """True when the live Prometheus reports the alert firing for this host."""
    query = (
        f'ALERTS{{alertname="{ALERT_NAME}",host="{instance_host}",'
        f'job="{NODE_JOB}",alertstate="firing"}}'
    )
    return len(_prometheus_result(prometheus_url, query)) > 0


def watched_up(prometheus_url: str, instance_host: str) -> bool:
    """True when the watched exporter's up series exists and every one reads 1.

    An empty answer (a wrong --instance-host, or a host that is not scraped) is not up,
    so a quiet alert cannot be mistaken for a working watch.
    """
    query = f'up{{job="{NODE_JOB}",host="{instance_host}",expected_up="true"}}'
    series = _prometheus_result(prometheus_url, query)
    if not series:
        return False
    return all(
        isinstance(s, dict)
        and isinstance(s.get("value"), list)
        and len(s["value"]) == 2
        and s["value"][1] == "1"
        for s in series
    )


def watch(
    fired: Callable[[], bool],
    window: float,
    poll: float,
    clock: Callable[[], float] = time.monotonic,
    pause: Callable[[float], None] = time.sleep,
) -> bool:
    """Poll until the alert fires or the window ends. Query errors count as not yet."""
    deadline = clock() + window
    while True:
        try:
            if fired():
                return True
        except (OSError, ValueError) as err:
            _say(f"query error, retrying: {type(err).__name__}")
        if clock() >= deadline:
            return False
        pause(poll)


def _say(message: str) -> None:
    """Print one line on the restart path. Dead or closed stdout must never stop a restart."""
    with contextlib.suppress(Exception):  # output is best effort; the restart is not
        print(message, flush=True)


@contextlib.contextmanager
def _signals_ignored() -> Iterator[None]:
    previous = _ignore_interrupts()
    try:
        yield
    finally:
        restore_signal_handlers(previous)


def _ignore_interrupts() -> dict[int, Handler]:
    """Ignore the interrupt signals.

    A signal that cannot be set (not the main thread) is skipped, never fatal.
    """
    previous: dict[int, Handler] = {}
    for sig in _INTERRUPT_SIGNALS:
        try:
            previous[sig] = signal.signal(sig, signal.SIG_IGN)
        except (ValueError, OSError):
            pass
    return previous


def _start_once(control: Control) -> tuple[bool, str]:
    """One restart attempt. Any exception from ssh is a failed attempt, never a skipped restart."""
    try:
        rc = control.start()
        active = rc == 0 and control.is_active()
    except Exception as err:  # noqa: BLE001 - every failure is retried, then reported as exit 4
        return False, type(err).__name__
    if active:
        return True, ""
    return False, f"exit {rc}"


def restart(control: Control, clock_pause: Callable[[float], None] = time.sleep) -> bool:
    with _signals_ignored():
        for attempt in range(1, RESTART_ATTEMPTS + 1):
            ok, why = _start_once(control)
            if ok:
                _say(f"exporter restarted (attempt {attempt})")
                return True
            _say(f"restart attempt {attempt} failed ({why})")
            if attempt < RESTART_ATTEMPTS:
                clock_pause(RESTART_PAUSE_SECONDS)
    return False


def _still_running(control: Control) -> bool:
    """True only when the exporter is positively read as active. An unreadable state is not."""
    try:
        return control.is_active()
    except Exception:  # noqa: BLE001 - an unreadable state means we cannot say it runs
        return False


def _stop_once(control: Control) -> tuple[bool, str]:
    try:
        rc = control.stop()
        active = rc == 0 and control.is_active()
    except Exception as err:  # noqa: BLE001 - a stop that raises is a stop failure
        return False, type(err).__name__
    if rc != 0:
        return False, f"exit {rc}"
    if active:
        return False, "still active"
    return True, ""


def run_check(
    control: Control,
    fired: Callable[[], bool],
    window: float,
    poll: float,
    clock: Callable[[], float] = time.monotonic,
    pause: Callable[[float], None] = time.sleep,
    *,
    is_up: Callable[[], bool],
) -> int:
    try:
        active = control.is_active()
    except Exception as err:  # noqa: BLE001
        _say(f"cannot read the exporter state ({type(err).__name__}); nothing was stopped")
        return EXIT_PRECHECK_FAILED
    if not active:
        _say("exporter is not active before the stop; nothing was stopped")
        return EXIT_NOT_ACTIVE
    try:
        up = is_up()
    except Exception as err:  # noqa: BLE001
        _say(f"cannot read the watched up series ({type(err).__name__}); nothing was stopped")
        return EXIT_PRECHECK_FAILED
    if not up:
        _say("the watched up series is not 1 for this host; nothing was stopped")
        return EXIT_PRECHECK_FAILED
    try:
        if fired():
            _say(f"{ALERT_NAME} is already firing for this host; nothing was stopped")
            return EXIT_PRECHECK_FAILED
    except Exception as err:  # noqa: BLE001
        _say(
            f"cannot read {ALERT_NAME} before the stop ({type(err).__name__}); nothing was stopped"
        )
        return EXIT_PRECHECK_FAILED
    code = EXIT_NOT_FIRED
    stop_attempted = False
    try:
        stop_attempted = True
        ok, why = _stop_once(control)
        if not ok:
            _say(f"stop failed ({why})")
            code = EXIT_STOP_FAILED
        else:
            _say(f"exporter stopped; watching for {ALERT_NAME} (window {int(window)}s)")
            if watch(fired, window, poll, clock, pause):
                _say(f"{ALERT_NAME} fired")
                code = EXIT_FIRED
            else:
                _say(f"{ALERT_NAME} did not fire within the window")
                code = EXIT_NOT_FIRED
    except KeyboardInterrupt:
        code = EXIT_INTERRUPTED
    finally:
        if stop_attempted:
            if not restart(control, pause):
                if _still_running(control):
                    _say("the stop was refused; the exporter is still running")
                    code = EXIT_STOP_FAILED
                else:
                    _say("RESTART FAILED: the exporter is still stopped. Start it by hand now.")
                    code = EXIT_RESTART_FAILED
    return code


def _on_signal(signum: int, frame: object | None) -> None:
    raise KeyboardInterrupt


def install_signal_handlers() -> dict[int, Handler]:
    """Make SIGTERM, SIGHUP and SIGQUIT end the watch like Ctrl-C. Returns the previous handlers."""
    previous: dict[int, Handler] = {}
    for sig in _INTERRUPT_SIGNALS:
        previous[sig] = signal.signal(sig, _on_signal)
    return previous


def restore_signal_handlers(previous: dict[int, Handler]) -> None:
    for sig, handler in previous.items():
        try:
            signal.signal(sig, handler if handler is not None else signal.SIG_DFL)
        except (ValueError, OSError):
            pass


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--control", choices=("ssh", "docker"), default="ssh")
    parser.add_argument("--host", help="ssh target (control ssh)")
    parser.add_argument(
        "--unit", default="node_exporter.service", help="systemd unit (control ssh)"
    )
    parser.add_argument("--container", help="container name (control docker, rehearsal only)")
    parser.add_argument("--instance-host", required=True, help="the host label on the up series")
    parser.add_argument("--prometheus-url", required=True)
    parser.add_argument("--window", type=float, default=DEFAULT_WINDOW_SECONDS)
    parser.add_argument("--poll", type=float, default=DEFAULT_POLL_SECONDS)
    args = parser.parse_args(argv)

    if args.control == "ssh":
        if not args.host:
            parser.error("--host is required with --control ssh")
        control = ssh_control(args.host, args.unit)
    else:
        if not args.container:
            parser.error("--container is required with --control docker")
        control = docker_control(args.container)

    def fired() -> bool:
        return alert_firing(args.prometheus_url, args.instance_host)

    def is_up() -> bool:
        return watched_up(args.prometheus_url, args.instance_host)

    install_signal_handlers()
    return run_check(control, fired, args.window, args.poll, is_up=is_up)


if __name__ == "__main__":
    sys.exit(main())
