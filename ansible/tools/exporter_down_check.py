#!/usr/bin/env python3
"""Owner-run check that the estate's "host down" alert fires when a tenant exporter stops.

Checks the live Prometheus first (the host is up and nothing is already firing for
it), then stops one node exporter on a tenant host, watches for the HostOrServiceDown
alert (hetzner/monitoring/render.ts, for: 5m), then starts the exporter again. Once a
stop was attempted the start runs in every path: success, a missed alert, a stop that
failed, an interrupt (Ctrl-C, SIGTERM, SIGHUP). Signals are ignored while restarting.

Owner command (run on a machine with ssh to the host and HTTP to Prometheus):

    python3 ansible/tools/exporter_down_check.py \\
        --control ssh --host HOST --unit node_exporter.service \\
        --instance-host HOST_LABEL --prometheus-url http://127.0.0.1:9090

Exit codes:
    0  the alert fired and the exporter is running again
    1  the alert did not fire within the window; the exporter is running again
    2  the exporter was not active before the stop; nothing was stopped
    3  the stop failed or the exporter stayed active; the exporter is running again
    4  RESTART FAILED: the exporter is still stopped; start it by hand at once
    5  interrupted; the exporter is running again
    6  the pre-stop Prometheus check failed (host not up, alert already firing, or query
       error); nothing was stopped

Standard library only. The docker control is for a local rehearsal, never a host.
"""

import argparse
import json
import signal
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager

ALERT_NAME = "HostOrServiceDown"
# Rule for: 5m, with the 30s scrape and 30s evaluation of the estate's Prometheus,
# so the alert can fire about 6 minutes after the stop. The window allows that.
DEFAULT_WINDOW_SECONDS = 360
DEFAULT_POLL_SECONDS = 15
RESTART_ATTEMPTS = 3
RESTART_PAUSE_SECONDS = 10
COMMAND_TIMEOUT_SECONDS = 120
# A failed command (timeout, OS error) is reported as this return code, never raised.
COMMAND_FAILED_RC = -1

EXIT_FIRED = 0
EXIT_NOT_FIRED = 1
EXIT_NOT_ACTIVE = 2
EXIT_STOP_FAILED = 3
EXIT_RESTART_FAILED = 4
EXIT_INTERRUPTED = 5
EXIT_PRECHECK_FAILED = 6

RESTART_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def _say(message: str) -> None:
    """Print, but a closed terminal must never abort the restart."""
    try:
        print(message, flush=True)
    except OSError:
        pass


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
        try:
            return subprocess.run(  # noqa: S603 - fixed argv from constants, no shell
                list(argv),
                capture_output=True,
                text=True,
                timeout=COMMAND_TIMEOUT_SECONDS,
                check=False,
                start_new_session=True,  # a terminal's signals do not reach the ssh child
            )
        except (OSError, subprocess.SubprocessError) as err:
            return subprocess.CompletedProcess(list(argv), COMMAND_FAILED_RC, "", str(err))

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


def prom_query(prometheus_url: str, query: str) -> list[object]:
    """Run an instant query.

    Raises:
        OSError: the request failed.
        ValueError: the reply was not a successful query result.
    """
    url = prometheus_url.rstrip("/") + "/api/v1/query?" + urllib.parse.urlencode({"query": query})
    with urllib.request.urlopen(url, timeout=15) as resp:  # noqa: S310 - http(s) checked in main
        body = json.loads(resp.read().decode("utf-8"))
    if body.get("status") != "success":
        raise ValueError(body.get("status"))
    result: list[object] = body.get("data", {}).get("result", [])
    return result


def alert_firing(prometheus_url: str, instance_host: str) -> bool:
    """True when the live Prometheus reports the alert firing for this host."""
    query = f'ALERTS{{alertname="{ALERT_NAME}",host="{instance_host}",alertstate="firing"}}'
    return len(prom_query(prometheus_url, query)) > 0


def ready_to_stop(prometheus_url: str, instance_host: str) -> bool:
    """True only when the host is up and nothing is already firing for it.

    Raises on a query error: the caller then stops nothing.
    """
    up = prom_query(prometheus_url, f'up{{host="{instance_host}",job="node"}} == 1')
    if not up:
        _say(f"precheck: up{{host={instance_host}}} is not 1; nothing was stopped")
        return False
    if alert_firing(prometheus_url, instance_host):
        _say(f"precheck: {ALERT_NAME} already firing for {instance_host}; nothing was stopped")
        return False
    return True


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


def restart(control: Control, clock_pause: Callable[[float], None] = time.sleep) -> bool:
    for attempt in range(1, RESTART_ATTEMPTS + 1):
        rc = control.start()
        if rc == 0 and control.is_active():
            _say(f"exporter restarted (attempt {attempt})")
            return True
        _say(f"restart attempt {attempt} failed (exit {rc})")
        if attempt < RESTART_ATTEMPTS:
            clock_pause(RESTART_PAUSE_SECONDS)
    return False


@contextmanager
def _signals_ignored() -> Iterator[None]:
    """Ignore interrupts and hangups while the exporter is being restarted."""
    previous: list[tuple[signal.Signals, signal._HANDLER]] = []
    try:
        for sig in RESTART_SIGNALS:
            previous.append((sig, signal.signal(sig, signal.SIG_IGN)))
    except ValueError:  # not the main thread: signals cannot be changed here
        pass
    try:
        yield
    finally:
        for sig, handler in previous:
            signal.signal(sig, handler)


def run_check(
    control: Control,
    ready: Callable[[], bool],
    fired: Callable[[], bool],
    window: float,
    poll: float,
    clock: Callable[[], float] = time.monotonic,
    pause: Callable[[float], None] = time.sleep,
) -> int:
    if not control.is_active():
        _say("exporter is not active before the stop; nothing was stopped")
        return EXIT_NOT_ACTIVE
    try:
        proceed = ready()
    except (OSError, ValueError) as err:
        _say(f"precheck query error ({type(err).__name__}); nothing was stopped")
        proceed = False
    if not proceed:
        return EXIT_PRECHECK_FAILED
    code = EXIT_NOT_FIRED
    stop_attempted = False
    try:
        stop_attempted = True
        rc = control.stop()
        if rc != 0 or control.is_active():
            _say(f"stop failed (exit {rc}) or exporter still active")
            code = EXIT_STOP_FAILED
        else:
            _say(f"exporter stopped; watching for {ALERT_NAME} (window {window:.0f}s)")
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
            with _signals_ignored():
                restarted = restart(control, pause)
                if not restarted:
                    if control.is_active():
                        _say("the stop was refused; the exporter is still running")
                        code = EXIT_STOP_FAILED
                    else:
                        _say("RESTART FAILED: the exporter is still stopped. Start it by hand now.")
                        code = EXIT_RESTART_FAILED
    return code


def _on_terminate(signum: int, frame: object | None) -> None:
    raise KeyboardInterrupt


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
    if not args.prometheus_url.startswith(("http://", "https://")):
        parser.error("--prometheus-url must start with http:// or https://")

    if args.control == "ssh":
        if not args.host:
            parser.error("--host is required with --control ssh")
        control = ssh_control(args.host, args.unit)
    else:
        if not args.container:
            parser.error("--container is required with --control docker")
        control = docker_control(args.container)

    def ready() -> bool:
        return ready_to_stop(args.prometheus_url, args.instance_host)

    def fired() -> bool:
        return alert_firing(args.prometheus_url, args.instance_host)

    signal.signal(signal.SIGTERM, _on_terminate)
    signal.signal(signal.SIGHUP, _on_terminate)
    return run_check(control, ready, fired, args.window, args.poll)


if __name__ == "__main__":
    sys.exit(main())
