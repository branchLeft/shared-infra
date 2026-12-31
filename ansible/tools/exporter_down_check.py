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

Exit codes:
    0  the alert fired and the exporter is running again
    1  the alert did not fire within the window; the exporter is running again
    2  the exporter was not active before the stop; nothing was stopped
    3  the stop failed or the exporter stayed active; the exporter is running again
    4  RESTART FAILED: the exporter is still stopped; start it by hand at once
    5  interrupted; the exporter is running again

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
from collections.abc import Callable, Sequence

ALERT_NAME = "HostOrServiceDown"
# Rule for: 5m, with the 30s scrape and 30s evaluation of the estate's Prometheus,
# so the alert can fire about 6 minutes after the stop. The window allows that.
DEFAULT_WINDOW_SECONDS = 360
DEFAULT_POLL_SECONDS = 15
RESTART_ATTEMPTS = 3
RESTART_PAUSE_SECONDS = 10
COMMAND_TIMEOUT_SECONDS = 120

EXIT_FIRED = 0
EXIT_NOT_FIRED = 1
EXIT_NOT_ACTIVE = 2
EXIT_STOP_FAILED = 3
EXIT_RESTART_FAILED = 4
EXIT_INTERRUPTED = 5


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
        return subprocess.run(  # noqa: S603 - fixed argv from constants, no shell
            list(argv), capture_output=True, text=True, timeout=COMMAND_TIMEOUT_SECONDS, check=False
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


def alert_firing(prometheus_url: str, instance_host: str) -> bool:
    """True when the live Prometheus reports the alert firing for this host."""
    query = f'ALERTS{{alertname="{ALERT_NAME}",host="{instance_host}",alertstate="firing"}}'
    url = prometheus_url.rstrip("/") + "/api/v1/query?" + urllib.parse.urlencode({"query": query})
    with urllib.request.urlopen(url, timeout=15) as resp:  # noqa: S310 - http(s) checked in main
        body = json.loads(resp.read().decode("utf-8"))
    if body.get("status") != "success":
        return False
    return len(body.get("data", {}).get("result", [])) > 0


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
            print(f"query error, retrying: {type(err).__name__}", flush=True)
        if clock() >= deadline:
            return False
        pause(poll)


def restart(control: Control, clock_pause: Callable[[float], None] = time.sleep) -> bool:
    for attempt in range(1, RESTART_ATTEMPTS + 1):
        rc = control.start()
        if rc == 0 and control.is_active():
            print(f"exporter restarted (attempt {attempt})", flush=True)
            return True
        print(f"restart attempt {attempt} failed (exit {rc})", flush=True)
        if attempt < RESTART_ATTEMPTS:
            clock_pause(RESTART_PAUSE_SECONDS)
    return False


def run_check(
    control: Control,
    fired: Callable[[], bool],
    window: float,
    poll: float,
    clock: Callable[[], float] = time.monotonic,
    pause: Callable[[float], None] = time.sleep,
) -> int:
    if not control.is_active():
        print("exporter is not active before the stop; nothing was stopped", flush=True)
        return EXIT_NOT_ACTIVE
    code = EXIT_NOT_FIRED
    stop_attempted = False
    try:
        stop_attempted = True
        rc = control.stop()
        if rc != 0 or control.is_active():
            print(f"stop failed (exit {rc}) or exporter still active", flush=True)
            code = EXIT_STOP_FAILED
        else:
            print(f"exporter stopped; watching for {ALERT_NAME} (window {window:.0f}s)", flush=True)
            if watch(fired, window, poll, clock, pause):
                print(f"{ALERT_NAME} fired", flush=True)
                code = EXIT_FIRED
            else:
                print(f"{ALERT_NAME} did not fire within the window", flush=True)
                code = EXIT_NOT_FIRED
    except KeyboardInterrupt:
        code = EXIT_INTERRUPTED
    finally:
        if stop_attempted:
            if not restart(control, pause):
                print(
                    "RESTART FAILED: the exporter is still stopped. Start it by hand now.",
                    flush=True,
                )
                code = EXIT_RESTART_FAILED
    return code


def _on_sigterm(signum: int, frame: object | None) -> None:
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

    def fired() -> bool:
        return alert_firing(args.prometheus_url, args.instance_host)

    signal.signal(signal.SIGTERM, _on_sigterm)
    return run_check(control, fired, args.window, args.poll)


if __name__ == "__main__":
    sys.exit(main())
