#!/usr/bin/python3
"""Write the erasure-late gauges: how many erasure requests wait, and the oldest one's request time.

Runs the console's own read inside its container (docker exec, an argument list, no shell):
`node dist/erasure/waitingMain.js`. That prints one JSON line on standard output, for example

    {"waiting": 3, "oldest_requested_at": 1797000000}

and omits "oldest_requested_at" when nothing waits. It replaces one .prom file atomically in the
node_exporter textfile directory, with these gauges:

    branchleft_erasure_waiting
    branchleft_erasure_oldest_requested_timestamp_seconds   (only while something waits)
    branchleft_erasure_waiting_last_success_timestamp_seconds

Any failure leaves the file exactly as it was, so the stale alert fires. A failed read never writes
a zero. The program prints the reason without the console's answer and without any secret, and
exits 1. The program runs as root from a systemd timer.
"""

from __future__ import annotations

import argparse
import enum
import json
import os
import subprocess  # noqa: S404 (argument lists only, fixed programs)
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Final

DEFAULT_OUTPUT: Final = "/var/lib/branchleft/backup-worker-exporter/branchleft_erasure_waiting.prom"
DEFAULT_CONTAINER: Final = "control-plane-console-1"
DOCKER: Final = "/usr/bin/docker"
# The console's read, run from its working directory inside the container.
CONSOLE_COMMAND: Final = ("node", "dist/erasure/waitingMain.js")
TIMEOUT_SECONDS: Final = 20
WAITING_NAME: Final = "branchleft_erasure_waiting"
OLDEST_NAME: Final = "branchleft_erasure_oldest_requested_timestamp_seconds"
SUCCESS_NAME: Final = "branchleft_erasure_waiting_last_success_timestamp_seconds"

Runner = Callable[[Sequence[str]], "subprocess.CompletedProcess[str]"]


class Reason(enum.Enum):
    """Why a run changed nothing. No text here holds the console's answer or a secret."""

    NOT_RUN = "the console container could not be asked"
    TIMED_OUT = "the console did not answer within 20 seconds"
    FAILED = "the console refused the read, or its container is not running"
    NOT_ONE_LINE = "the console did not print one line"
    NOT_A_REPORT = "the console's line was not the expected report"
    NOT_WRITTEN = "the output file could not be written"


class RefusedError(Exception):
    """A run that must change nothing, named by its reason."""

    def __init__(self, reason: Reason) -> None:
        super().__init__(reason.value)
        self.reason = reason


class Report:
    """One good read: how many wait, and the request time of the oldest, when any does."""

    def __init__(self, waiting: int, oldest: int | None) -> None:
        self.waiting = waiting
        self.oldest = oldest


def query_argv(docker: str, container: str) -> list[str]:
    """The argument list: the console's read inside its container, and nothing else."""
    return [docker, "exec", container, *CONSOLE_COMMAND]


def run_process(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
    """One fixed program with an argument list, no shell, and the time limit."""
    return subprocess.run(  # noqa: S603 (argument list, no shell)
        list(argv), capture_output=True, text=True, timeout=TIMEOUT_SECONDS, check=False
    )


def _whole_number(value: object) -> int | None:
    """The value as a non-negative whole number; a bool or anything else is refused."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def parse_report(stdout: str) -> Report:
    """The one line the console prints, checked field by field.

    Raises:
        RefusedError: the output is not exactly one JSON object with a valid count, and an
            oldest time exactly when the count is not zero.
    """
    lines = stdout.splitlines()
    if len(lines) != 1 or not stdout.endswith("\n"):
        raise RefusedError(Reason.NOT_ONE_LINE)
    try:
        body = json.loads(lines[0])
    except ValueError as error:
        raise RefusedError(Reason.NOT_A_REPORT) from error
    if not isinstance(body, dict) or not set(body) <= {"waiting", "oldest_requested_at"}:
        raise RefusedError(Reason.NOT_A_REPORT)
    waiting = _whole_number(body.get("waiting"))
    if waiting is None:
        raise RefusedError(Reason.NOT_A_REPORT)
    if waiting == 0:
        if "oldest_requested_at" in body:
            raise RefusedError(Reason.NOT_A_REPORT)
        return Report(0, None)
    oldest = _whole_number(body.get("oldest_requested_at"))
    if oldest is None:
        raise RefusedError(Reason.NOT_A_REPORT)
    return Report(waiting, oldest)


def read_report(run: Runner, docker: str, container: str) -> Report:
    """The console's report.

    Raises:
        RefusedError: the program could not run, timed out, failed, or printed no report.
    """
    try:
        done = run(query_argv(docker, container))
    except subprocess.TimeoutExpired as error:
        raise RefusedError(Reason.TIMED_OUT) from error
    except OSError as error:
        raise RefusedError(Reason.NOT_RUN) from error
    if done.returncode != 0:
        raise RefusedError(Reason.FAILED)
    return parse_report(done.stdout)


def render(report: Report, now: int) -> str:
    """The textfile body. The oldest-time gauge is left out, never 0, when nothing waits."""
    lines = [
        "# HELP branchleft_erasure_waiting Erasure requests still to be carried out.",
        "# TYPE branchleft_erasure_waiting gauge",
        f"{WAITING_NAME} {report.waiting}",
    ]
    if report.oldest is not None:
        lines += [
            "# HELP branchleft_erasure_oldest_requested_timestamp_seconds "
            "Unix time of the oldest waiting request.",
            "# TYPE branchleft_erasure_oldest_requested_timestamp_seconds gauge",
            f"{OLDEST_NAME} {report.oldest}",
        ]
    lines += [
        "# HELP branchleft_erasure_waiting_last_success_timestamp_seconds "
        "Last good read, Unix time.",
        "# TYPE branchleft_erasure_waiting_last_success_timestamp_seconds gauge",
        f"{SUCCESS_NAME} {now}",
    ]
    return "\n".join(lines) + "\n"


def write_atomically(path: Path, text: str) -> None:
    """Replace path with text in one rename, so a scrape never reads a partial file."""
    handle_fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".branchleft-erasure-late-")
    try:
        with os.fdopen(handle_fd, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o644)
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def main(
    argv: list[str],
    run: Runner = run_process,
    clock: Callable[[], float] = time.time,
) -> int:
    parser = argparse.ArgumentParser(description="Write the erasure-late gauges.")
    parser.add_argument("--output", type=Path, default=Path(DEFAULT_OUTPUT))
    parser.add_argument("--container", default=DEFAULT_CONTAINER)
    parser.add_argument("--docker", default=DOCKER)
    args = parser.parse_args(argv)
    try:
        report = read_report(run, args.docker, args.container)
        write_atomically(args.output, render(report, int(clock())))
    except RefusedError as refusal:
        print(f"erasure-late: refused ({refusal.reason.value})", file=sys.stderr)
        return 1
    except OSError:
        print(f"erasure-late: refused ({Reason.NOT_WRITTEN.value})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
