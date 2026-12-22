# ruff: noqa: TRY003, DOC501
"""Send a capped rate of plain GET requests to one named target, and print counts and times.

This is the owner's authorised limit test of an edge server. The caps are constants in this file:
no argument, environment variable or file can raise them. The targets are the closed table below,
and the command takes a target name, never an address. Redirects are not followed. The certificate
is verified. Nothing is printed but one summary line: no address, no header, no response body.

The run stops at once when five answers in a row are bad. A bad answer is a 5xx, a timeout or a
dropped or refused connection; any other answer, a 429 included, starts the count again. The stop
reason is `cut-off` when a 429 was seen earlier and the bad run holds no 5xx (the limit looks like
it is blocking us), and `distress` otherwise.

Exit statuses: 0 when a run finishes (whatever stopped it), 2 when refused before anything is sent,
130 when interrupted.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import http.client
import signal
import ssl
import statistics
import sys
import threading
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from types import FrameType
from typing import Final, Literal

PEAK_RATE_PER_SECOND: Final = 16
TOTAL_SECONDS: Final = 600
HOLD_SECONDS: Final = 120
MAX_REQUESTS: Final = PEAK_RATE_PER_SECOND * TOTAL_SECONDS
MAX_IN_FLIGHT: Final = 4
MIN_RATE: Final = 1.0
DISTRESS_RUN: Final = 5
REQUEST_TIMEOUT_SECONDS: Final = 10.0
BODY_READ_LIMIT: Final = 64 * 1024
USER_AGENT: Final = "branchleft-edge-limit-test (owner-authorised, fixed, plain GET)"

# The closed table. The owner sets the one entry before a run; until then the code refuses to run.
PLACEHOLDER_ADDRESS: Final = "https://placeholder.invalid/"
TARGETS: Final[Mapping[str, str]] = {"edge": PLACEHOLDER_ADDRESS}

EXIT_DONE: Final = 0
EXIT_REFUSED: Final = 2
EXIT_INTERRUPTED: Final = 130

Clock = Callable[[], float]
Sleep = Callable[[float], object]
RateAt = Callable[[float], float]
Kind = Literal["status", "timeout", "dropped"]


class SenderError(Exception):
    """A refusal: the run sends nothing. The message never holds an address."""


@dataclass(frozen=True)
class Address:
    host: str
    port: int
    path: str


@dataclass(frozen=True)
class Plan:
    peak: float
    length_seconds: float


@dataclass(frozen=True)
class Answer:
    kind: Kind
    status: int
    seconds: float


@dataclass
class Tally:
    sent: int = 0
    statuses: dict[int, int] = field(default_factory=dict)
    timeouts: int = 0
    dropped: int = 0
    seconds: list[float] = field(default_factory=list)
    bad_run: int = 0
    bad_run_has_5xx: bool = False
    seen_429: bool = False


DEFAULT_PLAN: Final = Plan(peak=float(PEAK_RATE_PER_SECOND), length_seconds=float(TOTAL_SECONDS))


def parse_address(url: str) -> Address:
    """A plain https address with no query, fragment or user part; anything else is refused."""
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError as error:
        raise SenderError("a target address is not valid") from error
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
    ):
        raise SenderError("a target address is not a plain https address")
    return Address(host=parts.hostname, port=port or 443, path=parts.path or "/")


def check_table(table: Mapping[str, str]) -> None:
    """Refuse the table while any entry is still the placeholder, or any entry is not valid."""
    for name, url in table.items():
        if url == PLACEHOLDER_ADDRESS:
            raise SenderError(f"target {name} is not set yet")
        parse_address(url)


def resolve(name: str, table: Mapping[str, str]) -> Address:
    if name not in table:
        raise SenderError("unknown target name")
    return parse_address(table[name])


def check_plan(plan: Plan) -> None:
    """The caps. A plan over any of them is refused before a request is sent."""
    if not 1 <= plan.peak <= PEAK_RATE_PER_SECOND:
        raise SenderError("the peak rate is outside its cap")
    if not 0 < plan.length_seconds <= TOTAL_SECONDS:
        raise SenderError("the length is outside its cap")
    if plan.peak * plan.length_seconds > MAX_REQUESTS:
        raise SenderError("the request total is over its cap")


def ramp_rate(plan: Plan, elapsed: float) -> float:
    """A ramp from 1 request a second up to the peak, then the peak for the hold."""
    hold = plan.length_seconds * HOLD_SECONDS / TOTAL_SECONDS
    ramp = plan.length_seconds - hold
    if elapsed >= ramp:
        return plan.peak
    start = min(1.0, plan.peak)
    return start + (plan.peak - start) * max(elapsed, 0.0) / ramp


def send_gap(requested: float) -> float:
    """Seconds to wait after a send: the requested rate, held inside the peak cap and a floor."""
    rate = max(min(requested, float(PEAK_RATE_PER_SECOND)), MIN_RATE)
    return 1.0 / rate


def _one_request(
    address: Address, tls_context: ssl.SSLContext, clock: Clock, timeout_seconds: float
) -> Answer:
    started = clock()
    connection = http.client.HTTPSConnection(
        address.host, address.port, timeout=timeout_seconds, context=tls_context
    )
    try:
        connection.request(
            "GET", address.path, headers={"User-Agent": USER_AGENT, "Connection": "close"}
        )
        response = connection.getresponse()
        response.read(BODY_READ_LIMIT)
        status = response.status
    except TimeoutError:
        return Answer(kind="timeout", status=0, seconds=clock() - started)
    except (OSError, http.client.HTTPException):
        return Answer(kind="dropped", status=0, seconds=clock() - started)
    finally:
        connection.close()
    return Answer(kind="status", status=status, seconds=clock() - started)


def _bad(tally: Tally, server_error: bool) -> None:
    tally.bad_run += 1
    tally.bad_run_has_5xx = tally.bad_run_has_5xx or server_error


def _record(tally: Tally, answer: Answer) -> None:
    """Count one answer. Bad answers (5xx, timeout, drop) share one run; others reset it."""
    tally.seconds.append(answer.seconds)
    if answer.kind == "timeout":
        tally.timeouts += 1
        _bad(tally, server_error=False)
    elif answer.kind == "dropped":
        tally.dropped += 1
        _bad(tally, server_error=False)
    else:
        tally.statuses[answer.status] = tally.statuses.get(answer.status, 0) + 1
        if 500 <= answer.status <= 599:
            _bad(tally, server_error=True)
        else:
            tally.bad_run = 0
            tally.bad_run_has_5xx = False
            if answer.status == 429:
                tally.seen_429 = True


def stop_reason(tally: Tally) -> str | None:
    """The reason to stop now, or None: five bad answers in a row always stop the run."""
    if tally.bad_run < DISTRESS_RUN:
        return None
    if tally.seen_429 and not tally.bad_run_has_5xx:
        return "cut-off"
    return "distress"


def run_sends(
    address: Address,
    plan: Plan,
    *,
    rate_at: RateAt,
    clock: Clock,
    sleep: Sleep,
    stop: threading.Event,
    tls_context: ssl.SSLContext,
    timeout_seconds: float = REQUEST_TIMEOUT_SECONDS,
) -> tuple[Tally, str]:
    """Send until a stop reason: length, requests, cut-off, distress or interrupted."""
    tally = Tally()
    budget = int(plan.peak * plan.length_seconds)
    started = clock()
    pending: set[concurrent.futures.Future[Answer]] = set()
    reason = "length"
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_IN_FLIGHT) as pool:
        while True:
            if stop.is_set():
                reason = "interrupted"
                break
            bad_stop = stop_reason(tally)
            if bad_stop is not None:
                reason = bad_stop
                break
            if clock() - started >= plan.length_seconds:
                reason = "length"
                break
            if tally.sent >= budget or tally.sent >= MAX_REQUESTS:
                reason = "requests"
                break
            if len(pending) >= MAX_IN_FLIGHT:
                done, pending = concurrent.futures.wait(
                    pending, return_when=concurrent.futures.FIRST_COMPLETED
                )
                for future in done:
                    _record(tally, future.result())
                continue
            pending.add(pool.submit(_one_request, address, tls_context, clock, timeout_seconds))
            tally.sent += 1
            sleep(send_gap(rate_at(clock() - started)))
        for future in concurrent.futures.as_completed(pending):
            _record(tally, future.result())
    return tally, reason


def summary_line(name: str, tally: Tally, reason: str) -> str:
    statuses = ",".join(f"{code}:{count}" for code, count in sorted(tally.statuses.items()))
    if tally.seconds:
        median = f"{statistics.median(tally.seconds) * 1000:.1f}"
        slowest = f"{max(tally.seconds) * 1000:.1f}"
    else:
        median = slowest = "n/a"
    return (
        f"target={name} sent={tally.sent} statuses={statuses or 'none'} "
        f"timeouts={tally.timeouts} dropped={tally.dropped} "
        f"median_ms={median} slowest_ms={slowest} stopped={reason}"
    )


def main(
    argv: Sequence[str] | None = None,
    *,
    targets: Mapping[str, str] = TARGETS,
    plan: Plan = DEFAULT_PLAN,
    tls_context: ssl.SSLContext | None = None,
    clock: Clock = time.monotonic,
    sleep: Sleep | None = None,
    rate_at: RateAt | None = None,
    stop: threading.Event | None = None,
) -> int:
    """Run one target by name. Only the closed table and the caps above decide what is sent."""
    parser = argparse.ArgumentParser(
        prog="edge_limit_sender.py", description="Send the capped limit test to one named target."
    )
    parser.add_argument("name", help="the target's name in the closed table")
    args = parser.parse_args(argv)
    try:
        check_table(targets)
        check_plan(plan)
        address = resolve(args.name, targets)
    except SenderError as error:
        print(f"refused: {error}", file=sys.stderr)
        return EXIT_REFUSED
    halt = stop if stop is not None else threading.Event()
    wait_for: Sleep = sleep if sleep is not None else halt.wait
    pace: RateAt = rate_at if rate_at is not None else (lambda t: ramp_rate(plan, t))
    context = tls_context if tls_context is not None else ssl.create_default_context()

    def on_signal(_signum: int, _frame: FrameType | None) -> None:
        halt.set()

    handlers = {sig: signal.signal(sig, on_signal) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        tally, reason = run_sends(
            address,
            plan,
            rate_at=pace,
            clock=clock,
            sleep=wait_for,
            stop=halt,
            tls_context=context,
        )
    finally:
        for sig, previous in handlers.items():
            signal.signal(sig, previous if previous is not None else signal.SIG_DFL)
    print(summary_line(args.name, tally, reason))
    return EXIT_INTERRUPTED if reason == "interrupted" else EXIT_DONE


if __name__ == "__main__":
    raise SystemExit(main())
