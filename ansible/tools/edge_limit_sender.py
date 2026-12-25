# ruff: noqa: TRY003, DOC501
"""Send a capped rate of plain GET requests to one named target, and print one summary line.

The caps are constants here; no argument, variable or file can raise them. Targets are a closed
table, and the command takes a name, never an address. The design, the stop rules and the deadlines
are described in ansible/tools/README.md, under "edge_limit_sender.py".

Exit statuses: 0 when a run finishes, whatever stopped it; 2 when refused before anything is sent;
130 when interrupted.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import functools
import http.client
import signal
import socket
import ssl
import statistics
import sys
import threading
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from types import FrameType
from typing import Final, Literal, NoReturn

PEAK_RATE_PER_SECOND: Final = 16
TOTAL_SECONDS: Final = 600
HOLD_SECONDS: Final = 120
MAX_REQUESTS: Final = PEAK_RATE_PER_SECOND * TOTAL_SECONDS
MAX_IN_FLIGHT: Final = 4
MIN_RATE: Final = 1.0
DISTRESS_RUN: Final = 5
REQUEST_DEADLINE_SECONDS: Final = 10.0
RESOLVE_DEADLINE_SECONDS: Final = 10.0
MAX_HOST_LENGTH: Final = 253
MAX_LABEL_LENGTH: Final = 63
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


class _ArgumentError(Exception):
    """The command line was not exactly one target name."""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse's own message echoes what was typed; the refusal must not.
        raise _ArgumentError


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
    recorded: int = 0
    bad_run: int = 0
    bad_run_has_5xx: bool = False
    seen_429: bool = False
    latched: str | None = None  # set once, when the stop is reached; nothing later clears it


DEFAULT_PLAN: Final = Plan(peak=float(PEAK_RATE_PER_SECOND), length_seconds=float(TOTAL_SECONDS))


def parse_address(url: str) -> Address:
    """A plain https address with no query, fragment or user part; anything else is refused."""
    # Checked on the raw value: urlsplit silently drops tab, CR and LF, so they must not pass.
    if not all(33 <= ord(char) <= 126 for char in url):
        raise SenderError("a target address is not plain printable ASCII")
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError as error:
        raise SenderError("a target address is not valid") from error
    host = parts.hostname
    path = parts.path or "/"
    if (
        parts.scheme != "https"
        or not host
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
        or not _plain_host(host)
        or not _plain_path(path)
    ):
        raise SenderError("a target address is not a plain https address")
    return Address(host=host, port=port or 443, path=path)


def _plain_host(host: str) -> bool:
    """Printable ASCII with no space, within the DNS length limits, every label 1 to 63 long."""
    labels = host.split(".")
    return (
        all(33 <= ord(char) <= 126 for char in host)
        and len(host) <= MAX_HOST_LENGTH
        and all(1 <= len(label) <= MAX_LABEL_LENGTH for label in labels)
    )


def _plain_path(path: str) -> bool:
    """ASCII printable characters only, no spaces."""
    return all(33 <= ord(char) <= 126 for char in path)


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


def _system_lookup(host: str, port: int) -> str:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return str(infos[0][4][0])


def resolve_address(address: Address, deadline: float) -> str:
    """The first address of the name, looked up once. A failed or slow lookup refuses the run.

    The lookup runs on a daemon thread: a lookup that never returns cannot keep the process open.
    """
    answer: concurrent.futures.Future[str] = concurrent.futures.Future()

    def look_up() -> None:
        try:
            answer.set_result(_system_lookup(address.host, address.port))
        except (OSError, ValueError) as error:
            answer.set_exception(error)

    threading.Thread(target=look_up, name="edge-limit-lookup", daemon=True).start()
    try:
        return answer.result(timeout=deadline)
    except (OSError, ValueError, TimeoutError) as error:
        raise SenderError("the target name did not resolve") from error


class _Watch:
    """The deadline of one request: once it passes, the request's socket is cut at once."""

    def __init__(self) -> None:
        self.expired = threading.Event()
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None

    def arm(self, sock: socket.socket) -> None:
        with self._lock:
            self._sock = sock
            if self.expired.is_set():
                _cut(sock)

    def expire(self) -> None:
        with self._lock:
            self.expired.set()
            if self._sock is not None:
                _cut(self._sock)


def _cut(sock: socket.socket) -> None:
    # The base method, not SSLSocket's: that one clears the TLS state another thread is reading.
    with contextlib.suppress(OSError):
        socket.socket.shutdown(sock, socket.SHUT_RDWR)


class _Connection(http.client.HTTPSConnection):
    """An HTTPS connection to the resolved address; the socket goes to the watch before TLS."""

    def __init__(
        self,
        address: Address,
        ip: str,
        tls_context: ssl.SSLContext,
        deadline: float,
        watch: _Watch,
    ) -> None:
        super().__init__(address.host, address.port, timeout=deadline, context=tls_context)
        self.ip = ip
        self.tls_context = tls_context
        self.watch = watch

    def connect(self) -> None:
        raw = socket.create_connection((self.ip, self.port), self.timeout)
        tls = self.tls_context.wrap_socket(
            raw, server_hostname=self.host, do_handshake_on_connect=False
        )
        self.watch.arm(tls)
        tls.do_handshake()
        self.sock = tls


def _one_request(
    address: Address,
    ip: str,
    tls_context: ssl.SSLContext,
    clock: Clock,
    deadline_seconds: float,
) -> Answer:
    """One GET with one deadline for the whole answer, from connect to the last byte read."""
    started = clock()
    watch = _Watch()
    connection = _Connection(address, ip, tls_context, deadline_seconds, watch)
    timer = threading.Timer(deadline_seconds, watch.expire)
    timer.daemon = True
    timer.start()
    try:
        connection.request(
            "GET", address.path, headers={"User-Agent": USER_AGENT, "Connection": "close"}
        )
        response = connection.getresponse()
        response.read(BODY_READ_LIMIT)
        status = response.status
    except (OSError, http.client.HTTPException, ValueError) as error:
        timed_out = isinstance(error, TimeoutError) or watch.expired.is_set()
        kind: Kind = "timeout" if timed_out else "dropped"
        return Answer(kind=kind, status=0, seconds=clock() - started)
    finally:
        timer.cancel()
        connection.close()
    if watch.expired.is_set():
        return Answer(kind="timeout", status=0, seconds=clock() - started)
    return Answer(kind="status", status=status, seconds=clock() - started)


def _bad(tally: Tally, server_error: bool) -> None:
    tally.bad_run += 1
    tally.bad_run_has_5xx = tally.bad_run_has_5xx or server_error


def _record(tally: Tally, answer: Answer) -> None:
    """Count one answer, in send order. Bad answers share one run; others reset it.

    The stop is latched here, the moment the fifth bad answer in a row is recorded, so no later
    answer can clear it.
    """
    tally.recorded += 1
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
    if tally.latched is None and tally.bad_run >= DISTRESS_RUN:
        tally.latched = "distress" if tally.bad_run_has_5xx or not tally.seen_429 else "cut-off"


def _record_finished(tally: Tally, in_flight: dict[int, concurrent.futures.Future[Answer]]) -> None:
    """Record the finished answers that are next in send order; stop at the first unfinished one."""
    while tally.recorded in in_flight and in_flight[tally.recorded].done():
        _record(tally, in_flight.pop(tally.recorded).result())


def _spawn(work: Callable[[], Answer]) -> concurrent.futures.Future[Answer]:
    """Run one request on a daemon thread, so a request that never returns holds no process."""
    future: concurrent.futures.Future[Answer] = concurrent.futures.Future()

    def run() -> None:
        try:
            future.set_result(work())
        except (OSError, http.client.HTTPException, ValueError) as error:
            future.set_exception(error)

    threading.Thread(target=run, name="edge-limit-request", daemon=True).start()
    return future


def run_sends(
    address: Address,
    plan: Plan,
    *,
    rate_at: RateAt,
    clock: Clock,
    sleep: Sleep,
    stop: threading.Event,
    tls_context: ssl.SSLContext,
    deadline_seconds: float = REQUEST_DEADLINE_SECONDS,
    fetch: Callable[[int], Answer] | None = None,
    resolve_deadline_seconds: float | None = None,
) -> tuple[Tally, str]:
    """Send until a stop reason: length, requests, cut-off, distress or interrupted.

    The name is resolved first; a failed or slow lookup raises SenderError before anything is
    sent. Answers are recorded in send order, with up to MAX_IN_FLIGHT requests open at once. The
    stop is checked after each recording, so a later answer never clears it.
    """
    lookup_limit = (
        RESOLVE_DEADLINE_SECONDS if resolve_deadline_seconds is None else resolve_deadline_seconds
    )
    ip = resolve_address(address, lookup_limit)
    tally = Tally()
    budget = int(plan.peak * plan.length_seconds)
    started = clock()
    in_flight: dict[int, concurrent.futures.Future[Answer]] = {}

    def one(seq: int) -> Answer:
        if fetch is not None:
            return fetch(seq)
        return _one_request(address, ip, tls_context, clock, deadline_seconds)

    reason = "length"
    while True:
        _record_finished(tally, in_flight)
        if stop.is_set():
            reason = "interrupted"
            break
        if tally.latched is not None:
            reason = tally.latched
            break
        if clock() - started >= plan.length_seconds:
            reason = "length"
            break
        if tally.sent >= budget or tally.sent >= MAX_REQUESTS:
            reason = "requests"
            break
        if len(in_flight) >= MAX_IN_FLIGHT:
            # The oldest unrecorded request unblocks the record order; a deadline bounds the wait.
            concurrent.futures.wait([in_flight[tally.recorded]], timeout=deadline_seconds)
            continue
        in_flight[tally.sent] = _spawn(functools.partial(one, tally.sent))
        tally.sent += 1
        sleep(send_gap(rate_at(clock() - started)))
    # The requests still open get at most one deadline from the stop. One still running then is
    # counted as a timeout, and its daemon thread is left behind.
    concurrent.futures.wait(list(in_flight.values()), timeout=deadline_seconds)
    for seq in sorted(in_flight):
        future = in_flight[seq]
        if future.done():
            _record(tally, future.result())
        else:
            _record(tally, Answer(kind="timeout", status=0, seconds=deadline_seconds))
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
    parser = _Parser(
        prog="edge_limit_sender.py", description="Send the capped limit test to one named target."
    )
    parser.add_argument("name", help="the target's name in the closed table")
    try:
        args = parser.parse_args(argv)
        check_table(targets)
        check_plan(plan)
        address = resolve(args.name, targets)
    except _ArgumentError:
        print("refused: give one target name and nothing else", file=sys.stderr)
        return EXIT_REFUSED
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
    except SenderError as error:
        print(f"refused: {error}", file=sys.stderr)
        return EXIT_REFUSED
    finally:
        for sig, previous in handlers.items():
            signal.signal(sig, previous if previous is not None else signal.SIG_DFL)
    print(summary_line(args.name, tally, reason))
    return EXIT_INTERRUPTED if reason == "interrupted" else EXIT_DONE


if __name__ == "__main__":
    raise SystemExit(main())
