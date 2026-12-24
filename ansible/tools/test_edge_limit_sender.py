"""Tests for edge_limit_sender: the caps, the closed table, distress, redirects, the certificate.

Every network test runs against a local HTTPS server on the loopback address, with a certificate
made at test time, and passes its own target table; the command line cannot reach that table. The
clock and the pacing sleep are injected, so the rate is checked on simulated time and the suite
takes seconds.
"""

from __future__ import annotations

import contextlib
import http.server
import io
import shutil
import socket
import ssl
import subprocess  # noqa: S404
import sys
import tempfile
import threading
import time
import unittest
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import ClassVar
from unittest import mock

import edge_limit_sender as sender

Responder = Callable[[str], tuple[int, dict[str, str]]]
EPSILON: float = 1e-6


class FakeClock:
    """Simulated time: it moves only when the sender paces itself, never while a request runs."""

    def __init__(self) -> None:
        self.now = 0.0
        self.send_times: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.send_times.append(self.now)
        self.now += seconds


class Recorder:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.paths: list[str] = []
        self.active = 0
        self.max_active = 0


def _handler(
    respond: Responder, recorder: Recorder, delay: float
) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            with recorder.lock:
                recorder.paths.append(self.path)
                recorder.active += 1
                recorder.max_active = max(recorder.max_active, recorder.active)
            try:
                if delay:
                    time.sleep(delay)
                status, headers = respond(self.path)
                if status == 0:
                    return  # a dropped connection: no answer at all
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", "0")
                self.end_headers()
            finally:
                with recorder.lock:
                    recorder.active -= 1

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    return Handler


@contextlib.contextmanager
def _serve(
    cert: Path, key: Path, respond: Responder, delay: float = 0.0
) -> Iterator[tuple[str, Recorder]]:
    """A local HTTPS server on 127.0.0.1. Yields its address and what it was asked for."""
    recorder = Recorder()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(respond, recorder, delay))
    server.daemon_threads = True
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"https://127.0.0.1:{server.server_port}/", recorder
    finally:
        server.shutdown()
        server.server_close()


def _make_certificate(directory: Path) -> tuple[Path, Path]:
    openssl = shutil.which("openssl")
    if openssl is None:
        raise unittest.SkipTest("openssl is not installed")  # noqa: TRY003
    cert = directory / "cert.pem"
    key = directory / "key.pem"
    subprocess.run(  # noqa: S603
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


def _always(status: int, headers: dict[str, str] | None = None) -> Responder:
    extra = headers or {}
    return lambda _path: (status, extra)


def _first_then(first: int, rest: int) -> Responder:
    """The first request gets `first`, every later one `rest`. Status 0 is a dropped connection."""
    lock = threading.Lock()
    seen = [0]

    def respond(_path: str) -> tuple[int, dict[str, str]]:
        with lock:
            seen[0] += 1
            status = first if seen[0] == 1 else rest
        return status, {}

    return respond


STUCK_WORKER_SCRIPT: str = """\
import ssl
import sys
import threading
import time

sys.path.insert(0, sys.argv[1])
import edge_limit_sender as sender

stop = threading.Event()
block = threading.Event()


def fetch(seq: int) -> sender.Answer:
    block.wait()
    return sender.Answer(kind="status", status=200, seconds=0.0)


def sleep(_seconds: float) -> None:
    stop.set()


_tally, reason = sender.run_sends(
    sender.parse_address("https://127.0.0.1:1/"),
    sender.Plan(peak=16.0, length_seconds=60.0),
    rate_at=lambda _t: 16.0,
    clock=time.monotonic,
    sleep=sleep,
    stop=stop,
    tls_context=ssl.create_default_context(),
    deadline_seconds=0.5,
    fetch=fetch,
)
print(reason)
"""


def _answer(status: int) -> sender.Answer:
    return sender.Answer(kind="status", status=status, seconds=0.0)


TRICKLE_BYTES: bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n" + b"x" * 100


@contextlib.contextmanager
def _trickle(cert: Path, key: Path) -> Iterator[str]:
    """A local HTTPS server that sends one byte every 50 ms, about 7 seconds in all."""

    class Trickle(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            try:
                for byte in TRICKLE_BYTES:
                    self.wfile.write(bytes([byte]))
                    self.wfile.flush()
                    time.sleep(0.05)
            except OSError:
                return

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Trickle)
    server.daemon_threads = True
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"https://127.0.0.1:{server.server_port}/"
    finally:
        server.shutdown()
        server.server_close()


class SenderTest(unittest.TestCase):
    cert: ClassVar[Path]
    key: ClassVar[Path]
    tls: ClassVar[ssl.SSLContext]
    _tmp: ClassVar[tempfile.TemporaryDirectory[str]]

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.cert, cls.key = _make_certificate(Path(cls._tmp.name))
        cls.tls = ssl.create_default_context(cafile=str(cls.cert))

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def _main(
        self,
        url: str,
        plan: sender.Plan,
        clock: FakeClock,
        *,
        stop: threading.Event | None = None,
        sleep: Callable[[float], object] | None = None,
    ) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = sender.main(
                ["edge"],
                targets={"edge": url},
                plan=plan,
                tls_context=self.tls,
                clock=clock,
                sleep=sleep if sleep is not None else clock.sleep,
                stop=stop,
            )
        return code, out.getvalue()

    def _run(
        self,
        url: str,
        plan: sender.Plan,
        clock: FakeClock,
        rate_at: Callable[[float], float] | None = None,
    ) -> tuple[sender.Tally, str]:
        address = sender.parse_address(url)
        pace = rate_at if rate_at is not None else (lambda t: sender.ramp_rate(plan, t))
        return sender.run_sends(
            address,
            plan,
            rate_at=pace,
            clock=clock,
            sleep=clock.sleep,
            stop=threading.Event(),
            tls_context=self.tls,
        )

    def test_rate_held_over_the_ramp(self) -> None:
        plan = sender.Plan(peak=16.0, length_seconds=5.0)
        clock = FakeClock()
        with _serve(self.cert, self.key, _always(200)) as (url, _rec):
            tally, reason = self._run(url, plan, clock)
        times = clock.send_times
        self.assertEqual(reason, "length")
        self.assertEqual(tally.statuses, {200: tally.sent})
        for index in range(len(times) - sender.PEAK_RATE_PER_SECOND):
            window = times[index + sender.PEAK_RATE_PER_SECOND] - times[index]
            self.assertGreaterEqual(window, 1.0 - EPSILON)
        self.assertAlmostEqual(times[1] - times[0], 1.0, delta=EPSILON)
        self.assertAlmostEqual(times[-1] - times[-2], 1.0 / 16, delta=EPSILON)

    def test_profile_above_the_cap_is_held_to_the_cap(self) -> None:
        plan = sender.Plan(peak=16.0, length_seconds=2.0)
        clock = FakeClock()
        with _serve(self.cert, self.key, _always(200)) as (url, _rec):
            self._run(url, plan, clock, rate_at=lambda _t: 40.0)
        times = clock.send_times
        for index in range(len(times) - sender.PEAK_RATE_PER_SECOND):
            window = times[index + sender.PEAK_RATE_PER_SECOND] - times[index]
            self.assertGreaterEqual(window, 1.0 - EPSILON)

    def test_ramp_values(self) -> None:
        plan = sender.Plan(peak=16.0, length_seconds=600.0)
        self.assertAlmostEqual(sender.ramp_rate(plan, 0.0), 1.0)
        self.assertAlmostEqual(sender.ramp_rate(plan, 240.0), 8.5)
        self.assertAlmostEqual(sender.ramp_rate(plan, 480.0), 16.0)
        self.assertAlmostEqual(sender.ramp_rate(plan, 600.0), 16.0)

    def test_caps_refuse_before_any_send(self) -> None:
        for plan in (
            sender.Plan(peak=17.0, length_seconds=10.0),
            sender.Plan(peak=0.5, length_seconds=10.0),
            sender.Plan(peak=16.0, length_seconds=601.0),
            sender.Plan(peak=16.0, length_seconds=0.0),
        ):
            with self.assertRaises(sender.SenderError):
                sender.check_plan(plan)
        sender.check_plan(sender.Plan(peak=16.0, length_seconds=600.0))
        clock = FakeClock()
        with _serve(self.cert, self.key, _always(200)) as (url, rec):
            code, _out = self._main(url, sender.Plan(peak=17.0, length_seconds=10.0), clock)
        self.assertEqual(code, sender.EXIT_REFUSED)
        self.assertEqual(rec.paths, [])

    def test_request_total_checked_before_each_send(self) -> None:
        plan = sender.Plan(peak=4.0, length_seconds=10.0)
        clock = FakeClock()
        with _serve(self.cert, self.key, _always(200)) as (url, rec):
            tally, reason = self._run(url, plan, clock, rate_at=lambda _t: 16.0)
        self.assertEqual(reason, "requests")
        self.assertEqual(tally.sent, 40)
        self.assertEqual(len(rec.paths), 40)

    def test_in_flight_cap(self) -> None:
        plan = sender.Plan(peak=16.0, length_seconds=1.0)
        clock = FakeClock()
        with _serve(self.cert, self.key, _always(200), delay=0.05) as (url, rec):
            self._run(url, plan, clock, rate_at=lambda _t: 16.0)
        self.assertLessEqual(rec.max_active, sender.MAX_IN_FLIGHT)

    def test_unknown_name_refused(self) -> None:
        clock = FakeClock()
        with _serve(self.cert, self.key, _always(200)) as (url, rec):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = sender.main(
                    ["nope"],
                    targets={"edge": url},
                    tls_context=self.tls,
                    clock=clock,
                    sleep=clock.sleep,
                )
        self.assertEqual(code, sender.EXIT_REFUSED)
        self.assertEqual(rec.paths, [])

    def test_placeholder_refused(self) -> None:
        with self.assertRaises(sender.SenderError):
            sender.check_table(sender.TARGETS)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = sender.main(["edge"])
        self.assertEqual(code, sender.EXIT_REFUSED)
        self.assertEqual(out.getvalue(), "")

    def test_non_https_refused(self) -> None:
        with self.assertRaises(sender.SenderError):
            sender.parse_address("http://127.0.0.1:1/")
        with self.assertRaises(sender.SenderError):
            sender.parse_address("https://127.0.0.1/?query=1")

    def test_redirect_not_followed(self) -> None:
        def respond(path: str) -> tuple[int, dict[str, str]]:
            return (302, {"Location": "/elsewhere"}) if path == "/" else (200, {})

        clock = FakeClock()
        with _serve(self.cert, self.key, respond) as (url, rec):
            code, out = self._main(url, sender.Plan(peak=4.0, length_seconds=1.0), clock)
        self.assertEqual(code, sender.EXIT_DONE)
        self.assertIn("statuses=302:", out)
        self.assertTrue(rec.paths)
        self.assertEqual(set(rec.paths), {"/"})

    def test_distress_stops_the_run(self) -> None:
        clock = FakeClock()
        with _serve(self.cert, self.key, _always(500)) as (url, rec):
            _code, out = self._main(url, sender.Plan(peak=16.0, length_seconds=60.0), clock)
        self.assertIn("stopped=distress", out)
        self.assertGreaterEqual(len(rec.paths), sender.DISTRESS_RUN)
        self.assertLessEqual(len(rec.paths), sender.DISTRESS_RUN + sender.MAX_IN_FLIGHT)

    def test_refused_connections_stop_as_distress(self) -> None:
        # A closed local port: every connection is refused, and no 429 is ever seen.
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        plan = sender.Plan(peak=16.0, length_seconds=1.0)
        clock = FakeClock()
        tally, reason = self._run(
            f"https://127.0.0.1:{port}/", plan, clock, rate_at=lambda _t: 16.0
        )
        self.assertEqual(reason, "distress")
        self.assertEqual(tally.dropped, tally.sent)
        self.assertGreaterEqual(tally.sent, sender.DISTRESS_RUN)
        self.assertLessEqual(tally.sent, sender.DISTRESS_RUN + sender.MAX_IN_FLIGHT)

    def test_429_then_drops_stops_as_cut_off(self) -> None:
        plan = sender.Plan(peak=16.0, length_seconds=60.0)
        clock = FakeClock()
        with _serve(self.cert, self.key, _first_then(429, 0)) as (url, _rec):
            tally, reason = self._run(url, plan, clock)
        self.assertEqual(reason, "cut-off")
        self.assertEqual(tally.statuses, {429: 1})
        self.assertGreaterEqual(tally.dropped, sender.DISTRESS_RUN)

    def test_429_then_5xx_stops_as_distress(self) -> None:
        plan = sender.Plan(peak=16.0, length_seconds=60.0)
        clock = FakeClock()
        with _serve(self.cert, self.key, _first_then(429, 500)) as (url, _rec):
            tally, reason = self._run(url, plan, clock)
        self.assertEqual(reason, "distress")
        self.assertGreaterEqual(tally.statuses.get(500, 0), sender.DISTRESS_RUN)

    def test_four_bad_one_good_four_bad_do_not_stop(self) -> None:
        tally = sender.Tally()
        for _ in range(4):
            sender._record(tally, _answer(500))
        sender._record(tally, _answer(200))
        for _ in range(4):
            sender._record(tally, sender.Answer(kind="timeout", status=0, seconds=0.0))
        self.assertIsNone(tally.latched)
        sender._record(tally, sender.Answer(kind="dropped", status=0, seconds=0.0))
        self.assertEqual(tally.latched, "distress")
        sender._record(tally, _answer(200))
        self.assertEqual(tally.latched, "distress")

    def test_timeouts_are_bad_answers(self) -> None:
        # The request timeout is a parameter of run_sends, not of the command line.
        plan = sender.Plan(peak=16.0, length_seconds=60.0)
        clock = FakeClock()
        with _serve(self.cert, self.key, _always(200), delay=0.3) as (url, _rec):
            address = sender.parse_address(url)
            tally, reason = sender.run_sends(
                address,
                plan,
                rate_at=lambda _t: 16.0,
                clock=clock,
                sleep=clock.sleep,
                stop=threading.Event(),
                tls_context=self.tls,
                deadline_seconds=0.05,
            )
        self.assertEqual(reason, "distress")
        self.assertEqual(tally.timeouts + tally.dropped, tally.sent)
        self.assertGreater(tally.timeouts, 0)

    def _scripted(self, statuses: list[int], length: float = 2.0) -> tuple[sender.Tally, str]:
        """Run with answers scripted by send number, completing in a scrambled order."""

        def fetch(seq: int) -> sender.Answer:
            time.sleep(((seq * 7) % 5) * 0.01)
            status = statuses[seq] if seq < len(statuses) else 200
            return sender.Answer(kind="status", status=status, seconds=0.0)

        return sender.run_sends(
            sender.parse_address("https://127.0.0.1:1/"),
            sender.Plan(peak=16.0, length_seconds=length),
            rate_at=lambda _t: 16.0,
            clock=FakeClock(),
            sleep=lambda _s: None,
            stop=threading.Event(),
            tls_context=self.tls,
            fetch=fetch,
        )

    def test_five_bad_among_good_stops_the_run(self) -> None:
        # Sends 4 to 8 are bad, the five in a row; send 9 onward is good.
        tally, reason = self._scripted([200] * 4 + [500] * 5 + [200] * 20)
        self.assertEqual(reason, "distress")
        self.assertLessEqual(tally.sent, 9 + sender.MAX_IN_FLIGHT)

    def test_bad_run_from_send_two_to_six_stops_the_run(self) -> None:
        tally, reason = self._scripted([200] * 2 + [500] * 5 + [200] * 20)
        self.assertEqual(reason, "distress")
        self.assertLessEqual(tally.sent, 7 + sender.MAX_IN_FLIGHT)

    def test_one_request_has_one_deadline_for_the_whole_answer(self) -> None:
        # The server sends one byte every 50 ms; each read is fast, the whole answer is not.
        with _trickle(self.cert, self.key) as url:
            started = time.monotonic()
            answer = sender._one_request(
                sender.parse_address(url), "127.0.0.1", self.tls, time.monotonic, 0.5
            )
            elapsed = time.monotonic() - started
        self.assertEqual(answer.kind, "timeout")
        self.assertLess(elapsed, 0.5 + 1.0)

    def test_a_stop_ends_the_run_within_one_deadline(self) -> None:
        stop = threading.Event()
        stopped_at: list[float] = []

        def sleep_then_stop(_seconds: float) -> None:
            if not stopped_at:
                stopped_at.append(time.monotonic())
                stop.set()

        with _trickle(self.cert, self.key) as url:
            sender.run_sends(
                sender.parse_address(url),
                sender.Plan(peak=16.0, length_seconds=60.0),
                rate_at=lambda _t: 16.0,
                clock=FakeClock(),
                sleep=sleep_then_stop,
                stop=stop,
                tls_context=self.tls,
                deadline_seconds=0.5,
            )
            finished = time.monotonic()
        self.assertLess(finished - stopped_at[0], 0.5 + 1.0)

    def test_argument_text_is_not_echoed(self) -> None:
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = sender.main(["edge", "SECRETWORD-https://example.test/?x=1"])
        self.assertEqual(code, sender.EXIT_REFUSED)
        self.assertNotIn("SECRETWORD", err.getvalue())

    def test_odd_table_entries_refuse_cleanly(self) -> None:
        for url in (
            "https://127.0.0.1/caf\u00e9",
            "https://" + "a" * 64 + ".example/",
        ):
            with self.assertRaises(sender.SenderError):
                sender.parse_address(url)
            out = io.StringIO()
            err = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = sender.main(
                    ["edge"],
                    targets={"edge": url},
                    plan=sender.Plan(peak=1.0, length_seconds=1.0),
                    tls_context=self.tls,
                )
            self.assertEqual(code, sender.EXIT_REFUSED)
            self.assertEqual(out.getvalue(), "")
            self.assertNotIn("Traceback", err.getvalue())

    def test_rate_refusals_are_counted_and_stop_nothing(self) -> None:
        plan = sender.Plan(peak=16.0, length_seconds=2.0)
        clock = FakeClock()
        with _serve(self.cert, self.key, _always(429)) as (url, _rec):
            tally, reason = self._run(url, plan, clock)
        self.assertEqual(reason, "length")
        self.assertGreater(tally.sent, sender.DISTRESS_RUN)
        self.assertEqual(tally.statuses, {429: tally.sent})

    def test_interrupt_prints_the_summary(self) -> None:
        stop = threading.Event()
        calls = 0

        def sleep_then_stop(seconds: float) -> None:
            nonlocal calls
            calls += 1
            if calls == 3:
                stop.set()

        clock = FakeClock()
        with _serve(self.cert, self.key, _always(200)) as (url, _rec):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = sender.main(
                    ["edge"],
                    targets={"edge": url},
                    plan=sender.Plan(peak=16.0, length_seconds=60.0),
                    tls_context=self.tls,
                    clock=clock,
                    sleep=sleep_then_stop,
                    stop=stop,
                )
        self.assertEqual(code, sender.EXIT_INTERRUPTED)
        self.assertIn("sent=3 ", out.getvalue())
        self.assertIn("stopped=interrupted", out.getvalue())

    def test_certificate_is_verified(self) -> None:
        plan = sender.Plan(peak=16.0, length_seconds=1.0)
        clock = FakeClock()
        address_url = ""
        with _serve(self.cert, self.key, _always(200)) as (url, _rec):
            address_url = url
            address = sender.parse_address(url)
            tally, _reason = sender.run_sends(
                address,
                plan,
                rate_at=lambda _t: 16.0,
                clock=clock,
                sleep=clock.sleep,
                stop=threading.Event(),
                tls_context=ssl.create_default_context(),
            )
        self.assertTrue(address_url)
        self.assertEqual(tally.statuses, {})
        self.assertEqual(tally.dropped, tally.sent)

    def test_slow_lookup_is_bounded_and_sends_nothing(self) -> None:
        # The name lookup has its own deadline; a lookup past it refuses before any request.
        def slow_lookup(*_args: object, **_kwargs: object) -> list[object]:
            time.sleep(2.0)
            return []

        plan = sender.Plan(peak=16.0, length_seconds=60.0)
        clock = FakeClock()
        with (
            _serve(self.cert, self.key, _always(200)) as (url, rec),
            mock.patch("socket.getaddrinfo", side_effect=slow_lookup),
            mock.patch.object(sender, "RESOLVE_DEADLINE_SECONDS", 0.5, create=True),
        ):
            started = time.monotonic()
            with self.assertRaises(sender.SenderError):
                sender.run_sends(
                    sender.parse_address(url),
                    plan,
                    rate_at=lambda _t: 16.0,
                    clock=clock,
                    sleep=clock.sleep,
                    stop=threading.Event(),
                    tls_context=self.tls,
                )
            elapsed = time.monotonic() - started
        self.assertLess(elapsed, 0.5 + 1.0)
        self.assertEqual(rec.paths, [])

    def test_stuck_worker_does_not_hold_the_process(self) -> None:
        # A request that never returns is left on a daemon thread: the process still ends.
        script = Path(self._tmp.name) / "stuck_worker.py"
        script.write_text(STUCK_WORKER_SCRIPT, encoding="utf-8")
        tools = Path(sender.__file__).resolve().parent
        done = subprocess.run(  # noqa: S603
            [sys.executable, str(script), str(tools)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip(), "interrupted")

    def test_host_with_a_space_or_control_character_is_refused_unprinted(self) -> None:
        for host in ("exa mple.test", "exa\x01mple.test"):
            url = f"https://{host}/"
            with self.assertRaises(sender.SenderError):
                sender.parse_address(url)
            out = io.StringIO()
            err = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = sender.main(
                    ["edge"],
                    targets={"edge": url},
                    plan=sender.Plan(peak=1.0, length_seconds=1.0),
                    tls_context=self.tls,
                )
            self.assertEqual(code, sender.EXIT_REFUSED)
            self.assertEqual(out.getvalue(), "")
            self.assertNotIn("exa", err.getvalue())
            self.assertNotIn("Traceback", err.getvalue())

    def test_raw_value_with_a_tab_is_refused_before_parsing(self) -> None:
        # urlsplit would drop the tab silently; the raw value must be refused first.
        url = "https://exa\tmple.test/"
        with self.assertRaises(sender.SenderError):
            sender.parse_address(url)
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = sender.main(
                ["edge"],
                targets={"edge": url},
                plan=sender.Plan(peak=1.0, length_seconds=1.0),
                tls_context=self.tls,
            )
        self.assertEqual(code, sender.EXIT_REFUSED)
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn("exa", err.getvalue())

    def test_output_names_no_address(self) -> None:
        clock = FakeClock()
        with _serve(self.cert, self.key, _always(200)) as (url, _rec):
            _code, out = self._main(url, sender.Plan(peak=4.0, length_seconds=1.0), clock)
        self.assertNotIn("127.0.0.1", out)
        self.assertNotIn("https", out)
        self.assertIn("target=edge", out)


if __name__ == "__main__":
    unittest.main()
