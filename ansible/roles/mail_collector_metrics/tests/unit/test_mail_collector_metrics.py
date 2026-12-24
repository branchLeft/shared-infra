"""Unit tests for the mail collector reader: what it copies, refuses and writes.

The program is read from files/ and run against a loopback HTTP server it starts itself, so these
tests need no host, no Docker and no collector. They prove the copy rule (only the four names,
plain finite numbers), the refusals (a 404, a redirect, an oversized or non-text answer, an unknown
line, a repeated name, a missing timestamp), the failed-reading file, the atomic replace, and that
the unit and the program's defaults name the same paths."""

import argparse
import importlib.util
import io
import tempfile
import threading
import unittest
from contextlib import redirect_stderr
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import ModuleType

ROLE = Path(__file__).resolve().parents[2]
PROGRAM = ROLE / "files" / "branchleft_mail_collector_metrics.py"
SERVICE = ROLE / "files" / "branchleft-mail-collector-metrics.service"
ROLE_VARS = ROLE / "vars" / "main.yml"

GOOD = (
    "mail_collector_sweego_account_cap_reached 0\n"
    "mail_collector_sweego_newsletters_waiting 3\n"
    "mail_collector_sweego_newsletters_oldest_wait_seconds 604800\n"
    "mail_collector_sweego_reading_timestamp_seconds 1800000000\n"
)


def load_program() -> ModuleType:
    spec = importlib.util.spec_from_file_location("branchleft_mail_collector_metrics", PROGRAM)
    if spec is None or spec.loader is None:
        raise ImportError(str(PROGRAM))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PROG = load_program()


class _Handler(BaseHTTPRequestHandler):
    """Answers the path the test set on the server: a status, a redirect or a body."""

    def do_GET(self) -> None:  # noqa: N802 - the stdlib's name
        status, headers, body = self.server.answer  # type: ignore[attr-defined]
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


class _Collector:
    """A loopback server standing in for the collector's /metrics."""

    def __init__(self) -> None:
        self.server = HTTPServer(("127.0.0.1", 0), _Handler)
        self.server.answer = (200, [], GOOD.encode())  # type: ignore[attr-defined]
        self.port: int = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def set(
        self, status: int, body: bytes = b"", headers: list[tuple[str, str]] | None = None
    ) -> None:
        self.server.answer = (status, headers or [], body)  # type: ignore[attr-defined]

    def __enter__(self) -> "_Collector":
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()


class ParseRule(unittest.TestCase):
    def test_copies_the_four_names_and_drops_their_comments(self) -> None:
        text = (
            "# HELP mail_collector_sweego_account_cap_reached x\n"
            "# TYPE mail_collector_sweego_account_cap_reached gauge\n" + GOOD
        )
        values = PROG.parse(text)
        self.assertEqual(set(values), set(PROG.COPIED_NAMES))
        self.assertEqual(values["mail_collector_sweego_newsletters_waiting"], "3")

    def test_refuses_a_name_that_is_not_one_of_the_four(self) -> None:
        with self.assertRaises(PROG.ReadingError) as caught:
            PROG.parse(GOOD + "mail_collector_sweego_other 1\n")
        self.assertIs(caught.exception.reason, PROG.Reason.UNKNOWN_LINE)

    def test_refuses_a_labelled_sample(self) -> None:
        with self.assertRaises(PROG.ReadingError):
            PROG.parse(GOOD.replace("waiting 3", 'waiting{a="b"} 3'))

    def test_refuses_nan_inf_and_exponent_values(self) -> None:
        for value in ("NaN", "+Inf", "-Inf", "1e+21", "inf"):
            with self.subTest(value=value):
                with self.assertRaises(PROG.ReadingError):
                    PROG.parse(GOOD.replace("waiting 3", f"waiting {value}"))

    def test_refuses_a_repeated_name(self) -> None:
        with self.assertRaises(PROG.ReadingError) as caught:
            PROG.parse(GOOD + "mail_collector_sweego_newsletters_waiting 4\n")
        self.assertIs(caught.exception.reason, PROG.Reason.REPEATED)

    def test_refuses_a_reading_without_its_timestamp(self) -> None:
        text = (
            "\n".join(line for line in GOOD.splitlines() if "reading_timestamp" not in line) + "\n"
        )
        with self.assertRaises(PROG.ReadingError) as caught:
            PROG.parse(text)
        self.assertIs(caught.exception.reason, PROG.Reason.NO_TIMESTAMP)

    def test_refuses_a_blank_line(self) -> None:
        with self.assertRaises(PROG.ReadingError):
            PROG.parse(GOOD + "\n")


class FetchRule(unittest.TestCase):
    def test_a_good_answer_is_read(self) -> None:
        with _Collector() as collector:
            text = PROG.fetch(PROG.url_for(collector.port), 5.0)
        self.assertEqual(text, GOOD)

    def test_a_404_is_a_failed_reading(self) -> None:
        with _Collector() as collector:
            collector.set(404, b"not found")
            with self.assertRaises(PROG.ReadingError) as caught:
                PROG.fetch(PROG.url_for(collector.port), 5.0)
        self.assertIs(caught.exception.reason, PROG.Reason.REDIRECTED_OR_STATUS)

    def test_a_redirect_is_refused_not_followed(self) -> None:
        with _Collector() as collector:
            collector.set(302, b"", [("Location", "http://127.0.0.1:9/metrics")])
            with self.assertRaises(PROG.ReadingError) as caught:
                PROG.fetch(PROG.url_for(collector.port), 5.0)
        self.assertIs(caught.exception.reason, PROG.Reason.REDIRECTED_OR_STATUS)

    def test_an_oversized_answer_is_refused(self) -> None:
        with _Collector() as collector:
            collector.set(200, b"x" * (PROG.MAX_ANSWER_BYTES + 10))
            with self.assertRaises(PROG.ReadingError) as caught:
                PROG.fetch(PROG.url_for(collector.port), 5.0)
        self.assertIs(caught.exception.reason, PROG.Reason.TOO_LARGE)

    def test_a_non_text_answer_is_refused(self) -> None:
        with _Collector() as collector:
            collector.set(200, b"\xff\xfe\x00")
            with self.assertRaises(PROG.ReadingError) as caught:
                PROG.fetch(PROG.url_for(collector.port), 5.0)
        self.assertIs(caught.exception.reason, PROG.Reason.NOT_TEXT)

    def test_nothing_listening_is_a_failed_reading(self) -> None:
        with tempfile.TemporaryDirectory():
            with _Collector() as collector:
                port = collector.port
            with self.assertRaises(PROG.ReadingError) as caught:
                PROG.fetch(PROG.url_for(port), 2.0)
        self.assertIs(caught.exception.reason, PROG.Reason.UNREACHABLE)


class OutputRule(unittest.TestCase):
    def test_a_good_reading_writes_the_names_and_the_reader_gauges(self) -> None:
        body = PROG.render_ok(PROG.parse(GOOD), 1800000100)
        self.assertIn("mail_collector_sweego_newsletters_waiting 3\n", body)
        self.assertIn("branchleft_mail_collector_reader_ok 1\n", body)
        self.assertIn("branchleft_mail_collector_reader_timestamp_seconds 1800000100\n", body)

    def test_a_failed_reading_writes_zero_and_no_copied_name(self) -> None:
        body = PROG.render_failed(1800000100)
        self.assertIn("branchleft_mail_collector_reader_ok 0\n", body)
        for name in PROG.COPIED_NAMES:
            self.assertNotIn(name, body)

    def test_every_written_name_is_declared_as_a_gauge(self) -> None:
        body = PROG.render_ok(PROG.parse(GOOD), 1)
        for line in body.splitlines():
            if not line.startswith("# TYPE"):
                continue
            self.assertTrue(line.endswith(" gauge"), line)

    def test_the_write_is_atomic_and_leaves_no_temporary_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "branchleft_mail_collector.prom"
            target.write_text("old\n", encoding="utf-8")
            PROG.write_atomically(target, "new\n")
            self.assertEqual(target.read_text(encoding="utf-8"), "new\n")
            self.assertEqual(sorted(p.name for p in Path(directory).iterdir()), [target.name])
            self.assertEqual(target.stat().st_mode & 0o777, 0o644)


class MainRule(unittest.TestCase):
    def test_a_failed_run_writes_the_failure_and_exits_1(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "out.prom"
            with _Collector() as collector:
                collector.set(404, b"")
                err = io.StringIO()
                with redirect_stderr(err):
                    status = PROG.main(
                        ["--port", str(collector.port), "--output", str(output), "--timeout", "2"]
                    )
            self.assertEqual(status, 1)
            self.assertIn(
                "branchleft_mail_collector_reader_ok 0", output.read_text(encoding="utf-8")
            )
            self.assertIn("refused", err.getvalue())
            self.assertNotIn(str(collector.port), err.getvalue())

    def test_a_good_run_writes_the_copy_and_exits_0(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "out.prom"
            with _Collector() as collector:
                status = PROG.main(
                    ["--port", str(collector.port), "--output", str(output), "--timeout", "2"]
                )
            self.assertEqual(status, 0)
            self.assertIn(
                "mail_collector_sweego_account_cap_reached 0", output.read_text(encoding="utf-8")
            )

    def test_a_port_outside_1_to_65535_is_refused(self) -> None:
        for text in ("0", "65536", "-1", "x", ""):
            with self.subTest(port=text):
                with self.assertRaises(argparse.ArgumentTypeError):
                    PROG.port_number(text)


class UnitAgreesWithProgram(unittest.TestCase):
    def test_the_unit_writes_where_the_program_defaults(self) -> None:
        unit = SERVICE.read_text(encoding="utf-8")
        self.assertIn(f"--output {PROG.DEFAULT_OUTPUT}", unit)
        self.assertIn(f"--port {PROG.DEFAULT_PORT}", unit)

    def test_the_role_vars_name_the_same_textfile_directory(self) -> None:
        directory = str(Path(PROG.DEFAULT_OUTPUT).parent)
        self.assertIn(
            f"mail_collector_metrics_textfile_dir: {directory}",
            ROLE_VARS.read_text(encoding="utf-8"),
        )


if __name__ == "__main__":
    unittest.main()
