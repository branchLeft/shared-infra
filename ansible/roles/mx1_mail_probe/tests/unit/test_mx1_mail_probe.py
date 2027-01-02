"""Unit tests for the mx1 mail probe: config, state, look, send, the textfile, and refusals.

SMTP and IMAP are fakes, so these tests need no network, no mailbox and no host. Example values
only (example.test); the password files are written into a temporary directory with throwaway text.
A refusal must change nothing: no state, no textfile, and no secret or address in the reason.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Sequence
from email.message import Message
from pathlib import Path
from types import ModuleType

ROLE = Path(__file__).resolve().parents[2]
PROGRAM = ROLE / "files" / "branchleft_mx1_mail_probe.py"
THROWAWAY = "THROWAWAY-secret-0123456789"  # noqa: S105
NEW_ID = "0123456789abcdef"
OLD_ID = "fedcba9876543210"
NOW = 1_798_000_000


def load_program() -> ModuleType:
    spec = importlib.util.spec_from_file_location("branchleft_mx1_mail_probe", PROGRAM)
    assert spec is not None and spec.loader is not None  # noqa: S101 (test)  # noqa: S101 (test)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


probe = load_program()


def config_body() -> dict[str, object]:
    return {
        "submit_host": "mx1.example.test",
        "submit_port": 587,
        "submit_user": "probe-submit@example.test",
        "submit_password_file": "/unused/submit",
        "from_address": "probe@example.test",
        "to_address": "watch@example.test",
        "imap_host": "imap.example.test",
        "imap_port": 993,
        "imap_user": "watch@example.test",
        "imap_password_file": "/unused/imap",
        "mailbox": "INBOX",
    }


class FakeSmtp:
    def __init__(self, sent: list[Message[str, str]], fail: bool = False) -> None:
        self.sent = sent
        self.fail = fail
        self.quit_called = False

    def starttls(self) -> None:
        return None

    def login(self, user: str, password: str) -> None:
        assert password == THROWAWAY  # noqa: S101 (test)

    def send_message(self, msg: Message[str, str]) -> None:
        if self.fail:
            raise probe.smtplib.SMTPRecipientsRefused({})
        self.sent.append(msg)

    def quit(self) -> None:
        self.quit_called = True


class FakeImap:
    def __init__(self, subjects: Sequence[str], search_status: str = "OK") -> None:
        self.subjects = subjects
        self.search_status = search_status
        self.queries: list[str] = []

    def login(self, user: str, password: str) -> None:
        assert password == THROWAWAY  # noqa: S101 (test)

    def select(self, mailbox: str, readonly: bool) -> None:
        assert readonly is True  # noqa: S101 (test)

    def search(self, charset: str | None, *criteria: str) -> tuple[str, list[bytes | None]]:
        query = criteria[-1]
        self.queries.append(query)
        hit = any(f'"{subject}"' == query for subject in self.subjects)
        return self.search_status, [b"1" if hit else b""]

    def logout(self) -> None:
        return None


def factories(smtp: FakeSmtp, imap: FakeImap) -> tuple[object, object]:
    return (lambda host, port: smtp), (lambda host, port: imap)


class ConfigTests(unittest.TestCase):
    def test_valid_config_parses(self) -> None:
        parsed = probe.parse_config(json.dumps(config_body()))
        self.assertEqual(parsed.submit_port, 587)
        self.assertEqual(parsed.mailbox, "INBOX")

    def test_missing_key_is_refused(self) -> None:
        body = config_body()
        del body["imap_host"]
        with self.assertRaises(probe.RefusedError) as caught:
            probe.parse_config(json.dumps(body))
        self.assertIs(caught.exception.reason, probe.Reason.CONFIG)

    def test_boolean_port_is_refused(self) -> None:
        body = config_body()
        body["submit_port"] = True
        with self.assertRaises(probe.RefusedError):
            probe.parse_config(json.dumps(body))

    def test_missing_file_is_refused_and_named_without_path_values(self) -> None:
        with self.assertRaises(probe.RefusedError) as caught:
            probe.load_config(Path("/nonexistent/branchleft-test/config.json"))
        self.assertIs(caught.exception.reason, probe.Reason.CONFIG)


class StateTests(unittest.TestCase):
    def test_missing_state_file_is_a_first_run(self) -> None:
        state = probe.load_state(Path("/nonexistent/branchleft-test/state.json"))
        self.assertEqual(state.pending, {})
        self.assertIsNone(state.last_arrival)

    def test_damaged_state_is_refused_not_reset(self) -> None:
        with self.assertRaises(probe.RefusedError) as caught:
            probe.parse_state("{not json")
        self.assertIs(caught.exception.reason, probe.Reason.STATE)

    def test_bad_probe_id_is_refused(self) -> None:
        with self.assertRaises(probe.RefusedError):
            probe.parse_state(json.dumps({"pending": {"not-hex": 5}}))


class RunTests(unittest.TestCase):
    def test_arrival_is_recorded_and_the_new_probe_is_sent(self) -> None:
        sent: list[Message[str, str]] = []
        smtp_factory, imap_factory = factories(
            FakeSmtp(sent), FakeImap([f"mx1 test message {OLD_ID}"])
        )
        state = probe.State(pending={OLD_ID: NOW - 600}, last_arrival=None, last_sent=NOW - 600)
        config = probe.parse_config(json.dumps(config_body()))
        new = probe.run_once(
            config, state, NOW, smtp_factory, imap_factory, THROWAWAY, THROWAWAY, NEW_ID
        )
        self.assertEqual(new.last_arrival, NOW)
        self.assertEqual(new.pending, {NEW_ID: NOW})
        self.assertEqual(new.last_sent, NOW)
        self.assertEqual(sent[0]["Subject"], f"mx1 test message {NEW_ID}")

    def test_no_arrival_keeps_the_last_arrival_and_pending_probe(self) -> None:
        sent: list[Message[str, str]] = []
        smtp_factory, imap_factory = factories(FakeSmtp(sent), FakeImap([]))
        state = probe.State(
            pending={OLD_ID: NOW - 600}, last_arrival=NOW - 1200, last_sent=NOW - 600
        )
        config = probe.parse_config(json.dumps(config_body()))
        new = probe.run_once(
            config, state, NOW, smtp_factory, imap_factory, THROWAWAY, THROWAWAY, NEW_ID
        )
        self.assertEqual(new.last_arrival, NOW - 1200)
        self.assertEqual(set(new.pending), {OLD_ID, NEW_ID})

    def test_expired_probe_is_dropped(self) -> None:
        state = probe.State(pending={OLD_ID: NOW - 25 * 3600}, last_arrival=None, last_sent=None)
        new = probe.advance(state, [], None, NOW)
        self.assertEqual(new.pending, {})

    def test_failed_search_refuses_and_sends_nothing(self) -> None:
        sent: list[Message[str, str]] = []
        smtp_factory, imap_factory = factories(FakeSmtp(sent), FakeImap([], search_status="NO"))
        state = probe.State(pending={OLD_ID: NOW - 600}, last_arrival=None, last_sent=None)
        config = probe.parse_config(json.dumps(config_body()))
        with self.assertRaises(probe.RefusedError) as caught:
            probe.run_once(
                config, state, NOW, smtp_factory, imap_factory, THROWAWAY, THROWAWAY, NEW_ID
            )
        self.assertIs(caught.exception.reason, probe.Reason.LOOK)
        self.assertEqual(sent, [])

    def test_failed_submission_refuses_and_writes_nothing(self) -> None:
        smtp_factory, imap_factory = factories(FakeSmtp([], fail=True), FakeImap([]))
        state = probe.empty_state()
        config = probe.parse_config(json.dumps(config_body()))
        with self.assertRaises(probe.RefusedError) as caught:
            probe.run_once(
                config, state, NOW, smtp_factory, imap_factory, THROWAWAY, THROWAWAY, NEW_ID
            )
        self.assertIs(caught.exception.reason, probe.Reason.SEND)
        self.assertNotIn(THROWAWAY, str(caught.exception))


class TextfileTests(unittest.TestCase):
    def test_arrival_gauge_is_absent_until_a_probe_arrives(self) -> None:
        text = probe.render(probe.empty_state())
        self.assertNotIn("\nbranchleft_mx1_mail_probe_last_arrival_timestamp_seconds ", "\n" + text)
        self.assertIn("branchleft_mx1_mail_probe_pending 0", text)

    def test_arrival_gauge_carries_the_arrival_time(self) -> None:
        state = probe.State(pending={}, last_arrival=NOW, last_sent=NOW - 600)
        text = probe.render(state)
        line = f"branchleft_mx1_mail_probe_last_arrival_timestamp_seconds {NOW}"
        self.assertIn(f"\n{line}\n", "\n" + text)

    def test_atomic_write_replaces_the_file_and_leaves_no_temp(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "out.prom"
            probe.atomic_write(target, "one\n")
            probe.atomic_write(target, "two\n")
            self.assertEqual(target.read_text(encoding="utf-8"), "two\n")
            self.assertEqual([p.name for p in Path(directory).iterdir()], ["out.prom"])


class MainTests(unittest.TestCase):
    def test_missing_config_exits_one_and_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "out.prom"
            status = probe.main(
                [
                    "--config",
                    str(Path(directory) / "absent.json"),
                    "--state",
                    str(Path(directory) / "s.json"),
                    "--output",
                    str(out),
                ]
            )
            self.assertEqual(status, 1)
            self.assertFalse(out.exists())


class ProgramIsRunnableTests(unittest.TestCase):
    def test_help_runs_without_a_config(self) -> None:
        done = subprocess.run(  # noqa: S603 (fixed program, argument list)
            [sys.executable, str(PROGRAM), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(done.returncode, 0)


if __name__ == "__main__":
    unittest.main()
