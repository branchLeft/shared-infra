"""Tests for seal_host_value.py.

No test runs `age`, `gh` or anything against a server: subprocess.run is replaced where a tool is
reached. The real `age` round trip is seal_host_value_bytes.py, which the role's Molecule scenario
runs.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import os
import pty
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import termios
import threading
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import NoReturn
from unittest import mock

import seal_host_value as seal

FIXTURE_KEY = "age1pq1" + "q" * 1952
OTHER_KEY = "age1pq1" + "z" * 1952
# A classic X25519 recipient: the sealing tool must refuse it, so no value is sealed to it.
CLASSIC_KEY = "age1" + "q" * 58
SECRET = b"s3cr3t-value-9f8e7d"
ARMOR = b"-----BEGIN AGE ENCRYPTED FILE-----\nQ0lQSEVS\n-----END AGE ENCRYPTED FILE-----\n"


def fake_version() -> str:
    """A stand-in for `age --version` that prints one line."""
    return "v1.2.1"


def refuse_on_any_call(*_args: object) -> NoReturn:
    """A stand-in that fails the test if the program reaches it: a prompt, a read or a tool.

    Raises:
        AssertionError: always.
    """
    message = "the program reached a prompt, a value read or a tool"
    raise AssertionError(message)


class NameAndAccessTests(unittest.TestCase):
    def test_a_name_must_be_a_plain_lowercase_word(self) -> None:
        for bad in ("../x", "A", "x/y", "", "x" * 64, "x y"):
            with self.subTest(bad=bad), self.assertRaises(seal.RefusalError):
                seal.check_name(bad)

    def test_access_is_one_of_the_closed_list(self) -> None:
        self.assertEqual(seal.check_access("ops1", "root"), ("root", "root", "0600"))
        self.assertEqual(
            seal.check_access("ops1", "provisioning-controller"),
            ("root", "provisioning-controller", "0640"),
        )
        with self.assertRaises(seal.RefusalError):
            seal.check_access("ops1", "world")

    def test_provisioning_controller_is_refused_for_any_host_but_ops1(self) -> None:
        for host in ("db1", "edge1", "app1", "micros1"):
            with self.subTest(host=host), self.assertRaises(seal.RefusalError) as caught:
                seal.check_access(host, "provisioning-controller")
            self.assertIn("ops1 only", str(caught.exception))

    def test_a_pair_without_a_colon_is_refused_and_a_pair_is_split_at_the_first(self) -> None:
        with self.assertRaises(seal.RefusalError):
            seal.parse_item("collector-smtp-password")
        self.assertEqual(seal.parse_item("db-pass:root"), seal.Item("db-pass", "root"))

    def test_the_fingerprint_is_the_sha256_of_the_key(self) -> None:
        self.assertEqual(
            seal.fingerprint(FIXTURE_KEY), hashlib.sha256(FIXTURE_KEY.encode("ascii")).hexdigest()
        )


class RecipientFileTests(unittest.TestCase):
    """The recipient is exactly one key line and one newline: anything else is refused by name."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path = self.tmp / "recipient.pub"

    def test_a_missing_file_is_refused_and_named(self) -> None:
        with self.assertRaises(seal.RefusalError) as caught:
            seal.read_recipient(self.path)
        self.assertIn("missing", str(caught.exception))
        self.assertIn(str(self.path), str(caught.exception))

    def test_a_malformed_file_is_refused_and_named(self) -> None:
        cases = {
            "no newline": FIXTURE_KEY.encode(),
            "two lines": (FIXTURE_KEY + "\n" + OTHER_KEY + "\n").encode(),
            "two newlines": (FIXTURE_KEY + "\n\n").encode(),
            "not a key": b"age1short\n",
            "a space": (FIXTURE_KEY + " \n").encode(),
            "empty": b"",
            "crlf": (FIXTURE_KEY + "\r\n").encode(),
        }
        for label, data in cases.items():
            with self.subTest(label):
                self.path.write_bytes(data)
                with self.assertRaises(seal.RefusalError) as caught:
                    seal.read_recipient(self.path)
                self.assertIn(str(self.path), str(caught.exception))

    def test_a_good_file_gives_its_key(self) -> None:
        self.path.write_bytes((FIXTURE_KEY + "\n").encode())
        self.assertEqual(seal.read_recipient(self.path), FIXTURE_KEY)

    def test_a_classic_x25519_recipient_is_refused_and_named(self) -> None:
        self.path.write_bytes((CLASSIC_KEY + "\n").encode())
        with self.assertRaises(seal.RefusalError) as caught:
            seal.read_recipient(self.path)
        self.assertIn("post-quantum", str(caught.exception))
        self.assertIn(str(self.path), str(caught.exception))


class AgeVersionTests(unittest.TestCase):
    def test_a_missing_age_is_refused_with_the_install_line(self) -> None:
        with (
            mock.patch.object(subprocess, "run", side_effect=FileNotFoundError),
            self.assertRaises(seal.RefusalError) as caught,
        ):
            seal.age_version()
        self.assertIn("age does not run in this account", str(caught.exception))
        self.assertIn("brew install age", str(caught.exception))

    def test_an_age_that_exits_non_zero_is_refused(self) -> None:
        failed = subprocess.CalledProcessError(1, ["age", "--version"])
        with (
            mock.patch.object(subprocess, "run", side_effect=failed),
            self.assertRaises(seal.RefusalError) as caught,
        ):
            seal.age_version()
        self.assertIn("age does not run in this account", str(caught.exception))

    def test_a_working_age_gives_the_first_line_of_its_version(self) -> None:
        done = subprocess.CompletedProcess(["age"], 0, stdout="v1.2.1\nmore\n", stderr="")
        with mock.patch.object(subprocess, "run", return_value=done):
            self.assertEqual(seal.age_version(), "v1.2.1")


class Harness(unittest.TestCase):
    """A sealed folder with a recipient, fake prompts, fake age, and a record of what happened."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.sealed = self.tmp / "sealed"
        self.sealed.mkdir()
        (self.sealed / seal.RECIPIENT_FILE).write_bytes((FIXTURE_KEY + "\n").encode())
        self.said: list[str] = []
        self.plaintexts: list[bytes] = []
        self.keys: list[str] = []
        self.reads: list[str] = []
        self.confirms = 0
        self.values: dict[str, bytes] = {}

    def read(self, item: seal.Item) -> bytes:
        self.reads.append(item.name)
        return self.values.get(item.name, SECRET)

    def confirm(self) -> bool:
        self.confirms += 1
        return True

    def encrypt(self, plain: bytes, key: str) -> bytes:
        self.plaintexts.append(plain)
        self.keys.append(key)
        return ARMOR

    def run_items(
        self,
        pairs: list[tuple[str, str]],
        *,
        replace: bool = False,
        encrypt: Callable[[bytes, str], bytes] | None = None,
        version: Callable[[], str] = fake_version,
        confirm: Callable[[], bool] | None = None,
    ) -> list[seal.Sealed]:
        items = [seal.Item(name, access) for name, access in pairs]
        return seal.run(
            "ops1",
            items,
            self.read,
            confirm or self.confirm,
            replace=replace,
            sealed_dir=self.sealed,
            version=version,
            encrypt=encrypt or self.encrypt,
            say=self.said.append,
        )


class RunTests(Harness):
    def test_two_values_in_one_run_are_sealed_in_order_for_the_recipient(self) -> None:
        sealed = self.run_items([("db-pass", "root"), ("smtp-pass", "provisioning-controller")])
        self.assertEqual([entry.item.name for entry in sealed], ["db-pass", "smtp-pass"])
        self.assertEqual(self.reads, ["db-pass", "smtp-pass"])
        self.assertEqual(self.keys, [FIXTURE_KEY, FIXTURE_KEY])
        self.assertEqual(
            self.plaintexts,
            [
                b"branchleft-sealed-v1 access=root\n" + SECRET,
                b"branchleft-sealed-v1 access=provisioning-controller\n" + SECRET,
            ],
        )

    def test_the_owner_sees_host_key_sha256_age_and_names_before_any_value_is_read(self) -> None:
        seen: list[str] = []

        def read(item: seal.Item) -> bytes:
            seen.extend(self.said)
            return SECRET

        self.read = read  # type: ignore[method-assign]
        self.run_items([("db-pass", "root")])
        shown = "\n".join(seen)
        for needle in (
            "ops1",
            FIXTURE_KEY,
            seal.fingerprint(FIXTURE_KEY),
            "v1.2.1",
            "db-pass (root)",
        ):
            self.assertIn(needle, shown)

    def test_one_bad_item_refuses_the_whole_run_before_any_prompt_or_read(self) -> None:
        (self.sealed / "old-pass.age").write_bytes(b"old")
        cases = [
            [("ok-pass", "root"), ("Bad Name", "root")],
            [("ok-pass", "root"), ("ok-two", "world")],
            [("ok-pass", "root"), ("old-pass", "root")],
            [("ok-pass", "root"), ("ok-pass", "root")],
        ]
        for pairs in cases:
            with self.subTest(pairs=pairs):
                self.confirms = 0
                self.reads = []
                with self.assertRaises(seal.RefusalError):
                    self.run_items(pairs)
                self.assertEqual(self.confirms, 0)
                self.assertEqual(self.reads, [])

    def test_replace_for_a_file_that_is_not_there_is_refused(self) -> None:
        with self.assertRaises(seal.RefusalError) as caught:
            self.run_items([("db-pass", "root")], replace=True)
        self.assertIn("nothing to replace", str(caught.exception))
        self.assertEqual(self.confirms, 0)

    def test_an_existing_file_is_refused_with_the_hint_and_no_prompt(self) -> None:
        (self.sealed / "db-pass.age").write_bytes(b"old")
        with self.assertRaises(seal.RefusalError) as caught:
            self.run_items([("db-pass", "root")])
        self.assertIn("--replace", str(caught.exception))
        self.assertEqual(self.confirms, 0)

    def test_a_missing_recipient_is_refused_before_any_prompt(self) -> None:
        (self.sealed / seal.RECIPIENT_FILE).unlink()
        with self.assertRaises(seal.RefusalError) as caught:
            self.run_items([("db-pass", "root")])
        self.assertIn(seal.RECIPIENT_FILE, str(caught.exception))
        self.assertEqual((self.confirms, self.reads), (0, []))

    def test_an_age_that_does_not_run_is_refused_before_any_prompt_or_read(self) -> None:
        def broken() -> str:
            message = "age does not run in this account; nothing was read or sealed"
            raise seal.RefusalError(message)

        with self.assertRaises(seal.RefusalError):
            self.run_items([("db-pass", "root")], version=broken)
        self.assertEqual((self.confirms, self.reads), (0, []))

    def test_no_yes_means_no_value_is_read(self) -> None:
        def no() -> bool:
            return False

        with self.assertRaises(seal.RefusalError):
            self.run_items([("db-pass", "root")], confirm=no)
        self.assertEqual(self.reads, [])

    def test_an_empty_or_blank_value_refuses_and_nothing_is_returned(self) -> None:
        for blank in (b"", b"\n", b"  ", b" \t "):
            with self.subTest(blank=blank):
                self.values = {"smtp-pass": blank}
                with self.assertRaises(seal.RefusalError):
                    self.run_items([("db-pass", "root"), ("smtp-pass", "root")])

    def test_a_failure_on_the_second_value_returns_nothing(self) -> None:
        calls = {"n": 0}

        def second_fails(plain: bytes, key: str) -> bytes:
            calls["n"] += 1
            if calls["n"] == 2:
                raise subprocess.CalledProcessError(1, ["age", "-a", "-r", key])
            return ARMOR

        with self.assertRaises(subprocess.CalledProcessError):
            self.run_items([("db-pass", "root"), ("smtp-pass", "root")], encrypt=second_fails)

    def test_the_value_is_given_to_age_on_its_input_and_never_in_its_arguments(self) -> None:
        done = subprocess.CompletedProcess([], 0, stdout=ARMOR, stderr=b"")
        with mock.patch.object(subprocess, "run", return_value=done) as fake:
            seal.encrypt(SECRET, FIXTURE_KEY)
        argv = fake.call_args.args[0]
        self.assertNotIn(SECRET.decode(), " ".join(argv))
        self.assertEqual(argv[:2], ["age", "-a"])
        self.assertEqual(fake.call_args.kwargs["input"], SECRET)

    def test_no_file_is_written_by_the_program(self) -> None:
        self.run_items([("db-pass", "root"), ("smtp-pass", "root")])
        self.assertEqual([p.name for p in self.sealed.iterdir()], [seal.RECIPIENT_FILE])

    def test_the_program_source_opens_and_writes_no_file(self) -> None:
        source = Path(seal.__file__).read_text(encoding="utf-8")
        for forbidden in (".write_", "open(", ".mkdir(", ".unlink(", '"gh"', "fetch_"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, source)


class RenderTests(unittest.TestCase):
    def test_each_header_has_no_colon_and_no_equals_sign(self) -> None:
        sealed = [
            seal.Sealed(seal.Item("collector-smtp-password", "root"), ARMOR),
            seal.Sealed(seal.Item("db-pass", "provisioning-controller"), ARMOR),
        ]
        text = seal.render("ops1", sealed)
        headers = [line for line in text.splitlines() if line.startswith("SEALED ")]
        self.assertEqual(
            headers,
            [
                "SEALED ops1 collector-smtp-password root",
                "SEALED ops1 db-pass provisioning-controller",
            ],
        )
        for header in headers:
            self.assertNotIn(":", header)
            self.assertNotIn("=", header)

    def test_each_block_is_header_then_the_armor_bytes_exactly(self) -> None:
        text = seal.render("db1", [seal.Sealed(seal.Item("db-pass", "root"), ARMOR)])
        self.assertEqual(text, "SEALED db1 db-pass root\n" + ARMOR.decode("ascii"))


class MainTests(Harness):
    """The owner's whole command, with a fake terminal, fake prompts and fake age."""

    def setUp(self) -> None:
        super().setUp()
        self.root = self.tmp / "root"
        (self.root / "ops1").mkdir(parents=True)
        (self.root / "ops1" / seal.RECIPIENT_FILE).write_bytes((FIXTURE_KEY + "\n").encode())
        self.root_patch = mock.patch.object(seal, "SEALED_ROOT", self.root)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)
        self.terminal = mock.Mock()
        self.terminal.isatty.return_value = True
        self.terminal.fileno.return_value = 0
        self.terminal.buffer = mock.Mock()
        self.stdin = mock.patch.object(sys, "stdin", self.terminal)
        self.stdin.start()
        self.addCleanup(self.stdin.stop)
        self.age_calls: list[list[str]] = []

    def fake_run(self, argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        self.age_calls.append(argv)
        if argv[1:] == ["--version"]:
            return subprocess.CompletedProcess(argv, 0, stdout=b"v1.2.1\n", stderr=b"")
        return subprocess.CompletedProcess(argv, 0, stdout=ARMOR, stderr=b"")

    def invoke(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(seal, "read_line", return_value=b"yes\n"),
            mock.patch.object(
                seal, "read_value", side_effect=lambda _s, prompt: self.typed(prompt)
            ),
            mock.patch.object(subprocess, "run", side_effect=self.fake_run),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            status = seal.main(argv)
        return status, out.getvalue(), err.getvalue()

    def typed(self, prompt: Callable[[], None]) -> bytes:
        prompt()
        return SECRET

    def test_two_values_print_two_blocks_and_only_the_blocks_on_standard_output(self) -> None:
        status, out, err = self.invoke(
            ["ops1", "db-pass:root", "smtp-pass:provisioning-controller"]
        )
        self.assertEqual(status, 0)
        self.assertEqual(out.count("SEALED ops1 "), 2)
        self.assertEqual(out.count("-----BEGIN AGE ENCRYPTED FILE-----"), 2)
        self.assertTrue(out.startswith("SEALED ops1 db-pass root\n"))
        self.assertNotIn("host:", out)
        self.assertIn("Copy the whole text from the first SEALED line to the last END line", err)
        self.assertEqual(
            err.splitlines()[-1],
            "Copy the whole text from the first SEALED line to the last END line into the card.",
        )

    def test_each_value_is_reported_by_length_and_the_value_is_never_printed(self) -> None:
        status, out, err = self.invoke(["ops1", "db-pass:root"])
        self.assertEqual(status, 0)
        self.assertIn(f"db-pass: {len(SECRET)} characters read", err)
        self.assertNotIn(SECRET.decode(), out + err)

    def test_the_run_writes_no_file_but_the_recipient(self) -> None:
        self.invoke(["ops1", "db-pass:root"])
        self.assertEqual([p.name for p in (self.root / "ops1").iterdir()], [seal.RECIPIENT_FILE])

    def test_a_failure_on_the_second_value_prints_no_block(self) -> None:
        calls = {"n": 0}

        def second_fails(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
            if argv[1:] == ["--version"]:
                return self.fake_run(argv)
            calls["n"] += 1
            if calls["n"] == 2:
                raise subprocess.CalledProcessError(1, argv)
            return self.fake_run(argv)

        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(seal, "read_line", return_value=b"yes\n"),
            mock.patch.object(
                seal, "read_value", side_effect=lambda _s, prompt: self.typed(prompt)
            ),
            mock.patch.object(subprocess, "run", side_effect=second_fails),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            status = seal.main(["ops1", "db-pass:root", "smtp-pass:root"])
        self.assertEqual(status, 3)
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn("SEALED", err.getvalue())

    def test_more_than_one_value_without_a_terminal_is_refused_before_any_prompt(self) -> None:
        pipe = mock.Mock()
        pipe.isatty.return_value = False
        with (
            mock.patch.object(sys, "stdin", pipe),
            mock.patch.object(seal, "read_value", refuse_on_any_call),
            mock.patch.object(seal, "read_line", refuse_on_any_call),
        ):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = seal.main(["ops1", "db-pass:root", "smtp-pass:root"])
        self.assertEqual(status, 2)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("more than one value needs a terminal", err.getvalue())

    def test_a_host_outside_the_list_is_refused_by_the_parser(self) -> None:
        with (
            mock.patch("sys.stderr", new_callable=io.StringIO),
            self.assertRaises(SystemExit),
        ):
            seal.main(["ops2", "db-pass:root"])

    def test_provisioning_controller_on_db1_is_refused_before_any_prompt(self) -> None:
        status, out, err = self.invoke(["db1", "db-pass:provisioning-controller"])
        self.assertEqual(status, 2)
        self.assertEqual(out, "")
        self.assertIn("ops1 only", err)


class ReadValueTests(unittest.TestCase):
    """One line from a terminal, echo off before the prompt, and echo back on in every case."""

    def read_terminal(self, data: bytes) -> tuple[list[str], bytes | None, str]:
        pending = bytearray(data)
        events: list[str] = []

        def get(_fd: int) -> list[object]:
            return [0, 0, 0, termios.ECHO | termios.ICANON, 0, 0, [b"\x00"] * 32]

        def put(_fd: int, when: int, attrs: list[object]) -> None:
            self.assertEqual(when, termios.TCSAFLUSH)
            flags = int(str(attrs[3])) & (termios.ECHO | termios.ICANON)
            self.assertIn(flags, (0, termios.ECHO | termios.ICANON))
            events.append("echo-on" if flags else "echo-off")

        def read_one(_fd: int, size: int) -> bytes:
            chunk = bytes(pending[:size])
            del pending[:size]
            if size > 1:
                events.append("discard")
            return chunk

        def waiting(
            readable: list[int], _w: object, _x: object, _t: float
        ) -> tuple[list[int], list[int], list[int]]:
            return (readable if pending else [], [], [])

        terminal = mock.Mock()
        terminal.isatty.return_value = True
        terminal.fileno.return_value = 99
        result: bytes | None = None
        error = ""
        with (
            mock.patch.object(termios, "tcgetattr", get),
            mock.patch.object(termios, "tcsetattr", put),
            mock.patch("os.read", read_one),
            mock.patch("select.select", waiting),
        ):
            try:
                result = seal.read_value(terminal, lambda: events.append("prompt"))
            except seal.RefusalError as refusal:
                error = str(refusal)
        return events, result, error

    def test_one_line_end_is_dropped_and_a_trailing_space_is_kept(self) -> None:
        events, value, error = self.read_terminal(b"ab  \n")
        self.assertEqual(value, b"ab  ")
        self.assertEqual(error, "")
        self.assertEqual(events, ["echo-off", "prompt", "echo-on"])

    def test_echo_is_off_before_the_prompt_is_printed(self) -> None:
        events, _value, _error = self.read_terminal(b"x\n")
        self.assertLess(events.index("echo-off"), events.index("prompt"))

    def test_a_paste_of_two_lines_is_refused_and_thrown_away_before_echo_comes_back(self) -> None:
        for paste in (b"one\ntwo\n", b"one\ntwo", b"\nSECRET", b"one\n\n"):
            with self.subTest(paste=paste):
                events, value, error = self.read_terminal(paste)
                self.assertIsNone(value)
                self.assertIn("more than one line", error)
                self.assertEqual(events, ["echo-off", "prompt", "discard", "echo-on"])

    def test_a_control_key_among_the_characters_is_refused(self) -> None:
        for typed in (b"ab\x7fc\n", b"ab\x1b[D\n", b"ab\x04\n", b"ab\rc\n"):
            with self.subTest(typed=typed):
                _events, value, error = self.read_terminal(typed)
                self.assertIsNone(value)
                self.assertIn("control key", error)
        _events, value, _error = self.read_terminal("tab\tand \u00a3\n".encode())
        self.assertEqual(value, "tab\tand \u00a3".encode())

    def test_a_line_that_reaches_the_limit_is_refused_and_never_cut(self) -> None:
        events, value, error = self.read_terminal(b"x" * seal.LINE_LIMIT + b"\n")
        self.assertIsNone(value)
        self.assertIn("bytes or more", error)
        self.assertEqual(events[-2:], ["discard", "echo-on"])

    def test_a_line_just_under_the_limit_is_kept_whole(self) -> None:
        events, value, error = self.read_terminal(b"x" * (seal.LINE_LIMIT - 2) + b"\n")
        self.assertEqual(value, b"x" * (seal.LINE_LIMIT - 2))
        self.assertEqual(error, "")
        self.assertEqual(events[-1], "echo-on")

    def test_input_that_ends_without_enter_is_refused_and_echo_is_restored(self) -> None:
        events, value, error = self.read_terminal(b"abc")
        self.assertIsNone(value)
        self.assertIn("end with Enter", error)
        self.assertEqual(events[-1], "echo-on")

    def test_an_empty_line_gives_an_empty_value_for_the_run_to_refuse(self) -> None:
        events, value, _error = self.read_terminal(b"\n")
        self.assertEqual(value, b"")
        self.assertEqual(events[-1], "echo-on")

    def test_a_pipe_is_read_whole_with_no_terminal_calls(self) -> None:
        pipe = mock.Mock()
        pipe.isatty.return_value = False
        pipe.read.return_value = b"whole\nvalue "
        prompts: list[str] = []
        with mock.patch.object(termios, "tcsetattr", refuse_on_any_call):
            value = seal.read_value(pipe, lambda: prompts.append("prompt"))
        self.assertEqual(value, b"whole\nvalue ")
        self.assertEqual(prompts, ["prompt"])


class TerminalWindow(threading.Thread):
    """The other end of a pseudo-terminal: it types, and reads the screen all the while.

    A terminal whose screen nobody reads holds up the program, which then hangs instead of failing.
    """

    def __init__(self, master: int, typed: bytes) -> None:
        super().__init__(daemon=True)
        self.master, self.typed, self.screen = master, typed, b""
        self.closing = threading.Event()
        os.set_blocking(master, False)

    def run(self) -> None:
        while not self.closing.is_set():
            can_read, can_write, _ = select.select(
                [self.master], [self.master] if self.typed else [], [], 0.05
            )
            if can_read:
                self.screen += os.read(self.master, 65536)
            if can_write:
                with contextlib.suppress(BlockingIOError):
                    self.typed = self.typed[os.write(self.master, self.typed[:256]) :]


class RealTerminalTests(unittest.TestCase):
    """The same reading on a real pseudo-terminal: nothing typed is shown or left for the shell."""

    def setUp(self) -> None:
        # A reading that never ends must fail the test, not hold the whole run.
        def too_long(_signal: int, _frame: object) -> None:
            self.fail("the program still waits for input after 15 seconds")

        before = signal.signal(signal.SIGALRM, too_long)
        self.addCleanup(signal.signal, signal.SIGALRM, before)
        self.addCleanup(signal.alarm, 0)

    def type_and_read(self, typed: bytes) -> tuple[bytes | None, str, bytes, bytes]:
        """Type at the prompt; return the value, the error, the screen and what is left."""
        master, slave = pty.openpty()
        window = TerminalWindow(master, typed)
        terminal = mock.Mock()
        terminal.isatty.return_value = True
        terminal.fileno.return_value = slave
        value: bytes | None = None
        error = ""
        before = termios.tcgetattr(slave)
        signal.alarm(15)
        try:
            value = seal.read_value(terminal, window.start)
        except seal.RefusalError as refusal:
            error = str(refusal)
        finally:
            signal.alarm(0)
            self.assertEqual(termios.tcgetattr(slave)[3], before[3])
            # Look for leftovers key by key: line by line, a part without Enter would not be seen.
            quiet = list(before)
            quiet[3] = int(quiet[3]) & ~(termios.ECHO | termios.ICANON)
            termios.tcsetattr(slave, termios.TCSANOW, quiet)
            left = b""
            while select.select([slave], [], [], 0.2)[0]:
                left += os.read(slave, 65536)
            window.closing.set()
            window.join(5)
            os.close(slave)
            os.close(master)
        return value, error, window.screen, left

    def test_a_value_is_kept_whole_and_never_shown(self) -> None:
        for value in (b'it\'s $HOME \\n "quoted"  ', b"x" * 5000):
            with self.subTest(length=len(value)):
                self.assertEqual(self.type_and_read(value + b"\n"), (value, "", b"", b""))

    def test_no_part_of_a_refused_paste_is_shown_or_left_for_the_shell(self) -> None:
        for paste in (b"one\nSECRET", b"\nSECRET", b"one\nSECRET\nthree\n", b"\n\nSECRET\n"):
            with self.subTest(paste=paste):
                value, error, screen, left = self.type_and_read(paste)
                self.assertIsNone(value)
                self.assertIn("more than one line", error)
                self.assertEqual((screen, left), (b"", b""))


class HostTests(Harness):
    def test_a_host_outside_the_list_is_refused_before_any_prompt_or_read(self) -> None:
        for bad in ("ops2", "app2", "OPS1", ""):
            with self.subTest(host=bad), self.assertRaises(seal.RefusalError):
                seal.run(
                    bad,
                    [seal.Item("db-pass", "root")],
                    refuse_on_any_call,
                    refuse_on_any_call,
                    sealed_dir=self.sealed,
                    version=refuse_on_any_call,
                    say=self.said.append,
                )

    def test_provisioning_controller_on_db1_is_refused_before_any_prompt(self) -> None:
        with self.assertRaises(seal.RefusalError) as caught:
            seal.run(
                "db1",
                [seal.Item("db-pass", "provisioning-controller")],
                refuse_on_any_call,
                refuse_on_any_call,
                sealed_dir=self.sealed,
                version=refuse_on_any_call,
                say=self.said.append,
            )
        self.assertIn("ops1 only", str(caught.exception))


class ToolHostsTests(unittest.TestCase):
    def test_hosts_are_the_ones_the_role_runs_on(self) -> None:
        self.assertEqual(seal.HOSTS, ("ops1", "db1", "edge1", "app1", "micros1"))

    def test_micros1_is_accepted_with_the_root_word(self) -> None:
        self.assertEqual(seal.check_host("micros1"), "micros1")
        self.assertEqual(seal.check_access("micros1", "root"), ("root", "root", "0600"))


class ByteTestIsNotQuietlySkippedTests(unittest.TestCase):
    """The byte-for-byte test needs `age`, which CI's tool tests do not have, so it is not here.

    A test that skips when `age` is missing passes quietly where it never ran. The byte test is the
    program seal_host_value_bytes.py, which fails when `age` is missing, and the role's Molecule
    scenario (the container has `age`) runs it. These tests hold that wiring.
    """

    def test_the_byte_test_exists_and_does_not_skip(self) -> None:
        text = (Path(__file__).resolve().parent / "seal_host_value_bytes.py").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("unittest.skip", text)
        self.assertNotIn("skipTest", text)
        self.assertIn("\\xff", text)

    def test_molecule_runs_the_byte_test_and_the_owner_command_on_a_terminal(self) -> None:
        converge = (
            Path(__file__).resolve().parents[1]
            / "roles"
            / "host_age_identity"
            / "molecule"
            / "default"
            / "converge.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("seal_host_value_bytes.py", converge)
        self.assertIn("/root/repo/ansible/tools/seal_host_value.py", converge)
        self.assertIn("seal_on_terminal.py", converge)
        self.assertIn("OK", converge)


if __name__ == "__main__":
    unittest.main()
