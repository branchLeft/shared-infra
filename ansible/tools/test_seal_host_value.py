"""Tests for seal_host_value.py.

The log fixtures in fixtures/seal_look/ are cut down from a real run of host-look.yml (run
50572475815, a look at ops1): the lines, their prefixes and their timestamps are the real ones. Only
the check name and the output lines were changed to the host-age-key shape, and the key is made up.
`ops1-host-age-key.runview.txt` has the prefix `gh run view --log` prints (job name, step name, tab,
timestamp); `ops1-host-age-key.api.txt` has the prefix `gh api .../jobs/ID/logs` prints.
"""

from __future__ import annotations

import functools
import hashlib
import io
import json
import shutil
import subprocess
import tempfile
import termios
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import NoReturn
from unittest import mock

import seal_host_value as seal

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "seal_look"
RUNVIEW = (FIXTURES / "ops1-host-age-key.runview.txt").read_text(encoding="utf-8")
API = (FIXTURES / "ops1-host-age-key.api.txt").read_text(encoding="utf-8")
FIXTURE_KEY = "age1qpzry9x8gf2tvdw0s3jn54khce6muqpzry9x8gf2tvdw0s3jn54khce6mu"
OTHER_KEY = "age1" + "z" * 58
THIRD_KEY = "age1" + "q" * 58
SECRET = b"s3cr3t-value-9f8e7d"


def look_log(*, host: str = "ops1", key: str | None = FIXTURE_KEY, status: str = "ok") -> str:
    """The real run-view fixture, with its host, its status line and its key changed."""
    text = RUNVIEW.replace("host=ops1", f"host={host}").replace("HOST: ops1", f"HOST: {host}")
    text = text.replace("host_age_public_status: ok", f"host_age_public_status: {status}")
    lines = text.splitlines()
    kept = [line for line in lines if "host_age_public_key:" not in line]
    if key is not None:
        last = lines[-1]
        kept.append(last.split("host_age_public_key:")[0] + f"host_age_public_key: {key}")
    return "\n".join(kept) + "\n"


def runs(*entries: tuple[int, str]) -> str:
    """A gh run list answer: (run id, created time), newest first as gh prints it."""
    return json.dumps(
        [
            {
                "databaseId": run_id,
                "url": f"https://example.invalid/runs/{run_id}",
                "createdAt": created,
                "event": "workflow_dispatch",
                "headBranch": "main",
                "conclusion": "success",
            }
            for run_id, created in entries
        ]
    )


def logs(table: dict[int, str]) -> Callable[[int], str]:
    return lambda run_id: table[run_id]


def newest(runs_json: str, fetch_log: Callable[[int], str], host: str = "ops1") -> seal.Look:
    """The newest look of one host: ops1 unless a test names another."""
    return seal.newest_look(runs_json, fetch_log, host)


T1 = "2026-12-20T03:00:00Z"
T2 = "2026-12-20T02:00:00Z"
T3 = "2026-12-20T01:00:00Z"


class RealLogShapeTests(unittest.TestCase):
    """Written first: red at 47da70ad, where the key line is only found without any prefix."""

    def test_the_key_is_found_in_a_log_with_the_run_view_prefix(self) -> None:
        found = newest(runs((1, T1)), logs({1: RUNVIEW}))
        self.assertEqual(found[1], FIXTURE_KEY)

    def test_the_key_is_found_in_a_log_with_the_api_prefix_and_a_leading_bom(self) -> None:
        found = newest(runs((1, T1)), logs({1: "\ufeff" + API}))
        self.assertEqual(found[1], FIXTURE_KEY)


class NewestOps1LookTests(unittest.TestCase):
    """Written first: red at 47da70ad, which takes the first run that holds any one key."""

    def test_another_hosts_newer_key_is_never_taken(self) -> None:
        table = {1: look_log(host="app1", key=OTHER_KEY), 2: look_log(key=FIXTURE_KEY)}
        found = newest(runs((1, T1), (2, T2)), logs(table))
        self.assertEqual(found[1], FIXTURE_KEY)

    def test_a_look_of_another_check_is_not_the_run(self) -> None:
        other_check = look_log().replace("check=host-age-key", "check=backup-status")
        table = {1: other_check, 2: look_log(key=FIXTURE_KEY)}
        found = newest(runs((1, T1), (2, T2)), logs(table))
        self.assertEqual(found[1], FIXTURE_KEY)

    def test_a_newest_run_without_a_key_refuses_and_never_falls_back(self) -> None:
        for status, key in (("absent", None), ("malformed", None), ("ok", "age1short")):
            table = {1: look_log(status=status, key=key), 2: look_log(key=FIXTURE_KEY)}
            with self.subTest(status=status), self.assertRaises(seal.RefusalError):
                newest(runs((1, T1), (2, T2)), logs(table))

    def test_a_run_with_two_keys_refuses(self) -> None:
        two = look_log(key=FIXTURE_KEY) + look_log(key=OTHER_KEY).splitlines()[-1] + "\n"
        with self.assertRaises(seal.RefusalError):
            newest(runs((1, T1)), logs({1: two}))

    def test_two_header_lines_for_ops1_in_one_log_refuse(self) -> None:
        with self.assertRaises(seal.RefusalError):
            newest(runs((1, T1)), logs({1: RUNVIEW + RUNVIEW}))

    def test_a_header_with_a_failed_exit_is_not_the_run(self) -> None:
        failed = look_log().replace("exit=0", "exit=1")
        found = newest(runs((1, T1), (2, T2)), logs({1: failed, 2: look_log()}))
        self.assertEqual(found[1], FIXTURE_KEY)

    def test_the_newest_by_time_wins_whatever_the_list_order(self) -> None:
        table = {1: look_log(key=OTHER_KEY), 2: look_log(key=FIXTURE_KEY)}
        found = newest(runs((1, T3), (2, T1)), logs(table))
        self.assertEqual(found[1], FIXTURE_KEY)

    def test_no_run_for_ops1_at_all_refuses(self) -> None:
        with self.assertRaises(seal.RefusalError):
            newest(runs((1, T1)), logs({1: look_log(host="app1")}))

    def test_a_run_that_is_not_a_dispatch_on_main_or_not_a_success_is_skipped(self) -> None:
        listed = json.loads(runs((1, T1), (2, T2)))
        listed[0]["headBranch"] = "feature"
        found = newest(json.dumps(listed), logs({1: look_log(key=OTHER_KEY), 2: look_log()}))
        self.assertEqual(found[1], FIXTURE_KEY)
        listed = json.loads(runs((1, T1), (2, T2)))
        listed[0]["event"] = "push"
        found = newest(json.dumps(listed), logs({1: look_log(key=OTHER_KEY), 2: look_log()}))
        self.assertEqual(found[1], FIXTURE_KEY)

    def test_the_run_list_is_asked_for_dispatches_on_main_that_succeeded(self) -> None:
        argv = seal.runs_argv()
        for pair in (
            ("--workflow", "host-look.yml"),
            ("--branch", "main"),
            ("--event", "workflow_dispatch"),
            ("--status", "success"),
        ):
            with self.subTest(pair=pair):
                self.assertEqual(argv[argv.index(pair[0]) + 1], pair[1])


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

    def test_the_fingerprint_is_the_sha256_of_the_key(self) -> None:
        self.assertEqual(
            seal.fingerprint(FIXTURE_KEY), hashlib.sha256(FIXTURE_KEY.encode("ascii")).hexdigest()
        )


class Harness(unittest.TestCase):
    """A sealed folder in a temporary place, a fake age, and a recorder of what the owner saw."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.sealed = self.tmp / "sealed"
        self.said: list[str] = []
        self.plaintexts: list[bytes] = []
        self.keys: list[str] = []
        self.value_reads = 0

    def read_value(self) -> bytes:
        self.value_reads += 1
        return SECRET

    def encrypt(self, plain: bytes, key: str) -> bytes:
        self.plaintexts.append(plain)
        self.keys.append(key)
        return b"CIPHERTEXT-" + hashlib.sha256(plain).hexdigest().encode("ascii")

    def go(
        self,
        *,
        host: str = "ops1",
        access: str = "root",
        yes: bool = True,
        replace: bool = False,
        table: dict[int, str] | None = None,
        encrypt: Callable[[bytes, str], bytes] | None = None,
        runs_text: str | None = None,
    ) -> str:
        return seal.run(
            host,
            "db-pass",
            access,
            self.read_value,
            lambda: yes,
            replace=replace,
            runs_json=lambda: runs_text or runs((1, T1)),
            log_of=logs(table or {1: RUNVIEW}),
            encrypt=encrypt or self.encrypt,
            sealed_dir=self.sealed,
            say=self.said.append,
        )


class ConfirmationTests(Harness):
    def test_the_owner_sees_host_run_time_and_fingerprint_before_the_value_is_read(self) -> None:
        seen_before_read: list[str] = []

        def read_value() -> bytes:
            seen_before_read.extend(self.said)
            return SECRET

        self.read_value = read_value  # type: ignore[method-assign]
        self.go()
        shown = "\n".join(seen_before_read)
        for needle in (
            "ops1",
            "host-age-key",
            "https://example.invalid/runs/1",
            T1,
            seal.fingerprint(FIXTURE_KEY),
            FIXTURE_KEY,
        ):
            self.assertIn(needle, shown)

    def test_without_a_yes_the_value_is_not_read_and_nothing_is_written(self) -> None:
        with self.assertRaises(seal.RefusalError):
            self.go(yes=False)
        self.assertEqual(self.value_reads, 0)
        self.assertFalse(self.sealed.exists() and list(self.sealed.iterdir()))

    def test_a_refused_key_is_never_asked_about(self) -> None:
        table = {1: look_log(status="absent", key=None)}
        with self.assertRaises(seal.RefusalError):
            self.go(table=table)
        self.assertEqual(self.value_reads, 0)
        self.assertEqual(self.said, [])


class EnvelopeTests(Harness):
    def test_the_sealed_bytes_state_the_access_word_before_the_value(self) -> None:
        self.go(access="provisioning-controller")
        self.assertEqual(
            self.plaintexts,
            [b"branchleft-sealed-v1 access=provisioning-controller\n" + SECRET],
        )
        self.assertEqual(self.keys, [FIXTURE_KEY])

    def test_the_written_file_is_the_ciphertext_and_the_message_names_no_value(self) -> None:
        message = self.go()
        self.assertEqual(
            (self.sealed / "db-pass.age").read_bytes(), self.encrypt(self.plaintexts[0], "")
        )
        self.assertNotIn(SECRET.decode(), message)
        self.assertNotIn(SECRET.decode(), "\n".join(self.said))
        self.assertIn(f"{len(SECRET)} bytes", message)

    def test_an_empty_value_is_refused_and_writes_nothing(self) -> None:
        self.read_value = lambda: b""  # type: ignore[method-assign]
        with self.assertRaises(seal.RefusalError):
            self.go()
        self.assertFalse(self.sealed.exists() and list(self.sealed.iterdir()))

    def test_a_value_of_only_whitespace_is_refused_and_writes_nothing(self) -> None:
        for blank in (b"\n", b"  \n", b"\r\n\t\n", b" "):
            with self.subTest(blank=blank):
                self.read_value = functools.partial(bytes, blank)  # type: ignore[method-assign]
                with self.assertRaises(seal.RefusalError) as caught:
                    self.go()
                self.assertIn("blank", str(caught.exception))
                self.assertFalse(self.sealed.exists() and list(self.sealed.iterdir()))


class ReplaceTests(Harness):
    def setUp(self) -> None:
        super().setUp()
        self.sealed.mkdir()
        self.old = self.sealed / "db-pass.age"
        self.old.write_bytes(b"old-ciphertext")

    def test_an_existing_file_is_refused_with_the_hint_and_kept(self) -> None:
        with self.assertRaises(seal.RefusalError) as caught:
            self.go()
        self.assertIn("--replace", str(caught.exception))
        self.assertEqual(self.old.read_bytes(), b"old-ciphertext")
        self.assertEqual(self.value_reads, 0)

    def test_replace_says_what_it_replaces(self) -> None:
        message = self.go(replace=True)
        self.assertIn("db-pass.age", message)
        self.assertIn(hashlib.sha256(b"old-ciphertext").hexdigest()[:16], message)
        self.assertNotEqual(self.old.read_bytes(), b"old-ciphertext")

    def test_replace_of_a_file_that_is_not_there_is_refused(self) -> None:
        self.old.unlink()
        with self.assertRaises(seal.RefusalError) as caught:
            self.go(replace=True)
        self.assertIn("nothing to replace", str(caught.exception))

    def test_a_failed_seal_keeps_the_old_value_and_leaves_no_file_behind(self) -> None:
        def broken(_plain: bytes, _key: str) -> bytes:
            raise subprocess.CalledProcessError(1, ["age"])

        with self.assertRaises(subprocess.CalledProcessError):
            self.go(replace=True, encrypt=broken)
        self.assertEqual(self.old.read_bytes(), b"old-ciphertext")
        self.assertEqual([p.name for p in self.sealed.iterdir()], ["db-pass.age"])


class NothingLeaksTests(Harness):
    def test_a_failed_new_seal_leaves_the_folder_empty(self) -> None:
        def broken(_plain: bytes, _key: str) -> bytes:
            raise subprocess.CalledProcessError(1, ["age"])

        with self.assertRaises(subprocess.CalledProcessError):
            self.go(encrypt=broken)
        self.assertEqual(list(self.sealed.iterdir()) if self.sealed.exists() else [], [])

    def test_the_main_program_never_prints_the_value_when_a_tool_fails(self) -> None:
        def broken(_plain: bytes, _key: str) -> bytes:
            raise subprocess.CalledProcessError(1, ["age", "-r", FIXTURE_KEY], stderr=SECRET)

        with mock.patch.object(seal, "encrypt", broken):
            text = seal.explain_failure(subprocess.CalledProcessError(1, ["age"], stderr=SECRET))
        self.assertNotIn(SECRET.decode(), text)

    def test_the_value_is_given_to_age_on_its_input_and_never_in_its_arguments(self) -> None:
        with mock.patch.object(subprocess, "run") as fake:
            fake.return_value = subprocess.CompletedProcess([], 0, stdout=b"ct", stderr=b"")
            seal.encrypt(SECRET, FIXTURE_KEY)
        argv = fake.call_args.args[0]
        self.assertNotIn(SECRET.decode(), " ".join(argv))
        self.assertEqual(fake.call_args.kwargs["input"], SECRET)


def refuse_on_any_call(*_args: object) -> NoReturn:
    """A stand-in that fails the test if the program reaches it: a log fetch or a value read.

    Raises:
        AssertionError: always.
    """
    message = "a log was fetched or a value was read"
    raise AssertionError(message)


class HostTests(Harness):
    """Each host has its own look and folder. Other hosts are refused, and so is the word."""

    def test_a_log_with_only_an_ops1_key_is_refused_for_db1(self) -> None:
        with self.assertRaises(seal.RefusalError) as caught:
            self.go(host="db1", table={1: RUNVIEW})
        self.assertIn("db1", str(caught.exception))
        self.assertEqual(self.value_reads, 0)
        self.assertEqual(self.keys, [])

    def test_db1_takes_its_own_key_even_when_a_newer_ops1_run_exists(self) -> None:
        table = {1: look_log(host="ops1", key=OTHER_KEY), 2: look_log(host="db1", key=FIXTURE_KEY)}
        self.go(host="db1", table=table, runs_text=runs((1, T1), (2, T2)))
        self.assertEqual(self.keys, [FIXTURE_KEY])
        self.assertIn("db1", self.said[0])

    def test_a_host_outside_the_four_is_refused_before_any_log_or_value(self) -> None:
        for bad in ("ops2", "app2", "OPS1", ""):
            with self.subTest(host=bad), self.assertRaises(seal.RefusalError):
                seal.run(
                    bad,
                    "db-pass",
                    "root",
                    refuse_on_any_call,
                    refuse_on_any_call,
                    runs_json=refuse_on_any_call,
                    log_of=refuse_on_any_call,
                    sealed_dir=self.sealed,
                    say=self.said.append,
                )
        with mock.patch("sys.stderr", new_callable=io.StringIO), self.assertRaises(SystemExit):
            seal.main(["ops2", "db-pass", "root"])

    def test_provisioning_controller_on_db1_is_refused_before_any_log_or_value(self) -> None:
        with self.assertRaises(seal.RefusalError) as caught:
            seal.run(
                "db1",
                "db-pass",
                "provisioning-controller",
                refuse_on_any_call,
                refuse_on_any_call,
                runs_json=refuse_on_any_call,
                log_of=refuse_on_any_call,
                sealed_dir=self.sealed,
                say=self.said.append,
            )
        self.assertIn("ops1 only", str(caught.exception))
        self.assertFalse(self.sealed.exists())

    def test_the_output_folder_is_the_chosen_hosts(self) -> None:
        self.assertEqual(seal.sealed_folder("db1").name, "db1")
        self.assertEqual(seal.sealed_folder("db1").parent, seal.SEALED_ROOT)
        with mock.patch.object(seal, "SEALED_ROOT", self.tmp / "root"):
            seal.run(
                "db1",
                "db-pass",
                "root",
                self.read_value,
                lambda: True,
                runs_json=lambda: runs((1, T1)),
                log_of=logs({1: look_log(host="db1")}),
                encrypt=self.encrypt,
                say=self.said.append,
            )
        self.assertTrue((self.tmp / "root" / "db1" / "db-pass.age").is_file())
        self.assertFalse((self.tmp / "root" / "ops1").exists())

    def test_the_header_names_the_host_the_check_and_exit_zero(self) -> None:
        self.assertEqual(seal.header_line("db1"), "host-look host=db1 check=host-age-key exit=0")


class FakeTerminal:
    """A terminal stream that records whether echo was off while the value was read."""

    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.echo_during_read: bool | None = None
        self.state = ["start"]

    def isatty(self) -> bool:
        return True

    def fileno(self) -> int:
        return 99

    def read(self) -> bytes:
        self.echo_during_read = self.state[-1] == "echo-on"
        if self.fail:
            raise OSError
        return SECRET


class ReadValueTests(unittest.TestCase):
    def run_read(self, terminal: FakeTerminal) -> None:
        attrs: list[object] = [0, 0, 0, 8 | 2, 0, 0, []]

        def get(_fd: int) -> list[object]:
            return list(attrs)

        def put(_fd: int, _when: int, new: list[object]) -> None:
            terminal.state.append("echo-on" if int(str(new[3])) & termios.ECHO else "echo-off")

        with (
            mock.patch.object(termios, "tcgetattr", get),
            mock.patch.object(termios, "tcsetattr", put),
        ):
            try:
                seal.read_value(terminal)
            except OSError:
                pass

    def test_echo_is_off_while_the_value_is_read_and_back_on_after(self) -> None:
        terminal = FakeTerminal()
        terminal.state = ["echo-on"]
        self.run_read(terminal)
        self.assertEqual(terminal.echo_during_read, False)
        self.assertEqual(terminal.state[-1], "echo-on")

    def test_echo_is_restored_when_the_read_fails(self) -> None:
        terminal = FakeTerminal(fail=True)
        terminal.state = ["echo-on"]
        self.run_read(terminal)
        self.assertEqual(terminal.state[-1], "echo-on")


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

    def test_molecule_runs_the_byte_test_and_refuses_a_skip(self) -> None:
        converge = (
            Path(__file__).resolve().parents[1]
            / "roles"
            / "host_age_identity"
            / "molecule"
            / "default"
            / "converge.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("seal_host_value_bytes.py", converge)
        self.assertIn("OK", converge)


if __name__ == "__main__":
    unittest.main()
