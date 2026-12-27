"""Unit tests for mail_collector_inputs_check, the read-only check of the collector's input file.

Every file here is made by the test in a temporary directory and holds a made-up value. The
real file is never read. The owner check takes the test's own uid and gid, because the test
does not run as root; a test pins that the module's defaults are root's.

Sabotage controls (each goes red when the named line of the module is broken, and the README
gives the commands): test_heartbeat_with_no_descriptor_is_held_not_a_problem for the
host-named guard,
test_group_readable_file_is_refused for the mode check, test_unknown_key_is_refused for the
key namespace, and test_no_result_carries_a_value for the rule that no value is returned.
"""

import contextlib
import inspect
import json
import os
import re
import tempfile
import unittest
from collections.abc import Callable, Iterator
from pathlib import Path
from unittest import mock

import mail_collector_inputs_check as check
import test_input_state as state
import yaml  # type: ignore[import-untyped]  # no stubs are installed here

UID = os.getuid()
GID = os.getgid()

# Made-up values. Each is long and distinctive so a leak into a result is found by a substring.
VALUE_A = "CANARYdrainVALUE_A0123456789abcdefghijklmnop"
VALUE_B = "CANARYsmtpVALUE_B0123456789"
USER = "CANARYsmtpUSER"
URL = "https://hc-ping.com/00000000-0000-4000-8000-000000000000"
CANARIES = (VALUE_A, VALUE_B, USER, "00000000-0000-4000-8000")

GOOD = {
    "COLLECTOR_DRAIN_TOKEN": VALUE_A,
    "COLLECTOR_HEARTBEAT_URL": URL,
    "COLLECTOR_SMTP_USER": USER,
    "COLLECTOR_SMTP_PASS": VALUE_B,
}


class Fixture:
    """A temporary directory with an input file and a descriptor directory."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.directory = root / "collector"
        self.directory.mkdir(mode=0o755)
        self.directory.chmod(0o755)
        self.descriptors = self.directory / "descriptors"
        self.descriptors.mkdir(mode=0o755)
        self.credentials = self.directory / "credentials.env"

    def write(self, values: dict[str, str], *, mode: int = 0o600, extra: str = "") -> None:
        """Write the input file with these keys and this mode."""
        text = "".join(f"{key}={value}\n" for key, value in values.items()) + extra
        self.credentials.write_text(text)
        self.credentials.chmod(mode)

    def name_a_host(self) -> None:
        """Put one descriptor file in the descriptor directory."""
        (self.descriptors / "demo.json").write_text("{}")

    def run(self, declared_hosts: int = 0) -> check.Result:
        """Run the check as the test's own user, with this many hosts listed by the owner."""
        return check.check_inputs(
            str(self.credentials),
            str(self.descriptors),
            declared_hosts=declared_hosts,
            owner_uid=UID,
            owner_gid=GID,
        )


@contextlib.contextmanager
def fixture() -> Iterator[Fixture]:
    """Yield a fresh fixture and remove it afterwards."""
    with tempfile.TemporaryDirectory() as name:
        yield Fixture(Path(name))


class AbsentTest(unittest.TestCase):
    """An absent file is not a fault: the collector is not meant to run yet."""

    def test_absent_file_is_present_false_with_no_problem(self) -> None:
        with fixture() as f:
            result = f.run()
        self.assertFalse(result.present)
        self.assertEqual([], result.problems)

    def test_absent_file_with_no_descriptor_is_still_not_a_fault(self) -> None:
        with fixture() as f:
            f.descriptors.rmdir()
            result = f.run()
        self.assertEqual([], result.problems)


class ValidTest(unittest.TestCase):
    """A good file with a host named passes."""

    def test_good_file_and_one_host_has_no_problem(self) -> None:
        with fixture() as f:
            f.write(GOOD)
            f.name_a_host()
            result = f.run()
        self.assertTrue(result.present)
        self.assertEqual([], result.problems)
        self.assertEqual(1, result.descriptor_count)

    def test_comments_blank_lines_and_other_collector_keys_are_allowed(self) -> None:
        with fixture() as f:
            f.write(GOOD, extra="\n# a note\nCOLLECTOR_SHIM_PORT=8080\n")
            f.name_a_host()
            result = f.run()
        self.assertEqual([], result.problems)

    def test_ping_key_and_slug_form_is_allowed(self) -> None:
        with fixture() as f:
            f.write({**GOOD, "COLLECTOR_HEARTBEAT_URL": "https://hc-ping.com/abcDEF123/collector"})
            f.name_a_host()
            result = f.run()
        self.assertEqual([], result.problems)


class HostNamedTest(unittest.TestCase):
    """With no host listed and no descriptor, the kept file is held: the collector stays off, and no
    problem stops the play."""

    def test_heartbeat_with_no_descriptor_is_held_not_a_problem(self) -> None:
        with fixture() as f:
            f.write(GOOD)
            result = f.run()
        self.assertIn(check.E_NO_HOST, result.held)

    def test_a_directory_named_like_a_descriptor_does_not_count(self) -> None:
        with fixture() as f:
            f.write(GOOD)
            (f.descriptors / "demo.json").mkdir()
            result = f.run()
        self.assertIn(check.E_NO_HOST, result.held)

    def test_a_link_named_like_a_descriptor_does_not_count(self) -> None:
        with fixture() as f:
            f.write(GOOD)
            (f.root / "elsewhere.json").write_text("{}")
            (f.descriptors / "demo.json").symlink_to(f.root / "elsewhere.json")
            result = f.run()
        self.assertIn(check.E_NO_HOST, result.held)

    def test_other_suffix_does_not_count(self) -> None:
        with fixture() as f:
            f.write(GOOD)
            (f.descriptors / "demo.txt").write_text("{}")
            result = f.run()
        self.assertIn(check.E_NO_HOST, result.held)

    def test_a_host_the_owner_listed_counts_before_its_descriptor_is_written(self) -> None:
        # The role that writes descriptors runs after this check, so on first setup the owner's
        # list is the only thing that names a host. Without this the credentials could not be
        # placed before the apply that writes the descriptor, nor the plan after them pass.
        with fixture() as f:
            f.write(GOOD)
            result = f.run(declared_hosts=1)
        self.assertEqual([], result.problems)
        self.assertEqual(0, result.descriptor_count)

    def test_no_host_listed_and_no_descriptor_is_still_refused(self) -> None:
        # The control for the one above: the allowance is the listed count, nothing looser.
        for declared in (0, -1):
            with self.subTest(declared=declared), fixture() as f:
                f.write(GOOD)
                result = f.run(declared_hosts=declared)
                self.assertEqual({check.E_NO_HOST}, set(result.held))

    def test_a_listed_host_does_not_excuse_a_descriptor_directory_that_cannot_be_read(self) -> None:
        with fixture() as f:
            f.write(GOOD)
            f.descriptors.rmdir()
            result = f.run(declared_hosts=2)
        self.assertIn(check.E_DESCRIPTORS, result.problems)

    def test_missing_descriptor_directory_is_named(self) -> None:
        with fixture() as f:
            f.write(GOOD)
            f.descriptors.rmdir()
            result = f.run()
        self.assertIn(check.E_DESCRIPTORS, result.problems)


class FileTest(unittest.TestCase):
    """The file must be the owner's, mode 0600, a plain file with one name."""

    def test_group_readable_file_is_refused(self) -> None:
        with fixture() as f:
            f.write(GOOD, mode=0o640)
            f.name_a_host()
            result = f.run()
        self.assertEqual([check.E_FILE], result.problems)

    def test_world_readable_file_is_refused(self) -> None:
        with fixture() as f:
            f.write(GOOD, mode=0o644)
            f.name_a_host()
            result = f.run()
        self.assertEqual([check.E_FILE], result.problems)

    def test_owner_read_only_file_is_refused(self) -> None:
        with fixture() as f:
            f.write(GOOD, mode=0o400)
            f.name_a_host()
            result = f.run()
        self.assertEqual([check.E_FILE], result.problems)

    def test_link_to_a_good_file_is_refused(self) -> None:
        with fixture() as f:
            real = f.root / "real.env"
            real.write_text("".join(f"{k}={v}\n" for k, v in GOOD.items()))
            real.chmod(0o600)
            f.credentials.symlink_to(real)
            f.name_a_host()
            result = f.run()
        self.assertEqual([check.E_FILE], result.problems)

    def test_second_hard_link_is_refused(self) -> None:
        with fixture() as f:
            f.write(GOOD)
            os.link(f.credentials, f.root / "second.env")
            f.name_a_host()
            result = f.run()
        self.assertEqual([check.E_FILE], result.problems)

    def test_directory_in_place_of_the_file_is_refused(self) -> None:
        with fixture() as f:
            f.credentials.mkdir()
            result = f.run()
        self.assertEqual([check.E_FILE], result.problems)

    def test_fifo_in_place_of_the_file_is_refused_without_blocking(self) -> None:
        with fixture() as f:
            os.mkfifo(f.credentials, 0o600)
            result = f.run()
        self.assertEqual([check.E_FILE], result.problems)

    def test_wrong_owner_is_refused(self) -> None:
        with fixture() as f:
            f.write(GOOD)
            f.name_a_host()
            result = check.check_inputs(
                str(f.credentials), str(f.descriptors), owner_uid=UID + 1, owner_gid=GID
            )
        self.assertIn(check.E_FILE, result.problems)

    def test_group_writable_directory_is_named(self) -> None:
        with fixture() as f:
            f.write(GOOD)
            f.name_a_host()
            f.directory.chmod(0o775)
            result = f.run()
        self.assertEqual([check.E_DIRECTORY], result.problems)

    def test_defaults_are_root(self) -> None:
        defaults = inspect.signature(check.check_inputs).parameters
        self.assertEqual(0, defaults["owner_uid"].default)
        self.assertEqual(0, defaults["owner_gid"].default)
        self.assertEqual(0o600, check.FILE_MODE)


class ContentTest(unittest.TestCase):
    """The keys the collector cannot run without, and the shape of each."""

    def run_with(self, values: dict[str, str], extra: str = "") -> list[str]:
        """Return the problems for a file with these keys."""
        with fixture() as f:
            f.write(values, extra=extra)
            f.name_a_host()
            return f.run().problems

    def test_each_required_key_is_required(self) -> None:
        for key in check.REQUIRED_KEYS:
            values = {k: v for k, v in GOOD.items() if k != key}
            self.assertEqual([f"{check.E_MISSING}:{key}"], self.run_with(values), key)

    def test_an_empty_value_counts_as_missing(self) -> None:
        values = {**GOOD, "COLLECTOR_SMTP_PASS": ""}
        self.assertEqual([f"{check.E_MISSING}:COLLECTOR_SMTP_PASS"], self.run_with(values))

    def test_short_drain_token_is_refused(self) -> None:
        values = {**GOOD, "COLLECTOR_DRAIN_TOKEN": "x" * (check.MIN_TOKEN_LENGTH - 1)}
        self.assertEqual([check.E_SHORT], self.run_with(values))

    def test_token_of_minimum_length_is_allowed(self) -> None:
        values = {**GOOD, "COLLECTOR_DRAIN_TOKEN": "x" * check.MIN_TOKEN_LENGTH}
        self.assertEqual([], self.run_with(values))

    def test_other_heartbeat_hosts_are_refused(self) -> None:
        for url in (
            "https://example.com/00000000-0000-4000-8000-000000000000",
            "http://hc-ping.com/00000000-0000-4000-8000-000000000000",
            "https://hc-ping.com/00000000-0000-4000-8000-000000000000/fail",
            "https://hc-ping.com/",
            "https://hc-ping.com.example.com/abc",
        ):
            values = {**GOOD, "COLLECTOR_HEARTBEAT_URL": url}
            self.assertEqual([check.E_URL], self.run_with(values), url)

    def test_value_with_a_dollar_sign_or_quote_is_refused_by_key(self) -> None:
        for bad in ("pa$word", 'pa"ss', "pa'ss", "pa ss", "pa\\ss", "pa`ss"):
            values = {**GOOD, "COLLECTOR_SMTP_PASS": bad}
            self.assertEqual([f"{check.E_VALUE}:COLLECTOR_SMTP_PASS"], self.run_with(values), bad)

    def test_unknown_key_is_refused(self) -> None:
        self.assertEqual([f"{check.E_UNKNOWN}:5"], self.run_with(GOOD, extra="NODE_OPTIONS=x\n"))

    def test_lower_case_key_is_a_line_shape_fault(self) -> None:
        self.assertEqual([f"{check.E_LINE}:5"], self.run_with(GOOD, extra="collector_x=1\n"))

    def test_line_without_equals_is_a_line_shape_fault_by_number(self) -> None:
        self.assertEqual([f"{check.E_LINE}:5"], self.run_with(GOOD, extra="notakeyvalue\n"))

    def test_duplicate_key_is_named(self) -> None:
        extra = "COLLECTOR_SMTP_USER=other\n"
        self.assertEqual([f"{check.E_DUPLICATE}:COLLECTOR_SMTP_USER"], self.run_with(GOOD, extra))


class NoValueTest(unittest.TestCase):
    """Nothing returned carries a value: not in a fault, not in a pass."""

    def test_no_result_carries_a_value(self) -> None:
        cases: list[tuple[dict[str, str], str]] = [
            (GOOD, ""),
            ({**GOOD, "COLLECTOR_HEARTBEAT_URL": URL + "/fail"}, ""),
            ({**GOOD, "COLLECTOR_DRAIN_TOKEN": VALUE_A[:10]}, ""),
            ({**GOOD, "COLLECTOR_SMTP_PASS": VALUE_B + "$"}, ""),
            (GOOD, f"{VALUE_A}\n"),
            (GOOD, f"not a line {VALUE_B}\n"),
            (GOOD, f"NODE_OPTIONS={VALUE_B}\n"),
            (GOOD, f"COLLECTOR_SMTP_USER={USER}\n"),
            ({k: v for k, v in GOOD.items() if k != "COLLECTOR_SMTP_USER"}, ""),
        ]
        for values, extra in cases:
            with fixture() as f:
                f.write(values, extra=extra)
                f.name_a_host()
                result = f.run()
            text = json.dumps(
                {
                    "present": result.present,
                    "problems": result.problems,
                    "descriptor_count": result.descriptor_count,
                }
            )
            for canary in CANARIES:
                self.assertNotIn(canary, text)

    def test_a_file_with_no_host_returns_that_one_code_only(self) -> None:
        with fixture() as f:
            f.write(GOOD)
            result = f.run()
        self.assertEqual({check.E_NO_HOST}, set(result.held))


SMTP_USER = "collector@example.invalid"
SEALED_PASS = "CANARYsealedPASS0123456789"  # noqa: S105 (a made-up canary)
SEALED_URL_TEXT = "https://hc-ping.com/00000000-0000-4000-8000-000000000001"


class Sealed:
    """A temporary root holding the two sealed files and an input file location."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.sealed_dir = root / "sealed"
        self.sealed_dir.mkdir(mode=0o755)
        self.password = self.sealed_dir / "collector-smtp-password"
        self.url = self.sealed_dir / "collector-heartbeat-url"
        self.directory = root / "collector"
        self.directory.mkdir(mode=0o755)
        self.directory.chmod(0o755)
        self.descriptors = self.directory / "descriptors"
        self.descriptors.mkdir(mode=0o755)
        self.credentials = self.directory / "credentials.env"

    def seal(self, path: Path, data: bytes, mode: int = 0o600) -> None:
        path.write_bytes(data)
        path.chmod(mode)

    def seal_good(self) -> None:
        self.seal(self.password, (SEALED_PASS + "\n").encode())
        self.seal(self.url, (SEALED_URL_TEXT + "\n").encode())

    def make(
        self,
        declared: int = 1,
        *,
        check_mode: bool = False,
        sealed_ok: list[str] | None = None,
        judged: bool = True,
    ) -> check.Result:
        # Both names are accepted unless a case names fewer. The module itself takes no default.
        accepted = (
            frozenset(sealed_ok)
            if sealed_ok is not None
            else frozenset({check.SEALED_PASSWORD, check.SEALED_URL})
        )
        return check.inspect_inputs(
            str(self.credentials),
            str(self.descriptors),
            str(self.password),
            str(self.url),
            smtp_user=SMTP_USER,
            declared_hosts=declared,
            check_mode=check_mode,
            owner_uid=UID,
            owner_gid=GID,
            sealed_ok=accepted,
            judged=judged,
        )


@contextlib.contextmanager
def sealed_fixture() -> Iterator[Sealed]:
    """Yield a fresh sealed fixture with one descriptor so a host is named."""
    with tempfile.TemporaryDirectory() as name:
        s = Sealed(Path(name))
        (s.descriptors / "demo.json").write_text("{}")
        yield s


EXPECTED_FILE = (
    f"COLLECTOR_HEARTBEAT_URL={SEALED_URL_TEXT}\n"
    f"COLLECTOR_SMTP_PASS={SEALED_PASS}\n"
    f"COLLECTOR_SMTP_USER={SMTP_USER}\n"
).encode()


class MakeTest(unittest.TestCase):
    """The file is made from the two sealed files, in the written order, by a rename."""

    def test_no_host_listed_makes_nothing_and_opens_no_sealed_file(self) -> None:
        # Case 1: with no host listed, neither sealed file is looked at.
        with sealed_fixture() as s, mock.patch.object(check, "read_placed") as reader:
            result = s.make(declared=0)
        reader.assert_not_called()
        self.assertEqual(check.ACTION_NONE, result.action)
        self.assertEqual([], result.problems)
        self.assertFalse(s.credentials.exists())

    def test_both_sealed_files_make_the_file_exactly(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            result = s.make()
            data = s.credentials.read_bytes()
            mode = s.credentials.stat().st_mode & 0o777
        self.assertEqual(check.ACTION_WRITTEN, result.action)
        self.assertEqual([], result.problems)
        self.assertEqual(EXPECTED_FILE, data)
        self.assertEqual(0o600, mode)

    def test_the_file_is_replaced_by_a_rename_from_a_temporary_name(self) -> None:
        # The file must be replaced by a rename, never written in place.
        with sealed_fixture() as s:
            s.seal_good()
            with mock.patch.object(os, "replace", wraps=os.replace) as replace:
                s.make()
        replace.assert_called_once()
        source, target = replace.call_args.args
        self.assertEqual(str(s.credentials), target)
        self.assertEqual(str(s.directory), os.path.dirname(source))
        self.assertNotEqual(str(s.credentials), source)

    def test_unchanged_content_writes_nothing(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            s.make()
            with mock.patch.object(os, "replace") as replace:
                result = s.make()
        replace.assert_not_called()
        self.assertEqual(check.ACTION_UNCHANGED, result.action)

    def test_one_sealed_file_missing_is_refused_by_name(self) -> None:
        cases: tuple[tuple[str, Callable[[Sealed], object]], ...] = (
            (
                "collector-heartbeat-url",
                lambda s: s.seal(s.password, (SEALED_PASS + "\n").encode()),
            ),
            ("collector-smtp-password", lambda s: s.seal(s.url, (SEALED_URL_TEXT + "\n").encode())),
        )
        for missing, place_present in cases:
            with self.subTest(missing=missing), sealed_fixture() as s:
                place_present(s)
                result = s.make()
                self.assertFalse(s.credentials.exists())
                self.assertEqual([f"{check.E_SEALED_MISSING}:{missing}"], result.held)

    def test_both_sealed_missing_and_no_file_is_refused_by_both_names(self) -> None:
        with sealed_fixture() as s:
            result = s.make()
        self.assertEqual(
            [f"{check.E_SEALED_MISSING}:collector-smtp-password,collector-heartbeat-url"],
            result.held,
        )

    def test_both_sealed_missing_with_a_file_already_there_is_checked_as_before(self) -> None:
        # Case 2: the file is there, so it is checked and not refused for the sealed files.
        with sealed_fixture() as s:
            s.credentials.write_bytes(EXPECTED_FILE)
            s.credentials.chmod(0o600)
            result = s.make()
        self.assertEqual([], result.problems)
        self.assertEqual(check.ACTION_NONE, result.action)

    def test_a_sealed_link_is_refused(self) -> None:
        with sealed_fixture() as s:
            real = s.root / "real"
            real.write_bytes((SEALED_PASS + "\n").encode())
            real.chmod(0o600)
            s.password.symlink_to(real)
            s.seal(s.url, (SEALED_URL_TEXT + "\n").encode())
            result = s.make()
        self.assertEqual([f"{check.E_SEALED_FILE}:collector-smtp-password"], result.held)

    def test_a_sealed_file_with_the_wrong_mode_is_refused(self) -> None:
        with sealed_fixture() as s:
            s.seal(s.password, (SEALED_PASS + "\n").encode(), mode=0o640)
            s.seal(s.url, (SEALED_URL_TEXT + "\n").encode())
            result = s.make()
        self.assertEqual([f"{check.E_SEALED_FILE}:collector-smtp-password"], result.held)
        self.assertFalse(s.credentials.exists())

    def test_two_lines_in_a_sealed_file_are_refused(self) -> None:
        with sealed_fixture() as s:
            s.seal(s.password, (SEALED_PASS + "\nsecond\n").encode())
            s.seal(s.url, (SEALED_URL_TEXT + "\n").encode())
            result = s.make()
        self.assertEqual([f"{check.E_SEALED_VALUE}:collector-smtp-password"], result.held)

    def test_sealed_text_refuses_two_lines_even_when_each_line_is_a_good_value(self) -> None:
        # Two good lines are still two lines: they must not pass as one value.
        self.assertIsNone(check.sealed_text(b"abcdef\nghijkl\n"))
        self.assertEqual("abcdef", check.sealed_text(b"abcdef\n"))

    def test_one_line_end_is_taken_off_and_no_more(self) -> None:
        with sealed_fixture() as s:
            s.seal(s.password, (SEALED_PASS + "\n\n").encode())
            s.seal(s.url, (SEALED_URL_TEXT + "\n").encode())
            result = s.make()
        self.assertEqual([f"{check.E_SEALED_VALUE}:collector-smtp-password"], result.held)

    def test_an_empty_sealed_value_is_refused(self) -> None:
        with sealed_fixture() as s:
            s.seal(s.password, b"\n")
            s.seal(s.url, (SEALED_URL_TEXT + "\n").encode())
            result = s.make()
        self.assertEqual([f"{check.E_SEALED_VALUE}:collector-smtp-password"], result.held)

    def test_a_password_of_the_wrong_shape_is_refused(self) -> None:
        with sealed_fixture() as s:
            s.seal(s.password, b"pa$s word\n")
            s.seal(s.url, (SEALED_URL_TEXT + "\n").encode())
            result = s.make()
        self.assertEqual([f"{check.E_SEALED_VALUE}:collector-smtp-password"], result.held)

    def test_a_url_that_is_not_the_plain_ping_is_refused(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            s.seal(s.url, (SEALED_URL_TEXT + "/fail\n").encode())
            result = s.make()
        self.assertEqual([f"{check.E_SEALED_VALUE}:collector-heartbeat-url"], result.held)

    def test_an_existing_credentials_link_is_refused_and_not_replaced(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            real = s.root / "real.env"
            real.write_bytes(b"old\n")
            real.chmod(0o600)
            s.credentials.symlink_to(real)
            result = s.make()
            still_link = s.credentials.is_symlink()
        self.assertIn(check.E_CREDENTIALS_NOT_PLACED, result.problems)
        self.assertTrue(still_link)

    def test_a_group_writable_directory_is_refused_before_anything_is_written(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            s.directory.chmod(0o775)
            result = s.make()
        self.assertIn(check.E_DIRECTORY, result.problems)
        self.assertFalse(s.credentials.exists())

    def test_a_drain_token_line_is_still_shape_checked(self) -> None:
        # The drain token is optional, and a line that is there is checked.
        with sealed_fixture() as s:
            s.credentials.write_bytes(EXPECTED_FILE + b"COLLECTOR_DRAIN_TOKEN=$bad\n")
            s.credentials.chmod(0o600)
            result = s.make(declared=0)
        self.assertEqual([f"{check.E_VALUE}:COLLECTOR_DRAIN_TOKEN"], result.problems)

    def test_the_drain_token_is_not_required(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            result = s.make()
        self.assertEqual([], result.problems)


class CheckModeTest(unittest.TestCase):
    """A plan reads no sealed file and writes nothing, and says what an apply would do."""

    def test_check_mode_with_a_sealed_file_missing_does_not_refuse(self) -> None:
        with sealed_fixture() as s:
            result = s.make(check_mode=True)
        self.assertEqual([], result.problems)
        self.assertEqual(check.ACTION_NOT_OPENED, result.action)

    def test_check_mode_reads_no_sealed_file_and_writes_nothing(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            with mock.patch.object(check, "read_placed", side_effect=AssertionError("opened")):
                result = s.make(check_mode=True)
            self.assertFalse(s.credentials.exists())
        self.assertEqual(check.ACTION_WOULD_WRITE, result.action)
        self.assertEqual([], result.problems)

    def test_check_mode_with_a_file_already_there_does_not_say_would_write(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            s.credentials.write_bytes(b"x\n")
            s.credentials.chmod(0o600)
            result = s.make(check_mode=True)
        self.assertEqual(check.ACTION_UNKNOWN, result.action)


class SealedNoValueTest(unittest.TestCase):
    """The mark placed in each sealed file is in no result, for every refusal and the good case."""

    MARK = "CANARYsealedMARK0123456789"

    def test_the_mark_is_in_no_result(self) -> None:
        cases = [
            (f"{self.MARK}\nsecond\n", SEALED_URL_TEXT),
            (f"{self.MARK} bad\n", SEALED_URL_TEXT),
            (self.MARK + "\n", SEALED_URL_TEXT + "/start"),
            (self.MARK + "\n", SEALED_URL_TEXT),
        ]
        for password, url in cases:
            with sealed_fixture() as s:
                s.seal(s.password, (password + "\n").encode())
                s.seal(s.url, (url + "\n").encode())
                result = s.make()
                text = json.dumps(
                    {
                        "present": result.present,
                        "problems": result.problems,
                        "held": result.held,
                        "action": result.action,
                        "descriptor_count": result.descriptor_count,
                    }
                )
                self.assertNotIn(self.MARK, text)


ROLE_DIR = Path(__file__).resolve().parents[2]
ROLES_DIR = ROLE_DIR.parent
TASKS = ROLE_DIR / "tasks" / "main.yml"


class HeldTest(unittest.TestCase):
    """A bad sealed file is held: it writes nothing, and the play does not stop for it."""

    def test_each_sealed_code_is_held_and_no_sealed_code_is_a_problem(self) -> None:
        cases = [
            ("missing", lambda s: s.seal(s.password, (SEALED_PASS + "\n").encode())),
            ("link", None),
            (
                "two lines",
                lambda s: (
                    s.seal(s.password, (SEALED_PASS + "\nx\n").encode()),
                    s.seal(s.url, (SEALED_URL_TEXT + "\n").encode()),
                ),
            ),
        ]
        for label, place in cases:
            with self.subTest(label), sealed_fixture() as s:
                if place is None:
                    real = s.root / "real"
                    real.write_bytes((SEALED_PASS + "\n").encode())
                    real.chmod(0o600)
                    s.password.symlink_to(real)
                    s.seal(s.url, (SEALED_URL_TEXT + "\n").encode())
                else:
                    place(s)
                result = s.make()
                self.assertEqual([], result.problems)
                self.assertTrue(result.held)
                self.assertFalse(s.credentials.exists())

    def test_a_held_run_leaves_an_existing_file_exactly_as_it_is(self) -> None:
        old = (
            b"COLLECTOR_HEARTBEAT_URL="
            + SEALED_URL_TEXT.encode()
            + b"\nCOLLECTOR_SMTP_PASS=OLDvalue\nCOLLECTOR_SMTP_USER="
            + SMTP_USER.encode()
            + b"\n"
        )
        with sealed_fixture() as s:
            s.seal(s.url, (SEALED_URL_TEXT + "\n").encode())
            s.credentials.write_bytes(old)
            s.credentials.chmod(0o600)
            with mock.patch.object(os, "replace") as replace:
                result = s.make()
            data = s.credentials.read_bytes()
        replace.assert_not_called()
        self.assertEqual(old, data)
        self.assertEqual([f"{check.E_SEALED_MISSING}:collector-smtp-password"], result.held)
        self.assertEqual(check.ACTION_NONE, result.action)


class RemovalTest(unittest.TestCase):
    """With no host listed, the file is removed when both sealed files are there, and only then."""

    def test_removal_without_a_sealed_file_is_refused(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            s.make(declared=1)
            s.url.unlink()
            result = s.make(declared=0)
            still = s.credentials.exists()
        self.assertTrue(still)
        self.assertEqual(check.ACTION_NONE, result.action)

    def test_no_host_and_a_sealed_file_missing_is_quiet_and_untouched(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            s.credentials.write_bytes(EXPECTED_FILE)
            s.credentials.chmod(0o600)
            s.url.unlink()
            one_missing = s.make(declared=0)
            s.password.unlink()
            both_missing = s.make(declared=0)
            data = s.credentials.read_bytes()
        for result in (one_missing, both_missing):
            self.assertEqual(check.ACTION_NONE, result.action)
            self.assertEqual([], result.held)
            self.assertEqual([], result.problems)
        self.assertEqual(EXPECTED_FILE, data)

    def test_removal_of_a_link_is_refused(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            real = s.root / "real.env"
            real.write_bytes(EXPECTED_FILE)
            real.chmod(0o600)
            s.credentials.symlink_to(real)
            # No descriptor, so only the link checks stand between the link and removal.
            (s.descriptors / "demo.json").unlink()
            result = s.make(declared=0)
            still_link = s.credentials.is_symlink()
        self.assertTrue(still_link)
        self.assertIn(check.E_FILE, result.problems)

    def test_list_unlist_list_again_ends_with_the_same_file(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            first = s.make(declared=1)
            (s.descriptors / "demo.json").unlink()
            unlisted = s.make(declared=0)
            gone = not s.credentials.exists()
            again = s.make(declared=1)
            data = s.credentials.read_bytes()
            mode = s.credentials.stat().st_mode & 0o777
        self.assertEqual(check.ACTION_WRITTEN, first.action)
        self.assertEqual(check.ACTION_REMOVED, unlisted.action)
        self.assertTrue(gone)
        self.assertEqual(check.ACTION_WRITTEN, again.action)
        self.assertEqual([], again.problems)
        self.assertEqual(EXPECTED_FILE, data)
        self.assertEqual(0o600, mode)

    def test_a_plan_that_would_remove_does_not_refuse_the_file(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            (s.descriptors / "demo.json").unlink()
            s.credentials.write_bytes(EXPECTED_FILE)
            s.credentials.chmod(0o600)
            result = s.make(declared=0, check_mode=True)
            still = s.credentials.exists()
        self.assertTrue(still)
        self.assertEqual(check.ACTION_UNKNOWN_REMOVAL, result.action)
        self.assertEqual([], result.problems)
        self.assertTrue(result.present)

    def test_removal_reads_no_sealed_file_in_a_plan(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            s.credentials.write_bytes(EXPECTED_FILE)
            s.credentials.chmod(0o600)
            with mock.patch.object(check, "read_placed", side_effect=AssertionError("opened")):
                result = s.make(declared=0, check_mode=True)
        self.assertEqual(check.ACTION_UNKNOWN_REMOVAL, result.action)


HAND_MADE = (
    b"COLLECTOR_HEARTBEAT_URL=https://hc-ping.com/00000000-0000-4000-8000-000000000002\n"
    b"COLLECTOR_SMTP_PASS=HANDmade0123456789\n"
    b"COLLECTOR_SMTP_USER=" + SMTP_USER.encode() + b"\n"
)


class RemovalRulesTest(unittest.TestCase):
    """Removed only when the sealed files make exactly this file, and no descriptor is in use.

    Each test below is written against the rule it names. The hand-made and token cases fail
    on a version that removed or rewrote whatever stood at the path.
    """

    def test_held_file_with_no_host_named_is_still_refused(self) -> None:
        # A held code stops nothing by itself. The check after it still refuses a file
        # that names no host.
        with sealed_fixture() as s:
            s.seal_good()
            s.credentials.write_bytes(HAND_MADE)
            s.credentials.chmod(0o600)
            (s.descriptors / "demo.json").unlink()
            result = s.make(declared=0)
            data = s.credentials.read_bytes()
        self.assertEqual(HAND_MADE, data, "a held file must be untouched")
        self.assertEqual({check.E_NOT_OURS, check.E_NO_HOST}, set(result.held))
        self.assertEqual([], result.problems)
        self.assertEqual(check.ACTION_NONE, result.action)

    def test_hand_made_file_is_kept_when_the_url_is_bad(self) -> None:
        with sealed_fixture() as s:
            s.seal(s.password, (SEALED_PASS + "\n").encode())
            s.seal(s.url, (SEALED_URL_TEXT + "/fail\n").encode())
            s.credentials.write_bytes(HAND_MADE)
            s.credentials.chmod(0o600)
            result = s.make(declared=0)
            kept = s.credentials.exists() and s.credentials.read_bytes() == HAND_MADE
        self.assertTrue(kept, "the hand-made file must be kept when a sealed value is bad")
        self.assertEqual([f"{check.E_SEALED_VALUE}:collector-heartbeat-url"], result.held)
        self.assertEqual([], result.problems)

    def test_hand_made_file_is_kept_when_it_has_another_line(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            s.credentials.write_bytes(EXPECTED_FILE + b"COLLECTOR_SHIM_PORT=8080\n")
            s.credentials.chmod(0o600)
            result = s.make(declared=0)
            still = s.credentials.exists()
        self.assertTrue(still, "a file with one line more than the role writes must be kept")
        self.assertEqual([check.E_NOT_OURS], result.held)
        self.assertEqual(check.ACTION_NONE, result.action)

    def test_the_roles_own_file_is_removed(self) -> None:
        # A control: the file the sealed files make, with no descriptor, is removed.
        with sealed_fixture() as s:
            s.seal_good()
            s.credentials.write_bytes(EXPECTED_FILE)
            s.credentials.chmod(0o600)
            (s.descriptors / "demo.json").unlink()
            result = s.make(declared=0)
            gone = not s.credentials.exists()
        self.assertTrue(gone)
        self.assertEqual(check.ACTION_REMOVED, result.action)

    def test_not_removed_while_a_descriptor_is_there(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            s.credentials.write_bytes(EXPECTED_FILE)
            s.credentials.chmod(0o600)
            result = s.make(declared=0)
            still = s.credentials.exists()
        self.assertTrue(still, "a descriptor in the directory means a collector in use")
        self.assertEqual([check.E_IN_USE], result.held)
        self.assertEqual(check.ACTION_NONE, result.action)

    def test_a_token_line_survives_a_listed_host(self) -> None:
        token = b"COLLECTOR_DRAIN_TOKEN=" + b"x" * 40 + b"\n"
        with sealed_fixture() as s:
            s.seal_good()
            s.credentials.write_bytes(EXPECTED_FILE + token)
            s.credentials.chmod(0o600)
            result = s.make(declared=1)
            data = s.credentials.read_bytes()
        self.assertEqual(
            EXPECTED_FILE + token, data, "the file with a token line must be untouched"
        )
        self.assertEqual([check.E_DRAIN_LINE], result.held)
        self.assertEqual(check.ACTION_NONE, result.action)

    def test_a_listed_host_holds_a_file_with_another_line(self) -> None:
        extra = EXPECTED_FILE + b"COLLECTOR_SHIM_PORT=8080\n"
        with sealed_fixture() as s:
            s.seal_good()
            s.credentials.write_bytes(extra)
            s.credentials.chmod(0o600)
            result = s.make(declared=1)
            data = s.credentials.read_bytes()
        self.assertEqual(extra, data)
        self.assertEqual([check.E_NOT_OURS], result.held)

    def test_a_listed_host_rotates_its_own_file(self) -> None:
        # A control: a file of the role's own three keys with an old value is replaced.
        old = EXPECTED_FILE.replace(SEALED_PASS.encode(), b"OLDpassword0123456789")
        with sealed_fixture() as s:
            s.seal_good()
            s.credentials.write_bytes(old)
            s.credentials.chmod(0o600)
            result = s.make(declared=1)
            data = s.credentials.read_bytes()
        self.assertEqual(check.ACTION_WRITTEN, result.action)
        self.assertEqual(EXPECTED_FILE, data)

    def test_plan_does_not_refuse_a_hand_made_file(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            s.credentials.write_bytes(EXPECTED_FILE + b"COLLECTOR_SHIM_PORT=8080\n")
            s.credentials.chmod(0o600)
            (s.descriptors / "demo.json").unlink()
            result = s.make(declared=0, check_mode=True)
        self.assertEqual(check.ACTION_UNKNOWN_REMOVAL, result.action)
        self.assertEqual([], result.problems)
        self.assertTrue(result.present)


class RoleWiringTest(unittest.TestCase):
    """The role stops only on problems, and the unit waits on the file the role makes."""

    def test_the_role_stops_on_problems_and_never_on_held_codes(self) -> None:
        tasks = yaml.safe_load(TASKS.read_text(encoding="utf-8"))
        stops = [
            t for t in tasks if isinstance(t, dict) and str(t.get("name", "")).startswith("Stop if")
        ]
        inputs_stop = [t for t in stops if "problems" in str(t["ansible.builtin.assert"]["that"])]
        self.assertEqual(1, len(inputs_stop))
        that = " ".join(str(c) for c in inputs_stop[0]["ansible.builtin.assert"]["that"])
        self.assertIn("problems | length == 0", that)
        self.assertNotIn("held", that)

    def test_the_not_placed_message_is_not_said_after_a_removal(self) -> None:
        tasks = yaml.safe_load(TASKS.read_text(encoding="utf-8"))
        notes = [
            t
            for t in tasks
            if isinstance(t, dict)
            and str(t.get("name", "")).startswith("Say that the collector's inputs are not placed")
        ]
        self.assertEqual(1, len(notes))
        self.assertIn("mail_collector_inputs_result.action != 'removed'", notes[0]["when"])


REFUSED_PASSWORD = f"sealed-refused:{check.SEALED_PASSWORD}"
REFUSED_URL = f"sealed-refused:{check.SEALED_URL}"


class JudgedSealedValuesTest(unittest.TestCase):
    """A value the host did not accept in this run is held, and no sealed file is opened for it.

    read_sealed is patched to fail, so any open of a sealed file fails the test.
    """

    def test_a_value_not_accepted_with_no_file_is_held_and_nothing_is_opened(self) -> None:
        with (
            sealed_fixture() as s,
            mock.patch.object(
                check, "read_sealed", side_effect=AssertionError("a sealed file was opened")
            ),
        ):
            result = s.make(declared=1, sealed_ok=[], judged=True)
            written = s.credentials.exists()
        self.assertEqual([REFUSED_PASSWORD, REFUSED_URL], result.held)
        self.assertEqual(check.ACTION_NONE, result.action)
        self.assertFalse(written)

    def test_a_refused_value_with_no_older_file_is_held(self) -> None:
        with (
            sealed_fixture() as s,
            mock.patch.object(
                check, "read_sealed", side_effect=AssertionError("a sealed file was opened")
            ),
        ):
            result = s.make(declared=1, sealed_ok=[check.SEALED_URL], judged=True)
            written = s.credentials.exists()
        self.assertEqual([REFUSED_PASSWORD], result.held)
        self.assertEqual(check.ACTION_NONE, result.action)
        self.assertFalse(written)

    def test_a_refused_value_with_an_older_good_file_writes_nothing(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            with mock.patch.object(
                check, "read_sealed", side_effect=AssertionError("a sealed file was opened")
            ):
                result = s.make(declared=1, sealed_ok=[check.SEALED_URL], judged=True)
            written = s.credentials.exists()
        self.assertEqual([REFUSED_PASSWORD], result.held)
        self.assertEqual(check.ACTION_NONE, result.action)
        self.assertFalse(written)

    def test_a_refused_value_leaves_an_old_credentials_file_byte_for_byte(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            s.credentials.write_bytes(HAND_MADE)
            s.credentials.chmod(0o600)
            with mock.patch.object(
                check, "read_sealed", side_effect=AssertionError("a sealed file was opened")
            ):
                result = s.make(declared=1, sealed_ok=[check.SEALED_URL], judged=True)
            data = s.credentials.read_bytes()
        self.assertEqual(HAND_MADE, data)
        self.assertEqual([REFUSED_PASSWORD], result.held)
        self.assertEqual(check.ACTION_NONE, result.action)
        self.assertTrue(result.present)

    def test_no_host_and_a_refused_value_keeps_an_old_file_and_removes_nothing(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            s.credentials.write_bytes(HAND_MADE)
            s.credentials.chmod(0o600)
            with mock.patch.object(
                check, "read_sealed", side_effect=AssertionError("a sealed file was opened")
            ):
                result = s.make(declared=0, sealed_ok=[check.SEALED_URL], judged=True)
            data = s.credentials.read_bytes()
        self.assertEqual(HAND_MADE, data)
        self.assertEqual([REFUSED_PASSWORD], result.held)
        self.assertEqual(check.ACTION_NONE, result.action)

    def test_no_host_and_no_file_with_a_refused_value_is_silent(self) -> None:
        with sealed_fixture() as s:
            with mock.patch.object(
                check, "read_sealed", side_effect=AssertionError("a sealed file was opened")
            ):
                result = s.make(declared=0, sealed_ok=[], judged=True)
        self.assertEqual([], result.held)
        self.assertEqual([], result.problems)
        self.assertEqual(check.ACTION_NONE, result.action)

    def test_both_values_accepted_and_judged_make_the_file(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            result = s.make(
                declared=1, sealed_ok=[check.SEALED_PASSWORD, check.SEALED_URL], judged=True
            )
            data = s.credentials.read_bytes()
        self.assertEqual(check.ACTION_WRITTEN, result.action)
        self.assertEqual([], result.held)
        self.assertEqual([], result.problems)
        self.assertTrue(result.present)
        self.assertEqual(EXPECTED_FILE, data)

    def test_values_not_judged_are_held_and_nothing_is_opened(self) -> None:
        with (
            sealed_fixture() as s,
            mock.patch.object(
                check, "read_sealed", side_effect=AssertionError("a sealed file was opened")
            ),
        ):
            result = s.make(declared=1, sealed_ok=[], judged=False)
        self.assertEqual([check.E_NOT_JUDGED], result.held)
        self.assertEqual(check.ACTION_NONE, result.action)

    def test_check_mode_judges_nothing_and_opens_nothing(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            with mock.patch.object(
                check, "read_sealed", side_effect=AssertionError("a sealed file was opened")
            ):
                result = s.make(declared=1, check_mode=True, sealed_ok=[], judged=False)
        self.assertEqual([], result.held)
        self.assertEqual(check.ACTION_WOULD_WRITE, result.action)


class ExplicitJudgementTests(unittest.TestCase):
    """The module takes no default for the judgement, so a caller that forgets it cannot fail open,
    and a credentials file written with the same content keeps its inode and mtime."""

    def test_the_judgement_arguments_have_no_defaults(self) -> None:
        parameters = inspect.signature(check.inspect_inputs).parameters
        self.assertIs(parameters["judged"].default, inspect.Parameter.empty)
        self.assertIs(parameters["sealed_ok"].default, inspect.Parameter.empty)

    def test_a_credentials_file_written_again_with_the_same_content_keeps_inode_and_mtime(
        self,
    ) -> None:
        both = [check.SEALED_PASSWORD, check.SEALED_URL]
        with sealed_fixture() as s:
            s.seal_good()
            first = s.make(declared=1, sealed_ok=both, judged=True)
            before = os.stat(s.credentials)
            second = s.make(declared=1, sealed_ok=both, judged=True)
            after = os.stat(s.credentials)
        self.assertEqual(check.ACTION_WRITTEN, first.action)
        self.assertEqual(check.ACTION_UNCHANGED, second.action)
        self.assertEqual(before.st_ino, after.st_ino)
        self.assertEqual(before.st_mtime_ns, after.st_mtime_ns)


class UnlistedKeptFileTests(unittest.TestCase):
    """With no host listed, a kept input file is held and never a problem. The three ways a file is
    kept: a value refused, a sealed file missing, and a value not judged."""

    def _kept(self, s: Sealed, case: str) -> check.Result:
        if case == "refused":
            return s.make(declared=0, sealed_ok=[check.SEALED_URL])
        if case == "missing":
            s.password.unlink()
            return s.make(declared=0)
        return s.make(declared=0, judged=False)

    def test_an_unlisted_host_keeps_a_file_held_and_never_a_problem(self) -> None:
        for case in ("refused", "missing", "not judged"):
            with self.subTest(case=case), sealed_fixture() as s:
                s.seal_good()
                s.make(declared=1)
                for descriptor in s.descriptors.iterdir():
                    descriptor.unlink()
                self.assertEqual([], list(s.descriptors.iterdir()))
                before = s.credentials.read_bytes()
                result = self._kept(s, case)
                after = s.credentials.read_bytes()
                self.assertEqual([], result.problems)
                self.assertIn(check.E_NO_HOST, result.held)
                self.assertEqual(check.ACTION_NONE, result.action)
                self.assertEqual(before, after)


class PlayOrderTest(unittest.TestCase):
    """The real result of a kept file with no host stops no play: the inputs role's stop task
    passes, and the play goes on to the collector's hold-off task, which is reached."""

    def test_a_kept_file_with_no_host_stops_no_play_and_reaches_hold_off(self) -> None:
        with sealed_fixture() as s:
            s.seal_good()
            s.make(declared=1)
            for descriptor in s.descriptors.iterdir():
                descriptor.unlink()
            result = s.make(declared=0, sealed_ok=[check.SEALED_URL])
        variables: dict[str, object] = {
            "mail_collector_inputs_result": {
                "held": list(result.held),
                "problems": list(result.problems),
                "present": result.present,
            }
        }
        stop = state.named("Stop if the input file or the drain list is wrong")
        self.assertTrue(state.that_holds(stop, variables))
        text = (state.ROLE.parents[1] / "playbooks" / "ops1.yml").read_text(encoding="utf-8")
        inputs_at = text.index("../roles/mail_collector_inputs ")
        collector_at = re.search(r"\.\./roles/mail_collector\s", text)
        if collector_at is None:
            self.fail("ops1 does not run the collector role")
        self.assertLess(inputs_at, collector_at.start())
        context: dict[str, object] = {
            "mail_collector_run": True,
            "mail_collector_may_run": False,
            "mail_collector_unit_stat": {"stat": {"exists": True}},
            "mail_collector_account_present": True,
            "ansible_check_mode": False,
        }
        hold_off = state.collector_named("Hold the collector off, since it may not run")
        self.assertTrue(state.holds(hold_off, context))


class DocumentationTest(unittest.TestCase):
    """The module's documentation blocks are YAML, and each description line is plain text."""

    def test_the_documentation_blocks_parse_and_describe_in_text(self) -> None:
        for name in ("DOCUMENTATION", "EXAMPLES", "RETURN"):
            with self.subTest(block=name):
                try:
                    loaded = yaml.safe_load(getattr(check, name))
                except yaml.YAMLError as error:
                    self.fail(f"{name} is not YAML: {error}")
                if name == "DOCUMENTATION":
                    for line in loaded["description"]:
                        self.assertIsInstance(line, str)


if __name__ == "__main__":
    unittest.main()
