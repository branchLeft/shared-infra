"""Unit tests for control_plane_db_new_login: a login the server has is never touched.

The database container is stood in for by a fake that answers the one question the module asks
(does the login exist) and records what it was sent. That the real server answers that question the
same way is shown by the role's container scenario against a stand-in; the program's use of the
password it is given is shown by the program's own tests (ghost-platform).
"""

import os
import subprocess
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path

import control_plane_db_new_login as new_login

CONTAINER = "control-plane-db-1"
LOGIN = "portal_example_login"
HOST = "db"
DATABASE = "portal"
# Made for the test run; none is a real secret.
KEPT = "THROWAWAY-kept-password-0123456789abc"  # noqa: S105


def completed(
    stdout: str = "", returncode: int = 0, stderr: str = ""
) -> "subprocess.CompletedProcess[str]":
    """A finished program."""
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


class Fake:
    """A fake docker: answers whether the login exists, and records every call."""

    def __init__(self, exists: bool = False, answer: str | None = None, rc: int = 0) -> None:
        self.exists = exists
        self.answer = answer
        self.rc = rc
        self.calls: list[tuple[list[str], str]] = []

    def __call__(self, argv: Sequence[str], stdin: str) -> "subprocess.CompletedProcess[str]":
        self.calls.append((list(argv), stdin))
        if self.rc != 0:
            return completed("", self.rc, f"psql: could not connect for {LOGIN}")
        return completed(self.answer if self.answer is not None else f"{int(self.exists)}\n")


class Files:
    """A scratch directory with the two paths the module is given."""

    def __init__(self, test: unittest.TestCase) -> None:
        directory = tempfile.TemporaryDirectory()
        test.addCleanup(directory.cleanup)
        self.credential = Path(directory.name) / "credential"
        self.staged = Path(directory.name) / "staged"

    def params(self) -> dict[str, str]:
        """The module's parameters for these files."""
        return {
            "container": CONTAINER,
            "database": DATABASE,
            "login": LOGIN,
            "host": HOST,
            "credential_file": str(self.credential),
            "staged_file": str(self.staged),
        }

    def prepare(self, fake: Fake, *, check_mode: bool = False) -> new_login.Outcome:
        """Run the module's work against the fake."""
        return new_login.prepare(
            self.params(),
            "docker",
            fake,
            check_mode=check_mode,
            credential=self.credential,
            staged=self.staged,
        )

    def password_kept(self) -> str | None:
        """The password the credential file holds, or None."""
        return new_login.kept_password(self.credential, LOGIN, HOST, DATABASE)


class AbsentLoginTests(unittest.TestCase):
    def test_an_absent_login_gets_a_credential_and_a_staged_password_that_agree(self) -> None:
        files = Files(self)
        outcome = files.prepare(Fake(exists=False))
        self.assertTrue(outcome.absent)
        password = files.password_kept()
        self.assertIsNotNone(password)
        assert password is not None  # noqa: S101 - narrows the type for the checker
        self.assertRegex(password, new_login.PASSWORD.pattern)
        self.assertEqual(files.staged.read_text(encoding="utf-8"), password + "\n")
        self.assertEqual(
            files.credential.read_text(encoding="utf-8"),
            f"postgres://{LOGIN}:{password}@{HOST}:5432/{DATABASE}\n",
        )

    def test_both_files_are_private_to_their_owner_from_the_moment_they_exist(self) -> None:
        files = Files(self)
        files.prepare(Fake(exists=False))
        for path in (files.credential, files.staged):
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600, path.name)

    def test_the_actions_name_the_login_and_hold_no_password(self) -> None:
        files = Files(self)
        outcome = files.prepare(Fake(exists=False))
        password = files.password_kept() or ""
        self.assertEqual(
            outcome.actions,
            [f"made the credential of {LOGIN}", f"staged the password of {LOGIN} for the program"],
        )
        self.assertNotIn(password, " ".join(outcome.actions))

    def test_two_logins_never_get_the_same_password(self) -> None:
        first, second = Files(self), Files(self)
        first.prepare(Fake(exists=False))
        second.prepare(Fake(exists=False))
        self.assertNotEqual(first.password_kept(), second.password_kept())

    def test_a_credential_that_is_this_logins_is_kept_and_its_password_staged_again(self) -> None:
        files = Files(self)
        files.credential.write_text(
            new_login.credential_url(LOGIN, KEPT, HOST, DATABASE), encoding="utf-8"
        )
        before = os.stat(files.credential).st_ino
        outcome = files.prepare(Fake(exists=False))
        self.assertEqual(outcome.actions, [f"staged the password of {LOGIN} for the program"])
        self.assertEqual(files.password_kept(), KEPT)
        self.assertEqual(os.stat(files.credential).st_ino, before)
        self.assertEqual(files.staged.read_text(encoding="utf-8"), KEPT + "\n")

    def test_a_credential_that_is_not_this_logins_is_replaced_when_the_login_is_absent(
        self,
    ) -> None:
        for text in (
            "not a url\n",
            new_login.credential_url("someone_else", KEPT, HOST, DATABASE),
            new_login.credential_url(LOGIN, "short", HOST, DATABASE),
            new_login.credential_url(LOGIN, KEPT, "other-host", DATABASE),
        ):
            with self.subTest(text=text[:20]):
                files = Files(self)
                files.credential.write_text(text, encoding="utf-8")
                outcome = files.prepare(Fake(exists=False))
                self.assertIn(f"made the credential of {LOGIN}", outcome.actions)
                self.assertNotEqual(files.password_kept(), KEPT)

    def test_a_plan_writes_nothing_and_says_what_a_run_would_do(self) -> None:
        files = Files(self)
        outcome = files.prepare(Fake(exists=False), check_mode=True)
        self.assertTrue(outcome.absent)
        self.assertEqual(len(outcome.actions), 2)
        self.assertFalse(files.credential.exists())
        self.assertFalse(files.staged.exists())


class ExistingLoginTests(unittest.TestCase):
    def test_a_login_that_exists_is_not_touched_and_no_file_is_made(self) -> None:
        files = Files(self)
        outcome = files.prepare(Fake(exists=True))
        self.assertFalse(outcome.absent)
        self.assertEqual(outcome.actions, [])
        self.assertFalse(files.credential.exists())
        self.assertFalse(files.staged.exists())

    def test_a_credential_file_that_exists_beside_a_login_that_exists_is_left_as_it_is(
        self,
    ) -> None:
        files = Files(self)
        for text in (new_login.credential_url(LOGIN, KEPT, HOST, DATABASE), "garbage\n"):
            files.credential.write_text(text, encoding="utf-8")
            before = os.stat(files.credential)
            outcome = files.prepare(Fake(exists=True))
            self.assertEqual(outcome.actions, [])
            self.assertEqual(files.credential.read_text(encoding="utf-8"), text)
            self.assertEqual(os.stat(files.credential).st_ino, before.st_ino)
            self.assertFalse(files.staged.exists())

    def test_a_login_that_exists_is_never_given_a_password_by_a_stale_staged_file(self) -> None:
        files = Files(self)
        outcome = files.prepare(Fake(exists=True))
        self.assertFalse(outcome.absent)
        self.assertFalse(files.staged.exists())


class ServerTests(unittest.TestCase):
    def test_the_only_question_is_whether_the_login_exists_and_no_secret_is_in_the_call(
        self,
    ) -> None:
        files = Files(self)
        fake = Fake(exists=False)
        files.prepare(fake)
        ((argv, stdin),) = fake.calls
        self.assertEqual(argv[:5], ["docker", "exec", "-i", CONTAINER, "sh"])
        self.assertEqual(argv[-1], LOGIN)
        self.assertIn("pg_catalog.pg_roles", stdin)
        self.assertNotIn("password", stdin.lower())
        self.assertNotIn(files.password_kept() or "x", " ".join(argv) + stdin)
        # The administrator's password stays inside the container's own shell.
        self.assertIn("${POSTGRES_PASSWORD:?", argv[6])
        self.assertNotIn("postgres://", " ".join(argv))

    def test_an_unreachable_database_is_a_refusal_that_makes_no_file_and_names_no_login(
        self,
    ) -> None:
        files = Files(self)
        with self.assertRaises(new_login.NewLoginError) as caught:
            files.prepare(Fake(rc=1))
        self.assertIn("refused or could not be reached", str(caught.exception))
        self.assertNotIn(LOGIN, str(caught.exception))
        self.assertFalse(files.credential.exists())
        self.assertFalse(files.staged.exists())

    def test_an_answer_that_is_not_a_count_is_a_refusal_not_a_guess_that_the_login_is_absent(
        self,
    ) -> None:
        for answer in ("", "2\n", "t\n", "ERROR\n"):
            with self.subTest(answer=answer):
                files = Files(self)
                with self.assertRaises(new_login.NewLoginError):
                    files.prepare(Fake(answer=answer))
                self.assertFalse(files.credential.exists())
                self.assertFalse(files.staged.exists())


class ParamTests(unittest.TestCase):
    def base(self) -> dict[str, str]:
        return Files(self).params()

    def test_good_parameters_pass(self) -> None:
        new_login.check_params(self.base())

    def test_a_parameter_that_is_not_its_shape_is_refused(self) -> None:
        for name, value in (
            ("login", "Bad Name"),
            ("login", "x; drop role y"),
            ("database", "po rtal"),
            ("host", "db_host"),
            ("container", "-v"),
            ("container", "has space"),
            ("container", ""),
        ):
            with self.subTest(name=name, value=value):
                params = self.base()
                params[name] = value
                with self.assertRaises(new_login.NewLoginError):
                    new_login.check_params(params)

    def test_the_credential_and_the_staged_password_must_be_two_files(self) -> None:
        params = self.base()
        params["staged_file"] = params["credential_file"]
        with self.assertRaises(new_login.NewLoginError):
            new_login.check_params(params)


if __name__ == "__main__":
    unittest.main()
