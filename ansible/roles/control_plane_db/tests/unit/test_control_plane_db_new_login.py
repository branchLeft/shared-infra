"""Unit tests for control_plane_db_new_login: a login the server has is not touched.

The one exception is a login that exists with no credential file, when the caller asks for it:
it is given a new password, as a verifier, and the file. A file that exists is never touched.

The database container is stood in for by a fake that answers the one question the module asks
(does the login exist) and records what it was sent. That the real server answers that question the
same way is shown by the role's container scenario against a stand-in; the program's use of the
password it is given is shown by the program's own tests (ghost-platform).
"""

import os
import re
import subprocess
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path

import control_plane_db_login as login_module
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

    def __init__(
        self,
        exists: bool = False,
        answer: str | None = None,
        rc: int = 0,
        alter_fails: bool = False,
    ) -> None:
        self.exists = exists
        self.answer = answer
        self.rc = rc
        self.alter_fails = alter_fails
        self.calls: list[tuple[list[str], str]] = []

    def __call__(self, argv: Sequence[str], stdin: str) -> "subprocess.CompletedProcess[str]":
        self.calls.append((list(argv), stdin))
        if self.rc != 0:
            return completed("", self.rc, f"psql: could not connect for {LOGIN}")
        if stdin.startswith("alter role"):
            if self.alter_fails:
                # A server that echoes the failed statement back, as a server may.
                return completed("", 1, f"ERROR: could not run: {stdin}")
            return completed("")
        return completed(self.answer if self.answer is not None else f"{int(self.exists)}\n")

    def alters(self) -> list[str]:
        """The statements that changed a password, as sent on standard input."""
        return [stdin for _, stdin in self.calls if stdin.startswith("alter role")]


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

    def prepare(
        self, fake: Fake, *, check_mode: bool = False, reissue: bool = False
    ) -> new_login.Outcome:
        """Run the module's work against the fake."""
        # The ask is passed only when made, so the tests of a login left alone are the module's
        # own earlier contract, unchanged.
        extra = {"reissue": True} if reissue else {}
        return new_login.prepare(
            self.params(),
            "docker",
            fake,
            check_mode=check_mode,
            credential=self.credential,
            staged=self.staged,
            **extra,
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


VERIFIER_IN_SQL = re.compile(r"alter role :\"login\" with password '([^']+)';\n\Z")


def verifier_of(statement: str) -> str:
    """The verifier a password statement carries."""
    found = VERIFIER_IN_SQL.match(statement)
    assert found is not None, "not a password statement"  # noqa: S101 - narrows the type
    return found.group(1)


class ReissueTests(unittest.TestCase):
    """A login that exists with no credential file, when the caller asks, gets a new password."""

    def test_a_login_with_no_file_is_given_a_new_password_and_a_file_that_agree(self) -> None:
        files = Files(self)
        fake = Fake(exists=True)
        outcome = files.prepare(fake, reissue=True)
        self.assertEqual((outcome.absent, outcome.reissued), (False, True))
        password = files.password_kept()
        self.assertIsNotNone(password)
        assert password is not None  # noqa: S101 - narrows the type for the checker
        self.assertRegex(password, new_login.PASSWORD.pattern)
        # The server was sent a verifier of that very password, not the password.
        (statement,) = fake.alters()
        verifier = verifier_of(statement)
        self.assertTrue(login_module.verifier_matches(password, verifier))
        self.assertNotIn(password, statement)
        # Nothing is staged: the program does not set the password of a login that exists.
        self.assertFalse(files.staged.exists())
        self.assertEqual(
            files.credential.read_text(encoding="utf-8"),
            f"postgres://{LOGIN}:{password}@{HOST}:5432/{DATABASE}\n",
        )
        self.assertEqual(os.stat(files.credential).st_mode & 0o777, 0o600)

    def test_the_server_is_changed_before_the_file_is_written(self) -> None:
        files = Files(self)
        seen: list[bool] = []
        inner = Fake(exists=True)

        def run(argv: Sequence[str], stdin: str) -> "subprocess.CompletedProcess[str]":
            if stdin.startswith("alter role"):
                seen.append(files.credential.exists())
            return inner(argv, stdin)

        new_login.prepare(
            files.params(),
            "docker",
            run,
            check_mode=False,
            credential=files.credential,
            staged=files.staged,
            reissue=True,
        )
        self.assertEqual(seen, [False])
        self.assertTrue(files.credential.exists())

    def test_no_password_is_in_any_argument_or_statement_or_action(self) -> None:
        files = Files(self)
        fake = Fake(exists=True)
        outcome = files.prepare(fake, reissue=True)
        password = files.password_kept() or "x"
        for argv, stdin in fake.calls:
            self.assertNotIn(password, " ".join(argv) + stdin)
            self.assertNotIn("postgres://", " ".join(argv))
        self.assertNotIn(password, " ".join(outcome.actions))
        self.assertEqual(
            outcome.actions, [f"re-issued the password of {LOGIN}, which had no credential file"]
        )

    def test_every_run_makes_a_new_password(self) -> None:
        first, second = Files(self), Files(self)
        first.prepare(Fake(exists=True), reissue=True)
        second.prepare(Fake(exists=True), reissue=True)
        self.assertNotEqual(first.password_kept(), second.password_kept())

    def test_a_login_whose_file_exists_is_never_touched_whatever_the_file_holds(self) -> None:
        for text in (new_login.credential_url(LOGIN, KEPT, HOST, DATABASE), "garbage\n", ""):
            with self.subTest(text=text[:12]):
                files = Files(self)
                files.credential.write_text(text, encoding="utf-8")
                before = os.stat(files.credential)
                fake = Fake(exists=True)
                outcome = files.prepare(fake, reissue=True)
                self.assertEqual(
                    (outcome.absent, outcome.reissued, outcome.actions), (False, False, [])
                )
                self.assertEqual(fake.alters(), [])
                self.assertEqual(files.credential.read_text(encoding="utf-8"), text)
                self.assertEqual(os.stat(files.credential).st_ino, before.st_ino)
                self.assertFalse(files.staged.exists())

    def test_a_link_or_a_directory_where_the_file_goes_counts_as_a_file(self) -> None:
        files = Files(self)
        files.credential.symlink_to(files.staged)  # a dangling link
        fake = Fake(exists=True)
        outcome = files.prepare(fake, reissue=True)
        self.assertFalse(outcome.reissued)
        self.assertEqual(fake.alters(), [])

    def test_without_the_ask_a_login_with_no_file_is_left_alone(self) -> None:
        files = Files(self)
        fake = Fake(exists=True)
        outcome = files.prepare(fake)
        self.assertEqual((outcome.absent, outcome.reissued, outcome.actions), (False, False, []))
        self.assertEqual(fake.alters(), [])
        self.assertFalse(files.credential.exists())
        self.assertFalse(files.staged.exists())

    def test_an_absent_login_is_made_as_before_with_no_alter(self) -> None:
        files = Files(self)
        fake = Fake(exists=False)
        outcome = files.prepare(fake, reissue=True)
        self.assertEqual((outcome.absent, outcome.reissued), (True, False))
        self.assertEqual(fake.alters(), [])
        self.assertEqual(len(outcome.actions), 2)
        self.assertEqual(
            files.staged.read_text(encoding="utf-8"), (files.password_kept() or "") + "\n"
        )

    def test_a_plan_says_what_a_run_would_do_and_changes_nothing(self) -> None:
        files = Files(self)
        fake = Fake(exists=True)
        outcome = files.prepare(fake, check_mode=True, reissue=True)
        self.assertEqual((outcome.absent, outcome.reissued), (False, True))
        self.assertEqual(len(outcome.actions), 1)
        self.assertEqual(fake.alters(), [])
        self.assertFalse(files.credential.exists())

    def test_a_refused_statement_leaves_no_file_and_its_text_holds_no_secret(self) -> None:
        files = Files(self)
        fake = Fake(exists=True, alter_fails=True)
        with self.assertRaises(new_login.NewLoginError) as caught:
            files.prepare(fake, reissue=True)
        (statement,) = fake.alters()
        text = str(caught.exception)
        self.assertNotIn(verifier_of(statement), text)
        self.assertNotIn(LOGIN, text)
        self.assertIn("refused or could not be reached", text)
        self.assertFalse(files.credential.exists())

    def test_a_file_that_cannot_be_written_after_the_server_changed_is_refused_without_a_secret(
        self,
    ) -> None:
        files = Files(self)
        files.credential = files.credential.parent / "no-such-directory" / "credential"
        fake = Fake(exists=True)
        with self.assertRaises(new_login.NewLoginError) as caught:
            files.prepare(fake, reissue=True)
        (statement,) = fake.alters()
        self.assertNotIn(verifier_of(statement), str(caught.exception))
        self.assertIn("could not be written", str(caught.exception))

    def test_the_verifier_is_the_one_the_migration_login_module_makes(self) -> None:
        salt = bytes(range(16))
        for password in (KEPT, "another-THROWAWAY-password-01234567"):
            self.assertEqual(
                new_login.scram_verifier(password, salt),
                login_module.scram_verifier(password, salt),
            )


class Attributes:
    """Stands in for AnsibleModule where the module sets the owners and modes of its files."""

    def __init__(self, *, check_mode: bool = False) -> None:
        self.check_mode = check_mode
        self.params: dict[str, str] = {
            "staged_owner": "root",
            "staged_group": "1000",
            "staged_mode": "0640",
        }
        self.calls: list[str] = []

    def load_file_common_arguments(self, params: dict[str, str], path: str) -> dict[str, str]:
        """Record that the credential's attributes were asked for."""
        self.calls.append(f"credential:{path}")
        return {"path": path}

    def set_fs_attributes_if_different(self, args: dict[str, str], changed: bool) -> bool:
        """Record the credential's owner, group and mode being set."""
        self.calls.append("credential-attributes")
        return changed

    def set_owner_if_different(self, path: str, owner: str, changed: bool) -> bool:
        """Record the staged file's owner being set."""
        self.calls.append("staged-owner")
        return changed

    def set_group_if_different(self, path: str, group: str, changed: bool) -> bool:
        """Record the staged file's group being set."""
        self.calls.append("staged-group")
        return changed

    def set_mode_if_different(self, path: str, mode: str, changed: bool) -> bool:
        """Record the staged file's mode being set."""
        self.calls.append("staged-mode")
        return changed


class AttributeTests(unittest.TestCase):
    PARAMS = {"credential_file": "/c", "staged_file": "/s"}

    def run_attributes(self, outcome: new_login.Outcome, *, check_mode: bool = False) -> Attributes:
        module = Attributes(check_mode=check_mode)
        new_login.set_attributes(module, outcome, self.PARAMS)
        return module

    def test_a_reissued_credential_gets_its_owner_group_and_mode_and_nothing_else_is_set(
        self,
    ) -> None:
        module = self.run_attributes(new_login.Outcome(absent=False, actions=["x"], reissued=True))
        self.assertEqual(module.calls, ["credential:/c", "credential-attributes"])

    def test_a_made_login_gets_both_files_set(self) -> None:
        module = self.run_attributes(new_login.Outcome(absent=True, actions=["x", "y"]))
        self.assertEqual(
            module.calls,
            [
                "credential:/c",
                "credential-attributes",
                "staged-owner",
                "staged-group",
                "staged-mode",
            ],
        )

    def test_a_login_left_alone_and_a_plan_set_nothing(self) -> None:
        self.assertEqual(self.run_attributes(new_login.Outcome(absent=False, actions=[])).calls, [])
        self.assertEqual(
            self.run_attributes(
                new_login.Outcome(absent=False, actions=["x"], reissued=True), check_mode=True
            ).calls,
            [],
        )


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


class PasswordFormatTests(unittest.TestCase):
    """The controller's credential is a bare password, not a URL, and is otherwise kept the same."""

    def prepare(self, files: Files, fake: Fake, *, reissue: bool = False) -> new_login.Outcome:
        params = {**files.params(), "credential_format": "password"}
        extra = {"reissue": True} if reissue else {}
        return new_login.prepare(
            params,
            "docker",
            fake,
            check_mode=False,
            credential=files.credential,
            staged=files.staged,
            **extra,
        )

    def test_an_absent_login_gets_the_bare_password_and_the_same_one_staged(self) -> None:
        files = Files(self)
        outcome = self.prepare(files, Fake(exists=False))
        self.assertTrue(outcome.absent)
        text = files.credential.read_text(encoding="utf-8")
        self.assertRegex(text, r"\A[A-Za-z0-9._~-]{24,}\n\Z")
        self.assertNotIn("postgres://", text)
        self.assertEqual(text, files.staged.read_text(encoding="utf-8"))

    def test_the_file_is_private_while_it_is_written(self) -> None:
        files = Files(self)
        self.prepare(files, Fake(exists=False))
        self.assertEqual(0o600, files.credential.stat().st_mode & 0o777)

    def test_a_kept_bare_password_is_reused_and_a_second_run_writes_nothing_new(self) -> None:
        files = Files(self)
        files.credential.write_text(KEPT + "\n", encoding="utf-8")
        outcome = self.prepare(files, Fake(exists=False))
        self.assertEqual(KEPT + "\n", files.staged.read_text(encoding="utf-8"))
        self.assertEqual(KEPT + "\n", files.credential.read_text(encoding="utf-8"))
        self.assertTrue(all("made the credential" not in a for a in outcome.actions))

    def test_a_url_in_the_file_is_not_taken_for_the_password(self) -> None:
        files = Files(self)
        files.credential.write_text(
            new_login.credential_url(LOGIN, KEPT, HOST, DATABASE), encoding="utf-8"
        )
        self.assertIsNone(
            new_login.kept_password(files.credential, LOGIN, HOST, DATABASE, "password")
        )

    def test_a_login_that_exists_is_untouched_and_one_without_a_file_is_reissued_bare(self) -> None:
        files = Files(self)
        fake = Fake(exists=True)
        self.assertFalse(self.prepare(files, fake).absent)
        self.assertFalse(files.credential.exists())
        outcome = self.prepare(files, fake, reissue=True)
        self.assertTrue(outcome.reissued)
        self.assertRegex(
            files.credential.read_text(encoding="utf-8"), r"\A[A-Za-z0-9._~-]{24,}\n\Z"
        )
        self.assertEqual(1, len(fake.alters()))
        self.assertFalse(files.staged.exists())

    def test_the_default_format_is_still_the_url_and_an_unknown_one_is_refused(self) -> None:
        files = Files(self)
        new_login.check_params(files.params())
        with self.assertRaises(new_login.NewLoginError):
            new_login.check_params({**files.params(), "credential_format": "json"})
        self.prepare_default = new_login.prepare(
            files.params(), "docker", Fake(exists=False),
            check_mode=False, credential=files.credential, staged=files.staged,
        )  # fmt: skip
        self.assertTrue(files.credential.read_text(encoding="utf-8").startswith("postgres://"))
