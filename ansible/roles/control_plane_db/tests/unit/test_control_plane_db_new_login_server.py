#!/usr/bin/env python3
"""Runs the new-login module's re-issue against a real PostgreSQL at the stack's pinned image.

The unit tests stand a fake in for the server. This starts the image the stack pins and makes a
login the way an older image did, with a password no one holds, then shows that the module's
statement is accepted, that the login connects with the password in the file the module kept (the
server checks it: the connection is not to the image's trusted loopback address), that the old
password stops working, and that a login whose file exists is not touched. It needs a local Docker
and the image; without one it fails, because a skipped role test is a control that does not run.
"""

# The programs are docker and the test's own SQL on a throwaway container: nothing is untrusted.

import os
import secrets
import subprocess
import tempfile
import time
import unittest
import uuid
from pathlib import Path

import control_plane_db_new_login as new_login
from test_control_plane_db_login_server import (
    COMMAND_TIMEOUT_SECONDS,
    START_TIMEOUT_SECONDS,
    TEST_RUN_LABEL,
    docker_problem,
    image_reference,
)

LOGIN = "portal_documents_reader_login"
DATABASE = "postgres"
HOST = "db"
# Made for the test run; neither is a real secret.
OLD_PASSWORD = "THROWAWAY-old-password-0123456789abc"  # noqa: S105


class ReissueAgainstARealServerTests(unittest.TestCase):
    """The module's statement, verifier and file, shown on a server and not on a stand-in."""

    run_id: str
    container: str

    @classmethod
    def setUpClass(cls) -> None:
        problem = docker_problem()
        if problem is not None:
            message = f"this test needs a local Docker and cannot skip: {problem}"
            raise AssertionError(message)
        cls.run_id = uuid.uuid4().hex[:12]
        cls.container = f"cpdb-new-login-test-{cls.run_id}"
        # The administrator's password, as the stack gives the container: in its environment.
        admin_password = f"throwaway-{secrets.token_hex(12)}"
        started = subprocess.run(
            [
                "docker", "run", "--detach", "--rm", "--name", cls.container,
                "--label", f"{TEST_RUN_LABEL}={cls.run_id}",
                "--env", "POSTGRES_USER=postgres",
                "--env", f"POSTGRES_PASSWORD={admin_password}",
                image_reference(),
            ],
            capture_output=True,
            text=True,
            timeout=START_TIMEOUT_SECONDS,
            check=False,
        )  # fmt: skip
        if started.returncode != 0:
            message = f"the database container did not start: {started.stderr.strip()[:300]}"
            raise AssertionError(message)
        cls.addClassCleanup(cls.remove)
        deadline = time.monotonic() + START_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            # The image restarts its server once after initialising: one answer is not enough.
            ready = [cls.admin("select 1") for _ in range(3)]
            if all(answer == "1" for answer in ready):
                return
            time.sleep(1)
        message = "the database did not become ready in time"
        raise AssertionError(message)

    @classmethod
    def remove(cls) -> None:
        """Remove the container this class started."""
        subprocess.run(
            ["docker", "rm", "--force", "--volumes", cls.container],
            capture_output=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )

    @classmethod
    def admin(cls, sql: str) -> str:
        """Run SQL as the administrator inside the container and return its trimmed output."""
        done = subprocess.run(
            ["docker", "exec", "-i", cls.container, "sh", "-c",
             'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -U postgres -d postgres '
             "-v ON_ERROR_STOP=1 -qtA"],
            input=sql,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )  # fmt: skip
        output = done.stdout if done.returncode == 0 else f"ERROR {done.stderr[:200]}"
        return output.strip()

    def connects(self, password: str) -> bool:
        """Whether the server accepts the login with this password.

        The image's own rules trust the loopback address, so the connection is made to the
        container's own address, where the rule asks for a SCRAM password.
        """
        shell = 'exec psql -h "$(hostname -i)" -U "$1" -d "$2" -v ON_ERROR_STOP=1 -qtA'
        done = subprocess.run(
            ["docker", "exec", "-i", "--env", f"PGPASSWORD={password}", self.container,
             "sh", "-c", shell, "sh", LOGIN, DATABASE],
            input="select 'in'",
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )  # fmt: skip
        return done.returncode == 0 and done.stdout.strip() == "in"

    def prepare(self, directory: Path, *, reissue: bool = True) -> new_login.Outcome:
        """Do what the module does in one run, through the real docker."""
        credential = directory / "documents-reader-database-url"
        staged = directory / "documents-reader-new-password"
        params = {
            "container": self.container,
            "database": DATABASE,
            "login": LOGIN,
            "host": HOST,
            "credential_file": str(credential),
            "staged_file": str(staged),
        }
        return new_login.prepare(
            params,
            "docker",
            new_login.run_process,
            check_mode=False,
            credential=credential,
            staged=staged,
            reissue=reissue,
        )

    def reset(self, *, password: str | None) -> None:
        """Put the server back to a login an older image made, with a password or with none."""
        self.admin(f"drop role if exists {LOGIN};")
        given = f" password '{password}'" if password else ""
        self.assertEqual(self.admin(f"create role {LOGIN} login{given};"), "")

    def test_a_login_an_older_image_made_with_no_file_connects_with_the_password_the_file_holds(
        self,
    ) -> None:
        self.reset(password=OLD_PASSWORD)
        self.assertTrue(self.connects(OLD_PASSWORD))
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            outcome = self.prepare(directory)
            self.assertEqual((outcome.absent, outcome.reissued), (False, True))
            path = directory / "documents-reader-database-url"
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            password = new_login.password_in_url(
                path.read_text(encoding="utf-8"), LOGIN, HOST, DATABASE
            )
            self.assertIsNotNone(password)
            assert password is not None  # noqa: S101 - narrows the type for the checker
            # The server checks the new password, and no longer accepts the old one.
            self.assertTrue(self.connects(password))
            self.assertFalse(self.connects(OLD_PASSWORD))
            self.assertFalse((directory / "documents-reader-new-password").exists())
            # A second run finds the file and does nothing: the password in it still works.
            again = self.prepare(directory)
            self.assertEqual((again.absent, again.reissued, again.actions), (False, False, []))
            self.assertTrue(self.connects(password))

    def test_a_login_with_a_file_is_not_touched_and_a_login_asked_not_to_be_is_not_either(
        self,
    ) -> None:
        self.reset(password=OLD_PASSWORD)
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            kept = directory / "documents-reader-database-url"
            kept.write_text("postgres://held-elsewhere\n", encoding="utf-8")
            outcome = self.prepare(directory)
            self.assertEqual((outcome.reissued, outcome.actions), (False, []))
            self.assertEqual(kept.read_text(encoding="utf-8"), "postgres://held-elsewhere\n")
            self.assertTrue(self.connects(OLD_PASSWORD))
        with tempfile.TemporaryDirectory() as name:
            outcome = self.prepare(Path(name), reissue=False)
            self.assertEqual((outcome.reissued, outcome.actions), (False, []))
            self.assertEqual(os.listdir(name), [])
            self.assertTrue(self.connects(OLD_PASSWORD))

    def test_a_login_made_with_no_password_at_all_is_given_one_that_connects(self) -> None:
        self.reset(password=None)
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            self.prepare(directory)
            password = new_login.password_in_url(
                (directory / "documents-reader-database-url").read_text(encoding="utf-8"),
                LOGIN,
                HOST,
                DATABASE,
            )
            assert password is not None  # noqa: S101 - narrows the type for the checker
            self.assertTrue(self.connects(password))

    def test_an_absent_login_is_still_left_for_the_program_to_create(self) -> None:
        self.admin(f"drop role if exists {LOGIN};")
        with tempfile.TemporaryDirectory() as name:
            outcome = self.prepare(Path(name))
            self.assertEqual((outcome.absent, outcome.reissued), (True, False))
            self.assertEqual(
                self.admin(f"select count(*) from pg_roles where rolname = '{LOGIN}'"), "0"
            )


if __name__ == "__main__":
    unittest.main()
