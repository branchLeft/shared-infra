#!/usr/bin/env python3
"""Runs the look login module against a real PostgreSQL at the stack's pinned image.

The unit tests stand a fake in for the server, and a fake cannot tell that a statement is wrong: the
`||` join of two integers was accepted by the fake and refused by every real server. This starts the
image the stack pins, runs the module's own statements through its own container shell, and checks
each one on the server: the login is made, a second run changes nothing, the login reads what it
should, every write is refused, and a login that holds a write is refused by name. It also checks
that a refusal names its step and SQLSTATE and prints no text from the server. It needs a local
Docker and the image; without one it fails, because a skipped role test is a control that does not
run.
"""

# The programs are docker and the module's own SQL on a throwaway container: nothing is untrusted.

import secrets
import subprocess
import time
import unittest
import uuid
from collections.abc import Sequence

import control_plane_db_look_login as look
from test_control_plane_db_login_server import (
    COMMAND_TIMEOUT_SECONDS,
    START_TIMEOUT_SECONDS,
    TEST_RUN_LABEL,
    docker_problem,
    image_reference,
)

# Made for the test run; none is a real secret.
THROWAWAY = "THROWAWAY-look-password-0123456789abcdef"  # noqa: S105
PLANTED = "PLANTED-secret-0123456789abcdefghijklmn"  # noqa: S105
MIGRATIONS = f"{look.SCHEMA}.{look.MIGRATION_TABLE}"

# Each write the look login must be refused. Every one is a privilege the login was not given.
WRITES: tuple[str, ...] = (
    f"insert into {MIGRATIONS} (hash) values ('x');",
    f"update {MIGRATIONS} set hash = 'x';",
    f"delete from {MIGRATIONS};",
    f"create table {look.SCHEMA}.probe (i int);",
    "create table public.probe (i int);",
)
# A session's temporary table is allowed (PUBLIC holds TEMP by default) and is not persistent.
PERMISSION_DENIED = "42501"


def run(argv: Sequence[str], stdin: str | None = None) -> "subprocess.CompletedProcess[str]":
    """One fixed program, run to the end, with a time limit."""
    return subprocess.run(  # noqa: S603 (argument list, no shell)
        list(argv),
        input=stdin,
        capture_output=True,
        text=True,
        timeout=COMMAND_TIMEOUT_SECONDS,
        check=False,
    )


class LookLoginAgainstARealServerTests(unittest.TestCase):
    """The module's statements, run on a server and checked there."""

    run_id: str
    container: str
    admin_password: str

    @classmethod
    def setUpClass(cls) -> None:
        problem = docker_problem()
        if problem is not None:
            message = f"this test needs a local Docker and cannot skip: {problem}"
            raise AssertionError(message)
        cls.run_id = uuid.uuid4().hex[:12]
        cls.container = f"cpdb-look-login-test-{cls.run_id}"
        # The administrator's password, as the stack gives the container: in its environment.
        cls.admin_password = f"throwaway-{secrets.token_hex(12)}"
        started = subprocess.run(
            [
                "docker", "run", "--detach", "--rm", "--name", cls.container,
                "--label", f"{TEST_RUN_LABEL}={cls.run_id}",
                "--env", "POSTGRES_USER=postgres",
                "--env", f"POSTGRES_PASSWORD={cls.admin_password}",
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
            if all(cls.admin("postgres", "select 1") == "1" for _ in range(3)):
                break
            time.sleep(1)
        else:
            message = "the database did not become ready in time"
            raise AssertionError(message)
        cls.admin("postgres", f"create database {look.DATABASE};")
        cls.admin(
            look.DATABASE,
            f"create schema {look.SCHEMA}; "
            f"create table {MIGRATIONS} (id serial primary key, hash text); "
            f"insert into {MIGRATIONS} (hash) values ('first');",
        )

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
    def admin(cls, database: str, sql: str) -> str:
        """Run SQL as the administrator inside the container and return its trimmed output."""
        done = cls.psql(database, sql, login="postgres", password=None)
        return done.stdout.strip() if done.returncode == 0 else f"ERROR {done.stderr[:200]}"

    @classmethod
    def psql(
        cls, database: str, sql: str, *, login: str, password: str | None
    ) -> "subprocess.CompletedProcess[str]":
        """Run SQL in the container as a login, on the container's own address, with verbose errors.

        The image's rules trust the loopback address, so the connection is made to the container's
        own address, where the rule asks for a SCRAM password.
        """
        shell = (
            'exec psql -h "$(hostname -i)" -U "$1" -d "$2" '
            "-v ON_ERROR_STOP=1 -v VERBOSITY=verbose -qtA"
        )
        environment = [f"PGPASSWORD={password}"] if password else []
        if password is None:
            shell = (
                'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -U "$1" -d "$2" '
                "-v ON_ERROR_STOP=1 -v VERBOSITY=verbose -qtA"
            )
        return run(
            ["docker", "exec", "-i", *sum((["--env", e] for e in environment), []),
             cls.container, "sh", "-c", shell, "sh", login, database],
            sql,
        )  # fmt: skip

    def run_module(self) -> list[str]:
        """One run of the module's server steps, through the module's own docker call."""
        return look.server_actions(look.run_process, "docker", self.container, THROWAWAY, False)

    def reset(self) -> None:
        """Take the look login away, with every privilege a test gave it, so tests start alike."""
        self.admin(look.DATABASE, f"drop owned by {look.LOGIN};")
        self.admin("postgres", f"drop role if exists {look.LOGIN};")

    def as_look(self, sql: str) -> "subprocess.CompletedProcess[str]":
        """Run SQL as the look login with its password, as the host look will."""
        return self.psql(look.DATABASE, sql, login=look.LOGIN, password=THROWAWAY)

    def test_the_module_makes_the_login_and_a_second_run_changes_nothing(self) -> None:
        self.reset()
        first = self.run_module()
        self.assertIn("login: created", first)
        self.assertEqual(self.run_module(), [])

    def test_the_login_holds_only_the_migration_select_and_no_extra_attribute(self) -> None:
        self.reset()
        self.run_module()
        attributes = self.admin("postgres", look.ROLE_SQL).split("|")
        self.assertEqual(attributes[:6], ["f", "f", "f", "f", "f", "t"])
        self.assertEqual(attributes[6], "f")
        self.assertEqual(attributes[8], "0")
        grants = self.admin(look.DATABASE, look.TABLE_GRANTS_SQL)
        self.assertEqual(grants, f"{MIGRATIONS}|SELECT")

    def test_the_login_reads_the_migration_table_with_its_password(self) -> None:
        self.reset()
        self.run_module()
        done = self.as_look(f"select hash from {MIGRATIONS};")
        self.assertEqual((done.returncode, done.stdout.strip()), (0, "first"))

    def test_every_write_is_refused_by_the_server(self) -> None:
        self.reset()
        self.run_module()
        for sql in WRITES:
            with self.subTest(statement=sql):
                done = self.as_look(sql)
                self.assertNotEqual(done.returncode, 0)
                found = look.SQLSTATE_LINE.search(done.stderr)
                self.assertIsNotNone(found)
                assert found is not None  # noqa: S101 - narrows the type for the checker
                self.assertEqual(found.group(1), PERMISSION_DENIED)

    def test_a_login_holding_a_table_write_is_refused_by_name(self) -> None:
        self.reset()
        self.run_module()
        self.admin(look.DATABASE, f"grant insert on {MIGRATIONS} to {look.LOGIN};")
        with self.assertRaises(look.LookError) as raised:
            self.run_module()
        self.assertIn("beyond the migration table's SELECT", str(raised.exception))

    def test_a_login_holding_a_database_write_is_refused_by_name(self) -> None:
        self.reset()
        self.run_module()
        self.admin(look.DATABASE, f"grant create on database {look.DATABASE} to {look.LOGIN};")
        with self.assertRaises(look.LookError) as raised:
            self.run_module()
        self.assertIn("database or schema write privilege", str(raised.exception))

    def test_the_old_or_join_is_refused_by_the_server_and_named_by_step_and_sqlstate(self) -> None:
        # The statement the module used before this fix: two integers joined with ||.
        with self.assertRaises(look.LookError) as raised:
            look.query(
                look.run_process,
                "docker",
                self.container,
                "select 1::int || 0::int;\n",
                "read the write privileges",
            )
        text = str(raised.exception)
        self.assertIn("step: read the write privileges", text)
        self.assertIn("SQLSTATE 42883", text)

    def test_sabotage_a_refusal_prints_no_secret_the_server_or_the_runner_echoes(self) -> None:
        # A real server echoes the statement text in its error; the statement here carries a
        # secret in a comment, so the server's own output holds it. The refusal must not.
        statement = f"select 1::int || 0::int /* {PLANTED} {THROWAWAY} */;\n"
        with self.assertRaises(look.LookError) as raised:
            look.query(look.run_process, "docker", self.container, statement, "read the login")
        text = str(raised.exception)
        self.assertNotIn(PLANTED, text)
        self.assertNotIn(THROWAWAY, text)
        self.assertIn("SQLSTATE 42883", text)

        def leaking(argv: Sequence[str], stdin: str | None) -> "subprocess.CompletedProcess[str]":
            """A runner whose failure text carries a secret in several shapes."""
            return subprocess.CompletedProcess(
                list(argv),
                3,
                "",
                f"ERROR:  42883: operator does not exist: {PLANTED}\n"
                f"DETAIL: postgres://look:{THROWAWAY}@db/portal\nLINE 1: {THROWAWAY}\n",
            )

        with self.assertRaises(look.LookError) as raised:
            look.query(leaking, "docker", self.container, "select 1;\n", "read the login")
        text = str(raised.exception)
        for secret in (PLANTED, THROWAWAY, "postgres://"):
            self.assertNotIn(secret, text)
        self.assertIn("step: read the login", text)
        self.assertIn("SQLSTATE 42883", text)


if __name__ == "__main__":
    unittest.main()
