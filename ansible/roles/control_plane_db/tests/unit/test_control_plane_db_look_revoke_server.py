#!/usr/bin/env python3
"""Runs the look revoke module against a real PostgreSQL at the stack's pinned image.

A failed look login run leaves exactly three direct grants to `look`. This starts the image the
stack pins, rebuilds those three grants, and checks on the server that the module removes exactly
them: a second run changes nothing, an absent login changes nothing, check mode changes nothing, and
any other grant to the login is left alone. It needs a local Docker and the image; without one it
fails, because a skipped role test is a control that does not run.
"""

# input from outside, which is what these three rules guard against (as in the login server test).

import secrets
import subprocess
import time
import unittest
import uuid
from collections.abc import Sequence

import control_plane_db_look_revoke as revoke
from test_control_plane_db_login_server import (
    COMMAND_TIMEOUT_SECONDS,
    START_TIMEOUT_SECONDS,
    TEST_RUN_LABEL,
    docker_problem,
    image_reference,
)

# Made for the test run; none is a real secret.
ADMIN_PASSWORD_PREFIX = "throwaway-admin-"  # noqa: S105
OTHER_TABLE = "public.other_table"

# The three grants a failed run leaves, written out here as the module's grant statements make them.
FAILED_RUN_GRANTS = (
    f"grant connect on database {revoke.DATABASE} to {revoke.LOGIN};\n"
    f"grant usage on schema {revoke.SCHEMA} to {revoke.LOGIN};\n"
    f"grant select on {revoke.SCHEMA}.{revoke.MIGRATION_TABLE} to {revoke.LOGIN};\n"
)


class LookRevokeAgainstARealServerTests(unittest.TestCase):
    """The module's revoke, shown on a server and not on a stand-in."""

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
        cls.container = f"cpdb-revoke-test-{cls.run_id}"
        cls.admin_password = ADMIN_PASSWORD_PREFIX + secrets.token_hex(12)
        started = subprocess.run(  # noqa: S603 (fixed programs, argument lists, no shell)
            [  # noqa: S607 (docker, found on the test host's PATH)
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
            if all(cls.probe() for _ in range(3)):
                break
            time.sleep(1)
        else:
            message = "the database did not become ready in time"
            raise AssertionError(message)
        cls.admin("postgres", f"create database {revoke.DATABASE};")
        cls.admin(
            revoke.DATABASE,
            f"create schema {revoke.SCHEMA}; "
            f"create table {revoke.SCHEMA}.{revoke.MIGRATION_TABLE} (id int, hash text); "
            f"create table {OTHER_TABLE} (id int);",
        )

    @classmethod
    def probe(cls) -> bool:
        """True when the server answers a query; a server still starting is not an error."""
        done = subprocess.run(  # noqa: S603 (fixed programs, argument lists, no shell)
            [  # noqa: S607 (docker, found on the test host's PATH)
                "docker",
                "exec",
                cls.container,
                "sh",
                "-c",
                'PGPASSWORD="$POSTGRES_PASSWORD"; export PGPASSWORD; '
                "exec psql --username=postgres --dbname=postgres --no-password --no-psqlrc "
                "--quiet --tuples-only --no-align -c 'select 1'",
            ],  # fmt: skip
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )
        return done.returncode == 0 and done.stdout.strip() == "1"

    @classmethod
    def remove(cls) -> None:
        """Remove the container this class started."""
        subprocess.run(  # noqa: S603 (fixed programs, argument lists, no shell)
            ["docker", "rm", "--force", "--volumes", cls.container],  # noqa: S607 (docker, found on the test host's PATH)
            capture_output=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )

    @classmethod
    def admin(cls, database: str, sql: str) -> str:
        """Run SQL as the administrator inside the container and return its single-line output.

        Raises:
            AssertionError: the administrator's statement failed in the test container.
        """
        done = subprocess.run(  # noqa: S603 (fixed programs, argument lists, no shell)
            [  # noqa: S607 (docker, found on the test host's PATH)
                "docker",
                "exec",
                "-i",
                cls.container,
                "sh",
                "-c",
                'PGPASSWORD="$POSTGRES_PASSWORD"; export PGPASSWORD; '
                f"exec psql --username=postgres --dbname={database} --no-password --no-psqlrc "
                "--quiet --set=ON_ERROR_STOP=1 --tuples-only --no-align",
            ],  # fmt: skip
            input=sql,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )
        if done.returncode != 0:
            message = "the administrator's statement failed in the test container"
            raise AssertionError(message)
        return done.stdout.strip()

    def reset(self) -> None:
        """Drop the look login and everything it holds, so each test starts with no login."""
        self.admin(
            revoke.DATABASE,
            f"do $$ begin if exists (select 1 from pg_roles where rolname = '{revoke.LOGIN}') "  # noqa: S608 (constant SQL from this file, no input)
            f"then execute 'drop owned by {revoke.LOGIN}'; end if; end $$;",
        )
        self.admin("postgres", f"drop role if exists {revoke.LOGIN};")

    def make_failed_run_state(self) -> None:
        """The state a failed look login run leaves: the login and its three grants."""
        self.reset()
        self.admin("postgres", f"create role {revoke.LOGIN} login;")
        self.admin(revoke.DATABASE, FAILED_RUN_GRANTS)

    def direct(self) -> list[str]:
        """The direct grants to the login, as the module reads them."""
        return revoke.present_grants(self.runner, "docker", self.container)

    @staticmethod
    def runner(argv: Sequence[str], stdin: str | None) -> "subprocess.CompletedProcess[str]":
        """The module's own runner: one fixed program, as the module runs it."""
        return revoke.run_process(argv, stdin)

    def revoke_once(self, check: bool) -> tuple[bool, list[str]]:
        """The module's revoke with the module's own functions, in check mode or not."""
        return revoke.revoke_actions(self.runner, "docker", self.container, check)

    def test_the_three_grants_are_revoked_and_a_second_run_changes_nothing(self) -> None:
        self.make_failed_run_state()
        self.assertEqual(self.direct(), ["connect", "usage", "select"])
        changed, names = self.revoke_once(check=False)
        self.assertTrue(changed)
        self.assertEqual(names, ["connect", "usage", "select"])
        self.assertEqual(self.direct(), [])
        self.assertEqual(self.revoke_once(check=False), (False, []))

    def test_the_login_is_kept_and_only_its_three_grants_go(self) -> None:
        self.make_failed_run_state()
        self.admin(revoke.DATABASE, f"grant select on {OTHER_TABLE} to {revoke.LOGIN};")
        self.revoke_once(check=False)
        self.assertEqual(self.direct(), [])
        still_there = self.admin(
            revoke.DATABASE,
            f"select count(*) from information_schema.role_table_grants "  # noqa: S608 (constant SQL from this file, no input)
            f"where grantee = '{revoke.LOGIN}' and table_name = 'other_table';",
        )
        self.assertEqual(still_there, "1")
        self.assertEqual(
            self.admin(
                "postgres",
                f"select count(*) from pg_roles where rolname = '{revoke.LOGIN}';",  # noqa: S608 (constant SQL from this file, no input)
            ),
            "1",
        )

    def test_an_absent_login_changes_nothing_and_none_is_made(self) -> None:
        self.reset()
        self.assertEqual(self.revoke_once(check=False), (False, []))
        self.assertEqual(
            self.admin(
                "postgres",
                f"select count(*) from pg_roles where rolname = '{revoke.LOGIN}';",  # noqa: S608 (constant SQL from this file, no input)
            ),
            "0",
        )

    def test_check_mode_reports_the_three_and_changes_nothing(self) -> None:
        self.make_failed_run_state()
        changed, names = self.revoke_once(check=True)
        self.assertTrue(changed)
        self.assertEqual(names, ["connect", "usage", "select"])
        self.assertEqual(self.direct(), ["connect", "usage", "select"])

    def test_public_connect_on_the_database_is_not_a_grant_to_the_login(self) -> None:
        self.reset()
        self.assertEqual(self.revoke_once(check=False), (False, []))
        public_connect = self.admin(
            "postgres",
            f"select has_database_privilege('public', '{revoke.DATABASE}', 'CONNECT')::int;",
        )
        self.assertEqual(public_connect, "1")


if __name__ == "__main__":
    unittest.main()
