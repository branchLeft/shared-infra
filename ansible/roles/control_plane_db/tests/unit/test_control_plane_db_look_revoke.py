"""The look revoke module's decisions, with a fake database container.

The real server is in the server test.
"""

import subprocess
import unittest
from collections.abc import Sequence

import control_plane_db_look_login as look
import control_plane_db_look_revoke as revoke


def completed(stdout: str, returncode: int = 0) -> "subprocess.CompletedProcess[str]":
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr="")


class FakeContainer:
    """Answers the module's queries from a small state: the login, and the grants it holds."""

    def __init__(self, login: bool, grants: Sequence[str], running: bool = True) -> None:
        self.login = login
        self.grants = list(grants)
        self.running = running
        self.statements: list[str] = []

    def __call__(
        self, argv: Sequence[str], stdin: str | None
    ) -> "subprocess.CompletedProcess[str]":
        if "inspect" in argv:
            return completed("true\n" if self.running else "false\n")
        sql = stdin or ""
        self.statements.append(sql)
        if "count(*) from pg_catalog.pg_roles" in sql:
            return completed("1\n" if self.login else "0\n")
        if "aclexplode" in sql:
            return completed("".join(f"{name}\n" for name in self.grants))
        if sql.startswith("revoke"):
            for line in sql.splitlines():
                if line.strip():
                    if line + "\n" not in revoke.REVOKE_SQL.values():
                        message = f"unexpected statement: {line}"
                        raise AssertionError(message)
            self.grants = [name for name in self.grants if revoke.REVOKE_SQL[name] not in sql]
            return completed("")
        return completed("")


FAILED_RUN = ["connect", "usage", "select"]


class LookRevokeDecisionTests(unittest.TestCase):
    def test_the_constants_name_the_same_objects_as_the_look_login(self) -> None:
        self.assertEqual(revoke.DATABASE, look.DATABASE)
        self.assertEqual(revoke.SCHEMA, look.SCHEMA)
        self.assertEqual(revoke.MIGRATION_TABLE, look.MIGRATION_TABLE)
        self.assertEqual(revoke.LOGIN, look.LOGIN)

    def test_the_three_grants_present_are_revoked_and_no_other_statement_is_sent(self) -> None:
        fake = FakeContainer(login=True, grants=FAILED_RUN)
        changed, names = revoke.revoke_actions(fake, "docker", "c", check=False)
        self.assertTrue(changed)
        self.assertEqual(names, FAILED_RUN)
        revokes = [s for s in fake.statements if s.startswith("revoke")]
        self.assertEqual(len(revokes), 1)
        self.assertEqual(
            sorted(line for line in revokes[0].splitlines() if line),
            sorted(revoke.REVOKE_SQL[name].strip() for name in FAILED_RUN),
        )

    def test_an_absent_login_is_left_alone_and_nothing_is_revoked(self) -> None:
        fake = FakeContainer(login=False, grants=[])
        self.assertEqual(revoke.revoke_actions(fake, "docker", "c", check=False), (False, []))
        self.assertFalse(any(s.startswith("revoke") for s in fake.statements))

    def test_the_first_question_does_not_need_the_portal_database(self) -> None:
        """A server not yet provisioned has no portal database to connect to."""
        shells: list[str] = []

        def server_without_portal(
            argv: Sequence[str], stdin: str | None
        ) -> "subprocess.CompletedProcess[str]":
            shells.append(argv[-2])
            if "--dbname=portal" in argv[-2]:
                return completed("", returncode=2)
            return completed("0\n")

        result = revoke.revoke_actions(server_without_portal, "docker", "c", check=False)
        self.assertEqual(result, (False, []))
        self.assertEqual(len(shells), 1)
        self.assertIn("--dbname=postgres ", shells[0])
        self.assertIn("datname = 'portal'", revoke.ROLE_COUNT_SQL)

    def test_a_login_with_none_of_the_three_is_not_changed(self) -> None:
        fake = FakeContainer(login=True, grants=[])
        self.assertEqual(revoke.revoke_actions(fake, "docker", "c", check=False), (False, []))
        self.assertFalse(any(s.startswith("revoke") for s in fake.statements))

    def test_check_mode_reports_the_three_and_sends_no_revoke(self) -> None:
        fake = FakeContainer(login=True, grants=FAILED_RUN)
        self.assertEqual(revoke.revoke_actions(fake, "docker", "c", check=True), (True, FAILED_RUN))
        self.assertFalse(any(s.startswith("revoke") for s in fake.statements))

    def test_a_grant_still_present_after_the_revoke_is_refused(self) -> None:
        class Stubborn(FakeContainer):
            def __call__(
                self, argv: Sequence[str], stdin: str | None
            ) -> "subprocess.CompletedProcess[str]":
                if stdin and stdin.startswith("revoke"):
                    self.statements.append(stdin)
                    return completed("")
                return super().__call__(argv, stdin)

        with self.assertRaises(revoke.RevokeError):
            revoke.revoke_actions(
                Stubborn(login=True, grants=FAILED_RUN), "docker", "c", check=False
            )

    def test_a_server_that_is_not_running_is_named_not_an_error(self) -> None:
        fake = FakeContainer(login=True, grants=FAILED_RUN, running=False)
        self.assertFalse(revoke.is_running(fake, "docker", "c"))
        self.assertEqual(fake.statements, [])

    def test_a_refused_statement_prints_no_server_text(self) -> None:
        def refuse(argv: Sequence[str], stdin: str | None) -> "subprocess.CompletedProcess[str]":
            if "inspect" in argv:
                return completed("true\n")
            return completed("", returncode=3)

        with self.assertRaises(revoke.RevokeError) as raised:
            revoke.revoke_actions(refuse, "docker", "c", check=False)
        self.assertNotIn("drizzle", str(raised.exception))
        self.assertIn("server's text is not printed", str(raised.exception))

    def test_only_the_three_revoke_statements_exist(self) -> None:
        self.assertEqual(
            sorted(revoke.REVOKE_SQL.values()),
            sorted(
                [
                    "revoke connect on database portal from look;\n",
                    "revoke usage on schema drizzle from look;\n",
                    "revoke select on drizzle.__drizzle_migrations from look;\n",
                ]
            ),
        )


if __name__ == "__main__":
    unittest.main()
