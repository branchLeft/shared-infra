"""Unit tests for control_plane_db_look_login: the verifier, the password files and the server plan.

The database is a fake that answers the module's queries from a table of rows and records what it
was
sent. That the statements are accepted by a real PostgreSQL, and that the login they make can
connect
and read the migration table but not write, is for the server test on the stack's pinned image.

The sabotage cases grant the login a write, or give it a rule it must not have, and check that the
module
refuses by name. They are the red proofs for the guard.
"""

import os
import stat
import subprocess
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path

import control_plane_db_look_login as look

# Made for the test run; none is a real secret.
THROWAWAY = "THROWAWAY-password-0123456789abcdef"  # noqa: S105
GOOD_ATTRIBUTES = ["f", "f", "f", "f", "f", "t", "f", "", "0"]


def completed(stdout: str = "", returncode: int = 0) -> "subprocess.CompletedProcess[str]":
    """A finished program."""
    return subprocess.CompletedProcess([], returncode, stdout, "")


class FakeServer:
    """A fake database container: answers the module's queries and records every call."""

    def __init__(
        self,
        *,
        running: bool = True,
        attributes: list[str] | None = None,
        table_grants: str = "drizzle.__drizzle_migrations|SELECT\n",
        no_write: str = "0\n",
    ) -> None:
        self.running = running
        self.attributes = attributes
        self.table_grants = table_grants
        self.no_write = no_write
        self.calls: list[tuple[list[str], str | None]] = []

    def __call__(
        self, argv: Sequence[str], stdin: str | None
    ) -> "subprocess.CompletedProcess[str]":
        self.calls.append((list(argv), stdin))
        if len(argv) > 1 and argv[1] == "inspect":
            return completed("true\n" if self.running else "false\n")
        sql = stdin or ""
        if sql.startswith("select rolsuper"):
            if self.attributes is None:
                return completed("")
            return completed("|".join(self.attributes) + "\n")
        if sql.startswith("select table_schema"):
            return completed(self.table_grants)
        if sql.startswith("select has_database_privilege"):
            return completed(self.no_write)
        return completed("")

    def statements(self) -> str:
        """Every statement sent to the database, joined."""
        return "\n".join(sql for _, sql in self.calls if sql)


class VerifierTests(unittest.TestCase):
    def test_a_verifier_matches_the_password_it_was_made_from(self) -> None:
        verifier = look.scram_verifier(THROWAWAY, b"0123456789abcdef")
        self.assertTrue(look.verifier_matches(THROWAWAY, verifier))

    def test_a_verifier_does_not_match_another_password(self) -> None:
        verifier = look.scram_verifier(THROWAWAY, b"0123456789abcdef")
        self.assertFalse(look.verifier_matches(THROWAWAY + "x", verifier))

    def test_a_malformed_verifier_matches_nothing(self) -> None:
        self.assertFalse(look.verifier_matches(THROWAWAY, "md5abc"))

    def test_the_pgpass_line_names_the_portal_database_and_the_look_login_on_any_host(self) -> None:
        self.assertEqual(look.pgpass_line(THROWAWAY), f"*:*:portal:look:{THROWAWAY}\n")

    def test_the_password_file_shape_admits_only_a_pgpass_safe_password(self) -> None:
        self.assertIsNotNone(look.PASSWORD.match("a" * 24))
        self.assertIsNone(look.PASSWORD.match("has:colon-and-more-than-24"))


class PasswordFileTests(unittest.TestCase):
    def test_a_kept_password_is_reused_and_nothing_is_written(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "look-password"
            path.write_text(THROWAWAY + "\n", encoding="utf-8")
            password, made = look.ensure_password(path, check=False)
            self.assertEqual(password, THROWAWAY)
            self.assertFalse(made)

    def test_a_malformed_password_file_is_replaced_by_a_new_password(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "look-password"
            path.write_text("short\n", encoding="utf-8")
            password, made = look.ensure_password(
                path, check=False, uid=os.getuid(), gid=os.getgid()
            )
            self.assertTrue(made)
            self.assertIsNotNone(look.PASSWORD.match(password))
            self.assertEqual(path.read_text(encoding="utf-8"), password + "\n")

    def test_a_written_file_is_mode_0600_and_has_the_given_owner(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "pgpass"
            changed = look.write_private(path, "x\n", 0o600, os.getuid(), os.getgid(), check=False)
            self.assertTrue(changed)
            info = path.stat()
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
            self.assertEqual((info.st_uid, info.st_gid), (os.getuid(), os.getgid()))

    def test_a_file_whose_directory_is_missing_is_not_made(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing" / "pgpass"
            with self.assertRaises(look.LookError):
                look.write_private(path, "x\n", 0o600, os.getuid(), os.getgid(), check=False)


class ServerPlanTests(unittest.TestCase):
    def test_an_absent_login_is_made_without_write_and_with_only_the_migration_select(self) -> None:
        server = FakeServer(attributes=None)
        actions = look.server_actions(server, "docker", "db", THROWAWAY, check=False)
        self.assertIn("login: created", actions)
        statements = server.statements()
        self.assertIn(
            "create role look login nosuperuser nocreatedb nocreaterole noinherit", statements
        )
        self.assertIn("grant select on drizzle.__drizzle_migrations to look;", statements)
        self.assertNotIn("grant insert", statements.lower())
        self.assertNotIn(THROWAWAY, statements, "the password is never in a statement")

    def test_the_password_is_in_no_argument_of_any_call(self) -> None:
        server = FakeServer(attributes=None)
        look.server_actions(server, "docker", "db", THROWAWAY, check=False)
        for argv, _ in server.calls:
            self.assertNotIn(THROWAWAY, " ".join(argv))

    def test_an_existing_login_with_the_right_password_is_not_altered(self) -> None:
        verifier = look.scram_verifier(THROWAWAY, b"0123456789abcdef")
        attributes = GOOD_ATTRIBUTES[:7] + [verifier, "0"]
        server = FakeServer(attributes=attributes)
        actions = look.server_actions(server, "docker", "db", THROWAWAY, check=False)
        self.assertNotIn("password: set to the kept password", actions)
        self.assertNotIn("alter role look", server.statements())

    def test_a_check_run_on_an_absent_login_makes_nothing_and_audits_nothing(self) -> None:
        server = FakeServer(attributes=None)
        actions = look.server_actions(server, "docker", "db", THROWAWAY, check=True)
        self.assertEqual(actions, ["login: created"])
        self.assertNotIn("create role", server.statements())
        self.assertNotIn("select has_database_privilege", server.statements())

    # Sabotage: each of these grants or attributes is one the module must refuse, by name.

    def test_sabotage_a_grant_of_insert_on_the_migration_table_is_refused(self) -> None:
        server = FakeServer(
            attributes=GOOD_ATTRIBUTES,
            table_grants="drizzle.__drizzle_migrations|SELECT\ndrizzle.__drizzle_migrations|INSERT\n",
        )
        with self.assertRaises(look.LookError) as raised:
            look.server_actions(server, "docker", "db", THROWAWAY, check=False)
        self.assertIn("beyond the migration table's SELECT", str(raised.exception))

    def test_sabotage_a_database_write_privilege_is_refused(self) -> None:
        server = FakeServer(attributes=GOOD_ATTRIBUTES, no_write="1\n")
        with self.assertRaises(look.LookError) as raised:
            look.server_actions(server, "docker", "db", THROWAWAY, check=False)
        self.assertIn("write privilege", str(raised.exception))

    def test_sabotage_a_superuser_or_createdb_login_is_refused_not_altered(self) -> None:
        for index, name in ((0, "superuser"), (2, "createdb")):
            attributes = list(GOOD_ATTRIBUTES)
            attributes[index] = "t"
            server = FakeServer(attributes=attributes)
            with self.subTest(attribute=name):
                with self.assertRaises(look.LookError):
                    look.server_actions(server, "docker", "db", THROWAWAY, check=False)
                self.assertNotIn("alter role", server.statements())

    def test_a_login_that_is_a_member_of_another_role_is_refused(self) -> None:
        attributes = GOOD_ATTRIBUTES[:8] + ["1"]
        server = FakeServer(attributes=attributes)
        with self.assertRaises(look.LookError):
            look.server_actions(server, "docker", "db", THROWAWAY, check=False)

    def test_a_stopped_database_is_not_running_and_is_sent_no_statement(self) -> None:
        server = FakeServer(running=False)
        self.assertFalse(look.is_running(server, "docker", "db"))
        self.assertEqual(server.statements(), "")


class ModuleSourceTests(unittest.TestCase):
    def test_the_module_never_grants_a_write_or_names_an_admin_password(self) -> None:
        source = Path(look.__file__).read_text(encoding="utf-8")
        self.assertNotRegex(source, r"(?i)grant\s+(insert|update|delete|all|truncate)")
        self.assertNotRegex(source, r"(?i)\bpassword\s*=\s*['\"]")

    def test_the_container_shell_reads_the_admin_password_from_the_container_alone(self) -> None:
        self.assertIn('PGPASSWORD="${POSTGRES_PASSWORD:?', look.CONTAINER_SHELL)

    def test_the_postgres_uid_is_the_one_the_pinned_image_uses(self) -> None:
        self.assertEqual(look.POSTGRES_UID, 70)


if __name__ == "__main__":
    unittest.main()
