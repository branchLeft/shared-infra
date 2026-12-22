"""The ActivityPub executor reads, refuses, converges and prints nothing secret; the role's task file
makes the password files once and keeps every password task under no_log.

A stand-in container runtime answers `docker ps` and `docker exec`. It keeps the database and the
accounts that exist and applies each statement the way the server would. The real server, docker
and the database container are the Molecule scenario's, not these tests.

The task-file tests read tasks/main.yml as text through the shared helper in ansible/tests/support,
so they run the same on this Mac, which has no PyYAML, and in CI.
"""

from __future__ import annotations

import io
import re
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Final

import activitypub_db_executor as executor
import activitypub_db_grants as grants

ROLE: Final = Path(__file__).resolve().parents[2]
TASKS: Final = ROLE / "tasks" / "main.yml"
sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "tests" / "support"))

from role_tasks import all_task_lines  # noqa: E402

CONTAINER: Final = "b2" * 32
# Built at run time, never one long literal: scanners flag long hex strings. Each is 64 lower-case
# hex characters, the shape the role writes. They are stand-ins, not secrets.
MIGRATE_PASSWORD: Final = "ab" * 32  # noqa: S105 - a stand-in, not a secret
SERVICE_PASSWORD: Final = "cd" * 32  # noqa: S105 - a stand-in, not a secret
GOOD_MIGRATE: Final = f"{MIGRATE_PASSWORD}\n"
GOOD_SERVICE: Final = f"{SERVICE_PASSWORD}\n"
SERVER_TEXT: Final = "SERVER_ERROR_TEXT_THAT_MUST_NOT_BE_RELAYED"
ONE_LINE_OUTPUT: Final = "converged database=activitypub\n"
MIGRATE_ACCOUNT: Final = grants.MIGRATE_ACCOUNT
SERVICE_ACCOUNT: Final = grants.SERVICE_ACCOUNT


def _process(
    stdout: str = "", returncode: int = 0, stderr: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


class FakeServer:
    """Stands in for docker and the database client in the container.

    `fail_on_statement` is the plan statement (counted from 0) that the client refuses; every later
    statement is never sent. `present` and `partial` set the database and accounts that exist before
    the run, as a second run or a half-made state finds them.
    """

    def __init__(self, *, present: bool = False, partial: bool = False) -> None:
        self.databases: set[str] = set()
        self.users: set[str] = set()
        if present:
            self.databases.add(grants.DATABASE)
            self.users.update({MIGRATE_ACCOUNT, SERVICE_ACCOUNT})
        if partial:
            self.users.add(MIGRATE_ACCOUNT)
        self.fail_on_statement: int | None = None
        self.plan_statements_seen: list[str] = []
        self.calls: list[tuple[list[str], str]] = []
        self.containers: list[str] = [CONTAINER]

    def __call__(self, argv: Sequence[str], stdin: str) -> subprocess.CompletedProcess[str]:
        self.calls.append((list(argv), stdin))
        if argv[:2] == [executor.DOCKER, "ps"]:
            return _process("".join(f"{identifier}\n" for identifier in self.containers))
        if argv[:2] == [executor.DOCKER, "exec"]:
            return self._exec(stdin)
        raise AssertionError(f"the program ran something it should not: {argv}")

    def _exec(self, statement: str) -> subprocess.CompletedProcess[str]:
        if statement.startswith("SELECT (SELECT COUNT(*) FROM information_schema.SCHEMATA"):
            database = int(grants.DATABASE in self.databases)
            return _process(f"{database}\t{len(self.users)}\n")
        index = len(self.plan_statements_seen)
        self.plan_statements_seen.append(statement)
        if self.fail_on_statement == index:
            return _process(returncode=1, stderr=SERVER_TEXT)
        self._apply(statement.strip())
        return _process()

    def _apply(self, statement: str) -> None:
        if statement.startswith("CREATE DATABASE "):
            self.databases.add(grants.DATABASE)
        elif statement.startswith("CREATE USER "):
            match = re.match(r"CREATE USER IF NOT EXISTS '([a-z_]+)'", statement)
            if match is not None:
                self.users.add(match.group(1))

    def sql_sent(self) -> list[str]:
        return [stdin for argv, stdin in self.calls if argv[:2] == [executor.DOCKER, "exec"]]


class Result:
    def __init__(self, status: int, stdout: str, stderr: str, log: list[str]) -> None:
        self.status = status
        self.stdout = stdout
        self.stderr = stderr
        self.log = log


class ExecutorCase(unittest.TestCase):
    """Two password files in a scratch directory, written by each test."""

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.directory = Path(scratch.name)
        self.migrate_path = self.directory / "migrate-password"
        self.service_path = self.directory / "service-password"
        self.lock_path = self.directory / "lock"

    def write_files(self, migrate: str | None = GOOD_MIGRATE, service: str | None = GOOD_SERVICE) -> None:
        """Write each file as given. None leaves that file absent."""
        for path, text in ((self.migrate_path, migrate), (self.service_path, service)):
            if text is None:
                path.unlink(missing_ok=True)
            else:
                path.write_text(text, encoding="utf-8")

    def run_program(self, server: FakeServer, argv: Sequence[str] | None = None) -> Result:
        """Run main() as the role runs it: the two file paths, a fixed lock file, the stand-in runtime."""
        stdout, stderr = io.StringIO(), io.StringIO()
        log: list[str] = []
        args = [str(self.migrate_path), str(self.service_path)] if argv is None else list(argv)
        status = executor.main(
            args,
            stdout,
            stderr,
            run=server,
            lock_path=str(self.lock_path),
            log=log.append,
        )
        return Result(status, stdout.getvalue(), stderr.getvalue(), log)


class ArgumentTests(ExecutorCase):
    def test_a_run_without_its_two_password_files_is_refused_before_the_database_is_contacted(
        self,
    ) -> None:
        server = FakeServer()
        result = self.run_program(server, argv=[])
        self.assertEqual(result.status, executor.EXIT_REFUSED)
        self.assertEqual(server.calls, [])
        self.assertIn("reason=arguments", result.stderr)


class PasswordFileTests(ExecutorCase):
    def test_a_missing_empty_or_malformed_file_is_refused_with_nothing_changed(self) -> None:
        cases: list[tuple[str, str | None, str | None, str]] = [
            (MIGRATE_ACCOUNT, None, GOOD_SERVICE, "missing"),
            (MIGRATE_ACCOUNT, "", GOOD_SERVICE, "empty"),
            (MIGRATE_ACCOUNT, "ab" * 31 + "\n", GOOD_SERVICE, "malformed"),
            (MIGRATE_ACCOUNT, "AB" * 32 + "\n", GOOD_SERVICE, "malformed"),
            (MIGRATE_ACCOUNT, f"{MIGRATE_PASSWORD}x\n", GOOD_SERVICE, "malformed"),
            (MIGRATE_ACCOUNT, f"{MIGRATE_PASSWORD}\n\n", GOOD_SERVICE, "malformed"),
            (SERVICE_ACCOUNT, GOOD_MIGRATE, None, "missing"),
            (SERVICE_ACCOUNT, GOOD_MIGRATE, "", "empty"),
            (SERVICE_ACCOUNT, GOOD_MIGRATE, "zz" * 32 + "\n", "malformed"),
        ]
        for account, migrate, service, why in cases:
            with self.subTest(account=account, why=why, migrate=migrate, service=service):
                self.write_files(migrate, service)
                server = FakeServer()
                result = self.run_program(server)
                self.assertEqual(result.status, executor.EXIT_REFUSED, "a bad password file must refuse")
                self.assertEqual(server.calls, [], "a bad password file must stop before docker runs")
                self.assertIn(f"account={account}", result.stderr)
                self.assertIn(f"why={why}", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_a_file_without_a_trailing_newline_is_accepted(self) -> None:
        self.write_files(MIGRATE_PASSWORD, SERVICE_PASSWORD)
        result = self.run_program(FakeServer())
        self.assertEqual(result.status, executor.EXIT_CONVERGED)


class ConvergeTests(ExecutorCase):
    def test_a_run_with_good_files_runs_the_grants_plan_in_order_and_exits_zero(self) -> None:
        self.write_files()
        server = FakeServer()
        result = self.run_program(server)
        self.assertEqual(result.status, executor.EXIT_CONVERGED)
        expected = grants.build_plan(MIGRATE_PASSWORD, SERVICE_PASSWORD, executor.APP_HOST)
        sent = [statement.rstrip("\n") for statement in server.plan_statements_seen]
        self.assertEqual(sent, expected)

    def test_a_second_run_with_the_same_files_exits_zero_and_runs_the_plan_again(self) -> None:
        self.write_files()
        server = FakeServer()
        first = self.run_program(server)
        second = self.run_program(server)
        self.assertEqual(first.status, executor.EXIT_CONVERGED)
        self.assertEqual(
            second.status,
            executor.EXIT_CONVERGED,
            "a second run with the same files must converge and exit 0",
        )
        plan_length = len(grants.build_plan("a" * 24, "b" * 24, executor.APP_HOST))
        self.assertEqual(len(server.plan_statements_seen), 2 * plan_length)
        self.assertEqual(server.databases, {grants.DATABASE})
        self.assertEqual(server.users, {MIGRATE_ACCOUNT, SERVICE_ACCOUNT})

    def test_a_half_made_state_is_completed_and_exits_zero(self) -> None:
        self.write_files()
        server = FakeServer(partial=True)
        result = self.run_program(server)
        self.assertEqual(result.status, executor.EXIT_CONVERGED)
        self.assertEqual(server.databases, {grants.DATABASE})
        self.assertEqual(server.users, {MIGRATE_ACCOUNT, SERVICE_ACCOUNT})

    def test_a_failed_statement_stops_the_run_non_zero_and_sends_nothing_after_it(self) -> None:
        self.write_files()
        server = FakeServer()
        server.fail_on_statement = 2
        result = self.run_program(server)
        self.assertEqual(result.status, executor.EXIT_FAILED)
        self.assertEqual(len(server.plan_statements_seen), 3)


class SecretTests(ExecutorCase):
    def test_standard_output_is_the_one_fixed_line_and_holds_no_password(self) -> None:
        self.write_files()
        result = self.run_program(FakeServer())
        self.assertEqual(result.stdout, ONE_LINE_OUTPUT)

    def test_no_password_value_appears_in_standard_error_or_the_log(self) -> None:
        self.write_files()
        result = self.run_program(FakeServer())
        for text in [*result.log, result.stderr, result.stdout]:
            self.assertNotIn(MIGRATE_PASSWORD, text)
            self.assertNotIn(SERVICE_PASSWORD, text)

    def test_a_refused_file_never_echoes_its_value(self) -> None:
        self.write_files(f"{MIGRATE_PASSWORD}x\n", GOOD_SERVICE)
        result = self.run_program(FakeServer())
        for text in [*result.log, result.stderr, result.stdout]:
            self.assertNotIn(MIGRATE_PASSWORD, text)

    def test_no_password_value_appears_in_any_argument_list(self) -> None:
        self.write_files()
        server = FakeServer()
        self.run_program(server)
        for argv, _stdin in server.calls:
            for token in argv:
                self.assertNotIn(MIGRATE_PASSWORD, token)
                self.assertNotIn(SERVICE_PASSWORD, token)

    def test_a_failed_statement_leaks_no_value_and_no_server_text(self) -> None:
        self.write_files()
        server = FakeServer()
        server.fail_on_statement = 1
        result = self.run_program(server)
        for text in [*result.log, result.stderr, result.stdout]:
            self.assertNotIn(MIGRATE_PASSWORD, text)
            self.assertNotIn(SERVICE_PASSWORD, text)
            self.assertNotIn(SERVER_TEXT, text)

    def test_the_values_reach_the_client_only_on_its_standard_input(self) -> None:
        self.write_files()
        server = FakeServer()
        self.run_program(server)
        self.assertTrue(any(MIGRATE_PASSWORD in statement for statement in server.sql_sent()))


class TaskFileTests(unittest.TestCase):
    """The role's task file: the password files are made once, and every password task is no_log."""

    MIGRATE_LOOK = "Look at the migration account's password file before anything is written"
    MIGRATE_GENERATE = (
        "Generate the migration account's password on the host, once, when its file is absent or empty"
    )
    MIGRATE_WRITE = "Write the migration account's password file once, root's and mode 0600, never over a value"
    SERVICE_LOOK = "Look at the service account's password file before anything is written"
    SERVICE_GENERATE = (
        "Generate the service account's password on the host, once, when its file is absent or empty"
    )
    SERVICE_WRITE = "Write the service account's password file once, root's and mode 0600, never over a value"
    RUN = "Make the ActivityPub database and its two accounts from the two password files, on every run"
    SECRET_DIRECTORY = "Make the directory the password files are kept in, root's only"

    @classmethod
    def setUpClass(cls) -> None:
        cls.order: list[str] = []
        cls.bodies: dict[str, str] = {}
        for name, body in all_task_lines(TASKS):
            cls.order.append(name)
            cls.bodies[name] = "\n".join(
                line for line in body if line.strip() and not line.strip().startswith("#")
            )

    def body(self, name: str) -> str:
        self.assertEqual(self.order.count(name), 1, f"{name!r} must appear exactly once")
        return self.bodies[name]

    def test_each_password_file_is_made_only_when_absent_or_empty_and_never_replaced(self) -> None:
        for generate, write in ((self.MIGRATE_GENERATE, self.MIGRATE_WRITE), (self.SERVICE_GENERATE, self.SERVICE_WRITE)):
            with self.subTest(task=write):
                generated = self.body(generate)
                written = self.body(write)
                self.assertIn("['openssl', 'rand', '-hex', '32']", generated)
                self.assertIn(".stat.exists or", generated)
                self.assertIn("== 0", generated)
                self.assertIn(".stat.exists or", written)
                self.assertIn("== 0", written)
                self.assertIn("mode: '0600'", written)
                self.assertIn("owner: root", written)
                self.assertIn("group: root", written)

    def test_the_steps_for_each_password_file_run_in_order_and_before_the_program_runs(self) -> None:
        def position(name: str) -> int:
            self.assertEqual(self.order.count(name), 1, f"{name!r} must appear exactly once")
            return self.order.index(name)

        self.assertLess(position(self.SECRET_DIRECTORY), position(self.MIGRATE_LOOK))
        self.assertLess(position(self.MIGRATE_LOOK), position(self.MIGRATE_GENERATE))
        self.assertLess(position(self.MIGRATE_GENERATE), position(self.MIGRATE_WRITE))
        self.assertLess(position(self.MIGRATE_WRITE), position(self.SERVICE_LOOK))
        self.assertLess(position(self.SERVICE_LOOK), position(self.SERVICE_GENERATE))
        self.assertLess(position(self.SERVICE_GENERATE), position(self.SERVICE_WRITE))
        self.assertLess(position(self.SERVICE_WRITE), position(self.RUN))

    def test_the_password_directory_is_root_only(self) -> None:
        self.assertIn("mode: '0700'", self.body(self.SECRET_DIRECTORY))

    def test_every_task_that_touches_a_password_is_no_log(self) -> None:
        for name, body in self.bodies.items():
            if "password" in body:
                with self.subTest(task=name):
                    self.assertIn("no_log: true", body)

    def test_the_program_run_is_no_log_registers_nothing_and_names_both_files(self) -> None:
        body = self.body(self.RUN)
        self.assertIn("no_log: true", body)
        self.assertNotIn("register:", body)
        self.assertIn("{{ activitypub_db_t1_migrate_password_file }}", body)
        self.assertIn("{{ activitypub_db_t1_service_password_file }}", body)


if __name__ == "__main__":
    unittest.main()
