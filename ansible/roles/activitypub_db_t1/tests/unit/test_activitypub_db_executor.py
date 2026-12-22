"""The ActivityPub executor: order, stop on failure, no secret outside the one hand-back, refusals.

A stand-in container runtime answers `docker ps` and `docker exec`. It keeps the database and the
accounts that exist, answers the existence query, and applies each statement the way the server
would, refusing a second account or database of the same name. The real server, docker and the
database container are the Molecule scenario's, not these tests.
"""

from __future__ import annotations

import io
import re
import subprocess
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path

import activitypub_db_executor as executor
import activitypub_db_grants as grants

CONTAINER = "b2" * 32
MIGRATE_PASSWORD = "MIGRATE_TEST_VALUE_0123456789abcdef"  # noqa: S105 - a stand-in, not a secret
SERVICE_PASSWORD = "SERVICE_TEST_VALUE_0123456789abcdef"  # noqa: S105 - a stand-in, not a secret
SERVER_TEXT = "SERVER_ERROR_TEXT_THAT_MUST_NOT_BE_RELAYED"


def _passwords() -> tuple[str, str]:
    return MIGRATE_PASSWORD, SERVICE_PASSWORD


def _process(
    stdout: str = "", returncode: int = 0, stderr: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


class FakeServer:
    """Stands in for docker and the database client in the container.

    `fail_on_statement` is the statement (counted from 0, over the plan's statements only) that the
    client refuses; every later statement is never sent. `present` starts with the database and
    both accounts in place, as a second run finds them.
    """

    def __init__(self, *, present: bool = False, partial: bool = False) -> None:
        self.databases: set[str] = set()
        self.users: set[str] = set()
        if present:
            self.databases.add(grants.DATABASE)
            self.users.update({grants.MIGRATE_ACCOUNT, grants.SERVICE_ACCOUNT})
        if partial:
            self.users.add(grants.MIGRATE_ACCOUNT)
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
            accounts = len(self.users)
            return _process(f"{database}\t{accounts}\n")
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


def run_main(
    server: FakeServer,
    *,
    argv: Sequence[str] = (),
    password_factory: executor.PasswordFactory = _passwords,
) -> Result:
    """Run main() as the role runs it: no arguments, a fixed lock file, the stand-in runtime."""
    stdout, stderr = io.StringIO(), io.StringIO()
    log: list[str] = []
    with tempfile.TemporaryDirectory() as scratch:
        status = executor.main(
            argv,
            {},
            stdout,
            stderr,
            run=server,
            lock_path=str(Path(scratch) / "lock"),
            log=log.append,
            password_factory=password_factory,
        )
    return Result(status, stdout.getvalue(), stderr.getvalue(), log)


class OrderTests(unittest.TestCase):
    def test_the_statements_run_in_the_grants_plan_order(self) -> None:
        server = FakeServer()
        result = run_main(server)
        self.assertEqual(result.status, executor.EXIT_CREATED)
        expected = grants.build_plan(MIGRATE_PASSWORD, SERVICE_PASSWORD, executor.APP_HOST)
        sent = [statement.rstrip("\n") for statement in server.plan_statements_seen]
        self.assertEqual(sent, expected)

    def test_the_existence_query_runs_before_any_plan_statement(self) -> None:
        server = FakeServer()
        run_main(server)
        sql = server.sql_sent()
        self.assertTrue(sql[0].startswith("SELECT (SELECT COUNT(*) FROM information_schema.SCHEMATA"))
        self.assertEqual(len(sql), 1 + len(grants.build_plan("a" * 24, "b" * 24, executor.APP_HOST)))


class StopOnFailureTests(unittest.TestCase):
    def test_a_failed_statement_stops_the_run_non_zero_and_sends_nothing_after_it(self) -> None:
        server = FakeServer()
        server.fail_on_statement = 2
        result = run_main(server)
        self.assertEqual(result.status, executor.EXIT_FAILED)
        self.assertEqual(len(server.plan_statements_seen), 3)

    def test_a_failed_statement_prints_no_password(self) -> None:
        server = FakeServer()
        server.fail_on_statement = 4
        result = run_main(server)
        self.assertNotIn(MIGRATE_PASSWORD, result.stdout)
        self.assertNotIn(SERVICE_PASSWORD, result.stdout)
        self.assertEqual(result.stdout, "")


class SecretTests(unittest.TestCase):
    def test_each_password_is_printed_exactly_once_in_the_password_form(self) -> None:
        result = run_main(FakeServer())
        self.assertEqual(result.stdout.count(f"password={MIGRATE_PASSWORD}\n"), 1)
        self.assertEqual(result.stdout.count(f"password={SERVICE_PASSWORD}\n"), 1)
        self.assertEqual(
            result.stdout,
            "database=activitypub\n"
            f"user=activitypub_migrate@{executor.APP_HOST}\npassword={MIGRATE_PASSWORD}\n"
            f"user=activitypub_service@{executor.APP_HOST}\npassword={SERVICE_PASSWORD}\n",
        )

    def test_no_password_appears_in_argv(self) -> None:
        server = FakeServer()
        run_main(server)
        for argv, _stdin in server.calls:
            for token in argv:
                self.assertNotIn(MIGRATE_PASSWORD, token)
                self.assertNotIn(SERVICE_PASSWORD, token)

    def test_no_password_appears_in_a_log_line_or_in_standard_error(self) -> None:
        result = run_main(FakeServer())
        for line in [*result.log, result.stderr]:
            self.assertNotIn(MIGRATE_PASSWORD, line)
            self.assertNotIn(SERVICE_PASSWORD, line)

    def test_no_password_appears_in_an_error_when_a_statement_fails(self) -> None:
        server = FakeServer()
        server.fail_on_statement = 1
        result = run_main(server)
        for text in [*result.log, result.stderr]:
            self.assertNotIn(MIGRATE_PASSWORD, text)
            self.assertNotIn(SERVICE_PASSWORD, text)
            self.assertNotIn(SERVER_TEXT, text)

    def test_the_passwords_travel_only_on_standard_input_of_the_client(self) -> None:
        server = FakeServer()
        run_main(server)
        self.assertTrue(
            any(MIGRATE_PASSWORD in statement for statement in server.sql_sent()),
        )


class SecondRunTests(unittest.TestCase):
    def test_a_second_run_with_everything_present_prints_no_password_and_changes_nothing(
        self,
    ) -> None:
        server = FakeServer(present=True)
        result = run_main(server)
        self.assertEqual(result.status, executor.EXIT_EXISTS)
        self.assertEqual(result.stdout, "")
        self.assertEqual(server.plan_statements_seen, [])

    def test_a_partial_state_is_refused_and_changes_nothing(self) -> None:
        server = FakeServer(partial=True)
        result = run_main(server)
        self.assertEqual(result.status, executor.EXIT_PARTIAL)
        self.assertEqual(result.stdout, "")
        self.assertEqual(server.plan_statements_seen, [])


class RefusalTests(unittest.TestCase):
    def test_an_argument_is_refused_before_the_database_is_contacted(self) -> None:
        server = FakeServer()
        result = run_main(server, argv=["10.20.1.201"])
        self.assertEqual(result.status, executor.EXIT_REFUSED)
        self.assertEqual(server.calls, [])
        self.assertIn("reason=arguments", result.stderr)

    def test_a_missing_container_is_refused_and_no_statement_is_sent(self) -> None:
        server = FakeServer()
        server.containers = []
        result = run_main(server)
        self.assertEqual(result.status, executor.EXIT_FAILED)
        self.assertEqual(server.sql_sent(), [])
        self.assertEqual(result.stdout, "")

    def test_two_containers_are_refused(self) -> None:
        server = FakeServer()
        server.containers = [CONTAINER, "c3" * 32]
        result = run_main(server)
        self.assertEqual(result.status, executor.EXIT_FAILED)
        self.assertEqual(server.sql_sent(), [])

    def test_an_unexpected_existence_answer_is_refused_and_creates_nothing(self) -> None:
        for answer in ("", "1", "0\t0\t0", "x\ty", "0\t0\n0\t0"):
            with self.subTest(answer=answer):
                with self.assertRaises(executor.RefusalError) as raised:
                    executor.classify(answer)
                self.assertEqual(raised.exception.status, executor.EXIT_FAILED)

    def test_a_password_the_grants_plan_refuses_is_refused_and_nothing_is_sent(self) -> None:
        server = FakeServer()
        result = run_main(server, password_factory=lambda: ("'bad'", SERVICE_PASSWORD))
        self.assertEqual(result.status, executor.EXIT_REFUSED)
        self.assertEqual(server.sql_sent(), [])
        self.assertNotIn("'bad'", result.stderr)

    def test_the_grants_plan_host_is_the_fixed_private_address(self) -> None:
        self.assertEqual(executor.APP_HOST, "10.20.1.201")


if __name__ == "__main__":
    unittest.main()
