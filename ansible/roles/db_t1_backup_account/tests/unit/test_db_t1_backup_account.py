"""The backup account program's plan, its refusals, and the constants it copies."""

from __future__ import annotations

import io
import re
import subprocess
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Final

import db_t1_backup_account as program

ROLES: Final = Path(__file__).resolve().parents[3]
# A stand-in in the stored form, not a secret.
CHECK_VALUE: Final = "$A$005$" + "s" * 20 + "d" * 43
CONTAINER: Final = "b2" * 32


class Server:
    """Stands in for docker: records the statements it is sent."""

    def __init__(self, *, containers: str = f"{CONTAINER}\n", fail: bool = False) -> None:
        self.containers = containers
        self.fail = fail
        self.statements: list[str] = []

    def __call__(self, argv: Sequence[str], stdin: str) -> subprocess.CompletedProcess[str]:
        if argv[1] == "ps":
            return subprocess.CompletedProcess(list(argv), 0, self.containers, "")
        self.statements.append(stdin)
        return subprocess.CompletedProcess(list(argv), int(self.fail), "", "SERVER TEXT")


def run(server: Server, *argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    status = program.main(argv, out, err, run=server)
    return status, out.getvalue(), err.getvalue()


def constant(role: str, name: str) -> str:
    text = (ROLES / role / "vars" / "main.yml").read_text(encoding="utf-8")
    found = re.search(rf"^{name}: (\S+)$", text, re.MULTILINE)
    assert found is not None, name
    return found.group(1).strip("'")


class Plan(unittest.TestCase):
    def test_one_tls_account_from_one_address_that_can_change_no_row(self) -> None:
        server = Server()
        self.assertEqual(run(server, CHECK_VALUE), (0, "converged account=backup_ops1\n", ""))
        who = "'backup_ops1'@'10.20.1.200'"
        identified = f"IDENTIFIED WITH caching_sha2_password AS '{CHECK_VALUE}'"
        self.assertEqual(
            server.statements,
            [
                f"CREATE USER IF NOT EXISTS {who} {identified} REQUIRE SSL;\n",
                f"ALTER USER {who} {identified} REQUIRE SSL;\n",
                f"GRANT SELECT, SHOW VIEW, TRIGGER, LOCK TABLES, BACKUP_ADMIN ON *.* TO {who};\n",
            ],
        )

    def test_a_value_that_could_leave_its_quotes_reaches_no_database(self) -> None:
        for value in (
            "",
            "password",
            CHECK_VALUE[:-1] + "'",
            CHECK_VALUE + "\n",
            CHECK_VALUE + "a",
        ):
            with self.subTest(value=value):
                server = Server()
                status, out, err = run(server, value)
                self.assertEqual((status, out, server.statements), (2, "", []))
                self.assertIn("reason=bad-check-value", err)

    def test_no_container_or_two_runs_nothing(self) -> None:
        for listed in ("", f"{CONTAINER}\n{CONTAINER}\n"):
            server = Server(containers=listed)
            self.assertEqual(run(server, CHECK_VALUE)[0], 5)
            self.assertEqual(server.statements, [])

    def test_a_failed_statement_stops_the_run_and_relays_nothing(self) -> None:
        server = Server(fail=True)
        status, out, err = run(server, CHECK_VALUE)
        self.assertEqual((status, out, len(server.statements)), (5, "", 1))
        self.assertNotIn("SERVER TEXT", err)


class Copies(unittest.TestCase):
    def test_the_source_address_is_the_database_hosts_own(self) -> None:
        self.assertEqual(program.SOURCE_HOST, constant("db_t1", "db_t1_private_address"))

    def test_the_rights_are_those_of_the_same_account_on_the_other_server(self) -> None:
        text = (ROLES / "db1_grants" / "vars" / "main.yml").read_text(encoding="utf-8")
        block = text.split("db1_grants_ops1_privileges:\n", 1)[1].split("\n\n", 1)[0]
        self.assertEqual(tuple(re.findall(r"^  - (.+)$", block, re.MULTILINE)), program.PRIVILEGES)

    def test_the_role_and_the_program_refuse_the_same_shapes(self) -> None:
        pattern = constant("db_t1_backup_account", "db_t1_backup_account_verifier_pattern")
        self.assertEqual(pattern, program.VERIFIER_PATTERN.pattern)


if __name__ == "__main__":
    unittest.main()
