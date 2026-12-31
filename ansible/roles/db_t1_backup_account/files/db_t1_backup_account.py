#!/usr/bin/python3
"""Make the account the control host's nightly backup dumps the tenant database server with.

The one argument is the account's check value: the stored form of its password, never the password.
The program runs a fixed list of statements through the database container's own client. It is not
a general SQL runner.

The account can connect from one address only, the database host's own: the backup's tunnel ends on
this host, so that is where its connection comes from. It must use TLS. It holds what a dump needs
and no right to change a row. The plan only adds: a grant made by hand stays.

Standard output: one line, `converged account=NAME`. Standard error carries one line of fixed text,
`branchleft-db-t1-backup-account: refused reason=<code>`, never a value or the server's own text.
Exit status: 0 converged, 2 refused check value, 5 failed.
"""

from __future__ import annotations

import re
import subprocess
import sys
from collections.abc import Callable, Sequence
from typing import IO, Final

ACCOUNT: Final = "backup_ops1"
# This host's private address. A copy of db_t1_private_address (a role imports no role); a test
# holds the two equal.
SOURCE_HOST: Final = "10.20.1.200"
# What db1_grants gives the same worker's account on the other database server; a test holds the
# two equal.
PRIVILEGES: Final = ("SELECT", "SHOW VIEW", "TRIGGER", "LOCK TABLES", "BACKUP_ADMIN")

VERIFIER_PATTERN: Final = re.compile(r"\A\$A\$005\$[./0-9A-Za-z]{63}\Z")

# A copy of the constants in db_t1_tenant_entry (the compose project and service db_t1 renders).
COMPOSE_PROJECT: Final = "dbt1"
COMPOSE_SERVICE: Final = "mysql"
DOCKER: Final = "/usr/bin/docker"
CONTAINER_ID_PATTERN: Final = re.compile(r"\A[0-9a-f]{64}\Z")
# Run inside the container, whose environment holds the root value. The statements arrive on
# standard input, never on the command line.
CLIENT_SCRIPT: Final = (
    'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql --protocol=socket '
    "--socket=/var/run/mysqld/mysqld.sock --user=root --batch --skip-column-names"
)
DOCKER_TIMEOUT_SECONDS: Final = 120

NAME: Final = "branchleft-db-t1-backup-account"
EXIT_CONVERGED: Final = 0
EXIT_REFUSED: Final = 2
EXIT_FAILED: Final = 5


class RefusalError(Exception):
    """A run the program will not complete: a fixed reason code and the exit status it carries."""

    def __init__(self, reason: str, status: int) -> None:
        super().__init__(reason)
        self.reason = reason
        self.status = status


# Runs one fixed argument list with the given standard input and returns the finished process.
Runner = Callable[[Sequence[str], str], "subprocess.CompletedProcess[str]"]


def build_plan(verifier: str) -> list[str]:
    """The statements, in order. Each creates or converges, so any state is repaired.

    Raises:
        RefusalError: the check value is not in the stored form. No statement is returned.
    """
    if VERIFIER_PATTERN.fullmatch(verifier) is None:
        raise RefusalError("bad-check-value", EXIT_REFUSED)
    who = f"'{ACCOUNT}'@'{SOURCE_HOST}'"
    identified = f"IDENTIFIED WITH caching_sha2_password AS '{verifier}'"
    return [
        f"CREATE USER IF NOT EXISTS {who} {identified} REQUIRE SSL;",
        f"ALTER USER {who} {identified} REQUIRE SSL;",
        f"GRANT {', '.join(PRIVILEGES)} ON *.* TO {who};",
    ]


def run_command(argv: Sequence[str], stdin: str) -> subprocess.CompletedProcess[str]:
    """Run one fixed argument list with the given standard input, and capture what it prints.

    Raises:
        RefusalError: the program could not be started or did not finish in time.
    """
    try:
        return subprocess.run(  # noqa: S603 - an argument list this module builds, never a shell line
            list(argv),
            input=stdin,
            capture_output=True,
            text=True,
            check=False,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
            timeout=DOCKER_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise RefusalError("no-database", EXIT_FAILED) from error


def find_container(run: Runner) -> str:
    """The id of the one running database container.

    Raises:
        RefusalError: no container, or more than one, matches.
    """
    result = run(
        [
            DOCKER,
            "ps",
            "--quiet",
            "--no-trunc",
            "--filter",
            f"label=com.docker.compose.project={COMPOSE_PROJECT}",
            "--filter",
            f"label=com.docker.compose.service={COMPOSE_SERVICE}",
            "--filter",
            "status=running",
        ],
        "",
    )
    lines = result.stdout.splitlines()
    if result.returncode != 0 or len(lines) != 1 or CONTAINER_ID_PATTERN.match(lines[0]) is None:
        raise RefusalError("no-database", EXIT_FAILED)
    return lines[0]


def converge(run: Runner, argv: Sequence[str]) -> None:
    """Run the plan, one statement at a time; the first failure stops the run.

    Raises:
        RefusalError: refused arguments or check value, no container, or a failed statement.
    """
    if len(argv) != 1:
        raise RefusalError("arguments", EXIT_REFUSED)
    plan = build_plan(argv[0])
    container = find_container(run)
    for statement in plan:
        argv = [DOCKER, "exec", "--interactive", container, "sh", "-c", CLIENT_SCRIPT]
        if run(argv, f"{statement}\n").returncode != 0:
            raise RefusalError("sql-failed", EXIT_FAILED)


def main(
    argv: Sequence[str], stdout: IO[str], stderr: IO[str], *, run: Runner = run_command
) -> int:
    """Converge the account to the check value; return the exit status."""
    try:
        converge(run, argv)
    except RefusalError as refusal:
        stderr.write(f"{NAME}: refused reason={refusal.reason}\n")
        return refusal.status
    stdout.write(f"converged account={ACCOUNT}\n")
    return EXIT_CONVERGED


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], sys.stdout, sys.stderr))
