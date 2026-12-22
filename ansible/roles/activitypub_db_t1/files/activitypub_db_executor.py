#!/usr/bin/python3
"""Make the ActivityPub database on the tenant database host and its two accounts, once.

This program runs the statements that activitypub_db_grants.py builds, in their order, through the
database container's own client, the way db_t1_tenant_entry does. It is not a general SQL runner:
the statements come from the grants plan and from one fixed existence query, and nothing else.

For a state where neither the database nor either account exists, it generates the two passwords
on the host, runs every statement, and prints each account's password on standard output once. A
state where everything is present is refused (`exists`), and so is any partial state (`partial`):
a re-run never resets a password the application already holds, and never guesses at a half-made
state. Nothing is printed on any refusal or failure.

Standard input is never read. The application host's private address is fixed in this file, the
same address the tenant pattern uses for its application host (copied, see APP_HOST below). The
root value is not read here: the container's client takes it from the container's environment.

Standard output: `database=`, then for each account `user=NAME@HOST` and `password=VALUE`. Standard
error carries one line of fixed text, `branchleft-activitypub-db-t1: <outcome> reason=<code>`.
Exit status: 0 created, 2 refused request, 3 already present, 4 busy, 5 failed, 6 partial state.
"""

from __future__ import annotations

import fcntl
import os
import re
import secrets
import subprocess
import sys
import syslog
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import IO, Final

import activitypub_db_grants as grants

# The application host's private address. A copy of TENANT_USER_HOST in db_t1_tenant_entry's
# files/tenant_db_entry.py (ghost-platform hetzner-host/addressPlan.ts, TENANTS_HOST_IPS.appT1). This
# role may not import from that role, so the value is held twice; a change to one is a change to both.
APP_HOST: Final = "10.20.1.201"

# The request is the one argument this program takes, if any: none. Anything passed is refused.
MAX_ARGUMENTS: Final = 0

# Where the stack's database container is found: the compose project and service the db_t1 role
# renders. Exactly one running container must match. A copy of the same constants in
# db_t1_tenant_entry (see the note on APP_HOST above).
COMPOSE_PROJECT: Final = "dbt1"
COMPOSE_SERVICE: Final = "mysql"
DOCKER: Final = "/usr/bin/docker"
CONTAINER_ID_PATTERN: Final = re.compile(r"\A[0-9a-f]{64}\Z")

# Run inside the container, whose environment holds the root value. The value moves into the
# client's own environment; the statements arrive on standard input, never on the command line.
CLIENT_SCRIPT: Final = (
    'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql --protocol=socket '
    "--socket=/var/run/mysqld/mysqld.sock --user=root --batch --skip-column-names"
)

LOCK_PATH: Final = "/run/lock/branchleft-activitypub-db-t1.lock"
SYSLOG_IDENT: Final = "branchleft-activitypub-db-t1"
DOCKER_TIMEOUT_SECONDS: Final = 120

EXIT_CREATED: Final = 0
EXIT_REFUSED: Final = 2
EXIT_EXISTS: Final = 3
EXIT_BUSY: Final = 4
EXIT_FAILED: Final = 5
EXIT_PARTIAL: Final = 6

# Each state the existence query can name. Anything the query does not answer plainly is a failure.
STATE_FREE: Final = "free"
STATE_PRESENT: Final = "present"
STATE_PARTIAL: Final = "partial"


class RefusalError(Exception):
    """A run the program will not complete: a fixed reason code and the exit status it carries."""

    def __init__(self, reason: str, status: int) -> None:
        super().__init__(reason)
        self.reason = reason
        self.status = status


@dataclass(frozen=True)
class Created:
    """What a successful run made. The passwords are the only copies there will be."""

    database: str
    accounts: tuple[tuple[str, str], ...] = field(repr=False)  # (account at host, password)


# Runs one fixed argument list with the given standard input and returns the finished process. The
# default is `run_command`; the tests pass a stand-in for the container runtime.
Runner = Callable[[Sequence[str], str], "subprocess.CompletedProcess[str]"]
PasswordFactory = Callable[[], tuple[str, str]]


def generate_passwords() -> tuple[str, str]:
    """Two passwords for the two accounts, generated on this host. URL-safe, so they pass the
    grants plan's character check without any quoting."""
    return secrets.token_urlsafe(32), secrets.token_urlsafe(32)


def _clean_environment() -> dict[str, str]:
    """What a child process gets: a fixed path and nothing else."""
    return {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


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
            env=_clean_environment(),
            timeout=DOCKER_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise RefusalError("no-database", EXIT_FAILED) from error


def find_container(run: Runner) -> str:
    """The id of the one running database container.

    Raises:
        RefusalError: no container, or more than one, matches.
    """
    argv = [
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
    ]
    result = run(argv, "")
    lines = result.stdout.splitlines()
    if result.returncode != 0 or len(lines) != 1 or CONTAINER_ID_PATTERN.match(lines[0]) is None:
        raise RefusalError("no-database", EXIT_FAILED)
    return lines[0]


def run_sql(run: Runner, container: str, statement: str) -> str:
    """Run one statement in the container's client and return what it printed.

    The server's own error text is never relayed: it can quote a statement, and a statement carries
    a password. Only the fixed reason `sql-failed` leaves this function.

    Raises:
        RefusalError: the client exited with an error.
    """
    argv = [DOCKER, "exec", "--interactive", container, "sh", "-c", CLIENT_SCRIPT]
    result = run(argv, statement)
    if result.returncode != 0:
        raise RefusalError("sql-failed", EXIT_FAILED)
    return result.stdout


def existence_query() -> str:
    """One row: how many of the database's schemata exist, and how many of the two account names
    exist at any host. Both names come from the grants plan, so they are the plan's own."""
    names = ", ".join(f"'{name}'" for name in (grants.MIGRATE_ACCOUNT, grants.SERVICE_ACCOUNT))
    return (
        f"SELECT (SELECT COUNT(*) FROM information_schema.SCHEMATA "
        f"WHERE SCHEMA_NAME = '{grants.DATABASE}'), "
        f"(SELECT COUNT(DISTINCT User) FROM mysql.user WHERE User IN ({names}));\n"
    )


def classify(output: str) -> str:
    """What the existence query found. Only the two plain rows are read; any other output fails.

    Raises:
        RefusalError: the output is not one row of two whole numbers.
    """
    lines = output.splitlines()
    if len(lines) != 1:
        raise RefusalError("sql-failed", EXIT_FAILED)
    parts = lines[0].split("\t")
    if len(parts) != 2 or not all(part.isdigit() for part in parts):
        raise RefusalError("sql-failed", EXIT_FAILED)
    database, accounts = (int(part) for part in parts)
    if (database, accounts) == (0, 0):
        return STATE_FREE
    if (database, accounts) == (1, 2):
        return STATE_PRESENT
    return STATE_PARTIAL


def build_statements(migrate_password: str, service_password: str) -> list[str]:
    """The grants plan, in its order, with one newline per statement for the client.

    Raises:
        RefusalError: the grants plan refuses an input. Nothing is run.
    """
    try:
        plan = grants.build_plan(migrate_password, service_password, APP_HOST)
    except grants.PlanError as error:
        raise RefusalError("bad-input", EXIT_REFUSED) from error
    return [f"{statement}\n" for statement in plan]


def make_database(run: Runner, password_factory: PasswordFactory) -> Created:
    """Make the database and its two accounts, or refuse a state that is not a plain free one.

    The passwords are generated before the database is asked about, and they are kept only in the
    returned value. The statements run one at a time and the first failure stops the run, so a
    failed statement never leaves the rest to run, and no password is returned after one.

    Raises:
        RefusalError: the container is not found, the state is not free, or a statement failed.
    """
    migrate_password, service_password = password_factory()
    statements = build_statements(migrate_password, service_password)
    container = find_container(run)
    state = classify(run_sql(run, container, existence_query()))
    if state == STATE_PRESENT:
        raise RefusalError("exists", EXIT_EXISTS)
    if state == STATE_PARTIAL:
        raise RefusalError("partial", EXIT_PARTIAL)
    for statement in statements:
        run_sql(run, container, statement)
    accounts = (
        (f"{grants.MIGRATE_ACCOUNT}@{APP_HOST}", migrate_password),
        (f"{grants.SERVICE_ACCOUNT}@{APP_HOST}", service_password),
    )
    return Created(database=grants.DATABASE, accounts=accounts)


def _hold_lock(path: str) -> IO[str]:
    """One run at a time. The caller keeps the returned file open until it is done.

    Raises:
        RefusalError: another run holds the lock.
    """
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    handle = os.fdopen(descriptor, "w")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as error:
        handle.close()
        raise RefusalError("busy", EXIT_BUSY) from error
    return handle


def _log(message: str) -> None:
    syslog.openlog(SYSLOG_IDENT, syslog.LOG_PID, syslog.LOG_AUTH)
    syslog.syslog(syslog.LOG_INFO, message)


def serve(
    argv: Sequence[str],
    *,
    run: Runner,
    lock_path: str,
    password_factory: PasswordFactory,
) -> Created:
    """Check the arguments and make the database.

    Raises:
        RefusalError: any reason the run is not completed.
    """
    if len(argv) != MAX_ARGUMENTS:
        raise RefusalError("arguments", EXIT_REFUSED)
    lock = _hold_lock(lock_path)
    try:
        return make_database(run, password_factory)
    finally:
        lock.close()


def main(
    argv: Sequence[str],
    environ: Mapping[str, str],
    stdout: IO[str],
    stderr: IO[str],
    *,
    run: Runner = run_command,
    lock_path: str = LOCK_PATH,
    log: Callable[[str], None] = _log,
    password_factory: PasswordFactory = generate_passwords,
) -> int:
    """Make the database and accounts and print the new passwords once; return the exit status."""
    try:
        created = serve(argv, run=run, lock_path=lock_path, password_factory=password_factory)
    except RefusalError as refusal:
        log(f"refused reason={refusal.reason}")
        stderr.write(f"{SYSLOG_IDENT}: refused reason={refusal.reason}\n")
        return refusal.status
    try:
        stdout.write(f"database={created.database}\n")
        for account, password in created.accounts:
            stdout.write(f"user={account}\npassword={password}\n")
        stdout.flush()
    except OSError:
        # The only copies of the passwords went nowhere. The accounts exist, so a re-run is refused
        # as present: recovering is a step the owner takes, and this program does not rotate.
        log(f"created-undelivered database={created.database}")
        stderr.write(f"{SYSLOG_IDENT}: failed reason=undelivered\n")
        return EXIT_FAILED
    log(f"created database={created.database}")
    return EXIT_CREATED


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], os.environ, sys.stdout, sys.stderr))
