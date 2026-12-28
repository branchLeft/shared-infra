#!/usr/bin/python3
"""The forced command of the tenant database host for a departing tenant: remove one tenant's
database and account, and read back whether they are gone. Nothing else.

sshd runs this program as root through `sudo -n` for the departure key, whatever the client asked
for, and leaves the client's request in SSH_ORIGINAL_COMMAND. That request is untrusted text and is
accepted in exactly two shapes, `drop-tenant-db NAME` and `read-tenant-db NAME`, where NAME follows
the tenant-name rule. Anything else is refused before the database is contacted.

`drop-tenant-db` removes the database `ghost_NAME` and the one account of that name that may connect
from the application host, then reads both back. A tenant that is already gone is reported as
`result=absent` and nothing is changed, so a second request changes nothing. An account of that name
at any other host is not one this host's onboarding made: the request is refused and nothing is
touched. `read-tenant-db` changes nothing.

The database's root value is not read here: the running container's own client reads it from the
container's environment, and no statement carries a secret.

Standard error carries one line, `branchleft-tenant-db-depart-entry: <outcome> reason=<code>`.
Exit status: 0 served, 2 refused request, 3 an account of that name that onboarding did not make,
or a database of that name with no account, 4 busy, 5 the database could not be reached, a
statement failed or the tenant was still there afterwards. The role's README holds the full
reasoning.
"""

from __future__ import annotations

import fcntl
import os
import re
import subprocess
import sys
import syslog
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import IO, Final

# ----- The request -----

DROP_WORD: Final = "drop-tenant-db"
READ_WORD: Final = "read-tenant-db"

# Longer than any valid request by a wide margin: a request this long is refused before it is
# matched, so a pattern never runs over unbounded input.
MAX_REQUEST_LENGTH: Final = 128

# The tenant-name rule of the creation program (db_t1_tenant_entry) and of ghost-platform's
# db/provision/naming.py, copied: this role may not import from either (ANS-12), and a test holds
# the copies equal. \A and \Z, never ^ and $, because $ also matches before a trailing line break.
TENANT_NAME_PATTERN: Final = re.compile(r"\A[a-z]([a-z0-9-]*[a-z0-9])?\Z")
TENANT_DB_PREFIX: Final = "ghost_"
MAX_MYSQL_ACCOUNT_NAME_LENGTH: Final = 32
MAX_TENANT_NAME_LENGTH: Final = MAX_MYSQL_ACCOUNT_NAME_LENGTH - len(TENANT_DB_PREFIX)

REQUEST_PATTERN: Final = re.compile(
    rf"\A(?P<word>{re.escape(DROP_WORD)}|{re.escape(READ_WORD)}) (?P<name>[a-z0-9-]+)\Z"
)

# ----- The database -----

# The one address the tenant's account was made for (db_t1_tenant_entry, held equal by a test).
TENANT_USER_HOST: Final = "10.20.1.201"

# Where the stack's database container is found: the compose project and service the db_t1 role
# renders. Exactly one running container must match.
COMPOSE_PROJECT: Final = "dbt1"
COMPOSE_SERVICE: Final = "mysql"
DOCKER: Final = "/usr/bin/docker"
CONTAINER_ID_PATTERN: Final = re.compile(r"\A[0-9a-f]{64}\Z")

# Run inside the container, whose environment holds the root value. The statements arrive on
# standard input.
CLIENT_SCRIPT: Final = (
    'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql --protocol=socket '
    "--socket=/var/run/mysqld/mysqld.sock --user=root --batch --skip-column-names"
)

# The creation program's own lock file, so a creation and a departure of one name never interleave.
LOCK_PATH: Final = "/run/lock/branchleft-tenant-db-entry.lock"
SYSLOG_IDENT: Final = "branchleft-tenant-db-depart-entry"

# A request that must not be allowed to wait for ever.
DOCKER_TIMEOUT_SECONDS: Final = 120

COUNTS_PATTERN: Final = re.compile(r"\A([0-9]+)\t([0-9]+)\t([0-9]+)\Z")

EXIT_SERVED: Final = 0
EXIT_REFUSED: Final = 2
EXIT_FOREIGN: Final = 3
EXIT_BUSY: Final = 4
EXIT_FAILED: Final = 5


class RefusalError(Exception):
    """A request the program will not serve: a fixed reason code and the exit status it carries."""

    def __init__(self, reason: str, status: int) -> None:
        super().__init__(reason)
        self.reason = reason
        self.status = status


@dataclass(frozen=True)
class Request:
    """A parsed request: which verb, for which validated tenant name."""

    word: str
    name: str


@dataclass(frozen=True)
class Counts:
    """What the database holds for one tenant name."""

    accounts: int  # accounts of the name at the application host
    foreign_accounts: int  # accounts of the name at any other host
    databases: int


@dataclass(frozen=True)
class Served:
    """The lines a served request prints, in order."""

    lines: tuple[str, ...]


# Runs one fixed argument list with the given standard input and returns the finished process. The
# default is `run_command`; the tests pass a stand-in for the container runtime.
Runner = Callable[[Sequence[str], str], "subprocess.CompletedProcess[str]"]


# ----- Parsing -----


def parse_request(original: str | None) -> Request:
    """The verb and tenant name in a request. The request is the whole of SSH_ORIGINAL_COMMAND.

    Raises:
        RefusalError: the request is absent, too long, not one of the two shapes, or names a bad
            tenant.
    """
    if original is None:
        raise RefusalError("no-command", EXIT_REFUSED)
    if len(original) > MAX_REQUEST_LENGTH:
        raise RefusalError("request-too-long", EXIT_REFUSED)
    match = REQUEST_PATTERN.match(original)
    if match is None:
        raise RefusalError("bad-command", EXIT_REFUSED)
    name = match.group("name")
    if TENANT_NAME_PATTERN.match(name) is None:
        raise RefusalError("bad-name", EXIT_REFUSED)
    if len(name) > MAX_TENANT_NAME_LENGTH:
        raise RefusalError("bad-name", EXIT_REFUSED)
    return Request(word=match.group("word"), name=name)


def database_name(tenant_name: str) -> str:
    """The database and account name for a validated tenant name."""
    return f"{TENANT_DB_PREFIX}{tenant_name.replace('-', '_')}"


# ----- Statements -----


def counts_query(database: str) -> str:
    """One row of three counts: accounts at the application host, at any other host, databases."""
    # `database` is built from a validated tenant name, never from request text.
    return (
        f"SELECT (SELECT COUNT(*) FROM mysql.user "  # noqa: S608
        f"WHERE User = '{database}' AND Host = '{TENANT_USER_HOST}'), "
        f"(SELECT COUNT(*) FROM mysql.user "
        f"WHERE User = '{database}' AND Host <> '{TENANT_USER_HOST}'), "
        f"(SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = '{database}');\n"
    )


def connections_query(database: str) -> str:
    """How many sessions the tenant's account has open now. `database` is a validated tenant name."""
    return f"SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE USER = '{database}';\n"  # noqa: S608


def drop_statements(database: str) -> str:
    """The statements that remove the account (and with it its grant) and the database."""
    account = f"'{database}'@'{TENANT_USER_HOST}'"
    # `database` is built from a validated tenant name.
    # The database goes first: a stop after it leaves the account, which a retry removes.
    return (
        f"DROP DATABASE IF EXISTS `{database}`;\n"
        f"DROP USER IF EXISTS {account};\n"
        "FLUSH PRIVILEGES;\n"
    )


def _open_sessions(output: str) -> int:
    """The one number the connections query printed.

    Raises:
        RefusalError: the output is not exactly one whole number.
    """
    lines = output.splitlines()
    if len(lines) != 1 or not lines[0].isdigit():
        raise RefusalError("sql-failed", EXIT_FAILED)
    return int(lines[0])


def parse_counts(output: str) -> Counts:
    """The counts the query printed.

    Raises:
        RefusalError: the output is not exactly one row of three numbers.
    """
    lines = output.splitlines()
    match = COUNTS_PATTERN.match(lines[0]) if len(lines) == 1 else None
    if match is None:
        raise RefusalError("sql-failed", EXIT_FAILED)
    return Counts(int(match.group(1)), int(match.group(2)), int(match.group(3)))


# ----- The database container -----


def _clean_environment() -> dict[str, str]:
    """What a child process gets: a fixed path and nothing that arrived with the request."""
    return {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


def run_command(argv: Sequence[str], stdin: str) -> subprocess.CompletedProcess[str]:
    """Run one fixed argument list with the given standard input, and capture what it prints.

    Raises:
        RefusalError: the program could not be started or did not finish in time.
    """
    try:
        return subprocess.run(  # noqa: S603 - an argument list the module builds, never a shell line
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


def run_sql(run: Runner, container: str, statements: str) -> str:
    """Run statements in the container's client and return what it printed.

    The server's own error text is never relayed: only the fixed reason `sql-failed` leaves.

    Raises:
        RefusalError: the client exited with an error.
    """
    argv = [DOCKER, "exec", "--interactive", container, "sh", "-c", CLIENT_SCRIPT]
    result = run(argv, statements)
    if result.returncode != 0:
        raise RefusalError("sql-failed", EXIT_FAILED)
    return result.stdout


def read_counts(run: Runner, container: str, database: str) -> Counts:
    """What the database holds for this name now."""
    return parse_counts(run_sql(run, container, counts_query(database)))


# ----- The requests, served -----


def _yes(count: int) -> str:
    return "yes" if count else "no"


def read_tenant_database(tenant_name: str, *, run: Runner = run_command) -> Served:
    """Report whether the tenant's database and account are there. Changes nothing.

    Raises:
        RefusalError: the container is not found or a statement failed.
    """
    database = database_name(tenant_name)
    counts = read_counts(run, find_container(run), database)
    return Served(
        (
            f"database={database}",
            f"database-present={_yes(counts.databases)}",
            f"account-present={_yes(counts.accounts + counts.foreign_accounts)}",
        )
    )


def drop_tenant_database(tenant_name: str, *, run: Runner = run_command) -> Served:
    """Remove one tenant's database and account if they are there, then read both back.

    Raises:
        RefusalError: the container is not found, the name has an account the onboarding did not
            make, the name has a database and no account, a statement failed, or the tenant was
            still there afterwards.
    """
    database = database_name(tenant_name)
    container = find_container(run)
    before = read_counts(run, container, database)
    if before.foreign_accounts:
        raise RefusalError("foreign-account", EXIT_FOREIGN)
    # The statements drop the database before the account, so a departure that stops half way
    # leaves the account and a retry removes it. A database with no account did not come from one.
    if before.accounts == 0 and before.databases:
        raise RefusalError("orphan-database", EXIT_FOREIGN)
    if before.accounts == 0 and before.databases == 0:
        return Served((f"database={database}", "result=absent"))
    # A session still open on the account refuses the drop and changes nothing. It is busy, not done:
    # the caller retries, after the application host has stopped the site (exit 4, as for the lock).
    if _open_sessions(run_sql(run, container, connections_query(database))) > 0:
        raise RefusalError("connected", EXIT_BUSY)
    run_sql(run, container, drop_statements(database))
    after = read_counts(run, container, database)
    if after != Counts(0, 0, 0):
        raise RefusalError("still-present", EXIT_FAILED)
    return Served((f"database={database}", "result=dropped"))


def _hold_lock(path: str) -> IO[str]:
    """One request at a time. The caller keeps the returned file open until it is done.

    Raises:
        RefusalError: another request holds the lock.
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
    environ: Mapping[str, str],
    *,
    run: Runner,
    lock_path: str,
) -> tuple[Request, Served]:
    """Check the request and serve it.

    Raises:
        RefusalError: any reason the request is not served.
    """
    if len(argv) != 0:
        raise RefusalError("arguments", EXIT_REFUSED)
    request = parse_request(environ.get("SSH_ORIGINAL_COMMAND"))
    lock = _hold_lock(lock_path)
    try:
        if request.word == DROP_WORD:
            return request, drop_tenant_database(request.name, run=run)
        return request, read_tenant_database(request.name, run=run)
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
) -> int:
    """Serve the request in SSH_ORIGINAL_COMMAND and return the exit status."""
    try:
        request, served = serve(argv, environ, run=run, lock_path=lock_path)
    except RefusalError as refusal:
        log(f"refused reason={refusal.reason}")
        stderr.write(f"{SYSLOG_IDENT}: refused reason={refusal.reason}\n")
        return refusal.status
    log(f"served word={request.word} database={database_name(request.name)}")
    try:
        stdout.write("".join(f"{line}\n" for line in served.lines))
        stdout.flush()
    except OSError:
        stderr.write(f"{SYSLOG_IDENT}: failed reason=undelivered\n")
        return EXIT_FAILED
    return EXIT_SERVED


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], os.environ, sys.stdout, sys.stderr))
