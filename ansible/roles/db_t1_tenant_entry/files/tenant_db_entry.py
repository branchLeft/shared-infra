#!/usr/bin/python3
"""The forced command of the tenant database host: create one tenant's database, and nothing else.

sshd runs this program as root through `sudo -n` for the controller's key, whatever the client
asked for, and leaves the client's request in SSH_ORIGINAL_COMMAND. That request is untrusted text
and is accepted in exactly one shape, `create-tenant-db NAME`, where NAME follows the tenant-name
rule. Anything else is refused before the database is contacted.

For a valid, free name the program makes one account that may connect only from the application
host, carrying a marker that says this program made it, then one grant on the database name alone,
then the database `ghost_NAME` last, so a stop never leaves a database with no account. It writes
the password to standard output once, the delivery channel, never to a file, journal or argument.

An account the program did not make is refused, and so is any database that holds a table,
routine or event. A marked account with no database or an empty one is a stopped or undelivered
request: a retry locks the account, ends its open sessions, then sets a new password and unlocks
it in one statement, and completes the rest.
The root value is not read here: the container's own client takes it from its environment.

Standard error carries one line, `branchleft-tenant-db-entry: <outcome> reason=<code>`, built from
a fixed code. Exit status: 0 created, 2 refused request, 3 name exists, 4 busy, 5 the database
could not be reached or a statement failed. The role's README holds the full reasoning.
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
from dataclasses import dataclass
from typing import IO, Final

# ----- The request -----

# The only command word. A request is this word, one space and a name, and nothing else.
COMMAND_WORD: Final = "create-tenant-db"

# Longer than any valid request by a wide margin: a request this long is refused before it is
# matched, so a pattern never runs over unbounded input.
MAX_REQUEST_LENGTH: Final = 128

# The tenant-name rule of ghost-platform's db/provision/naming.py, copied: this role may not import
# from it (ANS-12), and a test holds the two equal. \A and \Z, never ^ and $, because $ also
# matches before a trailing line break.
TENANT_NAME_PATTERN: Final = re.compile(r"\A[a-z]([a-z0-9-]*[a-z0-9])?\Z")
TENANT_DB_PREFIX: Final = "ghost_"
MAX_MYSQL_ACCOUNT_NAME_LENGTH: Final = 32
MAX_TENANT_NAME_LENGTH: Final = MAX_MYSQL_ACCOUNT_NAME_LENGTH - len(TENANT_DB_PREFIX)

REQUEST_PATTERN: Final = re.compile(rf"\A{re.escape(COMMAND_WORD)} (?P<name>[a-z0-9-]+)\Z")

# ----- The database -----

# The only address the tenant's account may connect from: the application host's private address
# (hetzner-host/addressPlan.ts, TENANTS_HOST_IPS.appT1; a test holds the two equal). A narrower
# scope than the subnet: no other host of the project can use a tenant's password.
TENANT_USER_HOST: Final = "10.20.1.201"
MAX_USER_CONNECTIONS: Final = 10
# The account's attribute that says this program made it. Account attributes need MySQL 8.0.21 or
# later; on an older server the first statement is refused and nothing is made.
ACCOUNT_MARKER_KEY: Final = "branchleft_tenant_db"

# How many times the program ends an account's open sessions before it gives up and refuses.
SESSION_END_ATTEMPTS: Final = 3
SESSION_ID_PATTERN: Final = re.compile(r"\A[0-9]{1,20}\Z")

# How the existence query's one row is read.
STATE_FREE: Final = "free"
STATE_FINISH: Final = "finish"
STATE_REKEY: Final = "rekey"
STATE_EXISTS: Final = "exists"

# Where the stack's database container is found: the compose project and service the db_t1 role
# renders. Exactly one running container must match.
COMPOSE_PROJECT: Final = "dbt1"
COMPOSE_SERVICE: Final = "mysql"
DOCKER: Final = "/usr/bin/docker"
CONTAINER_ID_PATTERN: Final = re.compile(r"\A[0-9a-f]{64}\Z")

# Run inside the container, whose environment holds the root value. The client is told nothing
# secret on its command line: the value is moved into the client's own environment by the shell
# the container already has, and the statements arrive on standard input.
CLIENT_SCRIPT: Final = (
    'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql --protocol=socket '
    "--socket=/var/run/mysqld/mysqld.sock --user=root --batch --skip-column-names"
)

LOCK_PATH: Final = "/run/lock/branchleft-tenant-db-entry.lock"
SYSLOG_IDENT: Final = "branchleft-tenant-db-entry"

# A request that must not be allowed to wait for ever.
DOCKER_TIMEOUT_SECONDS: Final = 120

EXIT_CREATED: Final = 0
EXIT_REFUSED: Final = 2
EXIT_EXISTS: Final = 3
EXIT_BUSY: Final = 4
EXIT_FAILED: Final = 5


class RefusalError(Exception):
    """A request the program will not serve: a fixed reason code and the exit status it carries."""

    def __init__(self, reason: str, status: int) -> None:
        super().__init__(reason)
        self.reason = reason
        self.status = status


@dataclass(frozen=True)
class Created:
    """What a successful request made. The password is the only copy there will be."""

    database: str
    user: str
    host: str
    password: str
    outcome: str = "created"


# Runs one fixed argument list with the given standard input and returns the finished process. The
# default is `run_command`; the tests pass a stand-in for the container runtime.
Runner = Callable[[Sequence[str], str], "subprocess.CompletedProcess[str]"]


# ----- Parsing -----


def parse_request(original: str | None) -> str:
    """The tenant name in a request. The request is the whole of SSH_ORIGINAL_COMMAND.

    Raises:
        RefusalError: the request is absent, too long, not the one command, or names a bad tenant.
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
    return name


def database_name(tenant_name: str) -> str:
    """The database and account name for a validated tenant name."""
    return f"{TENANT_DB_PREFIX}{tenant_name.replace('-', '_')}"


def grant_pattern(database: str) -> str:
    """The database name as a GRANT target; an unescaped underscore is a wildcard."""
    return database.replace("\\", "\\\\").replace("_", "\\_").replace("%", "\\%")


# ----- Statements -----


def existence_query(database: str) -> str:
    """One row of four counts: accounts of this name at any host, accounts of this name at the
    application host that carry this program's marker, databases of this name, and the tables,
    routines and events inside that database."""
    # `database` is a validated tenant name, never request text.
    return (
        f"SELECT (SELECT COUNT(*) FROM mysql.user WHERE User = '{database}'), "  # noqa: S608
        "(SELECT COUNT(*) FROM information_schema.USER_ATTRIBUTES "
        f"WHERE USER = '{database}' AND HOST = '{TENANT_USER_HOST}' "
        f"AND JSON_UNQUOTE(JSON_EXTRACT(ATTRIBUTE, '$.{ACCOUNT_MARKER_KEY}')) = '{database}'), "
        f"(SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = '{database}'), "
        f"(SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = '{database}') "
        f"+ (SELECT COUNT(*) FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = '{database}') "
        f"+ (SELECT COUNT(*) FROM information_schema.EVENTS WHERE EVENT_SCHEMA = '{database}');\n"
    )


def classify(output: str) -> str:
    """What the existence query found: free, finish (a marked account and no database), rekey (a
    marked account and a database with nothing in it), or exists.

    Anything other than the three exact rows is `exists`, so a query that did not answer plainly
    refuses rather than creates.
    """
    lines = output.splitlines()
    if lines == ["0\t0\t0\t0"]:
        return STATE_FREE
    if lines == ["1\t1\t0\t0"]:
        return STATE_FINISH
    if lines == ["1\t1\t1\t0"]:
        return STATE_REKEY
    return STATE_EXISTS


def session_query(database: str) -> str:
    """The ids of the account's open sessions."""
    # `database` is a validated tenant name, never request text.
    return f"SELECT ID FROM information_schema.PROCESSLIST WHERE USER = '{database}';\n"  # noqa: S608


def _grant(database: str, account: str) -> str:
    """The one grant, on the one database name."""
    # `database` is a validated tenant name, `account` is built from it.
    return (  # noqa: S608
        f"GRANT ALL PRIVILEGES ON `{grant_pattern(database)}`.* TO {account};\nFLUSH PRIVILEGES;\n"
    )


def _database(database: str) -> str:
    return f"CREATE DATABASE `{database}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n"


def create_statements(database: str, password: str) -> str:
    """The statements that make the account, its one grant, and the database, in that order.

    The database is last, so a stop before it leaves an account that a retry finishes, never a
    database with no account.
    """
    account = f"'{database}'@'{TENANT_USER_HOST}'"
    marker = f'{{"{ACCOUNT_MARKER_KEY}": "{database}"}}'
    # `database` is a validated tenant name, `password` a generated URL-safe token, and `marker`
    # is built from the same validated name.
    return (  # noqa: S608
        f"CREATE USER {account} IDENTIFIED BY '{password}' "
        f"WITH MAX_USER_CONNECTIONS {MAX_USER_CONNECTIONS} ATTRIBUTE '{marker}';\n"
        + _grant(database, account)
        + _database(database)
    )


def lock_statement(database: str) -> str:
    """The statement that locks a marked account before its sessions are ended.

    A locked account takes no new connection under any password, so a session ended after this
    cannot come back, and a password a session set on its own account is never usable again.
    """
    # `database` is a validated tenant name, never request text.
    return f"ALTER USER '{database}'@'{TENANT_USER_HOST}' ACCOUNT LOCK;\n"


def rekey_statement(database: str, password: str) -> str:
    """The statement that sets a new password on a locked marked account and unlocks it, in one.

    It runs only once no session of the account is left, so the password it sets is the last one
    set and the one printed: a session that changed its own password earlier has no say in it. The
    account keeps its marker.
    """
    account = f"'{database}'@'{TENANT_USER_HOST}'"
    # `database` is a validated tenant name and `password` a generated URL-safe token.
    return (  # noqa: S608
        f"ALTER USER {account} IDENTIFIED BY '{password}' "
        f"WITH MAX_USER_CONNECTIONS {MAX_USER_CONNECTIONS} ACCOUNT UNLOCK;\n"
    )


def completion_statements(database: str, *, with_database: bool) -> str:
    """The grant again (a repeat is a no-op), then the database when there is none."""
    account = f"'{database}'@'{TENANT_USER_HOST}'"
    return _grant(database, account) + (_database(database) if with_database else "")


def kill_statement(session: str) -> str:
    """End one session. The id was read from the server and matched to digits only."""
    return f"KILL CONNECTION {session};\n"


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

    The server's own error text is never relayed: it can quote a statement, and a statement can
    carry the password. Only the fixed reason `sql-failed` leaves this function.

    Raises:
        RefusalError: the client exited with an error.
    """
    argv = [DOCKER, "exec", "--interactive", container, "sh", "-c", CLIENT_SCRIPT]
    result = run(argv, statements)
    if result.returncode != 0:
        raise RefusalError("sql-failed", EXIT_FAILED)
    return result.stdout


# ----- The request, served -----


def end_sessions(run: Runner, container: str, database: str) -> None:
    """End every open session of the account, and read the list again to prove none is left.

    The account was just locked, so no session can open again while this runs. A kill that fails
    is not an error by itself, because the session may have closed since it was listed; only a
    session still listed after the last attempt is.

    Raises:
        RefusalError: a session is still open after every attempt, or the list is not plain ids.
    """
    for attempt in range(SESSION_END_ATTEMPTS + 1):
        listed = run_sql(run, container, session_query(database)).splitlines()
        if any(SESSION_ID_PATTERN.match(line) is None for line in listed):
            raise RefusalError("sql-failed", EXIT_FAILED)
        if not listed:
            return
        if attempt == SESSION_END_ATTEMPTS:
            break
        for session in listed:
            try:
                run_sql(run, container, kill_statement(session))
            except RefusalError:
                continue
    raise RefusalError("sessions-open", EXIT_FAILED)


def create_tenant_database(
    tenant_name: str,
    *,
    run: Runner = run_command,
    password_factory: Callable[[], str] = lambda: secrets.token_urlsafe(32),
) -> Created:
    """Make one tenant's database: create it when the name is free, complete it when this program
    left a marked account with no database or an empty one, and refuse anything else.

    A completed account is locked, loses its open sessions, and only then gets a new password and
    is unlocked, so nothing that held an old password is connected or can connect when the new one
    is printed, and no session can have set a password of its own after the printed one.

    Raises:
        RefusalError: the container is not found, the name exists, a statement failed, or a
            session could not be ended.
    """
    database = database_name(tenant_name)
    container = find_container(run)
    state = classify(run_sql(run, container, existence_query(database)))
    if state == STATE_EXISTS:
        raise RefusalError("exists", EXIT_EXISTS)
    password = password_factory()
    if state == STATE_FREE:
        run_sql(run, container, create_statements(database, password))
        outcome = "created"
    else:
        run_sql(run, container, lock_statement(database))
        end_sessions(run, container, database)
        run_sql(run, container, rekey_statement(database, password))
        run_sql(
            run,
            container,
            completion_statements(database, with_database=state == STATE_FINISH),
        )
        outcome = "finished" if state == STATE_FINISH else "rekeyed"
    return Created(
        database=database,
        user=database,
        host=TENANT_USER_HOST,
        password=password,
        outcome=outcome,
    )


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
    password_factory: Callable[[], str],
) -> Created:
    """Check the request and make the database.

    Raises:
        RefusalError: any reason the request is not served.
    """
    if len(argv) != 0:
        raise RefusalError("arguments", EXIT_REFUSED)
    name = parse_request(environ.get("SSH_ORIGINAL_COMMAND"))
    lock = _hold_lock(lock_path)
    try:
        return create_tenant_database(name, run=run, password_factory=password_factory)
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
    password_factory: Callable[[], str] = lambda: secrets.token_urlsafe(32),
) -> int:
    """Serve the request in SSH_ORIGINAL_COMMAND and return the exit status."""
    try:
        created = serve(
            argv, environ, run=run, lock_path=lock_path, password_factory=password_factory
        )
    except RefusalError as refusal:
        log(f"refused reason={refusal.reason}")
        stderr.write(f"{SYSLOG_IDENT}: refused reason={refusal.reason}\n")
        return refusal.status
    try:
        stdout.write(
            f"database={created.database}\n"
            f"user={created.user}@{created.host}\n"
            f"password={created.password}\n"
        )
        stdout.flush()
    except OSError:
        # The only copy of the password went nowhere. A retry sets a new one while the database
        # is still empty; once a table exists the account is a tenant's and a retry is refused.
        log(f"created-undelivered database={created.database}")
        stderr.write(f"{SYSLOG_IDENT}: failed reason=undelivered\n")
        return EXIT_FAILED
    log(f"{created.outcome} database={created.database}")
    return EXIT_CREATED


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], os.environ, sys.stdout, sys.stderr))
