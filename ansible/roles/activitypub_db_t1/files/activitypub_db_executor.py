#!/usr/bin/python3
"""Converge the ActivityPub database on the tenant database host and its two accounts.

This program reads the two password files the role made on the host, then runs the statements that
activitypub_db_grants.py builds, in their order, through the database container's own client. It
never makes a password and never prints one. It is not a general SQL runner: the statements come
from the grants plan, and nothing else.

Arguments: two file paths, the migration account's password file and then the service account's.
Each file must be a regular file that holds exactly 64 lower-case hex characters, with at most one
trailing newline. A missing, linked, non-regular, empty, unreadable or malformed file is refused
before the database is contacted, and nothing is changed.

Every run converges: the database and both accounts are made to match the files, and each grant in
the plan is made, whether it already exists or not. A grant that is missing is added; nothing is
taken away, so a grant someone adds by hand stays. A repeat run with the same files changes nothing
in effect, and a run that stopped part way is completed by the next one.

The application host's private address is fixed in this file, the same address the tenant pattern
uses for its application host (copied, see APP_HOST below). The root value is not read here: the
container's client takes it from the container's environment.

Standard output: one line, `converged database=NAME`, and nothing else. Standard error carries one
line of fixed text on a refusal or failure, `branchleft-activitypub-db-t1: refused reason=<code>`,
where the code names the account and the reason, never a value.
Exit status: 0 converged, 2 refused request or password file, 4 busy, 5 failed.
"""

from __future__ import annotations

import errno
import fcntl
import os
import re
import stat
import subprocess
import sys
import syslog
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import IO, Final

import activitypub_db_grants as grants

# The application host's private address. A copy of TENANT_USER_HOST in db_t1_tenant_entry's
# files/tenant_db_entry.py (ghost-platform hetzner-host/addressPlan.ts, TENANTS_HOST_IPS.appT1).
# This role may not import from that role, so the value is held twice; a change to one is a change
# to both.
APP_HOST: Final = "10.20.1.201"

# The two password files, as arguments: the migration account's first, then the service account's.
ARGUMENT_COUNT: Final = 2

# A password is 32 random bytes as 64 lower-case hex characters, the length the role writes. One
# trailing newline is allowed (a LF, never a CRLF), because the file may end with one. The check is
# on bytes, so nothing is decoded before it has passed.
PASSWORD_PATTERN: Final = re.compile(rb"[0-9a-f]{64}\n?")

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

EXIT_CONVERGED: Final = 0
EXIT_REFUSED: Final = 2
EXIT_BUSY: Final = 4
EXIT_FAILED: Final = 5


class RefusalError(Exception):
    """A run the program will not complete: a fixed reason code and the exit status it carries."""

    def __init__(self, reason: str, status: int) -> None:
        super().__init__(reason)
        self.reason = reason
        self.status = status


@dataclass(frozen=True)
class Passwords:
    """The two values read from the files. They are never printed, and never in an argument."""

    migrate: str = field(repr=False)
    service: str = field(repr=False)


# Runs one fixed argument list with the given standard input and returns the finished process. The
# default is `run_command`; the tests pass a stand-in for the container runtime.
Runner = Callable[[Sequence[str], str], "subprocess.CompletedProcess[str]"]


def _password_reason(account: str, why: str) -> str:
    return f"password-file account={account} why={why}"


def read_password_file(account: str, path: str) -> str:
    """The password in one file, without its trailing newline. The value is never reported.

    The file is opened without following a symbolic link, and its type is checked on the open
    descriptor, so a link or a directory in its place is refused and nothing is read from it.

    Raises:
        RefusalError: the file is missing, a symbolic link, not a regular file, unreadable, empty,
            or not 64 lower-case hex characters with at most one trailing newline.
    """
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError as error:
        raise RefusalError(_password_reason(account, "missing"), EXIT_REFUSED) from error
    except OSError as error:
        why = "symlink" if error.errno == errno.ELOOP else "unreadable"
        raise RefusalError(_password_reason(account, why), EXIT_REFUSED) from error
    # The type is checked on the raw descriptor: a file object over a directory cannot be made.
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            os.close(descriptor)
            raise RefusalError(_password_reason(account, "not-regular"), EXIT_REFUSED)
        with os.fdopen(descriptor, "rb") as handle:
            data = handle.read()
    except OSError as error:
        raise RefusalError(_password_reason(account, "unreadable"), EXIT_REFUSED) from error
    if data == b"":
        raise RefusalError(_password_reason(account, "empty"), EXIT_REFUSED)
    if PASSWORD_PATTERN.fullmatch(data) is None:
        raise RefusalError(_password_reason(account, "malformed"), EXIT_REFUSED)
    return data.decode("ascii").removesuffix("\n")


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


def run_sql(run: Runner, container: str, statement: str) -> None:
    """Run one statement in the container's client.

    The server's own error text is never relayed: it can quote a statement, and a statement carries
    a password. Only the fixed reason `sql-failed` leaves this function.

    Raises:
        RefusalError: the client exited with an error.
    """
    argv = [DOCKER, "exec", "--interactive", container, "sh", "-c", CLIENT_SCRIPT]
    result = run(argv, statement)
    if result.returncode != 0:
        raise RefusalError("sql-failed", EXIT_FAILED)


def build_statements(passwords: Passwords) -> list[str]:
    """The grants plan, in its order, with one newline per statement for the client.

    Raises:
        RefusalError: the grants plan refuses an input. Nothing is run.
    """
    try:
        plan = grants.build_plan(passwords.migrate, passwords.service, APP_HOST)
    except grants.PlanError as error:
        raise RefusalError("bad-input", EXIT_REFUSED) from error
    return [f"{statement}\n" for statement in plan]


def converge_database(run: Runner, passwords: Passwords) -> str:
    """Run the whole plan in order. Each statement creates or converges, so any state is repaired.

    The statements run one at a time and the first failure stops the run. The next run runs them all
    again, so nothing is left half-made for a person to fix.

    Raises:
        RefusalError: the container is not found, or a statement failed.
    """
    statements = build_statements(passwords)
    container = find_container(run)
    for statement in statements:
        run_sql(run, container, statement)
    return grants.DATABASE


def _hold_lock(path: str) -> IO[str]:
    """One run at a time. The caller keeps the returned file open until it is done.

    Raises:
        RefusalError: the lock file cannot be opened, or another run holds the lock.
    """
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    except OSError as error:
        raise RefusalError("lock-unavailable", EXIT_FAILED) from error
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


def serve(argv: Sequence[str], *, run: Runner, lock_path: str) -> str:
    """Check the arguments, read both password files, then converge the database.

    Raises:
        RefusalError: any reason the run is not completed. Nothing is changed before the files are
            read, so a refusal there leaves the database alone.
    """
    if len(argv) != ARGUMENT_COUNT:
        raise RefusalError("arguments", EXIT_REFUSED)
    passwords = Passwords(
        migrate=read_password_file(grants.MIGRATE_ACCOUNT, argv[0]),
        service=read_password_file(grants.SERVICE_ACCOUNT, argv[1]),
    )
    lock = _hold_lock(lock_path)
    try:
        return converge_database(run, passwords)
    finally:
        lock.close()


def main(
    argv: Sequence[str],
    stdout: IO[str],
    stderr: IO[str],
    *,
    run: Runner = run_command,
    lock_path: str = LOCK_PATH,
    log: Callable[[str], None] = _log,
) -> int:
    """Converge the database and accounts to the password files; return the exit status."""
    try:
        database = serve(argv, run=run, lock_path=lock_path)
    except RefusalError as refusal:
        log(f"refused reason={refusal.reason}")
        stderr.write(f"{SYSLOG_IDENT}: refused reason={refusal.reason}\n")
        return refusal.status
    stdout.write(f"converged database={database}\n")
    stdout.flush()
    log(f"converged database={database}")
    return EXIT_CONVERGED


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], sys.stdout, sys.stderr))
