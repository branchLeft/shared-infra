#!/usr/bin/env python3
"""Starts a real PostgreSQL on the control-plane pg_hba.conf and connects to it.

See test_control_plane_hba_server.comments.md, block 1.
"""

from __future__ import annotations

import concurrent.futures
import io
import os
import pathlib
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_control_plane_stack as stack  # noqa: E402  (needs the path above when run by file)

IMAGE_PIN = re.compile(r"^\s*image:\s*(\S*postgres\S*@sha256:[0-9a-f]{64})\s*$", re.MULTILINE)

# A login the file must refuse on every database, and a database that exists in
# no stack: a rule that names neither is still seen to refuse them.
STRANGER = "stranger"
PROBED_LOGINS = (*sorted(stack.EXPECTED_DATABASES), STRANGER)
PROBED_DATABASES = ("postgres", "zitadel", "portal", "template1")

# What the server says. pg_hba.conf is matched before the password is asked for, so
# the first line means the file refused the connection and the second means the file
# admitted it to authentication, where a wrong password then failed it.
REFUSED_BY_THE_FILE = "pg_hba.conf rejects connection"
ADMITTED_TO_AUTHENTICATION = "password authentication failed"

# A wrong password on purpose: the probe never needs a real one, and a value that
# worked would be a secret to keep. It is the same for every probe.
PROBE_PASSWORD = "wrong-on-purpose-for-the-hba-probe"

# The login the full provision's last step and every migrate-only run connect as. The
# manifest (ghost-platform, portal/data/provision/manifest.ts) makes it not a superuser,
# with no BYPASSRLS, owning the portal database. This test cannot run that program, so it
# stands the login in with Postgres' own defaults and shows what the server does with it.
MIGRATOR = "portal_migrator_login"

# Three actions only a superuser may take. Each is run as the migrator on a server where it
# has no attribute, where the server must refuse it for want of privilege, and again on a
# server where the administrator made it a superuser, where each must succeed, so a probe
# that could not tell the two apart would not pass.
SUPERUSER_ONLY_ACTIONS = {
    "create a role": "create role made_by_the_migrator",
    "read the password verifiers": "select count(*) from pg_authid",
    "alter the server's settings": "alter system set work_mem = '8MB'",
}
REFUSED_FOR_WANT_OF_PRIVILEGE = "permission denied"
# DDL in its own database: what a migration does.
OWN_DATABASE_DDL = "create table migrated (id integer); alter table migrated add column note text; drop table migrated"

# The script the control_plane role runs in the db container after every deploy. This
# test runs the very file the role runs (a unit test pins the role's task to it), so the
# reload is never reimplemented here.
RELOAD_SCRIPT = stack.REPOSITORY / "ansible" / "roles" / "control_plane" / "files" / "reload_hba.sh"

# The mount shape the stack had before the rules moved into a directory: the single file
# at this container path. It exists here only as a control case, to show on a Linux engine
# that this shape never sees a delivered file, which is why the stack no longer uses it.
LEGACY_CONTAINER_FILE = "/etc/postgresql/pg_hba.conf"
DIRECTORY_SHAPE = "directory"
SINGLE_FILE_SHAPE = "single-file"

# Docker Desktop 4.98.0 (engine 29.9.2) serves a file that was grown after it was shared
# at its old length, on VirtioFS and on gRPC FUSE alike, so the container reads a stale,
# truncated pg_hba.conf. The three delivery tests that read the delivered file there fail on
# that fault alone; a Linux engine (CI) shows the file whole, so they run there.
STALE_MOUNT_SIZE_SKIP = (
    "Docker Desktop 4.98.0 serves a grown file to a container at the file's old length "
    "(stale mount size), so the delivered pg_hba.conf is read truncated; runs on a Linux engine (CI)"
)

START_TIMEOUT_SECONDS = 90
COMMAND_TIMEOUT_SECONDS = 60
# `docker run` exits 125 when the daemon refuses it: an image pull that failed (a registry 5xx or
# rate limit), or a name or port already taken. Those are retried, bounded, and Docker's stderr
# is printed on each failure. Any other exit code fails at once.
DOCKER_RUN_ATTEMPTS = 3
DOCKER_RUN_DAEMON_FAILURE = 125
DOCKER_RUN_RETRY_PAUSE_SECONDS = 10

# Every container a run makes carries this label with the run's id, and the run removes
# what carries it, so a start that never returns still leaves nothing behind.
TEST_RUN_LABEL = "branchleft.test-run"
# A Docker whose bind mounts hang answers a run with no bind mount at once, and never
# answers one with a bind mount. One short run with one bind mount, before any server is
# started, tells the two apart in this long, not in the start timeout once per server.
BIND_MOUNT_PROBE_TIMEOUT_SECONDS = 30
# Each step of the cleanup is bounded, because a wedged Docker hangs a removal too.
CLEANUP_TIMEOUT_SECONDS = 20
BIND_MOUNT_WEDGE = (
    "Docker's bind-mount path is wedged: a container with one read-only bind mount did not "
    f"start in time, though a container without one does. Restart Docker Desktop, then run this again. "
    f"Every container this run made carries the label {TEST_RUN_LABEL}=<run id> and is removed by it."
)
# Set by the first start that proves the wedge, so the next test class fails at once.
_bind_mount_wedge: str | None = None

RULE_PROVISIONER = re.compile(r"^host\s+portal\s+portal_provisioner_login\s.*\n", re.MULTILINE)
RULE_DOCUMENTS_READER = re.compile(
    r"^host\s+portal\s+portal_documents_reader_login\s.*\n", re.MULTILINE
)
RULE_MIGRATOR = re.compile(r"^host\s+portal\s+portal_migrator_login\s.*\n", re.MULTILINE)
RULE_PROSPECT = re.compile(r"^host\s+portal\s+portal_prospect_login\s.*\n", re.MULTILINE)
RULE_ACCOUNT_MAKER = re.compile(
    r"^host\s+portal\s+portal_account_maker_login\s.*\n", re.MULTILINE
)
RULE_MIGRATOR_DATABASES = re.compile(r"^(host\s+)portal(\s+portal_migrator_login\b)", re.MULTILINE)
RULE_OWNER_DATABASES = re.compile(r"^(host\s+)portal(\s+portal_owner_login\b)", re.MULTILINE)
FIRST_REJECT = re.compile(r"^local\s+all\s+all\s+reject", re.MULTILINE)


def image_reference() -> str:
    """The database image exactly as the stack pins it, read from compose.yml."""
    found = IMAGE_PIN.findall(stack.compose_text())
    if len(found) != 1:
        raise AssertionError(f"expected one PostgreSQL image pin in compose.yml, found {len(found)}")
    return found[0]


def docker_problem() -> str | None:
    """Why this test cannot use a local container engine, or None when it can."""
    if os.environ.get("DOCKER_HOST"):
        return "DOCKER_HOST is set, so the engine may be remote; this test uses a local one only"
    if shutil.which("docker") is None:
        return "there is no docker command"
    try:
        result = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "the docker engine did not answer"
    if result.returncode != 0:
        return "the docker engine is not running"
    return None


def engine_is_docker_desktop() -> bool:
    """True when the local engine is Docker Desktop, whose file sharing follows a replaced file.
    On a Linux engine a single-file bind mount of a file replaced by rename keeps the old inode, so the
    container never sees the new file. Docker Desktop shows the new file, so that control case cannot run there.
    """
    result = subprocess.run(
        ["docker", "info", "--format", "{{.OperatingSystem}}"],
        capture_output=True,
        text=True,
        timeout=COMMAND_TIMEOUT_SECONDS,
        check=False,
    )
    return "docker desktop" in result.stdout.lower()


def remove_run(run_id: str) -> list[str]:
    """Remove every container this run made, by its label, and return the ones it could not.
    Nothing may hang on a wedged Docker: listing and each removal have their own bound, removals run side by side,
    and a failure does not stop the others. Leftovers are named on stderr with the command that sweeps them.
    """
    selector = f"label={TEST_RUN_LABEL}={run_id}"
    try:
        listed = subprocess.run(
            ["docker", "ps", "--all", "--quiet", "--filter", selector],
            capture_output=True,
            text=True,
            timeout=CLEANUP_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        left = ["(the listing of this run's containers did not return)"]
    else:
        containers = listed.stdout.split()

        def remove_one(container: str) -> str | None:
            try:
                removed = subprocess.run(
                    ["docker", "rm", "--force", "--volumes", container],
                    capture_output=True,
                    text=True,
                    timeout=CLEANUP_TIMEOUT_SECONDS,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return container
            return container if removed.returncode != 0 else None

        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(containers))) as pool:
            left = [container for container in pool.map(remove_one, containers) if container is not None]
    if left:
        sys.stderr.write(
            f"{len(left)} container(s) of test run {run_id} could not be removed: {', '.join(left)}\n"
            f"Remove them once Docker answers: docker ps --all --quiet --filter {selector} | xargs docker rm --force --volumes\n"
        )
    return left


def require_working_bind_mounts(run_id: str, directory: pathlib.Path) -> None:
    """Fail at once, naming the wedge, when Docker cannot start a container with a bind mount.
    The probe is one short run of the pinned image with one read-only directory bind mount, as the servers mount theirs.
    A run that does not return within the bound is the wedge; any other result is left to the servers' own start.
    """
    global _bind_mount_wedge
    if _bind_mount_wedge is not None:
        raise AssertionError(_bind_mount_wedge)
    probe_directory = directory / "bind-mount-probe"
    probe_directory.mkdir()
    probe_directory.chmod(0o755)
    try:
        subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--pull",
                "never",
                "--label",
                f"{TEST_RUN_LABEL}={run_id}",
                "--entrypoint",
                "true",
                "--volume",
                f"{probe_directory}:/probe:ro",
                image_reference(),
            ],
            capture_output=True,
            text=True,
            timeout=BIND_MOUNT_PROBE_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        _bind_mount_wedge = BIND_MOUNT_WEDGE
        raise AssertionError(BIND_MOUNT_WEDGE) from None


def dropping_the_provisioner_rule(text: str) -> str:
    """The file with the provisioner login's rule deleted."""
    return RULE_PROVISIONER.sub("", text)


def dropping_the_documents_reader_rule(text: str) -> str:
    """The file with the documents reader login's rule deleted."""
    return RULE_DOCUMENTS_READER.sub("", text)


def dropping_the_migrator_rule(text: str) -> str:
    """The file with the migrator login's rule deleted."""
    return RULE_MIGRATOR.sub("", text)


def dropping_the_prospect_rule(text: str) -> str:
    """The file with the prospect (front door) login's rule deleted."""
    return RULE_PROSPECT.sub("", text)


def dropping_the_account_maker_rule(text: str) -> str:
    """The file with the account maker login's rule deleted."""
    return RULE_ACCOUNT_MAKER.sub("", text)


def letting_the_migrator_into_the_administrators_database(text: str) -> str:
    """The file with the migrator login's rule widened to the postgres database."""
    return RULE_MIGRATOR_DATABASES.sub(r"\1portal,postgres\2", text, count=1)


def letting_the_sign_in_login_into_portal(text: str) -> str:
    """The file with one more rule: the sign-in service's login on the portal database."""
    return FIRST_REJECT.sub("host portal zitadel samenet scram-sha-256\n\\g<0>", text, count=1)


def letting_the_owner_login_into_the_sign_in_database(text: str) -> str:
    """The file with the owner login's rule widened to the sign-in service's database."""
    return RULE_OWNER_DATABASES.sub(r"\1portal,zitadel\2", text, count=1)


# Each sabotage is a change to a copy of the real file that must make the server
# admit or refuse a pair the table says it should not. The cells are the pairs
# that must flip, so a sabotage that changed nothing, or the wrong thing, is red.
SABOTAGES = {
    "no_provisioner_rule": (dropping_the_provisioner_rule, {("portal_provisioner_login", "portal"): False}),
    "no_documents_reader_rule": (
        dropping_the_documents_reader_rule,
        {("portal_documents_reader_login", "portal"): False},
    ),
    "no_migrator_rule": (dropping_the_migrator_rule, {("portal_migrator_login", "portal"): False}),
    "no_prospect_rule": (dropping_the_prospect_rule, {("portal_prospect_login", "portal"): False}),
    "no_account_maker_rule": (
        dropping_the_account_maker_rule,
        {("portal_account_maker_login", "portal"): False},
    ),
    "migrator_in_postgres_database": (
        letting_the_migrator_into_the_administrators_database,
        {("portal_migrator_login", "postgres"): True},
    ),
    "sign_in_login_in_portal": (letting_the_sign_in_login_into_portal, {("zitadel", "portal"): True}),
    "owner_login_in_sign_in_database": (
        letting_the_owner_login_into_the_sign_in_database,
        {("portal_owner_login", "zitadel"): True},
    ),
}


def expected_matrix() -> dict[tuple[str, str], bool]:
    """For each login and database, whether the file admits the pair to authentication."""
    return {
        (login, database): database in stack.EXPECTED_DATABASES.get(login, frozenset())
        for login in PROBED_LOGINS
        for database in PROBED_DATABASES
    }


class Server:
    """One throwaway PostgreSQL container, started on a given pg_hba.conf.
    Rules are mounted as compose.yml mounts them: a directory holding the one file, with `hba_file` selecting it
    (both read from compose.yml by the static test). The single-file shape is the old one, kept as a control case.
    """

    def __init__(
        self,
        run_id: str,
        label: str,
        hba_text: str,
        admin_password: str,
        directory: pathlib.Path,
        *,
        shape: str = DIRECTORY_SHAPE,
    ) -> None:
        self.name = f"cp-hba-{run_id}-{label}"
        self.run_id = run_id
        self.shape = shape
        _source, stack_container_file = stack.hba_wiring()
        if shape == DIRECTORY_SHAPE:
            self.container_file = stack_container_file
            self.hba_directory = directory / label
            self.hba_directory.mkdir()
            self.hba_directory.chmod(0o755)
            self.hba_file = self.hba_directory / "pg_hba.conf"
            self.mount = f"{self.hba_directory}:{stack_container_file.rsplit('/', 1)[0]}:ro"
        else:
            self.container_file = LEGACY_CONTAINER_FILE
            self.hba_file = directory / f"{label}-pg_hba.conf"
            self.mount = f"{self.hba_file}:{LEGACY_CONTAINER_FILE}:ro"
        # A bind mount keeps the host's mode, and the server's account is not the owner.
        self.hba_file.write_text(hba_text, encoding="utf-8")
        self.hba_file.chmod(0o644)
        self._admin_password = admin_password
        self._migrator_password = ""
        self.started = False

    def start(self) -> None:
        """Start the container and wait until the real server, not the setup one, answers."""
        self.started = True
        # The administrator's password goes by the environment, never on the command
        # line, so it is in no process listing and in no file.
        global _bind_mount_wedge
        try:
            self._run_detached()
        except subprocess.TimeoutExpired:
            _bind_mount_wedge = BIND_MOUNT_WEDGE
            raise AssertionError(f"{self.name}: {BIND_MOUNT_WEDGE}") from None
        deadline = START_TIMEOUT_SECONDS
        for _ in range(deadline):
            ready = subprocess.run(
                ["docker", "exec", self.name, "pg_isready", "-h", "127.0.0.1", "-p", "5432"],
                capture_output=True,
                text=True,
                timeout=COMMAND_TIMEOUT_SECONDS,
                check=False,
            )
            if ready.returncode == 0:
                return
            time.sleep(1)
        raise AssertionError(f"{self.name} did not accept connections in {deadline}s:\n{self.logs()}")

    def _run_detached(self) -> None:
        """Start the container. The Docker daemon's refusal (exit 125: an image pull that failed, a registry
        answering 5xx, a name or port already taken) is retried a bounded number of times, after removing any
        half-made container of this run under this name. Docker's own stderr is printed on the final failure."""
        for attempt in range(1, DOCKER_RUN_ATTEMPTS + 1):
            result = subprocess.run(
                [
                    "docker",
                    "run",
                    "--detach",
                    "--name",
                    self.name,
                    "--label",
                    f"{TEST_RUN_LABEL}={self.run_id}",
                    "--env",
                    "POSTGRES_PASSWORD",
                    "--volume",
                    self.mount,
                    image_reference(),
                    "postgres",
                    "-c",
                    f"hba_file={self.container_file}",
                ],
                env={**os.environ, "POSTGRES_PASSWORD": self._admin_password},
                capture_output=True,
                text=True,
                timeout=COMMAND_TIMEOUT_SECONDS * 4,
                check=False,
            )
            if result.returncode == 0:
                return
            stderr = result.stderr
            if self._admin_password:
                stderr = stderr.replace(self._admin_password, "<redacted>")
            print(
                f"docker run for {self.name} exited {result.returncode} (attempt {attempt} of "
                f"{DOCKER_RUN_ATTEMPTS}):\n{stderr}",
                file=sys.stderr,
            )
            if result.returncode != DOCKER_RUN_DAEMON_FAILURE or attempt == DOCKER_RUN_ATTEMPTS:
                raise subprocess.CalledProcessError(
                    result.returncode, result.args, output=result.stdout, stderr=stderr
                )
            subprocess.run(
                ["docker", "rm", "--force", self.name],
                capture_output=True,
                text=True,
                timeout=COMMAND_TIMEOUT_SECONDS,
                check=False,
            )
            time.sleep(DOCKER_RUN_RETRY_PAUSE_SECONDS)

    def logs(self) -> str:
        """The last lines the server printed; it prints no password."""
        result = subprocess.run(
            ["docker", "logs", "--tail", "40", self.name],
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )
        return result.stdout + result.stderr

    def deliver(self, text: str) -> None:
        """Replace the file on the host as the control_plane role's `copy` does: write beside it and rename over it,
        so the file gets a new inode and nothing is written into the old one."""
        staged = self.hba_file.with_name(f".{self.hba_file.name}.new")
        staged.write_text(text, encoding="utf-8")
        staged.chmod(0o644)
        os.replace(staged, self.hba_file)

    def file_in_container(self) -> str:
        """The rules file as the container sees it."""
        result = subprocess.run(
            ["docker", "exec", self.name, "cat", self.container_file],
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=True,
        )
        return result.stdout

    def reload(self) -> subprocess.CompletedProcess[str]:
        """Run the control_plane role's reload script in the container, as the role does."""
        return subprocess.run(
            ["docker", "exec", "--interactive", self.name, "sh", "-s"],
            input=RELOAD_SCRIPT.read_text(encoding="utf-8"),
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )

    def probe(self, login: str, database: str) -> bool:
        """True when the file admitted this login on this database to authentication."""
        result = subprocess.run(
            [
                "docker",
                "exec",
                "--env",
                f"PGPASSWORD={PROBE_PASSWORD}",
                self.name,
                "psql",
                "--host=127.0.0.1",
                "--port=5432",
                f"--username={login}",
                f"--dbname={database}",
                "--no-password",
                "--no-psqlrc",
                "--command=select 1",
            ],
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )
        if ADMITTED_TO_AUTHENTICATION in result.stderr:
            return True
        if REFUSED_BY_THE_FILE in result.stderr:
            return False
        raise AssertionError(f"{login} on {database}: neither refused by the file nor failed at the password: {result.stderr!r}")

    def psql(
        self,
        login: str,
        database: str,
        password: str,
        *,
        command: str | None = None,
        stdin: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run psql as a login that really exists. The password reaches psql by environment name only."""
        arguments = [
            "docker",
            "exec",
            "--interactive",
            "--env",
            "PGPASSWORD",
            self.name,
            "psql",
            "--host=127.0.0.1",
            "--port=5432",
            f"--username={login}",
            f"--dbname={database}",
            "--no-password",
            "--no-psqlrc",
            "--set=ON_ERROR_STOP=1",
            "--tuples-only",
            "--no-align",
        ]
        arguments.append(f"--command={command}" if command is not None else "--file=-")
        return subprocess.run(
            arguments,
            env={**os.environ, "PGPASSWORD": password},
            input=stdin or "",
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )

    def create_migrator(self, migrator_password: str, *, superuser: bool) -> None:
        """Have the administrator make the portal database and the migrator, as the manifest owner of it.
        The role gets Postgres defaults; the superuser case adds the one attribute the boundary rests on.
        The password goes by stdin, never in an argument, file or process listing.
        """
        attribute = " SUPERUSER" if superuser else ""
        result = self.psql(
            "postgres",
            "postgres",
            self._admin_password,
            stdin=(
                f"CREATE ROLE {MIGRATOR} LOGIN{attribute} PASSWORD '{migrator_password}';\n"
                f"CREATE DATABASE portal OWNER {MIGRATOR};\n"
            ),
        )
        if result.returncode != 0:
            # The first line only: a later one can quote the statement, and the statement holds the password.
            first_line = result.stderr.splitlines()[0] if result.stderr else ""
            raise AssertionError(f"{self.name} could not make the migrator: {first_line!r}")
        self._migrator_password = migrator_password

    def as_migrator(self, database: str, command: str) -> subprocess.CompletedProcess[str]:
        """Run one command as the migrator, through the delivered file."""
        return self.psql(MIGRATOR, database, self._migrator_password, command=command)

    def migrator_attributes(self) -> str:
        """The migrator's superuser, createrole, createdb, replication and bypassrls flags, read by the administrator."""
        result = self.psql(
            "postgres",
            "postgres",
            self._admin_password,
            command=(
                "select rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls "
                f"from pg_roles where rolname = '{MIGRATOR}'"
            ),
        )
        return result.stdout.strip()

    def matrix(self) -> dict[tuple[str, str], bool]:
        """The admit-or-refuse answer for every probed login and database."""
        pairs = [(login, database) for login in PROBED_LOGINS for database in PROBED_DATABASES]
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            answers = list(pool.map(lambda pair: self.probe(*pair), pairs))
        # zip(strict=True) is 3.10+; the suite's floor is 3.9.
        assert len(answers) == len(pairs)
        return dict(zip(pairs, answers))


def differences(actual: dict[tuple[str, str], bool], expected: dict[tuple[str, str], bool]) -> dict[tuple[str, str], bool]:
    """The cells where the server's answer is not the expected one, with the server's answer."""
    return {cell: answer for cell, answer in actual.items() if answer != expected[cell]}


class WedgedDockerTests(unittest.TestCase):
    """A Docker that hangs on bind mounts is named at once, and what the run made is still removed.
    No engine is needed: `subprocess.run` is replaced by a Docker that answers a listing, hangs on one removal,
    or never returns a run with a bind mount.
    """

    def setUp(self) -> None:
        global _bind_mount_wedge
        self.addCleanup(setattr, sys.modules[__name__], "_bind_mount_wedge", _bind_mount_wedge)
        _bind_mount_wedge = None

    def test_the_run_removes_each_labelled_container_past_one_that_hangs_and_names_it(self) -> None:
        removed: list[str] = []

        def docker(arguments: list[str], **_options: object) -> subprocess.CompletedProcess[str]:
            if arguments[1] == "ps":
                self.assertIn(f"label={TEST_RUN_LABEL}=abc", arguments)
                return subprocess.CompletedProcess(arguments, 0, "stuck\nfine\nlast\n", "")
            if arguments[-1] == "stuck":
                raise subprocess.TimeoutExpired(arguments, CLEANUP_TIMEOUT_SECONDS)
            removed.append(arguments[-1])
            return subprocess.CompletedProcess(arguments, 0, "", "")

        with mock.patch.object(subprocess, "run", docker), mock.patch.object(sys, "stderr", io.StringIO()) as err:
            left = remove_run("abc")
        self.assertEqual(sorted(removed), ["fine", "last"])
        self.assertEqual(left, ["stuck"])
        self.assertIn("stuck", err.getvalue())
        self.assertIn(f"label={TEST_RUN_LABEL}=abc", err.getvalue())

    def test_the_run_gives_up_on_a_listing_that_hangs_instead_of_hanging(self) -> None:
        def docker(arguments: list[str], **_options: object) -> subprocess.CompletedProcess[str]:
            raise subprocess.TimeoutExpired(arguments, CLEANUP_TIMEOUT_SECONDS)

        with mock.patch.object(subprocess, "run", docker), mock.patch.object(sys, "stderr", io.StringIO()):
            self.assertEqual(len(remove_run("abc")), 1)

    def test_a_bind_mount_run_that_never_returns_fails_at_once_and_the_next_class_fails_without_waiting(self) -> None:
        calls: list[list[str]] = []

        def docker(arguments: list[str], **_options: object) -> subprocess.CompletedProcess[str]:
            calls.append(arguments)
            if arguments[1] == "run":
                raise subprocess.TimeoutExpired(arguments, BIND_MOUNT_PROBE_TIMEOUT_SECONDS)
            return subprocess.CompletedProcess(arguments, 0, "", "")

        with tempfile.TemporaryDirectory() as directory, mock.patch.object(subprocess, "run", docker):
            with mock.patch.object(sys.modules[__name__], "image_reference", return_value="image@sha256:0"):
                with self.assertRaisesRegex(AssertionError, "bind-mount path is wedged"):
                    require_working_bind_mounts("abc", pathlib.Path(directory))
                runs = [call for call in calls if call[1] == "run"]
                self.assertEqual(len(runs), 1)
                self.assertIn(f"{TEST_RUN_LABEL}=abc", runs[0])
                with self.assertRaisesRegex(AssertionError, "bind-mount path is wedged"):
                    require_working_bind_mounts("def", pathlib.Path(directory))
                self.assertEqual(len([call for call in calls if call[1] == "run"]), 1)


class ControlPlaneHbaServerTests(unittest.TestCase):
    servers: dict[str, Server]
    superuser_server: Server
    matrices: dict[str, dict[tuple[str, str], bool]]
    vacuous: set[str]
    _directory: tempfile.TemporaryDirectory[str]

    @classmethod
    def setUpClass(cls) -> None:
        problem = docker_problem()
        if problem is not None:
            if os.environ.get("CI"):
                raise AssertionError(f"CI must run the real-server proof, and {problem}")
            raise unittest.SkipTest(f"the real-server proof needs a local docker engine: {problem}")
        cls._directory = tempfile.TemporaryDirectory(prefix="cp-hba-")
        cls.addClassCleanup(cls._directory.cleanup)
        run_id = uuid.uuid4().hex[:12]
        # Registered before anything starts, so a failed or hung start still removes what began.
        cls.addClassCleanup(remove_run, run_id)
        admin_password = secrets.token_urlsafe(32)
        require_working_bind_mounts(run_id, pathlib.Path(cls._directory.name))
        real = stack.PG_HBA.read_text(encoding="utf-8")
        directory = pathlib.Path(cls._directory.name)
        cls.servers = {"real": Server(run_id, "real", real, admin_password, directory)}
        cls.vacuous = set()
        for label, (sabotage, _flips) in SABOTAGES.items():
            sabotaged = sabotage(real)
            if sabotaged == real:
                # Its own test fails, and the others still run against the real file.
                cls.vacuous.add(label)
                continue
            cls.servers[label] = Server(run_id, label, sabotaged, admin_password, directory)
        # The control server: the same real file, but the administrator makes the migrator a superuser.
        cls.superuser_server = Server(run_id, "superuser", real, admin_password, directory)
        everything = [*cls.servers.values(), cls.superuser_server]
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(everything)) as pool:
            list(pool.map(lambda server: server.start(), everything))
        cls.matrices = {label: server.matrix() for label, server in cls.servers.items()}
        # After the matrix, which is read before any login exists, the migrator is made on the
        # real file's server with Postgres' defaults and on the control server as a superuser.
        # Random per run, and never printed.
        cls.servers["real"].create_migrator(secrets.token_urlsafe(32), superuser=False)
        cls.superuser_server.create_migrator(secrets.token_urlsafe(32), superuser=True)

    def test_the_real_file_admits_each_login_to_its_own_database_and_refuses_the_rest(self) -> None:
        self.assertEqual(differences(self.matrices["real"], expected_matrix()), {})

    def test_the_provisioner_login_reaches_authentication_on_the_portal_database(self) -> None:
        self.assertTrue(self.matrices["real"][("portal_provisioner_login", "portal")])

    def test_the_migrator_login_reaches_authentication_on_the_portal_database_alone(self) -> None:
        matrix = self.matrices["real"]
        self.assertTrue(matrix[(MIGRATOR, "portal")])
        for database in PROBED_DATABASES:
            if database != "portal":
                self.assertFalse(matrix[(MIGRATOR, database)], database)

    def test_the_prospect_login_reaches_authentication_on_the_portal_database_alone(self) -> None:
        matrix = self.matrices["real"]
        self.assertTrue(matrix[("portal_prospect_login", "portal")])
        for database in PROBED_DATABASES:
            if database != "portal":
                self.assertFalse(matrix[("portal_prospect_login", database)], database)

    def test_dropping_the_prospect_rule_is_seen(self) -> None:
        self._assert_sabotage_flips("no_prospect_rule")

    def test_dropping_the_migrator_rule_is_seen(self) -> None:
        self._assert_sabotage_flips("no_migrator_rule")

    def test_letting_the_migrator_into_the_postgres_database_is_seen(self) -> None:
        self._assert_sabotage_flips("migrator_in_postgres_database")

    def test_the_migrator_made_with_postgres_defaults_holds_no_attribute(self) -> None:
        # rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls
        self.assertEqual(self.servers["real"].migrator_attributes(), "f|f|f|f|f")
        # A superuser's other flags are stored false; rolsuper alone is what the control server changes.
        self.assertEqual(self.superuser_server.migrator_attributes(), "t|f|f|f|f")

    def test_the_migrator_can_change_its_own_database_through_the_delivered_file(self) -> None:
        result = self.servers["real"].as_migrator("portal", OWN_DATABASE_DDL)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_the_migrator_is_refused_each_superuser_only_action(self) -> None:
        for action, command in SUPERUSER_ONLY_ACTIONS.items():
            with self.subTest(action=action):
                result = self.servers["real"].as_migrator("portal", command)
                self.assertNotEqual(result.returncode, 0, f"the migrator was allowed to {action}")
                self.assertIn(REFUSED_FOR_WANT_OF_PRIVILEGE, result.stderr)

    def test_the_migrator_is_refused_by_the_file_on_another_database_even_with_its_own_password(self) -> None:
        result = self.servers["real"].as_migrator("postgres", "select 1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(REFUSED_BY_THE_FILE, result.stderr)

    def test_a_migrator_made_a_superuser_is_allowed_each_action_so_the_probes_can_tell(self) -> None:
        for action, command in SUPERUSER_ONLY_ACTIONS.items():
            with self.subTest(action=action):
                result = self.superuser_server.as_migrator("portal", command)
                self.assertEqual(result.returncode, 0, f"the superuser could not {action}: {result.stderr}")

    def test_the_documents_reader_login_reaches_authentication_on_the_portal_database(self) -> None:
        self.assertTrue(self.matrices["real"][("portal_documents_reader_login", "portal")])

    def test_dropping_the_documents_reader_rule_is_seen(self) -> None:
        self._assert_sabotage_flips("no_documents_reader_rule")

    def test_the_account_maker_login_reaches_authentication_on_the_portal_database(self) -> None:
        self.assertTrue(self.matrices["real"][("portal_account_maker_login", "portal")])

    def test_dropping_the_account_maker_rule_is_seen(self) -> None:
        self._assert_sabotage_flips("no_account_maker_rule")

    def test_dropping_the_provisioner_rule_is_seen(self) -> None:
        self._assert_sabotage_flips("no_provisioner_rule")

    def test_letting_the_sign_in_login_into_the_portal_database_is_seen(self) -> None:
        self._assert_sabotage_flips("sign_in_login_in_portal")

    def test_letting_the_owner_login_into_the_sign_in_database_is_seen(self) -> None:
        self._assert_sabotage_flips("owner_login_in_sign_in_database")

    def _assert_sabotage_flips(self, label: str) -> None:
        _sabotage, flips = SABOTAGES[label]
        self.assertNotIn(label, self.vacuous, f"the sabotage {label} changed nothing, so this control case proves nothing")
        self.assertEqual(differences(self.matrices[label], expected_matrix()), flips)


class ControlPlaneHbaDeliveryTests(unittest.TestCase):
    """A changed pg_hba.conf, delivered as the role delivers it, is in effect once the reload has run.
    Every server starts on an older rules copy; the real file is then delivered by temp file and rename, as ansible's copy does,
    and the role's reload runs in the container. Each control case differs from the table only in the migrator's cell.
    """

    servers: dict[str, Server]
    before: dict[str, dict[tuple[str, str], bool]]
    after: dict[str, dict[tuple[str, str], bool]]
    reloads: dict[str, subprocess.CompletedProcess[str]]
    seen_in_container: dict[str, str]
    older: str
    real: str
    single_file_skip: str | None
    _directory: tempfile.TemporaryDirectory[str]

    # The cell that differs between the older rules and the real file.
    MIGRATOR_CELL = {(MIGRATOR, "portal"): False}

    @classmethod
    def setUpClass(cls) -> None:
        problem = docker_problem()
        if problem is not None:
            if os.environ.get("CI"):
                raise AssertionError(f"CI must run the real-server proof, and {problem}")
            raise unittest.SkipTest(f"the real-server proof needs a local docker engine: {problem}")
        cls._directory = tempfile.TemporaryDirectory(prefix="cp-hba-delivery-")
        cls.addClassCleanup(cls._directory.cleanup)
        run_id = uuid.uuid4().hex[:12]
        cls.addClassCleanup(remove_run, run_id)
        admin_password = secrets.token_urlsafe(32)
        require_working_bind_mounts(run_id, pathlib.Path(cls._directory.name))
        cls.real = stack.PG_HBA.read_text(encoding="utf-8")
        cls.older = dropping_the_migrator_rule(cls.real)
        if cls.older == cls.real:
            raise AssertionError("the older rules equal the real file, so a delivery changes nothing and proves nothing")
        broken = cls.real + "host portal portal_migrator_login samenet not-an-authentication-method\n"
        directory = pathlib.Path(cls._directory.name)
        cls.servers = {
            "green": Server(run_id, "delivery-green", cls.older, admin_password, directory),
            "no_reload": Server(run_id, "delivery-noreload", cls.older, admin_password, directory),
            "broken": Server(run_id, "delivery-broken", cls.older, admin_password, directory),
        }
        cls.single_file_skip = None
        if engine_is_docker_desktop():
            cls.single_file_skip = (
                "Docker Desktop's file sharing follows a file replaced by rename, so the stale "
                "single-file mount only reproduces on a Linux engine (CI)"
            )
        else:
            cls.servers["single_file"] = Server(
                run_id, "delivery-single", cls.older, admin_password, directory, shape=SINGLE_FILE_SHAPE
            )
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(cls.servers)) as pool:
            list(pool.map(lambda server: server.start(), cls.servers.values()))
        cls.before = {label: server.matrix() for label, server in cls.servers.items()}
        cls.servers["green"].deliver(cls.real)
        cls.servers["no_reload"].deliver(cls.real)
        cls.servers["broken"].deliver(broken)
        if "single_file" in cls.servers:
            cls.servers["single_file"].deliver(cls.real)
        cls.seen_in_container = {label: server.file_in_container() for label, server in cls.servers.items()}
        cls.reloads = {
            label: cls.servers[label].reload() for label in ("green", "broken", "single_file") if label in cls.servers
        }
        cls.after = {label: server.matrix() for label, server in cls.servers.items()}

    def test_a_server_on_the_older_rules_refuses_the_migrator_login(self) -> None:
        for label in self.servers:
            with self.subTest(server=label):
                self.assertEqual(differences(self.before[label], expected_matrix()), self.MIGRATOR_CELL)

    def test_a_delivered_file_is_visible_in_the_container_through_the_directory_mount(self) -> None:
        if engine_is_docker_desktop():
            self.skipTest(STALE_MOUNT_SIZE_SKIP)
        self.assertEqual(self.seen_in_container["green"], self.real)
        self.assertEqual(self.seen_in_container["no_reload"], self.real)

    def test_a_delivered_file_is_in_effect_after_the_reload(self) -> None:
        if engine_is_docker_desktop():
            self.skipTest(STALE_MOUNT_SIZE_SKIP)
        result = self.reloads["green"]
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(differences(self.after["green"], expected_matrix()), {})

    def test_a_delivered_file_is_not_in_effect_without_the_reload(self) -> None:
        self.assertEqual(differences(self.after["no_reload"], expected_matrix()), self.MIGRATOR_CELL)

    def test_the_old_single_file_mount_never_sees_the_delivered_file(self) -> None:
        if self.single_file_skip is not None:
            self.skipTest(self.single_file_skip)
        self.assertEqual(self.seen_in_container["single_file"], self.older)
        # The reload succeeds and loads the file the container holds: the old one.
        self.assertEqual(self.reloads["single_file"].returncode, 0, self.reloads["single_file"].stderr)
        self.assertEqual(differences(self.after["single_file"], expected_matrix()), self.MIGRATOR_CELL)

    def test_a_file_that_does_not_parse_fails_the_reload_and_the_old_rules_stay_in_force(self) -> None:
        if engine_is_docker_desktop():
            self.skipTest(STALE_MOUNT_SIZE_SKIP)
        result = self.reloads["broken"]
        self.assertNotEqual(result.returncode, 0, "the reload reported success on a file that does not parse")
        self.assertIn("does not parse", result.stderr)
        self.assertEqual(differences(self.after["broken"], expected_matrix()), self.MIGRATOR_CELL)


if __name__ == "__main__":
    unittest.main()
