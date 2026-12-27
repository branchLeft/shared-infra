#!/usr/bin/env python3
"""Shows the controller's way into the portal database on a real server, as the stack would run it.

The server is the stack's pinned image, started with the delivered access rules and command line of
the switched-on stack (hetzner/control-plane/stack/controller) and a socket directory that is a
volume, made with the owner, group and mode the control_plane role gives the host's directory. The
clients are throwaway containers that run as a chosen user and group, the way the controller's
account runs on the host. Shown on the server, not on a stand-in:

- the controller's login connects over the socket and reads a table its role holds;
- it cannot write, and cannot read a table its role does not hold;
- a user outside the directory's group cannot even open the socket;
- the login is refused over the network, whichever address it comes from;
- no other login is admitted over the socket.

A user other than the group is refused by the directory's mode alone, so the test reads the mode
from the role's constants: a looser mode makes it red. It needs a local Docker and the image;
without one it fails, because a skipped role test is a control that does not run.
"""

# The programs are docker and the test's own SQL on throwaway containers: nothing is untrusted.

import re
import secrets
import subprocess
import sys
import time
import unittest
import uuid
from pathlib import Path
from typing import cast

from ruamel.yaml import YAML
from test_control_plane_db_login_server import (
    COMMAND_TIMEOUT_SECONDS,
    START_TIMEOUT_SECONDS,
    TEST_RUN_LABEL,
    docker_problem,
    image_reference,
)

ROLE = Path(__file__).resolve().parents[2]
ROOT = ROLE.parents[2]
CONTROLLER_STACK = ROOT / "hetzner" / "control-plane" / "stack" / "controller"
CONTROL_PLANE_VARS = ROLE.parent / "control_plane" / "vars" / "main.yml"
sys.path.insert(0, str(ROOT / "ansible" / "tests" / "support"))

from socket_rules import hba as rendered_hba  # noqa: E402

# The controller's account on the host and a stranger's, as numeric ids a container can run as.
GROUP_ID = 2000
STRANGER_ID = 3000
# The database image's own user, which owns the directory and makes the socket in it.
DATABASE_USER = 70
SOCKET_IN_CONTAINER = "/run/controller-socket"
LOGIN = "portal_controller_login"
OTHER_LOGIN = "portal_tenant_login"
PERMISSION_DENIED = "42501"

API_GROUP_ID = 1000
API_SOCKET_IN_CONTAINER = "/run/provisioning-socket"
API_LOGIN = "portal_provisioning_api_login"
# The API's login joins the same read-only role as the controller's: nothing is granted to it.
API_SETUP = """
\\connect postgres
create role {login} login noinherit password '{password}' in role portal_controller;
"""

SETUP = """
create role portal_controller nologin;
create role {login} login noinherit password '{password}' in role portal_controller;
create role {other} login password '{other_password}';
create database portal;
\\connect portal
create schema portal;
create table portal.approval (approval_id int primary key);
create table portal.account (secret text);
insert into portal.account values ('not for the controller');
grant usage on schema portal to portal_controller;
grant select on portal.approval to portal_controller;
grant usage on schema portal to {other};
grant select on portal.account to {other};
"""


def _yaml(path: Path) -> dict[str, object]:
    return cast(dict[str, object], YAML(typ="safe").load(path.read_text(encoding="utf-8")))


def socket_dir_mode() -> str:
    """The mode the control_plane role gives the host's socket directory."""
    return str(_yaml(CONTROL_PLANE_VARS)["control_plane_controller_socket_dir_mode"])


def api_dir_mode() -> str:
    """The mode the control_plane role gives the API's socket directory."""
    return str(_yaml(CONTROL_PLANE_VARS)["control_plane_api_socket_dir_mode"])


def database_command(override_file: str = "compose.override.yml") -> list[str]:
    """The database's command line as the switched-on stack runs it, from the override file."""
    override = _yaml(CONTROLLER_STACK / override_file)
    services = cast(dict[str, dict[str, object]], override["services"])
    return [str(word) for word in cast(list[object], services["db"]["command"])][1:]


def run(
    argv: list[str], stdin: str | None = None, timeout: int = COMMAND_TIMEOUT_SECONDS
) -> "subprocess.CompletedProcess[str]":
    """One fixed program, run to the end, with a time limit."""
    return subprocess.run(  # noqa: S603 (argument list, no shell)
        argv, input=stdin, capture_output=True, text=True, timeout=timeout, check=False
    )


class ControllerSocketAgainstARealServerTests(unittest.TestCase):
    """The socket, the one rule and the directory's mode, on the pinned server."""

    # Which switches are on, and the override file that matches. A subclass turns the API's on too.
    api_on = False
    override_file = "compose.override.yml"
    api_socket_volume: str
    api_password: str

    run_id: str
    container: str
    hba_volume: str
    socket_volume: str
    image: str
    login_password: str
    other_password: str

    @classmethod
    def setUpClass(cls) -> None:
        problem = docker_problem()
        if problem is not None:
            message = f"this test needs a local Docker and cannot skip: {problem}"
            raise AssertionError(message)
        cls.run_id = uuid.uuid4().hex[:12]
        cls.container = f"cpdb-controller-socket-{cls.run_id}"
        cls.hba_volume = f"cpdb-controller-hba-{cls.run_id}"
        cls.socket_volume = f"cpdb-controller-sock-{cls.run_id}"
        cls.api_socket_volume = f"cpdb-api-sock-{cls.run_id}"
        cls.api_password = f"throwaway-{secrets.token_hex(12)}"
        cls.image = image_reference()
        cls.login_password = f"throwaway-{secrets.token_hex(12)}"
        cls.other_password = f"throwaway-{secrets.token_hex(12)}"
        admin_password = f"throwaway-{secrets.token_hex(12)}"
        cls.addClassCleanup(cls.remove)
        for volume in cls.volumes():
            cls.must(
                ["docker", "volume", "create", "--label", f"{TEST_RUN_LABEL}={cls.run_id}", volume]
            )
        # The delivered rules, as the stack mounts them: a directory holding the one file.
        rules = rendered_hba(controller=True, api=cls.api_on)
        cls.must(
            ["docker", "run", "--rm", "-i", "-v", f"{cls.hba_volume}:/hba", "--entrypoint", "sh",
             cls.image, "-c", "cat > /hba/pg_hba.conf && chmod 0644 /hba/pg_hba.conf"],
            rules,
        )  # fmt: skip
        # The host directory as the control_plane role makes it: the database user's, the
        # controller's group, and the role's mode.
        cls.must(
            ["docker", "run", "--rm", "-v", f"{cls.socket_volume}:/s", "--entrypoint", "sh",
             cls.image, "-c",
             f"chown {DATABASE_USER}:{GROUP_ID} /s && chmod {socket_dir_mode()} /s"]
        )  # fmt: skip
        if cls.api_on:
            # The API's directory: the database user's, the image's group, and the role's mode.
            cls.must(
                ["docker", "run", "--rm", "-v", f"{cls.api_socket_volume}:/s", "--entrypoint", "sh",
                 cls.image, "-c",
                 f"chown {DATABASE_USER}:{API_GROUP_ID} /s && chmod {api_dir_mode()} /s"]
            )  # fmt: skip
        api_mount = (
            ["-v", f"{cls.api_socket_volume}:{API_SOCKET_IN_CONTAINER}"] if cls.api_on else []
        )
        cls.must(
            ["docker", "run", "--detach", "--name", cls.container,
             "--label", f"{TEST_RUN_LABEL}={cls.run_id}",
             "--env", "POSTGRES_USER=postgres", "--env", f"POSTGRES_PASSWORD={admin_password}",
             "-v", f"{cls.hba_volume}:/etc/postgresql-hba:ro",
             "-v", f"{cls.socket_volume}:{SOCKET_IN_CONTAINER}", *api_mount,
             cls.image, "postgres", *database_command(cls.override_file)]
        )  # fmt: skip
        deadline = time.monotonic() + START_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            if all(cls.admin("postgres", "select 1") == "1" for _ in range(3)):
                break
            time.sleep(1)
        else:
            message = "the database did not become ready in time"
            raise AssertionError(message)
        setup = SETUP.format(
            login=LOGIN,
            password=cls.login_password,
            other=OTHER_LOGIN,
            other_password=cls.other_password,
        )
        if cls.api_on:
            setup += API_SETUP.format(login=API_LOGIN, password=cls.api_password)
        done = cls.admin_script(setup)
        if done.returncode != 0:
            message = f"the test database could not be made: {done.stderr[:300]}"
            raise AssertionError(message)

    @classmethod
    def must(cls, argv: list[str], stdin: str | None = None) -> None:
        done = run(argv, stdin, START_TIMEOUT_SECONDS)
        if done.returncode != 0:
            message = f"{argv[1]} {argv[2]} failed: {done.stderr.strip()[:300]}"
            raise AssertionError(message)

    @classmethod
    def remove(cls) -> None:
        run(["docker", "rm", "--force", "--volumes", cls.container])
        for volume in cls.volumes():
            run(["docker", "volume", "rm", "--force", volume])

    @classmethod
    def volumes(cls) -> list[str]:
        return [cls.hba_volume, cls.socket_volume] + ([cls.api_socket_volume] if cls.api_on else [])

    @classmethod
    def admin_script(cls, sql: str) -> "subprocess.CompletedProcess[str]":
        shell = (
            'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -U postgres -d postgres '
            "-v ON_ERROR_STOP=1 -qtA"
        )
        return run(["docker", "exec", "-i", cls.container, "sh", "-c", shell], sql)

    @classmethod
    def admin(cls, database: str, sql: str) -> str:
        shell = f'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -U postgres -d {database} -qtA'
        done = run(["docker", "exec", "-i", cls.container, "sh", "-c", shell], sql)
        return done.stdout.strip() if done.returncode == 0 else f"ERROR {done.stderr[:200]}"

    def client(
        self, user_id: int, login: str, password: str, sql: str, *, api: bool = False
    ) -> "subprocess.CompletedProcess[str]":
        """Run SQL from a container running as user_id:user_id with the socket directory mounted.

        The host is the socket directory, as the controller's configuration names it.
        """
        return run(
            ["docker", "run", "--rm", "-i", "--user", f"{user_id}:{user_id}",
             "-v", f"{self.api_socket_volume if api else self.socket_volume}:"
                   f"{API_SOCKET_IN_CONTAINER if api else SOCKET_IN_CONTAINER}:ro",
             "--env", f"PGPASSWORD={password}", "--env", "PGSSLMODE=disable",
             "--entrypoint", "psql", self.image,
             "-h", API_SOCKET_IN_CONTAINER if api else SOCKET_IN_CONTAINER,
             "-U", login, "-d", "portal",
             "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose", "-qtA"],
            sql,
        )  # fmt: skip

    def as_controller(self, sql: str) -> "subprocess.CompletedProcess[str]":
        return self.client(
            GROUP_ID, LOGIN, self.login_password, f"set role portal_controller;\n{sql}"
        )

    def test_the_controllers_login_connects_over_the_socket_and_reads_its_table(self) -> None:
        done = self.as_controller("select count(*) from portal.approval;")
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertEqual("0", done.stdout.strip())

    def test_it_cannot_write(self) -> None:
        for sql in (
            "insert into portal.approval values (1);",
            "update portal.approval set approval_id = 2;",
            "delete from portal.approval;",
            "create table portal.probe (i int);",
        ):
            with self.subTest(sql=sql):
                done = self.as_controller(sql)
                self.assertNotEqual(0, done.returncode)
                self.assertIn(PERMISSION_DENIED, done.stderr)

    def test_it_cannot_read_a_table_its_role_does_not_hold(self) -> None:
        done = self.as_controller("select * from portal.account;")
        self.assertNotEqual(0, done.returncode)
        self.assertIn(PERMISSION_DENIED, done.stderr)
        self.assertNotIn("not for the controller", done.stdout + done.stderr)

    def test_it_cannot_assume_a_role_it_is_not_a_member_of(self) -> None:
        done = self.client(
            GROUP_ID,
            LOGIN,
            self.login_password,
            f"set role {OTHER_LOGIN};\nselect * from portal.account;",
        )
        self.assertNotEqual(0, done.returncode)
        self.assertNotIn("not for the controller", done.stdout + done.stderr)

    def test_a_user_outside_the_directorys_group_cannot_open_the_socket(self) -> None:
        done = self.client(STRANGER_ID, LOGIN, self.login_password, "select 1;")
        self.assertNotEqual(0, done.returncode)
        self.assertRegex(done.stderr, r"(?i)permission denied|could not connect")
        self.assertNotIn("select", done.stdout.lower())

    def test_the_wrong_password_is_refused_over_the_socket(self) -> None:
        done = self.client(GROUP_ID, LOGIN, "not-the-password", "select 1;")
        self.assertNotEqual(0, done.returncode)
        self.assertIn("password authentication failed", done.stderr)

    def test_no_other_login_is_admitted_over_the_socket(self) -> None:
        done = self.client(GROUP_ID, OTHER_LOGIN, self.other_password, "select 1;")
        self.assertNotEqual(0, done.returncode)
        self.assertRegex(done.stderr, r"pg_hba\.conf rejects connection")

    def test_the_login_is_refused_over_the_network_from_every_address_the_server_sees(self) -> None:
        shell = (
            f'PGPASSWORD="{self.login_password}" exec psql -h "$1" -U {LOGIN} -d portal '
            '-qtA -c "select 1"'
        )
        for address in ("$(hostname -i)", "127.0.0.1"):
            with self.subTest(address=address):
                done = run(
                    ["docker", "exec", self.container, "sh", "-c",
                     shell.replace('"$1"', f'"{address}"')]
                )  # fmt: skip
                self.assertNotEqual(0, done.returncode)
                self.assertRegex(done.stderr, r"pg_hba\.conf rejects connection")

    def test_the_rules_the_server_loaded_hold_the_one_rule_and_no_error(self) -> None:
        rules = self.admin(
            "postgres",
            "select type, database, user_name, auth_method from pg_hba_file_rules "
            "where 'portal_controller_login' = any(user_name) order by line_number;",
        )
        self.assertEqual(
            ["local|{portal}|{portal_controller_login}|scram-sha-256"], rules.splitlines()
        )
        self.assertEqual(
            "0",
            self.admin(
                "postgres", "select count(*) from pg_hba_file_rules where error is not null;"
            ),
        )

    def test_the_socket_is_where_the_override_says_and_the_server_still_publishes_no_port(
        self,
    ) -> None:
        listing = run(["docker", "exec", self.container, "ls", "-a", SOCKET_IN_CONTAINER])
        self.assertIn(".s.PGSQL.5432", listing.stdout)
        ports = run(["docker", "port", self.container])
        self.assertEqual("", ports.stdout.strip())
        self.assertTrue(re.fullmatch(r"0[0-7]{3}", socket_dir_mode()))


class ApiSocketAgainstARealServerTests(ControllerSocketAgainstARealServerTests):
    """Both switches on: the controller's tests all hold again, and the API's login joins them.

    The server runs the both-switches override and rules. Every test of the controller above runs
    again here, so adding the second login leaves the first one's way in as it was; the tests below
    are the API's own.
    """

    api_on = True
    override_file = "compose.override.controller-api.yml"

    def as_api(self, sql: str, user_id: int = API_GROUP_ID) -> "subprocess.CompletedProcess[str]":
        return self.client(
            user_id, API_LOGIN, self.api_password, f"set role portal_controller;\n{sql}", api=True
        )

    def test_the_apis_login_connects_over_its_socket_and_reads_its_table(self) -> None:
        done = self.as_api("select count(*) from portal.approval;")
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertEqual("0", done.stdout.strip())

    def test_the_apis_login_cannot_write(self) -> None:
        for sql in (
            "insert into portal.approval values (1);",
            "update portal.approval set approval_id = 2;",
            "delete from portal.approval;",
            "create table portal.probe (i int);",
        ):
            with self.subTest(sql=sql):
                done = self.as_api(sql)
                self.assertNotEqual(0, done.returncode)
                self.assertIn(PERMISSION_DENIED, done.stderr)

    def test_the_apis_login_cannot_read_a_table_its_role_does_not_hold(self) -> None:
        done = self.as_api("select * from portal.account;")
        self.assertNotEqual(0, done.returncode)
        self.assertIn(PERMISSION_DENIED, done.stderr)

    def test_a_user_outside_the_apis_directory_group_cannot_open_its_socket(self) -> None:
        done = self.client(STRANGER_ID, API_LOGIN, self.api_password, "select 1;", api=True)
        self.assertNotEqual(0, done.returncode)
        self.assertRegex(done.stderr, r"(?i)permission denied|could not connect")

    def test_the_apis_login_is_refused_over_the_network(self) -> None:
        shell = (
            f'PGPASSWORD="{self.api_password}" exec psql -h 127.0.0.1 -U {API_LOGIN} -d portal '
            '-qtA -c "select 1"'
        )
        done = run(["docker", "exec", self.container, "sh", "-c", shell])
        self.assertNotEqual(0, done.returncode)
        self.assertRegex(done.stderr, r"pg_hba\.conf rejects connection")

    def test_no_other_login_is_admitted_over_the_apis_socket(self) -> None:
        done = self.client(API_GROUP_ID, OTHER_LOGIN, self.other_password, "select 1;", api=True)
        self.assertNotEqual(0, done.returncode)
        self.assertRegex(done.stderr, r"pg_hba\.conf rejects connection")

    def test_the_rules_are_per_login_so_the_apis_container_gets_only_its_own_way_in(self) -> None:
        # A rule names a login, not a socket: from the API's directory the controller's login is
        # looked at too, and is stopped only by its password, which the container does not hold.
        done = self.client(
            API_GROUP_ID, LOGIN, "not-the-controllers-password", "select 1;", api=True
        )
        self.assertNotEqual(0, done.returncode)
        self.assertIn("password authentication failed", done.stderr)

    def test_the_server_loaded_one_rule_for_each_login_and_neither_names_the_other(self) -> None:
        rules = self.admin(
            "postgres",
            "select type, database, user_name, auth_method from pg_hba_file_rules "
            "where user_name && array['portal_controller_login','portal_provisioning_api_login'] "
            "order by line_number;",
        )
        self.assertEqual(
            [
                "local|{portal}|{portal_controller_login}|scram-sha-256",
                "local|{portal}|{portal_provisioning_api_login}|scram-sha-256",
            ],
            rules.splitlines(),
        )


if __name__ == "__main__":
    unittest.main()
