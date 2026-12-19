#!/usr/bin/python
"""Makes the portal database's read-only `look` login, and keeps its password for the host look.

The login is the one the host look's database check connects as. It is a LOGIN role with a
SCRAM-SHA-256 password, not a superuser, and holds exactly one privilege: SELECT on the migration
table (plus the USAGE a SELECT needs on its schema). The module never grants a write and refuses a
login that holds anything else, so a later change to the login is named rather than kept.

The password is made on the host, once, and kept in a root-only file (0600). The same password is
written as a PostgreSQL password file, `*:*:portal:look:<password>`, owned by the database
container's `postgres` user (uid 70 in the postgres:17-alpine image the stack pins), mode 0600, in a
directory the stack mounts read-only into the database container. The check reads that file through
PGPASSFILE, so no secret is in an argument, an environment value or an output.

SQL goes to the database container through `docker exec -i` on standard input; the shell there takes
the administrator's password from the container's own POSTGRES_PASSWORD. No password is an argument.

Each part changes only when it differs, so a second run changes nothing. When the database container
is
not running the server part is skipped and named; the files are still made, so the password exists
before the database first starts. A login that exists with attributes or privileges this module did
not
make is refused, never altered.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import subprocess  # noqa: S404 (argument lists only, fixed programs)
import tempfile
from collections.abc import Callable, Sequence
from enum import StrEnum
from pathlib import Path
from typing import Final

from ansible.module_utils.basic import AnsibleModule

DOCUMENTATION = r"""
module: control_plane_db_look_login
short_description: Make the portal database's read-only look login and keep its password for the
host look
description:
  - Makes the LOGIN role `look` with a SCRAM-SHA-256 password, through the database container, with
      the administrator's password the container already holds. The module never reads that
      password.
  - Grants `look` SELECT on the migration table and the USAGE its schema needs, and nothing else.
  - Generates the password on the host when the root-only password file is absent or malformed, and
      writes the PostgreSQL password file the host look reads (0600, owned by the container's
      postgres uid).
  - Reports changes by name and never returns a password or a verifier.
version_added: "1.0.0"
author:
  - branchLeft
options:
  container:
    description: The database container, as Docker names it.
    type: str
    default: control-plane-db-1
  password_file:
    description: Where the login's password is kept, root-only.
    type: path
    required: true
  pgpass_file:
    description: Where the PostgreSQL password file is written, for the database container to read.
    type: path
    required: true
  docker:
    description: The Docker program. Only a test changes it.
    type: path
    default: docker
attributes:
  check_mode:
    support: full
    details: Reads the server and the files, changes neither, and reports what a run would do.
"""

EXAMPLES = r"""
- name: Make the look login and its password file
  control_plane_db_look_login:
    container: control-plane-db-1
    password_file: /etc/branchleft/control-plane/look-password
    pgpass_file: /opt/branchleft/control-plane/look/pgpass
  no_log: true
"""

RETURN = r"""
actions:
  description: What was done, or in check mode would be done, by name. No value, no secret.
  returned: always
  type: list
  elements: str
"""

LOGIN: Final = "look"
DATABASE: Final = "portal"
SCHEMA: Final = "drizzle"
MIGRATION_TABLE: Final = "__drizzle_migrations"
# The postgres user's uid in the postgres:17-alpine image the stack pins. The password file is
# owned by it so that only that user in the container can read it.
POSTGRES_UID: Final = 70
PASSWORD_BYTES: Final = 32
SALT_BYTES: Final = 16
ITERATIONS: Final = 4096
# The password's shape: one pgpass field, no colon and no backslash, at least 24 long.
PASSWORD: Final = re.compile(r"[A-Za-z0-9._~-]{24,}\Z")
VERIFIER: Final = re.compile(
    r"SCRAM-SHA-256\$(?P<iterations>[0-9]{1,7}):(?P<salt>[A-Za-z0-9+/=]+)"
    r"\$(?P<stored>[A-Za-z0-9+/=]+):(?P<server>[A-Za-z0-9+/=]+)\Z"
)
# A table-privilege row is `schema.table|PRIVILEGE`; a database or schema check is one 0 or 1 value.
TABLE_ROW: Final = re.compile(r"[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*\|[A-Z]+\Z")
EXPECTED_TABLE_GRANTS: Final = frozenset({f"{SCHEMA}.{MIGRATION_TABLE}|SELECT"})
# The database container's shell. $POSTGRES_PASSWORD is the administrator's, read in the container.
# The search path is pinned to the catalogs, as the other database modules pin it.
CONTAINER_SHELL: Final = (
    'PGPASSWORD="${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is not set in the db container}"; '
    "export PGPASSWORD; "
    'PGOPTIONS="-c search_path=pg_catalog,pg_temp"; export PGOPTIONS; '
    f"exec psql --username=postgres --dbname={DATABASE} --no-password --no-psqlrc --quiet "
    "--set=ON_ERROR_STOP=1 --set=VERBOSITY=verbose --tuples-only --no-align --field-separator='|'"
)
# The login's attributes and stored verifier, with its memberships: one row, or none when absent.
ROLE_SQL: Final = (
    "select rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, rolreplication, rolcanlogin, "  # noqa: S608 (constant)
    "rolinherit, coalesce(rolpassword, ''), "
    "(select count(*) from pg_catalog.pg_auth_members m where m.member = a.oid) "
    f"from pg_catalog.pg_authid a where rolname = '{LOGIN}';\n"  # noqa: S608 (constant)
)
# The table privileges the login holds, one row each, as `schema.table|PRIVILEGE`.
TABLE_GRANTS_SQL: Final = (
    "select table_schema || '.' || table_name || '|' || privilege_type "  # noqa: S608 (constant)
    f"from information_schema.role_table_grants where grantee = '{LOGIN}';\n"  # noqa: S608 (constant)
)
# Database and schema privileges the login must not hold: one row of 0 or 1 values.
# The three flags are added, not joined with ||: PostgreSQL has no operator for two integers, so the
# || form fails with 42883 (operator does not exist) on every server. The sum is 0 when none
# is held.
# TEMP is not checked: PostgreSQL grants it to PUBLIC on every database by default, so every
# login holds it. It lets a session make a temporary table that vanishes with the session; it
# cannot write the migration table or any schema, and revoking it would change every role's
# rights on the database.
NO_WRITE_SQL: Final = (
    f"select has_database_privilege('{LOGIN}', '{DATABASE}', 'CREATE')::int"  # noqa: S608 (constant)
    f" + has_schema_privilege('{LOGIN}', 'public', 'CREATE')::int"  # noqa: S608 (constant)
    f" + has_schema_privilege('{LOGIN}', '{SCHEMA}', 'CREATE')::int;\n"  # noqa: S608 (constant)
)
GRANT_SQL: Final = (
    f"grant connect on database {DATABASE} to {LOGIN};\n"  # noqa: S608 (constant)
    f"grant usage on schema {SCHEMA} to {LOGIN};\n"  # noqa: S608 (constant)
    f"grant select on {SCHEMA}.{MIGRATION_TABLE} to {LOGIN};\n"  # noqa: S608 (constant)
)

Runner = Callable[[Sequence[str], str | None], "subprocess.CompletedProcess[str]"]


class Refusal(StrEnum):
    """Why the module refused. No text here holds a password, a verifier or a server's statement."""

    DIRECTORY_MISSING = "the file's directory does not exist yet; the write is not made"
    SERVER_STATEMENT = (
        "the database refused a statement the look login needs (the server's text is not printed)"
    )
    UNKNOWN_ATTRIBUTES = "the look login exists with attributes this module did not make; refused"
    MEMBER_OF_ROLE = "the look login is a member of another role; refused"
    EXTRA_TABLE_GRANT = (
        "the look login holds a table privilege beyond the migration table's SELECT; refused"
    )
    MISSING_SELECT = "the look login lacks SELECT on the migration table after the grant; refused"
    WRITE_PRIVILEGE = "the look login holds a database or schema write privilege; refused"


class LookError(Exception):
    """A refusal, named by its reason (a Refusal). Its text holds no server output but a SQLSTATE.

    Refusals are raised with a reason, or with statement_refusal for a database refusal.
    """


# psql's verbose error line: `ERROR:  42883: <message>`. Only the five-character SQLSTATE is kept;
# the message after it is the server's text, which can echo a value, so it is never read or printed.
SQLSTATE_LINE: Final = re.compile(r"^ERROR:\s+([0-9A-Z]{5}):", re.MULTILINE)


def statement_refusal(step: str, stderr: str) -> LookError:
    """The refusal for a statement the database rejected: which step, and its SQLSTATE.

    Args:
        step: the fixed name of the step that failed, from this module's code.
        stderr: the program's error output. It is searched for a SQLSTATE and nothing else is used.
    """
    found = SQLSTATE_LINE.search(stderr)
    sqlstate = found.group(1) if found else "none (the database did not return a server error)"
    return LookError(f"{Refusal.SERVER_STATEMENT} [step: {step}; SQLSTATE {sqlstate}]")


def run_process(argv: Sequence[str], stdin: str | None) -> subprocess.CompletedProcess[str]:
    """Runs one fixed program with an argument list; stdin carries any SQL."""
    return subprocess.run(  # noqa: S603 (argument list, no shell)
        list(argv), input=stdin, capture_output=True, text=True, check=False, timeout=120
    )


def scram_verifier(password: str, salt: bytes, iterations: int = ITERATIONS) -> str:
    """The SCRAM-SHA-256 verifier PostgreSQL stores for a password (RFC 7677, as PostgreSQL's)."""
    salted = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
    encode = base64.b64encode
    return (
        f"SCRAM-SHA-256${iterations}:{encode(salt).decode('ascii')}"
        f"${encode(stored_key).decode('ascii')}:{encode(server_key).decode('ascii')}"
    )


def verifier_matches(password: str, verifier: str) -> bool:
    """True when the stored verifier is the one this password makes with the stored salt."""
    parsed = VERIFIER.match(verifier)
    if parsed is None:
        return False
    try:
        salt = base64.b64decode(parsed["salt"], validate=True)
    except ValueError:
        return False
    made = scram_verifier(password, salt, int(parsed["iterations"]))
    return hmac.compare_digest(made, verifier)


def write_private(path: Path, content: str, mode: int, uid: int, gid: int, check: bool) -> bool:
    """Writes a file whole, then renames it into place. Returns True when it changed the file.

    The file's directory must exist: this makes only the last directory, never its parents, so a
    directory the role manages (the configuration directory, the stack's directory) is never made
    here.

    Raises:
        LookError: the file's directory does not exist.
    """
    if path.exists() and path.read_text(encoding="utf-8") == content:
        info = path.stat()
        if info.st_uid == uid and info.st_gid == gid and (info.st_mode & 0o7777) == mode:
            return False
    if check:
        return True
    if not path.parent.is_dir():
        raise LookError(Refusal.DIRECTORY_MISSING)
    handle, temp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(content)
        os.chown(temp, uid, gid)
        os.chmod(temp, mode)
        os.replace(temp, path)
    except BaseException:
        Path(temp).unlink(missing_ok=True)
        raise
    return True


def ensure_password(path: Path, check: bool, uid: int = 0, gid: int = 0) -> tuple[str, bool]:
    """The login's password: the one kept in the root-only file, or a new one made and kept there.

    Raises:
        LookError: the password file's directory does not exist.
    """
    if path.is_file():
        kept = path.read_text(encoding="utf-8").rstrip("\n")
        if PASSWORD.match(kept):
            return kept, False
    password = secrets.token_urlsafe(PASSWORD_BYTES)
    write_private(path, password + "\n", 0o600, uid, gid, check)
    return password, True


def is_running(runner: Runner, docker: str, container: str) -> bool:
    """True when the database container is running."""
    done = runner([docker, "inspect", "--format", "{{.State.Running}}", container], None)
    return done.returncode == 0 and done.stdout.strip() == "true"


def query(runner: Runner, docker: str, container: str, sql: str, step: str) -> list[list[str]]:
    """Runs one SQL text as the administrator inside the database container and returns its rows.

    Raises:
        statement_refusal: the database refused the statement; the step and SQLSTATE are named, and
            the server's text is not included.
    """
    done = runner([docker, "exec", "-i", container, "sh", "-c", CONTAINER_SHELL], sql)
    if done.returncode != 0:
        raise statement_refusal(step, done.stderr or "")
    return [line.split("|") for line in done.stdout.splitlines() if line.strip()]


def server_actions(
    runner: Runner, docker: str, container: str, password: str, check: bool
) -> list[str]:
    """Make or repair the login on the server, and audit what it holds.

    Returns the names of what changed.

    Raises:
        LookError: the login is not the one this module makes, or holds more than it may.
    """
    actions: list[str] = []
    rows = query(runner, docker, container, ROLE_SQL, "read the login")
    if not rows:
        actions.append("login: created")
        verifier = scram_verifier(password, secrets.token_bytes(SALT_BYTES))
        statement = (
            f"create role {LOGIN} login nosuperuser nocreatedb nocreaterole noinherit "  # noqa: S608 (constant)
            f"noreplication nobypassrls password '{verifier}';\n"
        )
        if not check:
            query(runner, docker, container, statement, "create the login")
    else:
        attributes = rows[0]
        if (
            attributes[:6] != ["f", "f", "f", "f", "f", "t"]
            or attributes[4] != "f"
            or attributes[6] != "f"
        ):
            raise LookError(Refusal.UNKNOWN_ATTRIBUTES)
        if attributes[8] != "0":
            raise LookError(Refusal.MEMBER_OF_ROLE)
        stored = attributes[7]
        if not verifier_matches(password, stored):
            actions.append("password: set to the kept password")
            verifier = scram_verifier(password, secrets.token_bytes(SALT_BYTES))
            if not check:
                query(
                    runner,
                    docker,
                    container,
                    f"alter role {LOGIN} password '{verifier}';\n",
                    "set the login's password",
                )
    if check and not rows:
        # The login is not made in check mode, so the server has nothing to audit yet.
        return actions
    if not check:
        query(runner, docker, container, GRANT_SQL, "grant the login its privileges")
    grants = {
        "|".join(row)
        for row in query(runner, docker, container, TABLE_GRANTS_SQL, "read the table grants")
    }
    if not grants <= EXPECTED_TABLE_GRANTS:
        raise LookError(Refusal.EXTRA_TABLE_GRANT)
    if not EXPECTED_TABLE_GRANTS <= grants and not check:
        raise LookError(Refusal.MISSING_SELECT)
    writes = query(runner, docker, container, NO_WRITE_SQL, "read the write privileges")
    if not writes or writes[0] != ["0"]:
        raise LookError(Refusal.WRITE_PRIVILEGE)
    return actions


def pgpass_line(password: str) -> str:
    """The one line of the password file: this database and login, on any host and port."""
    return f"*:*:{DATABASE}:{LOGIN}:{password}\n"


def main() -> None:
    """The module's entry point."""
    module = AnsibleModule(
        argument_spec={
            "container": {"type": "str", "default": "control-plane-db-1"},
            "password_file": {"type": "path", "required": True},
            "pgpass_file": {"type": "path", "required": True},
            "docker": {"type": "path", "default": "docker"},
        },
        supports_check_mode=True,
    )
    p = module.params
    check = bool(module.check_mode)
    docker = str(p["docker"])
    container = str(p["container"])
    actions: list[str] = []
    try:
        password, made = ensure_password(Path(p["password_file"]), check)
        if made:
            actions.append("password file: made on the host")
        if is_running(run_process, docker, container):
            server = server_actions(run_process, docker, container, password, check)
            actions.extend(server)
        else:
            actions.append("database not running: server steps skipped")
        if write_private(
            Path(p["pgpass_file"]), pgpass_line(password), 0o600, POSTGRES_UID, POSTGRES_UID, check
        ):
            actions.append("pgpass file: written")
    except (LookError, OSError) as error:
        module.fail_json(msg=str(error), actions=actions)
    changed = bool(actions) and not all(a.startswith("database not running") for a in actions)
    module.exit_json(changed=changed, actions=actions)


if __name__ == "__main__":
    main()
