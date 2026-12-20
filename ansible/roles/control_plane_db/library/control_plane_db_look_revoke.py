#!/usr/bin/python
"""Revokes the three grants a failed look login run leaves, while the look login's flag is off.

A look login run that fails after it makes the login and its grants leaves exactly three
direct grants
to `look`: CONNECT on the portal database, USAGE on the drizzle schema, and SELECT on the migration
table. The portal's migration check refuses any login it does not know that holds an extra grant, so
the next portal migration would stop there. This module removes those three, and nothing else.

Only direct grants are read and revoked, from the catalogue's access lists. PUBLIC's default
CONNECT is not a grant to `look`, and is never touched. A login that does not exist is left alone,
and so is a server that is not running (named, not an error). The login itself is never dropped.

SQL goes to the database container through `docker exec -i` on standard input, the same way the look
login module does. No password is read or printed.
"""

from __future__ import annotations

import subprocess  # noqa: S404 (argument lists only, fixed programs)
from collections.abc import Callable, Sequence
from typing import Final

from ansible.module_utils.basic import AnsibleModule

DOCUMENTATION = r"""
module: control_plane_db_look_revoke
short_description: Revoke the three direct grants a failed look login run leaves
description:
  - While the look login's flag is off, removes exactly the direct grants a failed look login run
    leaves to the login `look`: CONNECT on the portal database, USAGE on the drizzle schema and
    SELECT
    on the migration table.
  - Does nothing when the login does not exist, or when the database container is not running.
  - Never drops the login and never touches any other grant or any PUBLIC privilege.
options:
  container:
    description: The database container, as Docker names it.
    type: str
    required: true
  docker:
    description: The Docker program. Only a test changes it.
    type: path
    default: docker
author:
  - branchLeft
"""

DATABASE: Final = "portal"
SCHEMA: Final = "drizzle"
MIGRATION_TABLE: Final = "__drizzle_migrations"
LOGIN: Final = "look"
# The database container's shell, as the look login module runs it: the administrator's password
# is the
# container's own, and the search path is pinned to the catalogues.
CONTAINER_SHELL: Final = (
    'PGPASSWORD="${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is not set in the db container}"; '
    "export PGPASSWORD; "
    'PGOPTIONS="-c search_path=pg_catalog,pg_temp"; export PGOPTIONS; '
    f"exec psql --username=postgres --dbname={DATABASE} --no-password --no-psqlrc --quiet "
    "--set=ON_ERROR_STOP=1 --tuples-only --no-align --field-separator='|'"
)
# Whether the login exists: `1` or `0`.
ROLE_COUNT_SQL: Final = f"select count(*) from pg_catalog.pg_roles where rolname = '{LOGIN}';\n"  # noqa: S608 (constant)
# The direct grants to the login, read from the access lists of the objects it can name: one row per
# grant, as the name of the grant. A NULL access list has no rows, so PUBLIC's defaults never
# appear.
DIRECT_GRANTS_SQL: Final = (
    "select 'connect' from pg_catalog.pg_database d "  # noqa: S608 (constant)
    "cross join lateral aclexplode(d.datacl) a join pg_catalog.pg_roles r on r.oid = a.grantee "
    f"where d.datname = '{DATABASE}' and r.rolname = '{LOGIN}' and a.privilege_type = 'CONNECT' "
    "union all "
    "select 'usage' from pg_catalog.pg_namespace n "  # noqa: S608 (constant)
    "cross join lateral aclexplode(n.nspacl) a join pg_catalog.pg_roles r on r.oid = a.grantee "
    f"where n.nspname = '{SCHEMA}' and r.rolname = '{LOGIN}' and a.privilege_type = 'USAGE' "
    "union all "
    "select 'select' from pg_catalog.pg_class c "  # noqa: S608 (constant)
    "join pg_catalog.pg_namespace n on n.oid = c.relnamespace "
    "cross join lateral aclexplode(c.relacl) a join pg_catalog.pg_roles r on r.oid = a.grantee "
    f"where n.nspname = '{SCHEMA}' and c.relname = '{MIGRATION_TABLE}' "
    f"and r.rolname = '{LOGIN}' and a.privilege_type = 'SELECT';\n"  # noqa: S608 (constant)
)
# The three revokes, each named. Only a grant that is present is revoked.
REVOKE_SQL: Final[dict[str, str]] = {
    "connect": f"revoke connect on database {DATABASE} from {LOGIN};\n",  # noqa: S608 (constant)
    "usage": f"revoke usage on schema {SCHEMA} from {LOGIN};\n",  # noqa: S608 (constant)
    "select": f"revoke select on {SCHEMA}.{MIGRATION_TABLE} from {LOGIN};\n",  # noqa: S608 (constant)
}

Runner = Callable[[Sequence[str], str | None], "subprocess.CompletedProcess[str]"]


class RevokeError(Exception):
    """A refusal or a server failure, named without the server's text."""


def run_process(argv: Sequence[str], stdin: str | None) -> subprocess.CompletedProcess[str]:
    """One fixed program, run to the end, with its standard input."""
    return subprocess.run(  # noqa: S603 (argument list, no shell)
        list(argv), input=stdin, capture_output=True, text=True, timeout=120, check=False
    )


def is_running(runner: Runner, docker: str, container: str) -> bool:
    """True when the database container is running."""
    done = runner([docker, "inspect", "--format", "{{.State.Running}}", container], None)
    return done.returncode == 0 and done.stdout.strip() == "true"


def query(runner: Runner, docker: str, container: str, sql: str) -> list[list[str]]:
    """Run one SQL text as the administrator in the database container and return its rows.

    Raises:
        RevokeError: the database refused the statement (its text is not returned).
    """
    done = runner([docker, "exec", "-i", container, "sh", "-c", CONTAINER_SHELL], sql)
    if done.returncode != 0:
        message = "the database refused a statement; the server's text is not printed"
        raise RevokeError(message)
    return [line.split("|") for line in done.stdout.splitlines() if line.strip()]


def present_grants(runner: Runner, docker: str, container: str) -> list[str]:
    """The direct grants to the login that are present, in a fixed order."""
    rows = query(runner, docker, container, DIRECT_GRANTS_SQL)
    found = {row[0] for row in rows}
    return [name for name in REVOKE_SQL if name in found]


def revoke_actions(
    runner: Runner, docker: str, container: str, check: bool
) -> tuple[bool, list[str]]:
    """Return (changed, the names of the grants revoked or that would be revoked).

    Raises:
        RevokeError: the database refused a statement, or a grant is still present after the revoke.
    """
    if query(runner, docker, container, ROLE_COUNT_SQL) == [["0"]]:
        return False, []
    grants = present_grants(runner, docker, container)
    if not grants or check:
        return bool(grants), grants
    script = "".join(REVOKE_SQL[name] for name in grants)
    query(runner, docker, container, script)
    if present_grants(runner, docker, container):
        message = "a grant is still present after the revoke; refused"
        raise RevokeError(message)
    return True, grants


def main() -> None:
    """The module's entry point."""
    module = AnsibleModule(
        argument_spec={
            "container": {"type": "str", "required": True},
            "docker": {"type": "path", "default": "docker"},
        },
        supports_check_mode=True,
    )
    p = module.params
    check = bool(module.check_mode)
    docker = str(p["docker"])
    container = str(p["container"])
    if not is_running(run_process, docker, container):
        module.exit_json(changed=False, revoked=[], skipped="database not running; nothing revoked")
    try:
        changed, grants = revoke_actions(run_process, docker, container, check)
    except RevokeError as error:
        module.fail_json(msg=str(error), revoked=[])
    module.exit_json(changed=changed, revoked=grants, skipped="")


if __name__ == "__main__":
    main()
