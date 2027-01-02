#!/usr/bin/python3
"""A stand-in for the docker command, for the role's container test only.

It records every call as one JSON line, with the state of each file the call mounts
at the moment of the call, and it answers the way the applications image's programs
do: the lines the real ones print, read from the files they are told about. The mode
file picks a behaviour: ok, fail, leak, drift, no-flag, no-network, stale-hba, not-reloaded, no-db,
stopped, sql-leak, no-principals-mode (an image without --add-principals), principals-fail (the
program
refuses) or no-admin-password (the db container holds none). It never starts a container and never
opens a network connection.

It also stands in for the database's psql, for the delivery's login module. The state of that
database is one file (pg.json): whether the migration login exists and the verifier it holds, who
owns
the portal database, and how many objects the administrator still owns in it. The statements the
module
sends change that file the way the real ones change the server, and the file is all the test reads.

The database container also answers the one exec that reads its administrator's password, from a
file
the scenario's prepare step wrote (admin-password). The principals program is given the
administrator's
URL on standard input; the log records only whether what arrived is that URL, never the URL.
"""

import json
import os
import re
import sys
from pathlib import Path

STATE = Path("/var/tmp/fake-docker")  # noqa: S108 - the test container's own scratch directory
LOG = STATE / "calls.jsonl"
MODE = STATE / "mode"
PG = STATE / "pg.json"
# The administrator's password the stand-in db container "holds" in POSTGRES_PASSWORD.
ADMIN_PASSWORD = STATE / "admin-password"
# The file the stack delivered, which the stand-in database "holds" as its access rules.
DELIVERED_HBA = Path("/opt/branchleft/control-plane/postgres/pg_hba.conf")
MIGRATE_LINES = [
    "pre-check passed: no difference from the manifest",
    "applied migration 0003_versioned_documents",
    "post-check passed: the server matches the manifest",
    "portal database migrated",
]
VALUE_FLAGS = frozenset(
    {
        "--label",
        "--network",
        "--user",
        "--memory",
        "--cap-drop",
        "--security-opt",
        "-w",
        "--add-host",
    }
)
# The server before the delivery: no migration login, the portal database the administrator's, and
# three objects in it that the administrator owns.
PG_START: dict[str, object] = {
    "verifier": None,
    "owner": "postgres",
    "left": 3,
    "writes": [],
    # Principals the image's manifest names that the database lacks, as a host provisioned before
    # they existed has; the principals program creates them and a second run finds none.
    "principals": "absent",
    "principals_runs": 0,
}
PRINCIPALS_ADDED = [
    "pre-check passed: no difference from the manifest but the absent principals",
    "created portal_provisioner, portal_prospect, portal_documents_reader, portal_account_maker",
    "granted what the manifest gives the created principals on what exists",
    "post-check passed: the server matches the manifest",
    "no password held for the created logins: they were not smoke-tested",
    "portal principals complete",
]
# The logins the principals program can be given a password file for, and the login each names.
GIVABLE = {
    "PORTAL_PROVISIONER_PASSWORD_FILE": "portal_provisioner_login",
    "PORTAL_PROSPECT_PASSWORD_FILE": "portal_prospect_login",
    "PORTAL_DOCUMENTS_READER_PASSWORD_FILE": "portal_documents_reader_login",
    "PORTAL_ACCOUNT_MAKER_PASSWORD_FILE": "portal_account_maker_login",
    "PORTAL_PROVISIONING_API_PASSWORD_FILE": "portal_provisioning_api_login",
    "PORTAL_CONTROLLER_PASSWORD_FILE": "portal_controller_login",
}
PRINCIPALS_NONE = ["no principal is absent", "portal principals complete"]
PROVISION_LINES = [
    "pre-check passed: no difference from the manifest",
    "created role portal_owner",
    "post-check passed: the server matches the manifest",
    "boundary verified",
    "portal database provisioned",
]


def mode() -> str:
    """Return the behaviour the scenario asked for, ok when it asked for none."""
    try:
        return MODE.read_text(encoding="utf-8").strip() or "ok"
    except OSError:
        return "ok"


def snapshot(path: str) -> dict[str, object]:
    """Describe a mounted host path as it is when the call is made."""
    try:
        info = os.lstat(path)
    except OSError:
        return {"exists": False}
    return {
        "exists": True,
        "mode": f"{info.st_mode & 0o7777:04o}",
        "uid": info.st_uid,
        "gid": info.st_gid,
    }


def record(argv: list[str], mounts: dict[str, str], stdin_is_admin_url: bool | None = None) -> None:
    """Append the call to the log. `stdin_is_admin_url` is set only for a call with open standard
    input."""
    STATE.mkdir(parents=True, exist_ok=True)
    # The configuration is read from a file mounted at /config/config.json, or from a folder
    # mounted with a config.json in it. Only those two are read: the token file is never recorded.
    config: dict[str, str] = {}
    for container, host in mounts.items():
        if container == "/config/config.json" and Path(host).is_file():
            config[host] = Path(host).read_text(encoding="utf-8")
        elif (Path(host) / "config.json").is_file():
            config[host] = (Path(host) / "config.json").read_text(encoding="utf-8")
    entry: dict[str, object] = {
        "argv": argv,
        "mounts": {host: snapshot(host) for host in mounts.values()},
        "config": config,
    }
    if stdin_is_admin_url is not None:
        entry["stdin_is_admin_url"] = stdin_is_admin_url
    with LOG.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")


def parse_run(args: list[str]) -> tuple[dict[str, str], dict[str, str], list[str]]:
    """Split a run call into container paths to host paths, the environment and the command."""
    mounts: dict[str, str] = {}
    env: dict[str, str] = {}
    index = 0
    while index < len(args):
        item = args[index]
        if "@sha256:" in item:
            return mounts, env, args[index + 1 :]
        if item == "-v":
            host, container = args[index + 1].split(":")[:2]
            mounts[container] = host
            index += 1
        elif item == "-e":
            name, _, value = args[index + 1].partition("=")
            env[name] = value
            index += 1
        elif item in VALUE_FLAGS:
            index += 1
        index += 1
    return mounts, env, []


def read_input(
    mounts: dict[str, str], env: dict[str, str], name: str, stdin: str = ""
) -> str | None:
    """Read the file an environment variable names, through the mounts, as the program does."""
    container = env.get(name)
    if container == "/dev/stdin":
        return stdin.rstrip("\n") or None
    host = mounts.get(container or "")
    if host is None:
        return None
    try:
        return Path(host).read_text(encoding="utf-8").rstrip("\n")
    except OSError:
        return None


def run_principals(mounts: dict[str, str], env: dict[str, str], stdin: str) -> int:
    """Answer the principals mode: it reads the administrator's and the migrator's URL, no
    password."""
    for name in ("PORTAL_ADMIN_URL_FILE", "PORTAL_MIGRATOR_URL_FILE"):
        if read_input(mounts, env, name, stdin) is None:
            print(f"provision failed: {name}: cannot read the file", file=sys.stderr)
            return 1
    # The program reads a password file for the two logins it can create, and for no other.
    given = [name for name in env if name.endswith("_PASSWORD_FILE")]
    if any(name not in GIVABLE for name in given):
        print(
            "provision failed: a password file was named for a login this mode does not make",
            file=sys.stderr,
        )
        return 1
    for name in given:
        if read_input(mounts, env, name) is None:
            print(f"provision failed: {name}: cannot read the file", file=sys.stderr)
            return 1
    if mode() == "principals-fail":
        print(
            "provision failed: add-principals refused: database portal is absent, not provisioned",
            file=sys.stderr,
        )
        return 1
    state = pg_read()
    state["principals_runs"] = int(str(state.get("principals_runs", 0))) + 1
    absent = state.get("principals", "absent") == "absent"
    state["principals"] = "present"
    if absent:
        # The program creates both logins, each with the password in the file it was given, and the
        # server then has them: the test reads which were given a file from this record.
        state["new_logins"] = sorted(GIVABLE.values())
        state["given"] = sorted(GIVABLE[name] for name in given)
        # What each given file held, so the test can compare it with the credential the delivery
        # kept.
        state["given_passwords"] = {GIVABLE[name]: read_input(mounts, env, name) for name in given}
    pg_write(state)
    lines = list(PRINCIPALS_ADDED) if absent else list(PRINCIPALS_NONE)
    if absent:
        for name in given:
            lines.insert(-1, f"{GIVABLE[name]} created with the password it was given")
    print("\n".join(lines))
    return 0


def run_program(
    command: list[str], mounts: dict[str, str], env: dict[str, str], stdin: str = ""
) -> int:
    """Answer the programs of the applications image."""
    behaviour = mode()
    if command[:2] == ["node", "-e"]:
        wanted = (
            "--add-principals" in command[2]
            or "created with the password it was given" in command[2]
        )
        print(
            "false"
            if behaviour == "no-flag" or (wanted and behaviour == "no-principals-mode")
            else "true"
        )
        return 0
    if command[:2] == ["node", "dist/provision/provisionMain.js"] and command[2:] == [
        "--add-principals"
    ]:
        return run_principals(mounts, env, stdin)
    provisioning = command[:2] == ["node", "dist/provision/provisionMain.js"]
    if provisioning:
        migrating = command[2:] == ["--migrate-only"]
        # As the real program does: --migrate-only connects as the migrator and reads its URL
        # alone, and the full provision reads the administrator's URL and the four passwords.
        # The administrator's URL is never read by a migrate, whatever it was given.
        required = (
            ("PORTAL_MIGRATOR_URL_FILE",)
            if migrating
            else ("PORTAL_ADMIN_URL_FILE", "PORTAL_MIGRATOR_PASSWORD_FILE")
        )
        for name in required:
            if read_input(mounts, env, name) is None:
                print(f"provision failed: {name}: cannot read the file", file=sys.stderr)
                return 1
        lines = MIGRATE_LINES if migrating else PROVISION_LINES
        if behaviour == "fail":
            print("pre-check passed: no difference from the manifest")
            print("provision failed: refused: 1 difference(s) from the manifest", file=sys.stderr)
            return 1
        if behaviour == "leak":
            secret = read_input(mounts, env, "PORTAL_TENANT_PASSWORD_FILE")
            secret = secret or read_input(mounts, env, "PORTAL_MIGRATOR_URL_FILE")
            print(f"debug: connecting with {secret}")
            print("provision failed: refused: 1 difference(s) from the manifest", file=sys.stderr)
            return 1
        print("\n".join(lines))
        return 0
    if command[:2] == ["node", "dist/cli.js"]:
        if behaviour == "fail":
            print("reconcile failed: the service answered 404", file=sys.stderr)
            return 1
        work = mounts.get("/work")
        config = mounts.get("/config/config.json")
        if work is None or config is None or not Path(config).is_file():
            print("reconcile failed: no configuration", file=sys.stderr)
            return 1
        (Path(work) / "outputs.json").write_text('{"ids":"EXAMPLE_ID"}\n', encoding="utf-8")
        print("drift: project settings differ" if behaviour == "drift" else "created organisation")
        return 0
    print(f"fake docker: unknown program {command}", file=sys.stderr)
    return 2


def pg_read() -> dict[str, object]:
    """Read the stand-in database's state, or its starting state when it has none."""
    try:
        state: dict[str, object] = json.loads(PG.read_text(encoding="utf-8"))
    except OSError:
        return dict(PG_START, writes=[])
    return state


def pg_write(state: dict[str, object]) -> None:
    """Keep the stand-in database's state."""
    STATE.mkdir(parents=True, exist_ok=True)
    PG.write_text(json.dumps(state), encoding="utf-8")


def is_look_statement(sql: str) -> bool:
    """True for the statements the look login module makes: its role, its grants and its audit."""
    return (
        "rolname = 'look'" in sql
        or "role_table_grants" in sql
        or "has_database_privilege('look'" in sql
        or sql.startswith(("create role look", "alter role look"))
        or " to look;" in sql
    )


def run_look_sql(sql: str, state: dict[str, object]) -> int:
    """Answer the look login's statements against the stand-in database.

    Its state is kept beside the migration login's, and its writes stay out of the write log
    that the other checks count."""
    if "rolname = 'look'" in sql:
        verifier = state.get("look_verifier")
        if verifier is not None:
            print(f"f|f|f|f|f|t|f|{verifier}|0")
        return 0
    if "role_table_grants" in sql:
        for grant in state.get("look_grants", []):
            print(grant)
        return 0
    if "has_database_privilege('look'" in sql:
        print("0")
        return 0
    match = re.search(r"password '([^']+)'", sql)
    if sql.startswith(("create role look", "alter role look")):
        if match is None:
            return 2
        state["look_verifier"] = match.group(1)
    elif " to look;" in sql:
        state["look_grants"] = ["drizzle.__drizzle_migrations|SELECT"]
    else:
        print(f"fake docker: unknown look SQL {sql[:60]!r}", file=sys.stderr)
        return 2
    pg_write(state)
    return 0


def run_look_revoke_sql(sql: str, state: dict[str, object]) -> int:
    """Answer the look revoke module: whether the login is there, its direct grants, the revoke."""
    if sql.startswith("select count(*) from pg_catalog.pg_roles"):
        print("1" if state.get("look_verifier") is not None else "0")
        return 0
    if "aclexplode" in sql:
        if state.get("look_grants"):
            print("connect\nusage\nselect")
        return 0
    if not sql.startswith("revoke "):
        print(f"fake docker: unknown look revoke SQL {sql[:60]!r}", file=sys.stderr)
        return 2
    state["look_grants"] = []
    pg_write(state)
    return 0


def run_psql(args: list[str]) -> int:
    """Answer the exec the login module makes: `-i <db> sh -c <script> sh <db> <login> <portal>`.

    The SQL arrives on standard input. The answers are the rows psql prints with the module's
    flags (tuples only, unaligned, separated by a bar). A statement that writes changes the state,
    and the sql-leak mode makes a write fail with the statement quoted back on standard error, as a
    server that echoes its statement would, to show that the module does not print it.
    """
    sql = sys.stdin.read()
    state = pg_read()
    if args[-1] == "look-revoke":
        return run_look_revoke_sql(sql, state)
    login = args[-1] if args[-2] == "sh" else args[-2]
    writes = state["writes"]
    assert isinstance(writes, list)  # noqa: S101 - the test's own state file
    if is_look_statement(sql):
        return run_look_sql(sql, state)
    if "select count(*) from pg_catalog.pg_roles where rolname = :'login'" in sql:
        # The exec the new-login module makes: `-i <db> sh -c <script> sh <login>`, one count back.
        present = state.get("new_logins", [])
        assert isinstance(present, list)  # noqa: S101 - the test's own state file
        print(1 if args[-1] in present else 0)
        return 0
    if "pg_catalog.pg_authid" in sql:
        verifier = state["verifier"]
        if verifier is not None:
            print(f"f|f|f|f|f|t|f|{verifier}|0")
        return 0
    if "pg_get_userbyid(datdba)" in sql:
        print(state["owner"])
        return 0
    if "select count(*) from owned" in sql:
        print(state["left"])
        return 0
    if mode() == "sql-leak":
        print(f"ERROR: could not run: {sql}", file=sys.stderr)
        return 1
    match = re.search(r"password '([^']+)'", sql)
    if sql.startswith(("create role", "alter role")):
        if match:
            state["verifier"] = match.group(1)
        elif state["verifier"] is None:
            state["verifier"] = ""
        writes.append("role")
    elif sql.startswith("alter database"):
        state["owner"] = login
        writes.append("database")
    elif "\\gexec" in sql:
        state["left"] = 0
        writes.append("objects")
    else:
        print(f"fake docker: unknown SQL {sql[:60]!r}", file=sys.stderr)
        return 2
    pg_write(state)
    return 0


def run_server_check(args: list[str]) -> int:
    """Answer the exec that asks the server what it has loaded: `-i <db> sh -s -- <rules file>`.

    The script arrives on standard input, as it does to the real container, and is read to
    the end. It must be the role's check, which names the load time it compares. The
    not-reloaded mode answers as a server that has not reloaded since the file was delivered,
    which the container's own copy of the file cannot show.
    """
    script = sys.stdin.read()
    if args[1:] != ["sh", "-s", "--", "/etc/postgresql-hba/pg_hba.conf"]:
        print(f"fake docker: unknown exec {args}", file=sys.stderr)
        return 2
    if "pg_conf_load_time" not in script:
        print("fake docker: the server check was not given on standard input", file=sys.stderr)
        return 2
    if mode() == "not-reloaded":
        print(
            "server_loaded_hba: the server has not reloaded since the rules file last changed",
            file=sys.stderr,
        )
        return 1
    print(
        "server_loaded_hba: the server reloaded after the rules file last changed, and it parses"
    )
    return 0


def run_exec(args: list[str]) -> int:
    """Answer the two execs the role makes: cat the access rules the database holds, and ask it.

    The database is stood in for by the file the stack delivered, so the rules it "holds"
    are that file's content exactly, with no line break added. The stale-hba mode serves
    that content without the migrator login's rule, as a container that was started
    before the file was replaced would, and the no-db mode answers as a missing container.
    """
    asking = args[:1] == ["-i"]
    if asking:
        args = args[1:]
    if mode() == "no-db":
        print(f"Error response from daemon: No such container: {args[0]}", file=sys.stderr)
        return 1
    if not asking and args[1:3] == ["sh", "-c"] and "POSTGRES_PASSWORD" in args[3]:
        if mode() == "no-admin-password":
            print("sh: POSTGRES_PASSWORD is not set in the db container", file=sys.stderr)
            return 1
        sys.stdout.write(ADMIN_PASSWORD.read_text(encoding="utf-8"))
        return 0
    if asking and args[1:3] == ["sh", "-c"]:
        return run_psql(args)
    if asking:
        return run_server_check(args)
    if args[1:] != ["cat", "/etc/postgresql-hba/pg_hba.conf"]:
        print(f"fake docker: unknown exec {args}", file=sys.stderr)
        return 2
    try:
        text = DELIVERED_HBA.read_text(encoding="utf-8")
    except OSError:
        print("cat: /etc/postgresql-hba/pg_hba.conf: No such file or directory", file=sys.stderr)
        return 1
    if mode() == "stale-hba":
        text = "".join(
            line for line in text.splitlines(keepends=True) if "portal_migrator_login" not in line
        )
    sys.stdout.write(text)
    return 0


def main() -> int:
    """Handle one docker call."""
    argv = sys.argv[1:]
    if argv[:1] == ["pull"]:
        record(argv, {})
        print("Digest: sha256:EXAMPLE")
        return 0
    if argv[:2] == ["network", "inspect"]:
        record(argv, {})
        if mode() == "no-network":
            print("Error: No such network", file=sys.stderr)
            return 1
        print("[]")
        return 0
    # The look revoke's own calls are not logged: the checks count the delivery's and the steps'
    # calls. What the revoke did shows in the stand-in database, which the program reads below.
    if argv[:2] == ["container", "inspect"]:
        print("false" if mode() == "stopped" else "true")
        return 0
    if argv[:1] == ["inspect"]:
        record(argv, {})
        if mode() == "no-db":
            print(f"Error: No such object: {argv[-1]}", file=sys.stderr)
            return 1
        print("false" if mode() == "stopped" else "true")
        return 0
    if argv[:1] == ["exec"]:
        if argv[-1] != "look-revoke":
            record(argv, {})
        return run_exec(argv[1:])
    if argv[:1] == ["run"]:
        mounts, env, command = parse_run(argv[1:])
        # Only a run that keeps standard input open is given any; the others never read it.
        stdin = sys.stdin.read() if "-i" in argv else ""
        shape = None
        if "-i" in argv:
            expected = f"postgres://postgres:{ADMIN_PASSWORD.read_text(encoding='utf-8')}@db:5432/postgres\n"
            shape = stdin == expected
        record(argv, mounts, shape)
        # The portal's migration check, as far as the look login goes: it refuses while the login
        # it does not know holds a grant.
        if "dist/provision/provisionMain.js" in command and pg_read().get("look_grants"):
            print("refused: look holds a grant the manifest does not name", file=sys.stderr)
            return 1
        return run_program(command, mounts, env, stdin)
    record(argv, {})
    print(f"fake docker: unknown call {argv}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
