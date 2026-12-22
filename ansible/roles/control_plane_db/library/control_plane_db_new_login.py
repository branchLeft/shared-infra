#!/usr/bin/python
"""Keeps the credential of a login the database does not have yet, and stages it for the program.

The delivery brings a database provisioned by an older image up to the image's manifest with the
image's own program (``--add-principals``). A login that program creates and is given no password
for holds one no one has. This module gives the program one, for a login that is absent from the
server alone: it makes the login's password, keeps it in a root-only connection URL file (the same
shape the migration login's credential has), and stages a copy of the password for the program to
read as a file.

A login the server already has is not touched: its password is not read, set, rotated or
replaced, no file is made for it, and a credential file that exists is left as it is. One case
is the exception, and only when the caller asks for it (``reissue_without_file``): the login
exists and its credential file is absent, so no one holds its password (an older image made the
login with a password it was never given). The module then gives the login a new random password,
sent to the server as a SCRAM-SHA-256 verifier, and writes the credential file with it. The
password is not staged: the program does not set the password of a login that exists. A login
that is absent and has a well-formed credential file of its own (a run that stopped before the
program created it) keeps that file's password, so a retry never makes a second one.

The administrator's password is never read here. SQL goes to the database container through
``docker exec`` on standard input, and the shell that runs ``psql`` inside the container takes the
password from the container's own ``POSTGRES_PASSWORD``, so no secret is in an argument. Nothing
this module returns holds a password.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from urllib.parse import quote, unquote, urlsplit

from ansible.module_utils.basic import AnsibleModule

DOCUMENTATION = r"""
module: control_plane_db_new_login
short_description: Keep the credential of a login the database lacks and stage it for the program
description:
  - Asks the database, through the database container and with the administrator's password the
      container already holds, whether the login exists. The module never reads that password.
  - When the login is absent, makes its password (or keeps the one in its own credential file),
      writes the credential as a connection URL file (0600, root) and stages the password for the
      program at another path.
  - When the login exists, changes nothing, makes no file and reads no password, unless
      O(reissue_without_file) is true and the credential file is absent. Then it gives the login a
      new random password (as a SCRAM-SHA-256 verifier, so no password is in a statement), writes
      the credential file and stages nothing. A credential file that exists is never touched.
  - Reports what was done by name and never returns a password.
version_added: "1.0.0"
author:
  - branchLeft
options:
  container:
    description: The database container, as Docker names it.
    type: str
    required: true
  database:
    description: The portal database, named in the credential's URL.
    type: str
    required: true
  login:
    description: The login's name.
    type: str
    required: true
  host:
    description: The host name in the connection URL, as the applications reach the database.
    type: str
    required: true
  credential_file:
    description: Where the login's connection URL is kept. Its owner, group and mode are set.
    type: path
    required: true
  staged_file:
    description: Where the password is staged for the program, as the whole content of a file.
    type: path
    required: true
  staged_owner:
    description: The staged file's owner.
    type: str
    required: true
  staged_group:
    description: The staged file's group.
    type: str
    required: true
  staged_mode:
    description: The staged file's mode.
    type: str
    required: true
  credential_format:
    description:
      - What the credential file holds. V(url) is the connection URL the applications read.
        V(password) is the bare password and one line break, for a program that reads a password.
      - The format changes the file's content and nothing else.
    type: str
    choices: [url, password]
    default: url
  reissue_without_file:
    description:
      - Give a login that exists, and has no credential file, a new password and that file.
      - Only for a login nothing else holds the password of: one the server has from an older image
        that was never given a password, and no deployed program or the owner connects as.
    type: bool
    default: false
  docker:
    description: The Docker program. Only a test changes it.
    type: path
    default: docker
attributes:
  check_mode:
    support: full
    details: Asks the server and reads the file, changes neither, and reports what a run would do.
"""

EXAMPLES = r"""
- name: Keep the credential of the provisioner login if the database lacks it
  control_plane_db_new_login:
    container: control-plane-db-1
    database: portal
    login: portal_provisioner_login
    host: db
    credential_file: /etc/branchleft/control-plane/provisioner-database-url
    owner: root
    group: root
    mode: '0600'
    staged_file: /etc/branchleft/control-plane/provision/provisioner-new-password
    staged_owner: root
    staged_group: '1000'
    staged_mode: '0640'
    reissue_without_file: false
  register: result
  no_log: true
"""

RETURN = r"""
absent:
  description: True when the server does not have the login, so its password is staged.
  returned: always
  type: bool
reissued:
  description: True when the login existed with no credential file and was given a new password.
  returned: always
  type: bool
actions:
  description: What was done, or in check mode would be done, by name. No value, no secret.
  returned: always
  type: list
  elements: str
"""

FORMAT_URL: Final = "url"
FORMAT_PASSWORD: Final = "password"  # noqa: S105 (the name of a file's shape, not a secret)
IDENTIFIER: Final = re.compile(r"[a-z_][a-z0-9_]{0,62}\Z")
HOST_NAME: Final = re.compile(
    r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\Z"
)
# The password's shape: one URL component, at least 24 long (the rule the role holds for the
# passwords the owner places), so a URL built from it needs no escaping.
PASSWORD: Final = re.compile(r"[A-Za-z0-9._~-]{24,}\Z")
VERIFIER_ITERATIONS: Final = 4096
SALT_BYTES: Final = 16
PORT: Final = 5432
# Bytes of randomness in a new password. token_urlsafe gives 4 characters for every 3 bytes,
# from the letters, digits, hyphen and underscore, all of which PASSWORD allows.
PASSWORD_BYTES: Final = 32
# What a failed statement may quote back is cut to this many characters.
SHOWN: Final = 300

# The shell the database container runs. The password comes from the container's own environment,
# so it is in no argument. $1 is the login.
CONTAINER_SHELL: Final = (
    'PGPASSWORD="${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is not set in the db container}"; '
    "export PGPASSWORD; "
    'PGOPTIONS="-c search_path=pg_catalog,pg_temp"; export PGOPTIONS; '
    "exec psql --username=postgres --dbname=postgres --no-password --no-psqlrc --quiet "
    "--set=ON_ERROR_STOP=1 --tuples-only --no-align "
    '--set=login="$1"'
)
# The new password goes in as a SCRAM-SHA-256 verifier, in one statement on standard input: it is
# in no argument, and the server never sees or logs the password. The login is psql's own variable,
# quoted by psql as an identifier.
VERIFIER_SQL: Final = "alter role :\"login\" with password '{verifier}';\n"
EXISTS_SQL: Final = "select count(*) from pg_catalog.pg_roles where rolname = :'login';\n"

Run = Callable[[Sequence[str], str], "subprocess.CompletedProcess[str]"]


class NewLoginError(Exception):
    """A refusal. Its text is fixed words and names; it carries no password."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")


def run_process(argv: Sequence[str], stdin: str) -> subprocess.CompletedProcess[str]:
    """Run a program with text on standard input, capturing both output streams."""
    return subprocess.run(argv, input=stdin, capture_output=True, text=True, check=False)  # noqa: S603


def credential_url(login: str, password: str, host: str, database: str) -> str:
    """The connection URL the credential file holds, with a newline as a file ends."""
    return (
        f"postgres://{quote(login, safe='')}:{quote(password, safe='')}@{host}:{PORT}/{database}\n"
    )


def credential_text(params: dict[str, str], password: str) -> str:
    """The credential file's content for the login's password, in the format asked for."""
    if params.get("credential_format", FORMAT_URL) == FORMAT_PASSWORD:
        return password + "\n"
    return credential_url(params["login"], password, params["host"], params["database"])


def password_in_url(text: str, login: str, host: str, database: str) -> str | None:
    """The password of a credential file, or None when it is not exactly this login's URL."""
    parts = urlsplit(text.rstrip("\r\n"))
    if parts.scheme != "postgres" or parts.username is None or parts.password is None:
        return None
    if unquote(parts.username) != login or parts.hostname != host or parts.port != PORT:
        return None
    if parts.path != f"/{database}" or parts.query or parts.fragment:
        return None
    password = unquote(parts.password)
    return password if PASSWORD.match(password) else None


def login_exists(docker: str, container: str, login: str, run: Run) -> bool:
    """Ask the server, as the administrator, whether the login exists.

    Raises:
        NewLoginError: The database refused the SQL or could not be reached, or answered oddly.
    """
    argv = [docker, "exec", "-i", container, "sh", "-c", CONTAINER_SHELL, "sh", login]
    done = run(argv, EXISTS_SQL)
    if done.returncode != 0:
        reason = (done.stderr or "").strip().replace(login, "<login>")[:SHOWN]
        raise NewLoginError("database", f"refused or could not be reached: {reason}")
    answer = done.stdout.strip()
    if answer not in ("0", "1"):
        raise NewLoginError("database", "the server's answer was not a count")
    return answer == "1"


def scram_verifier(password: str, salt: bytes, iterations: int = VERIFIER_ITERATIONS) -> str:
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


def set_password(docker: str, container: str, login: str, verifier: str, run: Run) -> None:
    """Give the login the password the verifier stands for, as the administrator.

    Raises:
        NewLoginError: The database refused the statement or could not be reached. The text
            holds no verifier, and the login's name is removed from it.
    """
    argv = [docker, "exec", "-i", container, "sh", "-c", CONTAINER_SHELL, "sh", login]
    done = run(argv, VERIFIER_SQL.format(verifier=verifier))
    if done.returncode != 0:
        reason = " ".join((done.stderr or "").split()).replace(verifier, "<hidden>")
        reason = reason.replace(login, "<login>")[:SHOWN]
        raise NewLoginError("database", f"refused or could not be reached: {reason}")


def kept_password(
    path: Path, login: str, host: str, database: str, credential_format: str = FORMAT_URL
) -> str | None:
    """The password the login's own credential file holds, or None when it is absent or not its."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    if credential_format == FORMAT_PASSWORD:
        password = text[:-1] if text.endswith("\n") else text
        return password if PASSWORD.match(password) else None
    return password_in_url(text, login, host, database)


def write_private(path: Path, content: str) -> None:
    """Write a file no one but its owner can read at any moment of it, then replace the old one."""
    temporary = path.parent / f".{secrets.token_hex(8)}.new"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)


@dataclass(frozen=True)
class Outcome:
    """What a run found and did, by name."""

    absent: bool
    actions: list[str]
    reissued: bool = False


def prepare(  # noqa: PLR0913
    params: dict[str, str],
    docker: str,
    run: Run,
    *,
    check_mode: bool,
    credential: Path,
    staged: Path,
    reissue: bool = False,
) -> Outcome:
    """Decide from the server and the files, and, unless it is a plan, write.

    Raises:
        NewLoginError: The server could not be asked, or a new password could not be set or kept.
    """
    if login_exists(docker, params["container"], params["login"], run):
        if not reissue or os.path.lexists(credential):
            return Outcome(absent=False, actions=[])
        return reissue_password(params, docker, run, check_mode=check_mode, credential=credential)
    actions: list[str] = []
    password = kept_password(
        credential,
        params["login"],
        params["host"],
        params["database"],
        params.get("credential_format", FORMAT_URL),
    )
    if password is None:
        password = secrets.token_urlsafe(PASSWORD_BYTES)
        actions.append(f"made the credential of {params['login']}")
        if not check_mode:
            write_private(credential, credential_text(params, password))
    actions.append(f"staged the password of {params['login']} for the program")
    if not check_mode:
        write_private(staged, password + "\n")
    return Outcome(absent=True, actions=actions)


def reissue_password(
    params: dict[str, str],
    docker: str,
    run: Run,
    *,
    check_mode: bool,
    credential: Path,
) -> Outcome:
    """Give a login that exists, and has no credential file, a new password and that file.

    The server is changed first and the file written after it. A failure between the two leaves
    the login as it was, with a password no one holds and no file, which the next run finds and
    repairs. The other order would leave a file whose password the server does not hold, which
    no later run looks at.

    Raises:
        NewLoginError: The server refused the password, or the file could not be written. The
            text holds no password.
    """
    login = params["login"]
    actions = [f"re-issued the password of {login}, which had no credential file"]
    if check_mode:
        return Outcome(absent=False, actions=actions, reissued=True)
    password = secrets.token_urlsafe(PASSWORD_BYTES)
    verifier = scram_verifier(password, secrets.token_bytes(SALT_BYTES))
    set_password(docker, params["container"], login, verifier, run)
    try:
        write_private(credential, credential_text(params, password))
    except OSError as error:
        reason = os.strerror(error.errno) if error.errno else "the file was refused"
        message = f"the password was set and its file could not be written ({reason})"
        raise NewLoginError("file", message) from None
    return Outcome(absent=False, actions=actions, reissued=True)


def check_params(params: dict[str, str]) -> None:
    """Refuse a parameter that is not the shape of what it names, before anything is run.

    Raises:
        NewLoginError: A parameter is not the shape of what it names.
    """
    for name in ("database", "login"):
        if not IDENTIFIER.match(params[name]):
            raise NewLoginError("parameter", f"{name} must be a lower-case identifier")
    if params.get("credential_format", FORMAT_URL) not in (FORMAT_URL, FORMAT_PASSWORD):
        raise NewLoginError("parameter", "credential_format must be url or password")
    if not HOST_NAME.match(params["host"]):
        raise NewLoginError("parameter", "host must be a host name")
    container = params["container"]
    if not container or container.startswith("-") or any(c.isspace() for c in container):
        raise NewLoginError("parameter", "container must be a container name")
    if params["credential_file"] == params["staged_file"]:
        raise NewLoginError("parameter", "the credential and the staged password must be two files")


def set_attributes(module: AnsibleModule, outcome: Outcome, params: dict[str, str]) -> bool:
    """Set the owner, group and mode of the files a run wrote, and say whether anything changed.

    The credential is written by a run that made the login's password or re-issued it; the staged
    password only by a run that made it. Both count as a change. A plan sets nothing.
    """
    changed = bool(outcome.actions)
    if module.check_mode:
        return changed
    p = module.params
    if outcome.absent or outcome.reissued:
        credential_args = module.load_file_common_arguments(p, path=params["credential_file"])
        changed = module.set_fs_attributes_if_different(credential_args, changed)
    if outcome.absent:
        staged = params["staged_file"]
        changed = module.set_owner_if_different(staged, str(p["staged_owner"]), changed)
        changed = module.set_group_if_different(staged, str(p["staged_group"]), changed)
        changed = module.set_mode_if_different(staged, str(p["staged_mode"]), changed)
    return changed


def main() -> None:
    """The module's entry point."""
    module = AnsibleModule(
        argument_spec={
            "container": {"type": "str", "required": True},
            "database": {"type": "str", "required": True},
            "login": {"type": "str", "required": True},
            "host": {"type": "str", "required": True},
            "credential_file": {"type": "path", "required": True},
            "staged_file": {"type": "path", "required": True},
            "staged_owner": {"type": "str", "required": True},
            "staged_group": {"type": "str", "required": True},
            "staged_mode": {"type": "str", "required": True},
            "credential_format": {
                "type": "str",
                "default": FORMAT_URL,
                "choices": [FORMAT_URL, FORMAT_PASSWORD],
            },
            "reissue_without_file": {"type": "bool", "default": False},
            "docker": {"type": "path", "default": "docker"},
        },
        add_file_common_args=True,
        supports_check_mode=True,
    )
    p = module.params
    names = (
        "container",
        "database",
        "login",
        "host",
        "credential_file",
        "staged_file",
        "credential_format",
    )
    params = {k: str(p[k]) for k in names}
    try:
        check_params(params)
        outcome = prepare(
            params,
            str(p["docker"]),
            run_process,
            check_mode=module.check_mode,
            credential=Path(params["credential_file"]),
            staged=Path(params["staged_file"]),
            reissue=bool(p["reissue_without_file"]),
        )
    except NewLoginError as error:
        module.fail_json(msg=f"control_plane_db_new_login: {error}")
    changed = set_attributes(module, outcome, params)
    module.exit_json(
        changed=changed, absent=outcome.absent, reissued=outcome.reissued, actions=outcome.actions
    )


if __name__ == "__main__":
    main()
