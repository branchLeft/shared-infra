#!/usr/bin/python
"""Runs one container of the applications image with the administrator's URL on its standard input.

The delivery brings a database provisioned by an older image up to the image's manifest with the
image's own program (``--add-principals``), which creates what is absent and needs the database
administrator's connection URL. The host holds that password only as the database container's own
``POSTGRES_PASSWORD``. This module reads it there, builds the URL in memory and gives it to the
program on standard input, so the URL is never a file, an argument, an environment variable or a
variable of the play, and nothing of it reaches the output.

The program it runs is the caller's ``docker run`` and nothing else: the first two words must be the
Docker program and ``run``, and the call must keep standard input open (``-i``), or the URL would
reach no one. What the program prints is returned with the password and the URL removed.
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable, Sequence
from typing import Final, TypedDict
from urllib.parse import quote

from ansible.module_utils.basic import AnsibleModule

DOCUMENTATION = r"""
module: control_plane_db_admin_run
short_description: Run a container with the database administrator's URL on its standard input
description:
  - Reads the administrator's password from the database container's own environment, builds the
      connection URL in memory and runs the given C(docker run) with it on standard input.
  - The password and the URL are in no argument, file, environment variable or variable, and are
      removed from what the program printed.
  - Refuses a call that is not C(docker run) with standard input open.
version_added: "1.0.0"
author:
  - branchLeft
options:
  container:
    description: The database container, as Docker names it.
    type: str
    required: true
  host:
    description: The host name in the connection URL, as the applications reach the database.
    type: str
    required: true
  argv:
    description: The whole command, starting with the Docker program and C(run), and holding C(-i).
    type: list
    elements: str
    required: true
  docker:
    description: The Docker program. Only a test changes it.
    type: path
    default: docker
attributes:
  check_mode:
    support: none
    details: Runs a container, so a plan never runs it.
"""

EXAMPLES = r"""
- name: Add the principals the image's manifest names and the database lacks
  control_plane_db_admin_run:
    container: control-plane-db-1
    host: db
    argv: ['docker', 'run', '--rm', '-i', 'IMAGE', 'node', 'program.js', '--add-principals']
  register: result
  failed_when: false
  no_log: true
"""

RETURN = r"""
rc:
  description: The program's exit code, or 1 when the URL could not be made or the program started.
  returned: always
  type: int
stdout_lines:
  description: What the program printed, with the password and the URL removed.
  returned: always
  type: list
  elements: str
stderr_lines:
  description: What the program printed on its error stream, with the password and the URL removed.
  returned: always
  type: list
  elements: str
"""

HOST_NAME: Final = re.compile(
    r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\Z"
)
PORT: Final = 5432
ADMINISTRATOR: Final = "postgres"
# The shell the database container runs: the password from the container's own environment, printed
# with no line break. $POSTGRES_PASSWORD is expanded by that shell, not by this host.
CONTAINER_SHELL: Final = (
    'printf %s "${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is not set in the db container}"'
)

Run = Callable[[Sequence[str], str], "subprocess.CompletedProcess[str]"]


class Result(TypedDict):
    """What the module returns of the program it ran."""

    rc: int
    stdout_lines: list[str]
    stderr_lines: list[str]


class AdminRunError(Exception):
    """A refusal. Its text is fixed words and names; it carries no password and no URL."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")


def run_process(argv: Sequence[str], stdin: str) -> subprocess.CompletedProcess[str]:
    """Run a program with text on standard input, capturing both output streams."""
    return subprocess.run(argv, input=stdin, capture_output=True, text=True, check=False)  # noqa: S603


def check_params(params: dict[str, str], argv: Sequence[str], docker: str) -> None:
    """Refuse a parameter that is not the shape of what it names, before anything is run.

    Raises:
        AdminRunError: A parameter is not the shape of what it names.
    """
    container = params["container"]
    if not container or container.startswith("-") or any(c.isspace() for c in container):
        raise AdminRunError("parameter", "container must be a container name")
    if not HOST_NAME.match(params["host"]):
        raise AdminRunError("parameter", "host must be a host name")
    if list(argv[:2]) != [docker, "run"]:
        raise AdminRunError("parameter", "argv must start with the Docker program and run")
    if "-i" not in argv:
        raise AdminRunError("parameter", "argv must keep standard input open (-i)")


def read_password(docker: str, container: str, run: Run) -> str:
    """The administrator's password, from the database container's own environment.

    Raises:
        AdminRunError: The container could not be asked or holds no password. The reason names
            the exit code and nothing the container printed.
    """
    done = run([docker, "exec", container, "sh", "-c", CONTAINER_SHELL], "")
    if done.returncode != 0 or done.stdout == "":
        raise AdminRunError(
            "password",
            f"the db container did not give its administrator's password (exit {done.returncode})",
        )
    return done.stdout


def administrator_url(password: str, host: str) -> str:
    """The administrator's connection URL, as the program reads a file: one line."""
    return f"postgres://{ADMINISTRATOR}:{quote(password, safe='')}@{host}:{PORT}/postgres\n"


def redacted(text: str, secrets: Sequence[str]) -> list[str]:
    """The lines of a program's output with every secret removed."""
    for secret in secrets:
        text = text.replace(secret, "<hidden>")
    return text.splitlines()


def run_with_url(docker: str, container: str, host: str, argv: Sequence[str], run: Run) -> Result:
    """Make the URL, run the program with it on standard input, return its redacted output.

    Raises:
        AdminRunError: The URL could not be made.
    """
    password = read_password(docker, container, run)
    url = administrator_url(password, host)
    done = run(list(argv), url)
    secrets = [url.rstrip("\n"), quote(password, safe=""), password]
    return Result(
        rc=done.returncode,
        stdout_lines=redacted(done.stdout or "", secrets),
        stderr_lines=redacted(done.stderr or "", secrets),
    )


def main() -> None:
    """The module's entry point."""
    module = AnsibleModule(
        argument_spec={
            "container": {"type": "str", "required": True},
            "host": {"type": "str", "required": True},
            "argv": {"type": "list", "elements": "str", "required": True},
            "docker": {"type": "path", "default": "docker"},
        },
        supports_check_mode=False,
    )
    p = module.params
    docker = str(p["docker"])
    argv = [str(word) for word in p["argv"]]
    try:
        check_params({"container": str(p["container"]), "host": str(p["host"])}, argv, docker)
        result = run_with_url(docker, str(p["container"]), str(p["host"]), argv, run_process)
    except AdminRunError as error:
        module.fail_json(msg=f"control_plane_db_admin_run: {error}")
    module.exit_json(
        changed=True,
        rc=result["rc"],
        stdout_lines=result["stdout_lines"],
        stderr_lines=result["stderr_lines"],
    )


if __name__ == "__main__":
    main()
