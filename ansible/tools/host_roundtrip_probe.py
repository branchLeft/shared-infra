# ruff: noqa: TRY003, DOC501
"""Print one JSON object describing a container host: the state a round trip compares.

Runs INSIDE the container, fed on stdin by host_roundtrip.py, so nothing of it stays behind.
Standard library only. Each key is `kind:name` and each value one line of text; the host record
program that replaces this probe returns the same shape (see host_roundtrip.py, State).
The files are named with mode, owner, size and sha256, never with a time.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Final

# The trees a role writes to. Everything else on the image is the image's own.
ROOTS: Final = (
    "/etc",
    "/opt",
    "/usr/local",
    "/usr/lib/systemd/system",
    "/var/lib/branchleft",
    "/root",
    "/home",
)
# Units that exist only while something runs, so they say nothing about a role.
TRANSIENT_UNIT_SUFFIXES: Final = (".scope", ".mount", ".device", ".swap", ".slice", ".automount")


def run(argv: list[str]) -> str:
    """Return stdout of a command, or an empty string when it is absent or fails."""
    try:
        done = subprocess.run(argv, capture_output=True, text=True, check=False)  # noqa: S603
    except OSError:
        return ""
    return done.stdout if done.returncode == 0 else ""


def digest(path: str) -> str:
    """Return the sha256 of a regular file's bytes, or an error marker."""
    sha = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for block in iter(lambda: handle.read(1 << 20), b""):
                sha.update(block)
    except OSError as error:
        return f"unreadable:{error.errno}"
    return sha.hexdigest()


def describe(path: str) -> str | None:
    """Describe one path without following links, or None when it is gone."""
    try:
        info = os.lstat(path)
    except OSError:
        return None
    mode = f"{stat.S_IMODE(info.st_mode):04o}"
    owner = f"{info.st_uid}:{info.st_gid}"
    if stat.S_ISLNK(info.st_mode):
        return f"link {owner} -> {os.readlink(path)}"
    if stat.S_ISDIR(info.st_mode):
        return f"dir {mode} {owner}"
    if stat.S_ISREG(info.st_mode):
        return f"file {mode} {owner} {info.st_size} sha256={digest(path)}"
    return f"other {mode} {owner}"


def walk(roots: Iterable[str]) -> dict[str, str]:
    """Return `file:PATH` for every path under the roots."""
    found: dict[str, str] = {}
    for root in roots:
        if not Path(root).exists():
            continue
        for current, dirs, files in os.walk(root, followlinks=False):
            for name in [*dirs, *files]:
                path = os.path.join(current, name)
                described = describe(path)
                if described is not None:
                    found[f"file:{path}"] = described
    return found


def units() -> dict[str, str]:
    """Return `unit:NAME` for each unit file's enabled state and each loaded unit's run state."""
    found: dict[str, str] = {}
    for line in run(["systemctl", "list-unit-files", "--no-legend", "--no-pager"]).splitlines():
        parts = line.split()
        if len(parts) >= 2 and not parts[0].endswith(TRANSIENT_UNIT_SUFFIXES):
            found[f"unit:{parts[0]}"] = f"enabled-state={parts[1]}"
    listing = run(["systemctl", "list-units", "--all", "--plain", "--no-legend", "--no-pager"])
    for line in listing.splitlines():
        parts = line.split()
        if len(parts) >= 4 and not parts[0].endswith(TRANSIENT_UNIT_SUFFIXES):
            key = f"unit:{parts[0]}"
            before = found.get(key, "enabled-state=none")
            found[key] = f"{before} load={parts[1]} active={parts[2]}/{parts[3]}"
    return found


def packages() -> dict[str, str]:
    """Return `package:NAME` with the installed version and architecture."""
    found: dict[str, str] = {}
    for line in run(
        ["dpkg-query", "-W", "-f", "${Package} ${Version} ${Architecture}\\n"]
    ).splitlines():
        parts = line.split()
        if len(parts) == 3:
            found[f"package:{parts[0]}:{parts[2]}"] = parts[1]
    return found


def accounts(path: str, kind: str) -> dict[str, str]:
    """Return `user:NAME` or `group:NAME` from a colon file, with no password field."""
    found: dict[str, str] = {}
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return found
    for line in text.splitlines():
        fields = line.split(":")
        if len(fields) >= 3:
            found[f"{kind}:{fields[0]}"] = ":".join([*fields[2:3], *fields[3:]])
    return found


def main() -> int:
    """Print the whole state."""
    state = {
        **walk(ROOTS),
        **units(),
        **packages(),
        **accounts("/etc/passwd", "user"),
        **accounts("/etc/group", "group"),
    }
    json.dump(state, sys.stdout, sort_keys=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
