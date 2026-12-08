# ruff: noqa: TRY003, DOC501
"""Print one JSON object describing a container host: the state a round trip compares.

Runs INSIDE the container, fed on stdin by host_roundtrip.py, so nothing of it stays behind.
Standard library only. Each key is `kind:name` and each value one line of text; the host record
program that replaces this probe returns the same shape (see host_roundtrip.py, State).
The files are named with mode, owner, size and sha256, never with a time.

The capture is the whole filesystem minus the listed trees below, each with its reason. A capture
that cannot be complete raises `CaptureError` (a command that fails or times out, output that does
not parse, a section that is empty, a directory or file that cannot be read) and the program exits
non-zero with the reason on stderr: it never prints a smaller state in its place.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

COMMAND_SECONDS: Final = 120

# Trees whose content is not captured. The directory itself is: its existence, mode and owner.
EXCLUDED_TREES: Final = (
    ("/proc", "the kernel's process view, not files"),
    ("/sys", "the kernel's device view, not files"),
    ("/dev", "device nodes the container runtime makes"),
    ("/run", "a tmpfs of runtime state: sockets, pid files, locks (units are read from systemd)"),
    ("/tmp", "scratch"),  # noqa: S108
    ("/var/tmp", "scratch"),  # noqa: S108
    ("/var/cache", "package and other caches, rebuilt on demand and time dependent"),
    ("/var/backups", "copies of the package database a daily job takes, named by time"),
    (
        "/var/lib/apt/lists",
        "the package indexes, as fetched on the day (packages are read from dpkg)",
    ),
    (
        "/var/lib/systemd/timers",
        "stamp files a timer leaves when it fires, so they appear by timing",
    ),
    ("/var/log/journal", "journal files, named by the machine id and written by time"),
    ("/root/.ansible", "the controller's scratch on the host"),
    ("/root/.cache", "caches"),
    ("/root/.local/state/gh", "an id the image's own client makes on first use"),
)
# Trees whose files are named with mode and owner but not read: content legitimately per run.
NAMES_ONLY_TREES: Final = (
    (
        "/var/lib/systemd",
        "state systemd rewrites itself (random seed, catalog); the names carry the meaning",
    ),
    ("/var/lib/logrotate", "the rotation status file holds dates"),
    (
        "/var/lib/fail2ban/fail2ban.sqlite3",
        "the ban database the fail2ban daemon rewrites as it runs, so its bytes differ between two "
        "containers that ran for different lengths; its presence, mode and owner are compared",
    ),
)
# Trees of which only the directories are captured: files are logs written by time, but a
# directory a role makes for its own logs, with its mode and owner, is role state.
DIRS_ONLY_TREES: Final = (
    ("/var/log", "log files are written by time; a role's log directory is state"),
)
# A directory of this name keeps its own entry and nothing under it.
EXCLUDED_DIR_NAMES: Final = (
    (
        "__pycache__",
        "compiled files appear whenever a program first runs and carry their source's time",
    ),
)
# Units that exist only while something runs, so they say nothing about a role.
TRANSIENT_UNIT_SUFFIXES: Final = (".scope", ".mount", ".device", ".swap", ".slice", ".automount")
POLICY_KEYS: Final = ("excluded_trees", "names_only_trees", "dirs_only_trees")


class CaptureError(Exception):
    """The state could not be captured completely; the message says why."""


@dataclass(frozen=True)
class Policy:
    """What the walk leaves out or reads in part."""

    excluded: tuple[str, ...]
    names_only: tuple[str, ...]
    dirs_only: tuple[str, ...]
    excluded_names: tuple[str, ...]


def valid_tree(path: str) -> bool:
    """Return True for an absolute, normalised path that is not the root."""
    return (
        path.startswith("/")
        and path != "/"
        and os.path.normpath(path) == path
        and not path.startswith("//")
    )


def tree_list(value: object, what: str) -> tuple[str, ...]:
    """Return a list of tree paths from the policy argument, or refuse."""
    if not isinstance(value, list) or not all(isinstance(p, str) and valid_tree(p) for p in value):
        raise CaptureError(f"{what}: not a list of absolute normalised paths")
    return tuple(value)


def make_policy(extra: Mapping[str, object] | None = None) -> Policy:
    """Return the listed defaults plus the trees a host scenario adds."""
    extra = {} if extra is None else extra
    unknown = set(extra) - set(POLICY_KEYS)
    if unknown:
        raise CaptureError(f"unknown policy keys: {sorted(unknown)}")
    return Policy(
        excluded=(
            *(p for p, _ in EXCLUDED_TREES),
            *tree_list(extra.get("excluded_trees", []), "excluded_trees"),
        ),
        names_only=(
            *(p for p, _ in NAMES_ONLY_TREES),
            *tree_list(extra.get("names_only_trees", []), "names_only_trees"),
        ),
        dirs_only=(
            *(p for p, _ in DIRS_ONLY_TREES),
            *tree_list(extra.get("dirs_only_trees", []), "dirs_only_trees"),
        ),
        excluded_names=tuple(n for n, _ in EXCLUDED_DIR_NAMES),
    )


def inside(path: str, tree: str) -> bool:
    """Return True when path is the tree or below it."""
    return path == tree or path.startswith(tree + "/")


def pruned(path: str, policy: Policy) -> bool:
    """Return True when the walk never lists inside this directory."""
    return os.path.basename(path) in policy.excluded_names or any(
        path == tree for tree in policy.excluded
    )


def hidden(path: str, policy: Policy) -> bool:
    """Return True when the capture holds nothing for a path: it is inside a pruned directory."""
    parent = os.path.dirname(path)
    while parent not in ("/", ""):
        if pruned(parent, policy):
            return True
        parent = os.path.dirname(parent)
    return False


def treatment(path: str, policy: Policy) -> str:
    """Return how a path is captured: `full`, `names` (no content) or `dirs` (directories only)."""
    best, how = -1, "full"
    for trees, label in ((policy.names_only, "names"), (policy.dirs_only, "dirs")):
        for tree in trees:
            if inside(path, tree) and len(tree) > best:
                best, how = len(tree), label
    return how


def run(argv: list[str]) -> str:
    """Return stdout of a command; a command that is absent, fails or hangs is an error."""
    try:
        done = subprocess.run(  # noqa: S603
            argv, capture_output=True, text=True, check=False, timeout=COMMAND_SECONDS
        )
    except OSError as error:
        raise CaptureError(f"{argv[0]} cannot run: {error}") from error
    except subprocess.TimeoutExpired as error:
        raise CaptureError(f"{argv[0]} timed out after {COMMAND_SECONDS}s") from error
    if done.returncode != 0:
        raise CaptureError(f"{' '.join(argv)} exited {done.returncode}: {done.stderr[-200:]}")
    return done.stdout


def fields(line: str, minimum: int, what: str) -> list[str]:
    """Split a line of a command's output, refusing a line with fewer fields than it must have."""
    parts = line.split()
    if len(parts) < minimum:
        raise CaptureError(f"{what}: cannot read the line {line[:80]!r}")
    return parts


def require(found: dict[str, str], what: str) -> dict[str, str]:
    """Return a section of the state, refusing one that is empty: every host has some."""
    if not found:
        raise CaptureError(f"{what}: nothing captured, and every host has some")
    return found


class VanishedError(Exception):
    """A path vanished between being listed and being read."""


def digest(path: str) -> str:
    """Return the sha256 of a regular file's bytes."""
    sha = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for block in iter(lambda: handle.read(1 << 20), b""):
                sha.update(block)
    except FileNotFoundError as error:
        raise VanishedError from error
    except OSError as error:
        raise CaptureError(f"cannot read {path}: {error.strerror}") from error
    return sha.hexdigest()


def describe(path: str, content: bool = True) -> str | None:
    """Describe one path without following links, or None when it is gone.

    With content False a regular file is named with mode and owner only.
    """
    try:
        return describe_now(path, content)
    except (FileNotFoundError, VanishedError):
        return None
    except OSError as error:
        raise CaptureError(f"cannot read {path}: {error.strerror}") from error


def describe_now(path: str, content: bool) -> str:
    """Describe one path; a path that is gone raises FileNotFoundError or VanishedError."""
    info = os.lstat(path)
    mode = f"{stat.S_IMODE(info.st_mode):04o}"
    owner = f"{info.st_uid}:{info.st_gid}"
    if stat.S_ISLNK(info.st_mode):
        return f"link {owner} -> {os.readlink(path)}"
    if stat.S_ISDIR(info.st_mode):
        return f"dir {mode} {owner}"
    if stat.S_ISREG(info.st_mode):
        if not content:
            return f"file {mode} {owner}"
        return f"file {mode} {owner} {info.st_size} sha256={digest(path)}"
    return f"other {mode} {owner}"


def unreadable(error: OSError) -> None:
    """Raise for a directory the walk cannot list: a capture with a hole in it is not a capture."""
    raise CaptureError(f"cannot list {error.filename}: {error.strerror}")


def walk(roots: Iterable[str], policy: Policy | None = None) -> dict[str, str]:
    """Return `file:PATH` for every path under the roots, as the policy captures it."""
    policy = make_policy() if policy is None else policy
    found: dict[str, str] = {}
    for root in roots:
        for current, dirs, files in os.walk(root, followlinks=False, onerror=unreadable):
            for name in [*dirs, *files]:
                path = os.path.join(current, name)
                how = treatment(path, policy)
                described = describe(path, content=how == "full")
                if described is None or (how == "dirs" and not described.startswith("dir ")):
                    continue
                found[f"file:{path}"] = described
            dirs[:] = [d for d in dirs if not pruned(os.path.join(current, d), policy)]
    return found


def units() -> dict[str, str]:
    """Return `unit:NAME` for each unit file's enabled state and each loaded unit's run state."""
    found: dict[str, str] = {}
    listing = run(["systemctl", "list-unit-files", "--no-legend", "--no-pager"])
    for line in listing.splitlines():
        if line.strip():
            parts = fields(line, 2, "systemctl list-unit-files")
            if not parts[0].endswith(TRANSIENT_UNIT_SUFFIXES):
                found[f"unit:{parts[0]}"] = f"enabled-state={parts[1]}"
    require(found, "unit files")
    listing = run(["systemctl", "list-units", "--all", "--plain", "--no-legend", "--no-pager"])
    for line in listing.splitlines():
        if line.strip():
            parts = fields(line, 4, "systemctl list-units")
            if not parts[0].endswith(TRANSIENT_UNIT_SUFFIXES):
                key = f"unit:{parts[0]}"
                before = found.get(key, "enabled-state=none")
                found[key] = f"{before} load={parts[1]} active={parts[2]}/{parts[3]}"
    return found


def packages() -> dict[str, str]:
    """Return `package:NAME` with the installed version and architecture."""
    found: dict[str, str] = {}
    listing = run(["dpkg-query", "-W", "-f", "${Package} ${Version} ${Architecture}\\n"])
    for line in listing.splitlines():
        if line.strip():
            parts = fields(line, 3, "dpkg-query")
            found[f"package:{parts[0]}:{parts[2]}"] = parts[1]
    return require(found, "packages")


def accounts(path: str, kind: str) -> dict[str, str]:
    """Return `user:NAME` or `group:NAME` from a colon file, with no password field."""
    found: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    except (OSError, UnicodeDecodeError) as error:
        raise CaptureError(f"cannot read {path}: {error}") from error
    for line in text.splitlines():
        if line.strip() and not line.startswith("#"):
            parts = line.split(":")
            if len(parts) < 3:
                raise CaptureError(f"{path}: cannot read the line {line[:40]!r}")
            found[f"{kind}:{parts[0]}"] = ":".join([*parts[2:3], *parts[3:]])
    return require(found, path)


def capture(policy: Policy) -> dict[str, str]:
    """Return the whole state."""
    return {
        **require(walk(["/"], policy), "files"),
        **units(),
        **packages(),
        **accounts("/etc/passwd", "user"),
        **accounts("/etc/group", "group"),
    }


def policy_argument(argv: Sequence[str]) -> Mapping[str, object]:
    """Read the one optional argument: a JSON object of the trees a host adds."""
    extra: object = json.loads(argv[0]) if argv else {}
    if not isinstance(extra, dict):
        raise CaptureError("the policy argument is not an object")
    return extra


def main(argv: Sequence[str]) -> int:
    """Print the whole state, or the reason there is none."""
    try:
        state = capture(make_policy(policy_argument(argv)))
    except (CaptureError, ValueError) as error:
        sys.stderr.write(f"capture failed: {error}\n")
        return 3
    json.dump(state, sys.stdout, sort_keys=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
