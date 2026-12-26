# ruff: noqa: TRY003, DOC501
"""Print one JSON object describing a container host: the state a round trip compares.

Runs INSIDE the container, fed on stdin by host_roundtrip.py, so nothing of it stays behind.
Standard library only. Each key is `kind:name` and each value one line of text; the host record
program that replaces this probe returns the same shape (see host_roundtrip.py, State).
The files are named with mode, owner, size and sha256, never with a time.

The Docker layer (`docker:layer` and one entry for each container, image, volume, network and
compose project) is read from the daemon in the container; where Docker is expected and the daemon
cannot be queried the capture fails, and where there is no Docker it reads `absent`. Values in it
are `key=value` words, so the harness can name the field that differs and never print a value.

The capture is the whole filesystem minus the listed trees below, each with its reason. A capture
that cannot be complete raises `CaptureError` (a command that fails or times out, output that does
not parse, a section that is empty, a directory or file that cannot be read) and the program exits
non-zero with the reason on stderr: it never prints a smaller state in its place.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from collections import defaultdict
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

COMMAND_SECONDS: Final = 120
# How long the Docker daemon may take to answer after boot, and how long a container with a health
# check may stay `starting`, before the capture gives up (a capture that gives up is `not proven`).
DOCKER_READY_SECONDS: Final = 30
DOCKER_SETTLE_SECONDS: Final = 120
DOCKER_POLL_SECONDS: Final = 2
COMPOSE_PROJECT: Final = "com.docker.compose.project"
COMPOSE_SERVICE: Final = "com.docker.compose.service"
# The name Docker gives a container made without one: two lower-case words joined by `_`.
GENERATED_NAME: Final = re.compile(r"[a-z]+_[a-z]+\Z")
# A volume is read as a listing: every path with its type, mode, owner and size, and the sha256 of
# each regular file, streamed. A volume with more entries or more bytes than these is refused
# (`not proven`), never read by size alone.
VOLUME_MAX_ENTRIES: Final = 50_000
VOLUME_MAX_BYTES: Final = 256 * 1024 * 1024
# What a stand-in Docker client may not sit beside: a socket, a daemon process, a data directory
# with anything in it.
DOCKER_SOCKETS: Final = ("/run/docker.sock", "/var/run/docker.sock")
DOCKER_DATA_DIR: Final = "/var/lib/docker"
DOCKER_PROCESS_NAMES: Final = ("dockerd", "containerd")
PROC_DIR: Final = "/proc"
CONFIG_HASH_LENGTH: Final = 12
# A volume Docker named itself: 64 hex digits.
ANONYMOUS_VOLUME: Final = re.compile(r"[0-9a-f]{64}\Z")
ANONYMOUS_LABEL: Final = "com.docker.volume.anonymous"
# Docker and containerd keep what they hold for a container under its id, which is random per
# container: its rootfs, its state directory and its containerd task. The compared key names
# each of them by what the container is instead.
ENV_NAME: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
CONTAINER_ID_PATH: Final = re.compile(
    r"/var/lib/(?:docker/rootfs/overlayfs|docker/containers"
    r"|containerd/io\.containerd\.runtime\.v2\.task/moby)/(?P<id>[0-9a-f]{64})(?=/|\Z)"
)
JOINED_CONTAINER: Final = "container:"
JOINED_ID_PREFIX: Final = re.compile(r"[0-9a-f]{12,}\Z")
NAME_KEY: Final = "name:"
DOCKER_CLIENT_PATHS: Final = ("/usr/bin/docker", "/usr/local/bin/docker", "/bin/docker")
# Every layer key is one of these kinds. The layer marker is always present, so a capture that
# lacks it is a capture that never looked.
LAYER_KEY: Final = "docker:layer"
LAYER_ABSENT: Final = "absent"
LAYER_PRESENT: Final = "present"
# How a scenario says Docker is to be read: `auto` (the daemon is expected when the container has a
# Docker client), `expected` (the daemon must answer whatever the client), `stand_in` (the client
# is a stand-in and no daemon runs, so the layer reads absent; a daemon that answers is refused).
# The one argument that makes the probe print the daemon signs and nothing else.
SIGNS_ARGUMENT: Final = "--daemon-signs"
MODE_AUTO: Final = "auto"
MODE_EXPECTED: Final = "expected"
MODE_STAND_IN: Final = "stand_in"
DOCKER_MODES: Final = (MODE_AUTO, MODE_EXPECTED, MODE_STAND_IN)
DOCKER_KINDS: Final = ("docker:", "container:", "image:", "volume:", "network:", "compose:")
# What the Docker layer compares for each kind of object, printed with every result.
DOCKER_SCOPE: Final = (
    (
        "containers",
        "name (or, for a name Docker generated, image reference and command fingerprint with a "
        "count), image reference and id, state, health, restart policy, compose project and "
        "service, and one `config` hash of command, entrypoint, environment, user, working "
        "directory, mounts, ports, network mode, privilege and capabilities; no value is kept "
        "but the hash; not logs or processes",
    ),
    (
        "images",
        "each tag (or the id of an untagged image) with the image id and repository digests; "
        "not layers",
    ),
    (
        "volumes",
        "name, driver, compose project, the names of its labels and one hash of their values "
        "(never a value), a fingerprint of everything under the volume (paths, types, modes, "
        "owners, sizes and the sha256 of every file; a volume over 256 MiB or 50,000 entries is "
        "refused) and a `config` hash of its driver options",
    ),
    (
        "networks",
        "name, driver, scope, internal flag, compose project and a `config` hash of address "
        "ranges, options, flags and the names attached",
    ),
    ("compose projects", "each project named by a label, with its services and object counts"),
)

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
POLICY_KEYS: Final = (
    "excluded_trees",
    "names_only_trees",
    "dirs_only_trees",
    "docker_layer",
    "docker_named",
    "docker_group_generated",
    "secret_env",
)


class CaptureError(Exception):
    """The state could not be captured completely; the message says why."""


class CommandTimeoutError(CaptureError):
    """A command did not finish in time."""


@dataclass(frozen=True)
class Policy:
    """What the walk leaves out or reads in part."""

    excluded: tuple[str, ...]
    names_only: tuple[str, ...]
    dirs_only: tuple[str, ...]
    excluded_names: tuple[str, ...]
    docker_layer: str = MODE_AUTO
    docker_named: tuple[str, ...] = ()
    docker_group_generated: bool = True
    # Environment variables whose values a host generates for itself (a key made on first start).
    # A container's environment compares them by name only; every other value still counts.
    secret_env: tuple[str, ...] = ()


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
    mode = extra.get("docker_layer", MODE_AUTO)
    if mode not in DOCKER_MODES:
        raise CaptureError(f"docker_layer: not one of {', '.join(DOCKER_MODES)}")
    named = extra.get("docker_named", [])
    if not isinstance(named, list) or not all(isinstance(n, str) for n in named):
        raise CaptureError("docker_named: not a list of names")
    group = extra.get("docker_group_generated", True)
    if not isinstance(group, bool):
        raise CaptureError("docker_group_generated: not true or false")
    secret = extra.get("secret_env", [])
    if not isinstance(secret, list) or not all(
        isinstance(n, str) and ENV_NAME.fullmatch(n) for n in secret
    ):
        raise CaptureError("secret_env: not a list of environment variable names")
    return Policy(
        secret_env=tuple(secret),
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
        docker_layer=str(mode),
        docker_named=tuple(named),
        docker_group_generated=group,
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
        raise CommandTimeoutError(f"{argv[0]} timed out after {COMMAND_SECONDS}s") from error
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


def left_out_file(path: str, policy: Policy) -> bool:
    """Return True for an excluded path that is a file (or link): the capture holds nothing for it.
    An excluded directory is still listed, as its own entry, and what is under it is pruned."""
    return path in policy.excluded and not os.path.isdir(path)


def compared(path: str, container_keys: Mapping[str, str]) -> str:
    """Return the path as it is compared: a container's rootfs, state directory or task named by
    what the container is, when the capture knows the container. An id it does not know stays as
    it is, so a leftover of a removed container still differs."""
    match = CONTAINER_ID_PATH.search(path)
    if match is None or match.group("id") not in container_keys:
        return path
    start, end = match.span("id")
    return path[:start] + container_keys[match.group("id")] + path[end:]


def walk(
    roots: Iterable[str],
    policy: Policy | None = None,
    container_keys: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return `file:PATH` for every path under the roots, as the policy captures it."""
    policy = make_policy() if policy is None else policy
    keys: Mapping[str, str] = {} if container_keys is None else container_keys
    found: dict[str, str] = {}
    for root in roots:
        for current, dirs, files in os.walk(root, followlinks=False, onerror=unreadable):
            for name in [*dirs, *files]:
                path = os.path.join(current, name)
                if left_out_file(path, policy):
                    continue
                # The named path is the one the policy trees and the compared key use; the real
                # path is what is read.
                shown = compared(path, keys)
                how = treatment(shown, policy)
                described = describe(path, content=how == "full")
                if described is None or (how == "dirs" and not described.startswith("dir ")):
                    continue
                key = f"file:{shown}"
                if key in found:
                    raise CaptureError(f"two paths are compared as {key}")
                found[key] = described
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


def pause(seconds: float) -> None:
    """Wait; the one place the Docker layer sleeps, so a test can stand it in."""
    time.sleep(seconds)


def clock() -> float:
    """Seconds on a clock that only goes forward; the Docker layer's one clock."""
    return time.monotonic()


def docker_installed() -> bool:
    """Return True when this host has a Docker client: the layer is then expected to answer."""
    return shutil.which("docker") is not None or any(
        os.path.exists(path) for path in DOCKER_CLIENT_PATHS
    )


def dig(node: object, *path: str) -> object:
    """Return the value at a key path of a parsed JSON record, or None when any step is absent."""
    for key in path:
        node = node.get(key) if isinstance(node, dict) else None
    return node


def token(value: object, default: str = "none") -> str:
    """Return a value as one word with no whitespace, so a line splits back into its fields."""
    if isinstance(value, bool):
        return "true" if value else "false"
    text = value if isinstance(value, str) else ""
    return "_".join(text.split()) or default


def must(node: object, what: str, *path: str) -> str:
    """Return a string a Docker record must have; a record without it is not understood."""
    found = dig(node, *path)
    if not isinstance(found, str) or not found:
        raise CaptureError(f"docker {what}: a record has no {'.'.join(path)}")
    return found


def must_flag(node: object, what: str, *path: str) -> str:
    """Return a true or false a Docker record must have; a record without it is not understood."""
    found = dig(node, *path)
    if not isinstance(found, bool):
        raise CaptureError(f"docker {what}: a record has no {'.'.join(path)}")
    return token(found)


def label(labels: object, key: str) -> str:
    """Return one label's value as a word, or `none`."""
    return token(labels.get(key)) if isinstance(labels, dict) else "none"


def strings(value: object) -> list[str]:
    """Return the strings of a JSON list, or an empty list for anything else."""
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def config_hash(*parts: object) -> str:
    """Return a short hash of what an object is configured to do. It is only ever compared and
    printed as the word `config`: a value in it (an environment variable, a command) may be a
    secret, so nothing of it is kept but the hash of the whole."""
    text = json.dumps(parts, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:CONFIG_HASH_LENGTH]


def records_of(value: object) -> list[dict[str, object]]:
    """Return the objects of a JSON list, or an empty list for anything else."""
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def is_anonymous(record: object) -> bool:
    """Return True for a volume Docker named itself. A daemon that gives volumes labels marks
    these with `com.docker.volume.anonymous`, and then a label decides: a volume with the shape
    of a made-up name and a compose label is a named volume. Only a record with no labels field
    (an older daemon) is told by the shape of its name, 64 hexadecimal digits."""
    labels = dig(record, "Labels")
    if isinstance(labels, dict):
        return ANONYMOUS_LABEL in labels
    return ANONYMOUS_VOLUME.fullmatch(token(dig(record, "Name"), "")) is not None


def volume_labels(record: object) -> tuple[str, str]:
    """Return the names of every label a volume has, sorted and joined by commas (or `none`), and
    a hash of the names with their values: a value may be a secret, so it is never kept, only
    compared. A record with no labels field reads as one with none."""
    found = dig(record, "Labels")
    labels = {str(k): str(v) for k, v in found.items()} if isinstance(found, dict) else {}
    names = ",".join(sorted(token(key) for key in labels)) or "none"
    return names, config_hash(sorted(labels.items()))


def volume_kinds(volumes: Sequence[object]) -> dict[str, bool]:
    """Return, for each listed volume, whether Docker named it itself."""
    return {token(dig(v, "Name"), ""): is_anonymous(v) for v in volumes}


def anonymous_name(name: str, kinds: Mapping[str, bool]) -> bool:
    """Return True when a volume named so is one Docker named itself: as its record says, or by
    the shape of its name when it is not among the listed volumes."""
    return kinds.get(name, ANONYMOUS_VOLUME.fullmatch(name) is not None)


def mount_form(mount: dict[str, object], kinds: Mapping[str, bool] | None = None) -> list[str]:
    """One mount as the words that decide what it does: its kind, where it is and how it is
    mounted, and what is mounted (a bind's source, a volume's name unless Docker named it)."""
    kind = token(mount.get("Type"))
    name = token(mount.get("Name"), "")
    what = token(mount.get("Source"), "") if kind == "bind" else name
    if kind == "volume" and anonymous_name(name, kinds or {}):
        what = "anonymous"
    return [kind, token(mount.get("Destination")), token(mount.get("RW")), what]


def bind_form(bind: str, kinds: Mapping[str, bool] | None = None) -> str:
    """A bind as written, with the name of a volume Docker named itself replaced by a word."""
    source, colon, rest = bind.partition(":")
    return f"anonymous{colon}{rest}" if anonymous_name(source, kinds or {}) else bind


def port_bindings(node: object) -> Sequence[object]:
    """Published ports in an order that does not depend on how Docker listed them."""
    if not isinstance(node, dict):
        return []
    return sorted(
        [
            str(port),
            sorted([str(dig(b, "HostIp")), str(dig(b, "HostPort"))] for b in records_of(bindings)),
        ]
        for port, bindings in node.items()
    )


def network_mode(record: object, targets: Mapping[str, str]) -> str:
    """Return a container's network mode; `container:X` is read as the container it joins, by the
    name or group key the compared state gives it, so a re-created target does not differ. X is
    a full id, an exact name, or the first 12 or more hexadecimal digits of one id (never of a
    name). Anything else, or a prefix of more than one id, is a capture that cannot be
    understood."""
    mode = dig(record, "HostConfig", "NetworkMode")
    if not isinstance(mode, str) or not mode.startswith(JOINED_CONTAINER):
        return str(mode)
    wanted = mode[len(JOINED_CONTAINER) :]
    found = targets.get(wanted) or targets.get(f"{NAME_KEY}{wanted}")
    if found is None and JOINED_ID_PREFIX.fullmatch(wanted):
        ids = [ref for ref in targets if not ref.startswith(NAME_KEY) and ref.startswith(wanted)]
        found = targets[ids[0]] if len(ids) == 1 else None
    if found is None:
        raise CaptureError(
            f"docker containers: {container_name(record)} joins the network of a container "
            "that is not listed, or by an id that is not one"
        )
    return f"{JOINED_CONTAINER}{found}"


def hide_secret(entry: str, secret_env: Collection[str]) -> str:
    """Return an environment entry with a host-generated secret's value replaced by a marker, so
    its name is compared and its value is not."""
    name, _, _ = entry.partition("=")
    return f"{name}=<per-host secret>" if name in secret_env else entry


def container_config(
    record: object,
    targets: Mapping[str, str] | None = None,
    kinds: Mapping[str, bool] | None = None,
    secret_env: Collection[str] = (),
) -> str:
    """Hash what a container is configured to do: its command, entrypoint, environment, user,
    working directory, mounts, published and exposed ports, network, privilege and capabilities.
    A variable the policy names as a host's own secret counts by name only."""
    exposed = dig(record, "Config", "ExposedPorts")
    environment = [hide_secret(e, secret_env) for e in strings(dig(record, "Config", "Env"))]
    return config_hash(
        dig(record, "Config", "Cmd"),
        dig(record, "Config", "Entrypoint"),
        sorted(environment),
        dig(record, "Config", "User"),
        dig(record, "Config", "WorkingDir"),
        sorted(exposed) if isinstance(exposed, dict) else [],
        sorted(bind_form(b, kinds) for b in strings(dig(record, "HostConfig", "Binds"))),
        sorted(mount_form(m, kinds) for m in records_of(dig(record, "Mounts"))),
        port_bindings(dig(record, "HostConfig", "PortBindings")),
        network_mode(record, targets or {}),
        dig(record, "HostConfig", "Privileged"),
        sorted(strings(dig(record, "HostConfig", "CapAdd"))),
        sorted(strings(dig(record, "HostConfig", "CapDrop"))),
    )


def network_config(record: object, targets: Mapping[str, str] | None = None) -> str:
    """Hash what a network is configured to do: its address ranges, options and flags, and what
    is attached to it, each by the name or group key the compared state gives the container (a
    name Docker generated differs between two runs and is not kept)."""
    attached = dig(record, "Containers")
    known = targets or {}
    return config_hash(
        dig(record, "IPAM", "Driver"),
        sorted(
            sorted((k, str(v)) for k, v in item.items())
            for item in records_of(dig(record, "IPAM", "Config"))
        ),
        dig(record, "IPAM", "Options"),
        dig(record, "Options"),
        [dig(record, flag) for flag in ("EnableIPv6", "Internal", "Attachable", "Ingress")],
        sorted(
            known.get(str(ident)) or known.get(f"{NAME_KEY}{dig(c, 'Name')}") or str(dig(c, "Name"))
            for ident, c in attached.items()
        )
        if isinstance(attached, dict)
        else [],
    )


def volume_config(record: object) -> str:
    """Hash what a volume is configured to do: its driver and the options it was made with."""
    return config_hash(dig(record, "Driver"), dig(record, "Options"), dig(record, "Scope"))


def listed(argv: list[str]) -> list[str]:
    """Return the sorted, distinct non-empty lines a listing command prints."""
    return sorted({line.strip() for line in run(argv).splitlines() if line.strip()})


def inspected(argv: list[str], ids: list[str], what: str) -> list[object]:
    """Return the inspect record of each listed object; fewer records than objects is an error."""
    if not ids:
        return []
    try:
        parsed: object = json.loads(run([*argv, *ids]))
    except ValueError as error:
        raise CaptureError(f"docker {what}: inspect printed what is not JSON: {error}") from error
    if not isinstance(parsed, list) or len(parsed) != len(ids):
        raise CaptureError(f"docker {what}: {len(ids)} listed and not as many inspected")
    return list(parsed)


def numbered(pairs: Iterable[tuple[str, str]]) -> dict[str, str]:
    """Return the pairs as a state: a name used twice keeps every value, numbered from `#2`."""
    grouped: defaultdict[str, list[str]] = defaultdict(list)
    for key, value in pairs:
        grouped[key].append(value)
    found: dict[str, str] = {}
    for key, values in grouped.items():
        for position, value in enumerate(sorted(values), start=1):
            found[key if position == 1 else f"{key}#{position}"] = value
    return found


def wait_for_daemon() -> None:
    """Return once the Docker daemon answers, or refuse: where Docker is expected, no answer
    is a capture that cannot be complete, never a host with no Docker."""
    deadline = clock() + DOCKER_READY_SECONDS
    while True:
        try:
            if run(["docker", "info", "--format", "{{.ServerVersion}}"]).strip():
                return
            reason = "it printed no server version"
        except CaptureError as error:
            reason = str(error)
        if clock() >= deadline:
            raise CaptureError(
                f"the Docker daemon is expected and cannot be queried after "
                f"{DOCKER_READY_SECONDS}s: {reason}"
            )
        pause(DOCKER_POLL_SECONDS)


def daemon_process_runs() -> bool:
    """Return True when a Docker or containerd daemon process runs in this container."""
    try:
        entries = os.listdir(PROC_DIR)
    except OSError as error:
        raise CaptureError(f"cannot list {PROC_DIR}: {error.strerror}") from error
    for entry in entries:
        if not entry.isdigit():
            continue
        try:
            with open(os.path.join(PROC_DIR, entry, "comm"), encoding="utf-8") as handle:
                name = handle.read().strip()
        except OSError:
            continue
        if name in DOCKER_PROCESS_NAMES or name.startswith("containerd-shim"):
            return True
    return False


def daemon_signs() -> list[str]:
    """Return what in this container says a Docker daemon is, or has been, here: a socket, a
    daemon process, a data directory with anything in it."""
    signs = [f"{path} exists" for path in DOCKER_SOCKETS if os.path.exists(path)]
    if daemon_process_runs():
        signs.append("a dockerd or containerd process runs")
    try:
        with os.scandir(DOCKER_DATA_DIR) as entries:
            if any(True for _ in entries):
                signs.append(f"{DOCKER_DATA_DIR} is not empty")
    except FileNotFoundError:
        pass
    except OSError as error:
        raise CaptureError(f"cannot read {DOCKER_DATA_DIR}: {error.strerror}") from error
    return signs


def refuse_a_daemon_that_answers() -> None:
    """Refuse when a Docker daemon answers or shows signs of being here: the scenario said none
    runs and its stand-in client is all there is. A host that hides a real daemon behind that
    claim must not read as absent, so a client that fails, hangs or prints nothing is not enough
    to read it so."""
    try:
        answer = run(["docker", "info", "--format", "{{.ServerVersion}}"])
    except CommandTimeoutError as error:
        raise CaptureError(
            "the scenario says no Docker daemon runs here and docker info hangs"
        ) from error
    except CaptureError:
        answer = ""
    if answer.strip():
        raise CaptureError("the scenario says no Docker daemon runs here and one answers")
    signs = daemon_signs()
    if signs:
        raise CaptureError(f"the scenario says no Docker daemon runs here and {'; '.join(signs)}")


def container_name(record: object) -> str:
    """Return a container's name without the slash Docker puts in front of it."""
    return must(record, "container", "Name").lstrip("/")


def read_containers() -> list[object]:
    """Return every container's record once none is still starting or restarting, or refuse."""
    deadline = clock() + DOCKER_SETTLE_SECONDS
    while True:
        found = inspected(
            ["docker", "inspect", "--type", "container"],
            listed(["docker", "ps", "-a", "-q", "--no-trunc"]),
            "containers",
        )
        unsettled = sorted(
            container_name(record)
            for record in found
            if dig(record, "State", "Health", "Status") == "starting"
            or dig(record, "State", "Status") == "restarting"
        )
        if not unsettled:
            return found
        if clock() >= deadline:
            raise CaptureError(
                f"docker containers still starting after {DOCKER_SETTLE_SECONDS}s: "
                f"{', '.join(unsettled)}"
            )
        pause(DOCKER_POLL_SECONDS)


def command_fingerprint(record: object) -> str:
    """Return a short hash of a container's entrypoint and command: never the command itself,
    which may carry a value."""
    text = json.dumps([dig(record, "Config", "Entrypoint"), dig(record, "Config", "Cmd")])
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def group_key(record: object, named: Collection[str], group_generated: bool) -> str | None:
    """Return the key of the group a container Docker named itself belongs to, or None when it is
    compared by name: a name of the shape Docker gives, no compose project, and no applied role
    gives a container that name (`named`); with `group_generated` false, none is a group."""
    name = container_name(record)
    if (
        group_generated
        and label(dig(record, "Config", "Labels"), COMPOSE_PROJECT) == "none"
        and name not in named
        and GENERATED_NAME.fullmatch(name)
    ):
        reference = token(must(record, "container", "Config", "Image"))
        return f"container:unnamed image={reference} command={command_fingerprint(record)}"
    return None


def container_targets(
    records: Sequence[object], named: Collection[str] = (), group_generated: bool = True
) -> dict[str, str]:
    """Return what the compared state calls each container, by its id and by its name (the name
    after `name:`, so an id is never mistaken for one): its name, or the key of its group when
    Docker named it. A network lists its containers by id, and a container joins another's
    network by id or name; neither may carry a generated name."""
    targets: dict[str, str] = {}
    for record in records:
        name = container_name(record)
        what = group_key(record, named, group_generated) or name
        targets[f"{NAME_KEY}{name}"] = what
        ident = dig(record, "Id")
        if isinstance(ident, str) and ident:
            targets[ident] = what
    return targets


def container_entries(
    records: Sequence[object],
    named: Collection[str] = (),
    group_generated: bool = True,
    kinds: Mapping[str, bool] | None = None,
    secret_env: Collection[str] = (),
) -> dict[str, str]:
    """Return `container:NAME` for each container; a name Docker generated is a group by image
    and command, since the name differs between two runs of the same thing.

    A name is read as generated only when it has the shape Docker gives, the container has no
    compose project, and no applied role gives a container that name (`named`, which the
    harness reads from the roles); with `group_generated` false, no name is. Every other
    container is compared by name.
    """
    pairs: list[tuple[str, str]] = []
    generated: defaultdict[str, list[tuple[str, str, str]]] = defaultdict(list)
    targets = container_targets(records, named, group_generated)
    for record in records:
        name = container_name(record)
        reference = token(must(record, "container", "Config", "Image"))
        image_id = token(must(record, "container", "Image"))
        state = token(must(record, "container", "State", "Status"))
        labels = dig(record, "Config", "Labels")
        project = label(labels, COMPOSE_PROJECT)
        config = container_config(record, targets, kinds, secret_env)
        restart = token(must(record, "container", "HostConfig", "RestartPolicy", "Name"))
        key = group_key(record, named, group_generated)
        if key is not None:
            generated[key].append((state, image_id, config))
            continue
        pairs.append(
            (
                f"container:{name}",
                f"image={reference} image-id={image_id} state={state} "
                f"health={token(dig(record, 'State', 'Health', 'Status'))} "
                f"restart={restart} "
                f"project={project} service={label(labels, COMPOSE_SERVICE)} config={config}",
            )
        )
    for key, members in generated.items():
        states = ",".join(sorted(state for state, _, _ in members))
        ids = ",".join(sorted({image_id for _, image_id, _ in members}))
        configs = config_hash(sorted(config for _, _, config in members))
        pairs.append(
            (key, f"count={len(members)} states={states} image-ids={ids} config={configs}")
        )
    return numbered(pairs)


def image_entries(records: Sequence[object]) -> dict[str, str]:
    """Return `image:TAG` for each tag of each image, or `image:ID` for an untagged one."""
    pairs: list[tuple[str, str]] = []
    for record in records:
        image_id = must(record, "image", "Id")
        digests = ",".join(token(d) for d in sorted(strings(dig(record, "RepoDigests"))))
        value = f"id={token(image_id)} digests={digests or 'none'}"
        tags = strings(dig(record, "RepoTags"))
        pairs += [(f"image:{token(tag)}", value) for tag in tags or [image_id]]
    return numbered(pairs)


def volume_line(path: str, policy: Policy | None = None) -> tuple[str, int] | None:
    """Describe one path under a volume and give the bytes it will read, or None when it goes
    while it is read or the policy leaves it out. A regular file's bytes are hashed in blocks,
    never held; a names-only file is named with mode and owner and its bytes are not read."""
    policy = make_policy() if policy is None else policy
    if left_out_file(path, policy):
        return None
    try:
        info = os.lstat(path)
        full = treatment(path, policy) == "full"
        size = info.st_size if full and stat.S_ISREG(info.st_mode) else 0
        return describe_now(path, content=full), size
    except (FileNotFoundError, VanishedError):
        return None
    except OSError as error:
        raise CaptureError(f"cannot read {path}: {error.strerror}") from error


def volume_listing(root: str, policy: Policy | None = None) -> str:
    """Return a fingerprint of everything under a volume: a hash of every path with its type, mode,
    owner and size and the sha256 of each regular file, and the number of entries. A volume with
    more than VOLUME_MAX_ENTRIES entries or VOLUME_MAX_BYTES of files is refused, not sized."""
    policy = make_policy() if policy is None else policy
    sha = hashlib.sha256()
    count = 0
    total = 0
    for current, dirs, files in os.walk(root, followlinks=False, onerror=unreadable):
        dirs.sort()
        for name in sorted([*dirs, *files]):
            path = os.path.join(current, name)
            described = volume_line(path, policy)
            if described is None:
                continue
            line, size = described
            count += 1
            total += size
            if count > VOLUME_MAX_ENTRIES:
                raise CaptureError(f"a volume holds more than {VOLUME_MAX_ENTRIES} entries")
            if total > VOLUME_MAX_BYTES:
                raise CaptureError(
                    f"a volume holds more than {VOLUME_MAX_BYTES // (1 << 20)} MiB to read"
                )
            relative = os.path.relpath(path, root)
            sha.update(f"{relative}\0{line}\n".encode("utf-8", "surrogateescape"))
    return f"{sha.hexdigest()[:16]} entries={count}"


def mounted_by(
    containers: Sequence[object], targets: Mapping[str, str] | None = None
) -> dict[str, list[str]]:
    """Return, for each volume a container mounts, the image and destination of each mounting
    container and the container itself (its name, or its group key when Docker named it): what
    says which volume an unnamed one is, since its name is random. Two containers of one image
    that mount one path are told apart, so their volumes swapped between them are seen."""
    found: defaultdict[str, list[str]] = defaultdict(list)
    known = targets or {}
    for record in containers:
        image = token(dig(record, "Config", "Image"))
        who = known.get(f"{NAME_KEY}{container_name(record)}") or container_name(record)
        for mount in records_of(dig(record, "Mounts")):
            name = mount.get("Name")
            if mount.get("Type") == "volume" and isinstance(name, str):
                found[name].append(f"{image}@{token(mount.get('Destination'))}@{token(who)}")
    return {name: sorted(places) for name, places in found.items()}


def volume_entries(
    records: Sequence[object],
    containers: Sequence[object] = (),
    targets: Mapping[str, str] | None = None,
    policy: Policy | None = None,
) -> dict[str, str]:
    """Return `volume:NAME` with its driver, compose project, the names of all its labels and a
    hash of their values, a fingerprint of its files and a hash of its driver options. A volume
    Docker named itself is `volume:anonymous#N`, numbered in the order of what it is (where it is
    mounted, its options, its files, its labels), so two equal hosts pair them whatever the random
    names, and an extra or a changed one is still named."""
    pairs: list[tuple[str, str]] = []
    unnamed: list[tuple[tuple[bool, str, str, str, str], str]] = []
    places = mounted_by(containers, targets)
    for record in records:
        name = must(record, "volume", "Name")
        driver = token(must(record, "volume", "Driver"))
        listing = (
            volume_listing(must(record, "volume", "Mountpoint"), policy)
            if driver == "local"
            else "not-read"
        )
        project = label(dig(record, "Labels"), COMPOSE_PROJECT)
        config = volume_config(record)
        label_names, label_hash = volume_labels(record)
        value = (
            f"driver={driver} project={project} labels={label_names} label_hash={label_hash} "
            f"listing={listing} config={config}"
        )
        if is_anonymous(record):
            mounts = places.get(name, [])
            order = (not mounts, ",".join(mounts), config, listing, label_hash)
            unnamed.append((order, f"{value} mounted={config_hash(mounts)}"))
            continue
        pairs.append((f"volume:{name}", value))
    for position, (_, value) in enumerate(sorted(unnamed), start=1):
        pairs.append((f"volume:anonymous#{position}", value))
    return numbered(pairs)


def network_entries(
    records: Sequence[object], targets: Mapping[str, str] | None = None
) -> dict[str, str]:
    """Return `network:NAME` with its driver, scope, internal flag, compose project and a hash of
    what it is configured to do."""
    pairs: list[tuple[str, str]] = []
    for record in records:
        pairs.append(
            (
                f"network:{must(record, 'network', 'Name')}",
                f"driver={token(must(record, 'network', 'Driver'))} "
                f"scope={token(must(record, 'network', 'Scope'))} "
                f"internal={must_flag(record, 'network', 'Internal')} "
                f"project={label(dig(record, 'Labels'), COMPOSE_PROJECT)} "
                f"config={network_config(record, targets)}",
            )
        )
    return numbered(pairs)


def compose_entries(
    containers: Sequence[object], volumes: Sequence[object], networks: Sequence[object]
) -> dict[str, str]:
    """Return `compose:PROJECT` for each project a label names, with its services and counts."""
    services: defaultdict[str, set[str]] = defaultdict(set)
    counts: defaultdict[str, defaultdict[str, int]] = defaultdict(lambda: defaultdict(int))
    for kind, records, path in (
        ("containers", containers, ("Config", "Labels")),
        ("volumes", volumes, ("Labels",)),
        ("networks", networks, ("Labels",)),
    ):
        for record in records:
            labels = dig(record, *path)
            project = label(labels, COMPOSE_PROJECT)
            if project == "none":
                continue
            counts[project][kind] += 1
            if kind == "containers":
                services[project].add(label(labels, COMPOSE_SERVICE))
    return {
        f"compose:{project}": (
            f"services={','.join(sorted(services[project])) or 'none'} "
            f"containers={by_kind['containers']} volumes={by_kind['volumes']} "
            f"networks={by_kind['networks']}"
        )
        for project, by_kind in counts.items()
    }


def docker_layer(
    mode: str,
    named: Collection[str] = (),
    group_generated: bool = True,
    policy: Policy | None = None,
) -> dict[str, str]:
    """Return the Docker layer: `docker:layer` and, where there is a daemon, one entry for each
    container, image, volume, network and compose project.

    A host with no Docker client and no scenario that expects Docker reads as `absent`, the same
    on both sides of a comparison, and so does a host whose scenario says its client is a stand-in
    (and no daemon, socket, process or data directory shows). Where Docker is expected (a client
    is there, or the scenario says so) the daemon must answer every question; one that does not
    is a capture that cannot be complete.
    """
    if mode == MODE_STAND_IN:
        refuse_a_daemon_that_answers()
        return {LAYER_KEY: LAYER_ABSENT}
    if mode == MODE_AUTO and not docker_installed():
        return {LAYER_KEY: LAYER_ABSENT}
    wait_for_daemon()
    containers = read_containers()
    images = inspected(
        ["docker", "inspect", "--type", "image"],
        listed(["docker", "image", "ls", "-a", "-q", "--no-trunc"]),
        "images",
    )
    volumes = inspected(
        ["docker", "volume", "inspect"], listed(["docker", "volume", "ls", "-q"]), "volumes"
    )
    network_ids = listed(["docker", "network", "ls", "-q", "--no-trunc"])
    if not network_ids:
        raise CaptureError("docker networks: none listed, and every daemon has its default ones")
    networks = inspected(["docker", "network", "inspect"], network_ids, "networks")
    targets = container_targets(containers, named, group_generated)
    secret = () if policy is None else policy.secret_env
    return {
        LAYER_KEY: LAYER_PRESENT,
        **container_entries(containers, named, group_generated, volume_kinds(volumes), secret),
        **image_entries(images),
        **volume_entries(volumes, containers, targets, policy),
        **network_entries(networks, targets),
        **compose_entries(containers, volumes, networks),
    }


def rootfs_keys(policy: Policy) -> dict[str, str]:
    """Return, for each container this host has, its rootfs id (the id Docker names its rootfs
    directory by, which is the container's own id) and what the capture calls that container."""
    wait_for_daemon()
    targets = container_targets(
        read_containers(), policy.docker_named, policy.docker_group_generated
    )
    return {key: what for key, what in targets.items() if not key.startswith(NAME_KEY)}


def capture(policy: Policy) -> dict[str, str]:
    """Return the whole state."""
    expects_daemon = policy.docker_layer != MODE_STAND_IN and docker_installed()
    keys = rootfs_keys(policy) if expects_daemon else {}
    return {
        **require(walk(["/"], policy, keys), "files"),
        **units(),
        **packages(),
        **accounts("/etc/passwd", "user"),
        **accounts("/etc/group", "group"),
        **docker_layer(
            policy.docker_layer,
            policy.docker_named,
            policy.docker_group_generated,
            policy,
        ),
    }


def policy_argument(argv: Sequence[str]) -> Mapping[str, object]:
    """Read the one optional argument: a JSON object of the trees a host adds."""
    extra: object = json.loads(argv[0]) if argv else {}
    if not isinstance(extra, dict):
        raise CaptureError("the policy argument is not an object")
    return extra


def main(argv: Sequence[str]) -> int:
    """Print the whole state, or the reason there is none; with the signs argument, print only
    what says a Docker daemon is, or has been, in this container."""
    try:
        if list(argv) == [SIGNS_ARGUMENT]:
            json.dump(daemon_signs(), sys.stdout)
            return 0
        state = capture(make_policy(policy_argument(argv)))
    except (CaptureError, ValueError) as error:
        sys.stderr.write(f"capture failed: {error}\n")
        return 3
    json.dump(state, sys.stdout, sort_keys=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
