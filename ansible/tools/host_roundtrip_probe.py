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
from collections.abc import Iterable, Mapping, Sequence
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
# A volume is read as a listing: every path with its type, mode, owner and size, and the bytes of
# a regular file up to this size. A larger file is named by size alone.
VOLUME_HASHED_BYTES: Final = 64 * 1024
VOLUME_MAX_ENTRIES: Final = 50_000
DOCKER_CLIENT_PATHS: Final = ("/usr/bin/docker", "/usr/local/bin/docker", "/bin/docker")
# Every layer key is one of these kinds. The layer marker is always present, so a capture that
# lacks it is a capture that never looked.
LAYER_KEY: Final = "docker:layer"
LAYER_ABSENT: Final = "absent"
LAYER_PRESENT: Final = "present"
# How a scenario says Docker is to be read: `auto` (the daemon is expected when the container has a
# Docker client), `expected` (the daemon must answer whatever the client), `stand_in` (the client
# is a stand-in and no daemon runs, so the layer reads absent; a daemon that answers is refused).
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
        "service; not logs, environment, mounts or processes",
    ),
    (
        "images",
        "each tag (or the id of an untagged image) with the image id and repository digests; "
        "not layers",
    ),
    (
        "volumes",
        "name, driver, compose project and a fingerprint of the listing under the volume (paths, "
        "types, modes, owners, sizes, and the bytes of files up to 64 KiB); larger files by size "
        "alone",
    ),
    ("networks", "name, driver, scope, internal flag and compose project; not addresses"),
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
POLICY_KEYS: Final = ("excluded_trees", "names_only_trees", "dirs_only_trees", "docker_layer")


class CaptureError(Exception):
    """The state could not be captured completely; the message says why."""


@dataclass(frozen=True)
class Policy:
    """What the walk leaves out or reads in part."""

    excluded: tuple[str, ...]
    names_only: tuple[str, ...]
    dirs_only: tuple[str, ...]
    excluded_names: tuple[str, ...]
    docker_layer: str = MODE_AUTO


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
        docker_layer=str(mode),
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


def label(labels: object, key: str) -> str:
    """Return one label's value as a word, or `none`."""
    return token(labels.get(key)) if isinstance(labels, dict) else "none"


def strings(value: object) -> list[str]:
    """Return the strings of a JSON list, or an empty list for anything else."""
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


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


def refuse_a_daemon_that_answers() -> None:
    """Refuse when a Docker daemon answers: the scenario said none runs and its stand-in client
    is all there is. A host that hides a real daemon behind that claim must not read as absent."""
    try:
        answer = run(["docker", "info", "--format", "{{.ServerVersion}}"])
    except CaptureError:
        return
    if answer.strip():
        raise CaptureError("the scenario says no Docker daemon runs here and one answers")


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


def container_entries(records: Sequence[object]) -> dict[str, str]:
    """Return `container:NAME` for each container; a name Docker generated is a group by image
    and command, since the name differs between two runs of the same thing."""
    pairs: list[tuple[str, str]] = []
    generated: defaultdict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    for record in records:
        name = container_name(record)
        reference = token(dig(record, "Config", "Image"))
        image_id = token(dig(record, "Image"))
        state = token(dig(record, "State", "Status"))
        labels = dig(record, "Config", "Labels")
        project = label(labels, COMPOSE_PROJECT)
        if project == "none" and GENERATED_NAME.fullmatch(name):
            generated[(reference, command_fingerprint(record))].append((state, image_id))
            continue
        pairs.append(
            (
                f"container:{name}",
                f"image={reference} image-id={image_id} state={state} "
                f"health={token(dig(record, 'State', 'Health', 'Status'))} "
                f"restart={token(dig(record, 'HostConfig', 'RestartPolicy', 'Name'))} "
                f"project={project} service={label(labels, COMPOSE_SERVICE)}",
            )
        )
    for (reference, command), members in generated.items():
        states = ",".join(sorted(state for state, _ in members))
        ids = ",".join(sorted({image_id for _, image_id in members}))
        pairs.append(
            (
                f"container:unnamed image={reference} command={command}",
                f"count={len(members)} states={states} image-ids={ids}",
            )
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


def volume_line(path: str) -> str | None:
    """Describe one path under a volume, or None when it goes while it is read."""
    try:
        info = os.lstat(path)
        if stat.S_ISREG(info.st_mode) and info.st_size > VOLUME_HASHED_BYTES:
            return (
                f"file {stat.S_IMODE(info.st_mode):04o} {info.st_uid}:{info.st_gid} {info.st_size}"
            )
        return describe_now(path, content=True)
    except (FileNotFoundError, VanishedError):
        return None
    except OSError as error:
        raise CaptureError(f"cannot read {path}: {error.strerror}") from error


def volume_listing(root: str) -> str:
    """Return a fingerprint of the listing under a volume: a hash and the number of entries."""
    sha = hashlib.sha256()
    count = 0
    for current, dirs, files in os.walk(root, followlinks=False, onerror=unreadable):
        dirs.sort()
        for name in sorted([*dirs, *files]):
            path = os.path.join(current, name)
            line = volume_line(path)
            if line is None:
                continue
            count += 1
            if count > VOLUME_MAX_ENTRIES:
                raise CaptureError(f"a volume holds more than {VOLUME_MAX_ENTRIES} entries")
            relative = os.path.relpath(path, root)
            sha.update(f"{relative}\0{line}\n".encode("utf-8", "surrogateescape"))
    return f"{sha.hexdigest()[:16]} entries={count}"


def volume_entries(records: Sequence[object]) -> dict[str, str]:
    """Return `volume:NAME` with its driver, compose project and a fingerprint of its listing."""
    pairs: list[tuple[str, str]] = []
    for record in records:
        name = must(record, "volume", "Name")
        driver = token(dig(record, "Driver"))
        listing = (
            volume_listing(must(record, "volume", "Mountpoint"))
            if driver == "local"
            else "not-read"
        )
        project = label(dig(record, "Labels"), COMPOSE_PROJECT)
        pairs.append((f"volume:{name}", f"driver={driver} project={project} listing={listing}"))
    return numbered(pairs)


def network_entries(records: Sequence[object]) -> dict[str, str]:
    """Return `network:NAME` with its driver, scope, internal flag and compose project."""
    pairs: list[tuple[str, str]] = []
    for record in records:
        pairs.append(
            (
                f"network:{must(record, 'network', 'Name')}",
                f"driver={token(dig(record, 'Driver'))} scope={token(dig(record, 'Scope'))} "
                f"internal={token(dig(record, 'Internal'))} "
                f"project={label(dig(record, 'Labels'), COMPOSE_PROJECT)}",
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


def docker_layer(mode: str) -> dict[str, str]:
    """Return the Docker layer: `docker:layer` and, where there is a daemon, one entry for each
    container, image, volume, network and compose project.

    A host with no Docker client and no scenario that expects Docker reads as `absent`, the same
    on both sides of a comparison, and so does a host whose scenario says its client is a stand-in
    (and no daemon answers). Where Docker is expected (a client is there, or the scenario says so)
    the daemon must answer every question; one that does not is a capture that cannot be complete.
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
    return {
        LAYER_KEY: LAYER_PRESENT,
        **container_entries(containers),
        **image_entries(images),
        **volume_entries(volumes),
        **network_entries(networks),
        **compose_entries(containers, volumes, networks),
    }


def capture(policy: Policy) -> dict[str, str]:
    """Return the whole state."""
    return {
        **require(walk(["/"], policy), "files"),
        **units(),
        **packages(),
        **accounts("/etc/passwd", "user"),
        **accounts("/etc/group", "group"),
        **docker_layer(policy.docker_layer),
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
