# ruff: noqa: TRY003, DOC501
"""The runner guard of the container round trip: room to run, and whose fault a failure is.

A hosted runner is a small machine shared by many jobs, and the round trip writes images, snapshots
and logs to its disk. Two things here keep the runner's trouble from reading as a verdict:

* free disk space (and memory) is sampled around each step and printed, and the run stops as
  `not proven: disk` before a step if the free space is below a floor, so no apply is begun on a
  disk that could fill under it;
* a run that stopped is given a failure class. The class `infrastructure` is only ever given to a
  result that is `not proven` already, by a fixed table of messages (below), each read from a
  structured field of the failing task. The class is a label: it changes no verdict and no exit
  code and it is never an excuse. A role that chooses the server it contacts, or prints a rule's
  text, can make a record that reads as infrastructure, so a reader of the class may at most retry
  once, must report both runs, and must never treat the result as excused. Any doubt is
  `not proven`. A `leftover` and a clean result are never given one.

Nothing here prints or stores a value read from a container or from a host: a sample is a number
of the runner's own, a class is one of a fixed list of words, and the text of a failing task is read
to be matched and dropped, never printed. Standard library only.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

MIB: Final = 1024 * 1024
# Free space below which no step is begun. The pinned image, the snapshot of it, two containers
# and the logs of one pair need well under this; it is the room an apply needs to not fail for
# want of it. It can be raised with --min-free-mib and never lowered.
DEFAULT_FLOOR_MIB: Final = 3072
MEMINFO: Final = Path("/proc/meminfo")
MEMORY_LINE: Final = re.compile(r"^MemAvailable:\s+(\d+) kB$", re.MULTILINE)
DOCKER_ROOT: Final = re.compile(r"/[A-Za-z0-9_./-]{1,200}\Z")
IMAGE_SIZE: Final = re.compile(r"\d{1,15}\Z")

# The classes of a result. `infrastructure` is only for a result that is `not proven`.
CLASS_NONE: Final = "none"
CLASS_LEFTOVER: Final = "leftover"
CLASS_NOT_PROVEN: Final = "not proven"
CLASS_INFRASTRUCTURE: Final = "infrastructure"
# A `not proven` result whose every difference is a package that the repository moved between the
# two containers (see host_roundtrip_world.py). Like the others a label, never an excuse.
CLASS_WORLD_MOVED: Final = "world moved"

# The kinds of runner trouble, the only words a class of `infrastructure` can carry.
KIND_DISK: Final = "disk"
KIND_PULL: Final = "image pull"
KIND_DAEMON: Final = "docker daemon"
KIND_DOWNLOAD: Final = "download refused by the server"
KIND_MIRROR: Final = "package mirror"
KIND_REGISTRY: Final = "registry reply"
KINDS: Final = (KIND_DISK, KIND_PULL, KIND_DAEMON, KIND_DOWNLOAD, KIND_MIRROR, KIND_REGISTRY)

SCHEMA: Final = 2


@dataclass(frozen=True)
class Sample:
    """The runner's free disk space and available memory at one point, in MiB."""

    label: str
    disk_free_mib: int | None
    memory_available_mib: int | None

    def line(self) -> str:
        """Render for the result: the label and two numbers, nothing else."""
        disk = "unreadable" if self.disk_free_mib is None else f"{self.disk_free_mib} MiB"
        ram = self.memory_available_mib
        memory = "unreadable" if ram is None else f"{ram} MiB"
        return f"runner {self.label}: disk free {disk}, memory available {memory}"


def disk_free_bytes(path: Path) -> int:
    """Return the free bytes of the filesystem holding a path."""
    return shutil.disk_usage(path).free


class Meter:
    """Reads the runner's free disk (the lowest of the places the run writes) and memory."""

    def __init__(
        self,
        roots: Callable[[], Sequence[Path]],
        meminfo: Path = MEMINFO,
        free_bytes: Callable[[Path], int] = disk_free_bytes,
    ) -> None:
        self.roots, self.meminfo, self.free_bytes = roots, meminfo, free_bytes

    def disk(self) -> int | None:
        """Return the lowest free space of the watched places in MiB, None if none can be read."""
        found: list[int] = []
        for root in self.roots():
            try:
                found.append(self.free_bytes(root))
            except OSError:
                continue
        return min(found) // MIB if found else None

    def memory(self) -> int | None:
        """Return the available memory in MiB, None where the system does not say (not Linux)."""
        try:
            found = MEMORY_LINE.search(self.meminfo.read_text(encoding="ascii"))
        except (OSError, ValueError):
            return None
        return int(found.group(1)) * 1024 // MIB if found else None

    def read(self, label: str) -> Sample:
        """Take one sample."""
        return Sample(label, self.disk(), self.memory())


@dataclass(frozen=True)
class Watch:
    """The meter a run reads and the floor it holds the disk to."""

    meter: Meter
    floor_mib: int


def below_floor(sample: Sample, floor_mib: int) -> bool:
    """Return True when the sample's free disk is known and lower than the floor."""
    return sample.disk_free_mib is not None and sample.disk_free_mib < floor_mib


@dataclass(frozen=True)
class Pull:
    """What fetching the pinned image cost: seconds, the image's size on disk, and whether it was
    already on the machine (then the pull was skipped and the seconds are 0)."""

    seconds: float
    size_bytes: int | None
    was_present: bool

    def line(self) -> str:
        """Render for the result."""
        size = "size unknown" if self.size_bytes is None else f"{self.size_bytes // MIB} MiB"
        if self.was_present:
            return f"image pull: skipped, the pinned digest is already on this machine ({size})"
        return f"image pull: {self.seconds:.0f}s, {size} (fetched)"


def image_size(output: str) -> int | None:
    """Return the size in bytes `docker image inspect` printed, or None if it is not a number."""
    text = output.strip()
    return int(text) if IMAGE_SIZE.fullmatch(text) else None


# What the runner's own Docker commands print when they fail for the runner's reasons. These are
# read only from the commands the round trip itself runs before any container exists (the pull and
# the creation of the network), the one place no playbook has run: the image comes from the tool's
# own checkout, never from the commits being compared. Nothing a playbook does can make them.
DAEMON_DOWN: Final = re.compile(
    r"Cannot connect to the Docker daemon|Is the docker daemon running|error during connect",
    re.IGNORECASE,
)
NO_SPACE: Final = re.compile(r"no space left on device", re.IGNORECASE)
PULL_TRANSIENT: Final = re.compile(
    "|".join(
        (
            r"toomanyrequests",
            r"pull rate limit",
            r"TLS handshake timeout",
            r"i/o timeout",
            r"connection reset by peer",
            r"connection refused",
            r"no such host",
            r"Temporary failure in name resolution",
            r"unexpected EOF",
            r"\bEOF\b",
            r"context deadline exceeded",
            r"Client\.Timeout exceeded",
            r"net/http: request canceled",
            r"unexpected HTTP status: 50[234]",
            r"50[234] (?:Bad Gateway|Service Unavailable|Gateway Time-?out)",
            r"timed out after \d+s",
        )
    ),
    re.IGNORECASE,
)
STAGE_PULL: Final = "pull"
STAGE_NETWORK: Final = "network"


def docker_failure(stage: str, output: str) -> str | None:
    """Return the kind of runner trouble a failed Docker command of the round trip itself shows,
    or None. Only the stages before any container exists are read; anything else is None."""
    if stage not in (STAGE_PULL, STAGE_NETWORK):
        return None
    if DAEMON_DOWN.search(output):
        return KIND_DAEMON
    if stage == STAGE_PULL and NO_SPACE.search(output):
        return KIND_DISK
    if stage == STAGE_PULL and PULL_TRANSIENT.search(output):
        return KIND_PULL
    return None


@dataclass(frozen=True)
class Piece:
    """The few fields of one task result (or one failed loop item) the classifier reads."""

    msg: str = ""
    stderr: str = ""
    status_code: int | None = None
    rc: int | None = None


@dataclass(frozen=True)
class Failure:
    """One failed, not ignored, task: its module as written, whether it hides its output, and
    its result and its failed loop items."""

    action: str
    hidden: bool
    piece: Piece
    items: tuple[Piece, ...] = ()


# What a registry says when it will not serve an image tonight, as the client relays it.
REGISTRY_REPLY: Final = re.compile(
    r"toomanyrequests|pull rate limit|429 Too Many Requests|unexpected HTTP status: 50[234]",
    re.IGNORECASE,
)
# What a mirror says when it is not serving tonight: a gateway or availability reply, and its own
# "sync in progress" notice.
MIRROR_REPLY: Final = re.compile(
    r"\b50[234]\s+(?:Bad Gateway|Service Unavailable|Gateway Time-?out)\b|Mirror sync in progress",
    re.IGNORECASE,
)
DOCKER_MODULES: Final = frozenset(
    {
        "community.docker.docker_image",
        "community.docker.docker_image_pull",
        "community.docker.docker_container",
        "community.docker.docker_compose_v2",
        "community.docker.docker_compose_v2_pull",
    }
)


@dataclass(frozen=True)
class Rule:
    """One thing a failed task can say that reads as the runner's trouble."""

    name: str
    kind: str
    modules: frozenset[str]
    statuses: frozenset[int]
    pattern: re.Pattern[str] | None
    read: tuple[str, ...]
    why: str

    def matches(self, action: str, piece: Piece) -> bool:
        """Return True when a result of this module says what the rule reads."""
        if action not in self.modules:
            return False
        if piece.status_code is not None and piece.status_code in self.statuses:
            return True
        texts = {"msg": piece.msg, "stderr": piece.stderr}
        return self.pattern is not None and any(
            self.pattern.search(texts[field]) for field in self.read
        )


# The whole list. A message not here is the playbook's. Each rule names the module (a task that
# could say the same thing for its own reasons is not in the list: `uri`, `wait_for` and `fail`,
# `assert` and `debug` speak for the role, and a role's own service refusing a connection is the
# role's defect), the field it reads, and why it usually is the server's. None of it is proof: a
# role that chooses the server, a proxy, a mirror or a registry mirror, or prints a rule's text,
# can produce a record a rule reads, and only a repository check (ansible/checks) says that no role
# does today. Connection refused, timeouts and name resolution are never in this list for an apply:
# a role that manages the resolver, a proxy, the apt sources or a route can cause every one.
RULES: Final = (
    Rule(
        "get_url answered try-later",
        KIND_DOWNLOAD,
        frozenset({"get_url"}),
        frozenset({429, 502, 503, 504}),
        None,
        (),
        "the request reached the server and the server answered with a try-later status; a role "
        "that chooses the server (the URL, a proxy, a hosts entry) can make one say that, and no "
        "role does today",
    ),
    Rule(
        "apt mirror not serving",
        KIND_MIRROR,
        frozenset({"apt", "apt_repository"}),
        frozenset(),
        MIRROR_REPLY,
        ("msg",),
        "the mirror answered 502, 503 or 504 or says it is syncing; that is the mirror's state, "
        "reached through whatever sources and proxy the role set (a wrong source usually answers "
        "404, but a wrong proxy or a CDN in front of one can answer these), and no role sets a "
        "proxy or a non-vendor source today",
    ),
    Rule(
        "docker module told to wait by the registry",
        KIND_REGISTRY,
        DOCKER_MODULES,
        frozenset(),
        REGISTRY_REPLY,
        ("msg", "stderr"),
        "the registry's own rate-limit or gateway reply (a role that points the daemon at a "
        "registry mirror of its own could make one; none does today); a wrong name, tag or login "
        "is 'not found', 'denied' or 'unauthorized', which are not in the list",
    ),
    Rule(
        "role's own docker pull told to wait by the registry",
        KIND_REGISTRY,
        frozenset({"command", "shell"}),
        frozenset(),
        REGISTRY_REPLY,
        ("stderr",),
        "a role that runs `docker pull` itself is read by what the client printed on stderr, and "
        "only the registry's rate-limit or gateway reply counts; a command or shell task that "
        "merely prints those words to stderr reads the same, which is harmless while the class "
        "is a label; every reply that a role's own mistake produces (not found, denied, "
        "unauthorized, timeout, no route, no space) is the playbook's",
    ),
)
BUILTIN_PREFIXES: Final = ("ansible.builtin.", "ansible.legacy.")


def module_name(action: str) -> str:
    """Return the module as the rules spell it: builtin and legacy prefixes removed."""
    for prefix in BUILTIN_PREFIXES:
        if action.startswith(prefix):
            return action.removeprefix(prefix)
    return action


def rule_for(failure: Failure) -> Rule | None:
    """Return the rule every failed result of this task satisfies, or None.

    A task that hides its output has no readable text and matches nothing. For a loop every
    failed item must satisfy a rule; the loop's own summary text is not read.
    """
    if failure.hidden:
        return None
    action = module_name(failure.action)
    pieces = failure.items or (failure.piece,)
    found: Rule | None = None
    for piece in pieces:
        match = next((rule for rule in RULES if rule.matches(action, piece)), None)
        if match is None:
            return None
        found = found or match
    return found


def classify_apply(
    failures: Sequence[Failure] | None,
    *,
    returncode: int,
    failed: int,
    unreachable: int,
    rescued: int | None,
) -> str | None:
    """Return the kind of runner trouble a failed apply shows, or None, which is the playbook's.

    All of these must hold, else it is the playbook's: the run failed; the recap said so and
    counted no host unreachable and no failure rescued (a rescued task's record could hide that
    the fatal one left none); the records were read; there is exactly one record for each failed
    task, so none is missing; and every record satisfies a rule. The kind returned is the first
    record's.
    """
    if returncode == 0 or failures is None or rescued != 0 or unreachable != 0:
        return None
    if failed < 1 or len(failures) != failed:
        return None
    rules = [rule_for(failure) for failure in failures]
    if any(rule is None for rule in rules):
        return None
    first = rules[0]
    return first.kind if first is not None else None


def piece_of(data: object) -> Piece | None:
    """Read one result's fields from the callback's JSON, or None when it is not what it writes."""
    if not isinstance(data, dict):
        return None
    msg, stderr = data.get("msg"), data.get("stderr")
    status, rc = data.get("status_code"), data.get("rc")
    whole = (n is None or (isinstance(n, int) and not isinstance(n, bool)) for n in (status, rc))
    numbers = all(whole)
    if not isinstance(msg, str) or not isinstance(stderr, str) or not numbers:
        return None
    return Piece(msg, stderr, status, rc)


RECORD_NAME: Final = re.compile(r"failures-\d{2,}\.jsonl\Z")


def remove_record(path: Path, work: Path) -> bool:
    """Remove the tool's own failure record, and nothing else; return True when one was removed.

    Only a regular file (never a link) named as the tool names it, directly in the run's own work
    directory, is touched, so a record left by a killed run cannot be read as this run's and cannot
    stay on a persistent machine. Anything else, and any error, leaves things as they are.
    """
    if path.parent != work or RECORD_NAME.fullmatch(path.name) is None:
        return False
    try:
        if path.is_symlink() or not path.is_file():
            return False
        path.unlink()
    except OSError:
        return False
    return True


def read_failures(path: Path) -> list[Failure] | None:
    """Read the callback's file. An absent file is no failures; a line that is not what the
    callback writes makes the whole read None, which classifies as the playbook's."""
    if not path.is_file():
        return []
    found: list[Failure] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
        for line in lines:
            data = json.loads(line)
            action, hidden = data.get("action"), data.get("hidden")
            listed = data.get("items")
            if not isinstance(action, str) or not isinstance(hidden, bool):
                return None
            if not isinstance(listed, list):
                return None
            items = [piece_of(item) for item in listed]
            piece = Piece() if hidden else piece_of(data)
            if piece is None or any(item is None for item in items):
                return None
            found.append(Failure(action, hidden, piece, tuple(p for p in items if p is not None)))
    except (OSError, ValueError, AttributeError):
        return None
    return found


RESCUED: Final = re.compile(
    r"^\S+\s*:\s+ok=\d+\s+changed=\d+\s+unreachable=\d+\s+failed=\d+\s+skipped=\d+\s+"
    r"rescued=(\d+)\s+ignored=\d+",
    re.MULTILINE,
)


def rescued_count(output: str) -> int | None:
    """Return how many failures the last recap says were rescued, or None without a recap."""
    found = RESCUED.findall(output)
    return int(found[-1]) if found else None


def fingerprint(files: Sequence[Path], base: Path) -> str:
    """Return a sha256 over the names (relative to base) and contents of the files that exist,
    so a change to any of them, or a file added or gone, changes it."""
    digest = hashlib.sha256()
    for path in sorted(files):
        if path.is_file():
            name = path.relative_to(base).as_posix()
            digest.update(f"{name}\0{hashlib.sha256(path.read_bytes()).hexdigest()}\n".encode())
    return digest.hexdigest()


def harness_files(tools: Path) -> list[Path]:
    """The files that make the round trip what it is: the tool and its parts, the reach reader and
    the callback (never a test)."""
    found = [*tools.glob("host_roundtrip*.py"), tools / "skipped_reach.py"]
    return [*found, *(tools / "host_roundtrip_callbacks").glob("*.py")]


def scenario_files(scenarios: Path, host: str) -> list[Path]:
    """The host's scenario file and its stand-in play."""
    return [scenarios / f"{host}.yml", scenarios / f"{host}.prepare.yml"]
