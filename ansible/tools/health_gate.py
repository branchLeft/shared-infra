# ruff: noqa: TRY003, DOC501
"""Judge, on one host, whether a release left it healthy, and keep the host's last good record.

Called after a release has been applied (nothing calls it yet). It prints exactly one line on
standard output, ``health=green|red|known-red count=N``, and only ``health=green`` with exit
status 0 means healthy. How it judges, the manifest schema, the record and the exit statuses are
in ansible/tools/README.md, section "health_gate.py".
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import fcntl
import json
import os
import re
import signal
import stat
import subprocess
import sys
import syslog
import tempfile
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from types import FrameType
from typing import Final, Protocol

SCHEMA: Final = 1
# The one value an optional timer ``last_run`` key may carry: the timer's service is run from
# outside the host (a feed it reads is outside), so its last run's result is not judged.
LAST_RUN_OUTSIDE: Final = "outside"
GATE_DEADLINE_SECONDS: Final = 150
BACKSTOP_MARGIN_SECONDS: Final = 10
VERDICT_KEEP: Final = 20
SETTLE_SECONDS: Final = 15
READ_INTERVAL_SECONDS: Final = 5
GOOD_READS_NEEDED: Final = 3
STABLE_SECONDS: Final = 60
DEFAULT_WINDOW_SECONDS: Final = 120
MIN_WINDOW_SECONDS: Final = 70
MAX_WINDOW_SECONDS: Final = 120
READ_TIMEOUT_SECONDS: Final = 30
KILL_WAIT_SECONDS: Final = 2
LOCK_POLL_SECONDS: Final = 1
MAX_FILE_BYTES: Final = 1_048_576
MAX_READ_OUTPUT_BYTES: Final = 4_194_304
MAX_FAILED_UNITS: Final = 100

EXIT_GREEN: Final = 0
EXIT_KNOWN_RED: Final = 10
EXIT_REFUSED: Final = 20
EXIT_RED: Final = 30

GREEN: Final = "green"
RED: Final = "red"
KNOWN_RED: Final = "known-red"
HEALTHS: Final = (GREEN, RED, KNOWN_RED)
EXIT_FOR: Final[Mapping[str, int]] = {GREEN: EXIT_GREEN, KNOWN_RED: EXIT_KNOWN_RED, RED: EXIT_RED}
MODES: Final = ("apply", "step", "return", "check")

RECORD_NAME: Final = "health-record.json"
VERDICT_DIRECTORY: Final = "health-verdicts"
LOCK_NAME: Final = "health-gate.lock"
DEFAULT_TENANTS_FILE: Final = "/etc/branchleft/tenant-compose-desired.json"
ABSENT: Final = "absent"
# A red named only by these is the gate's own trouble, not something it saw on the host, so the
# commit may be judged again.
UNSTORED_NAMES: Final = frozenset(
    {
        "gate:manifest",
        "gate:record",
        "gate:return",
        "gate:read",
        "gate:deadline",
        "gate:crash",
    }
)
COMPOSE_UNIT: Final = "branchleft-compose@{}.service"
COMPOSE_PREFIX: Final = "branchleft-compose@"
JOURNAL_TAG: Final = "health-gate"

COMMIT_PATTERN: Final = re.compile(r"[0-9a-f]{40}")
HOST_PATTERN: Final = re.compile(r"[a-z0-9][a-z0-9-]{0,30}")
INSTANCE_PATTERN: Final = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
SERVICE_PATTERN: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")
SERVICE_UNIT_PATTERN: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.@-]{0,100}\.service")
TIMER_UNIT_PATTERN: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.@-]{0,100}\.timer")
ANY_UNIT_PATTERN: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.@-]{0,100}\.(?:service|timer)")
COMPOSE_LISTING_PATTERN: Final = re.compile(
    r"branchleft-compose@([a-z0-9][a-z0-9-]{0,62})\.service"
)
CONTAINER_ID_PATTERN: Final = re.compile(r"[0-9a-f]{12,64}")
NAME_PATTERN: Final = re.compile(r"[A-Za-z0-9:_.@/#=-]{1,200}")
SIGNATURE_PATTERN: Final = re.compile(r"[A-Za-z0-9_.=?-]{1,100}")
PRESENT_PATTERN: Final = re.compile(
    r"(?:(?:compose|tenant):[a-z0-9][a-z0-9-]{0,62}"
    r"|(?:timer|unit):[A-Za-z0-9][A-Za-z0-9:_.@-]{0,100}\.(?:timer|service)"
    r"|port:[0-9]{1,5})"
)
LABEL_PATTERN: Final = re.compile(r"[^A-Za-z0-9_.@=-]")
CONTAINER_FORMAT: Final = (
    '{{index .Config.Labels "com.docker.compose.service"}}|{{.State.Status}}|'
    "{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}|"
    "{{.RestartCount}}|{{.State.ExitCode}}|{{.HostConfig.RestartPolicy.Name}}"
)
STACK_ROOT: Final = "/opt/branchleft"
STACK_ENV_DIRECTORY: Final = "/etc/branchleft"
UNIT_PROPERTIES: Final = "LoadState,ActiveState,SubState,Result,NRestarts,ExecMainStatus"
SAFE_ENVIRONMENT: Final = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


class GateError(Exception):
    """Base of what the gate raises for a thing it cannot judge."""


class ManifestError(GateError):
    """The manifest is not the fixed schema."""


class StateError(GateError):
    """A file the gate keeps is not exactly what the gate writes."""


class ReadError(GateError):
    """A read of the host failed or gave an answer the gate cannot read."""


class DeadlineExceededError(GateError):
    """The gate's own time is spent."""


@dataclasses.dataclass(frozen=True, order=True)
class Finding:
    """One red thing: a name and the signature of how it fails."""

    name: str
    signature: str


@dataclasses.dataclass(frozen=True)
class TimerSpec:
    timer: str
    service: str
    last_run: str | None = None


@dataclasses.dataclass(frozen=True)
class ComposeSpec:
    instance: str
    services: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class Manifest:
    host: str
    units: tuple[str, ...]
    timers: tuple[TimerSpec, ...]
    compose: tuple[ComposeSpec, ...]
    ports: tuple[int, ...]
    has_tenants: bool
    removed_compose: frozenset[str]
    removed_timers: frozenset[str]
    removed_units: frozenset[str]
    removed_ports: frozenset[int]
    window_seconds: int


@dataclasses.dataclass(frozen=True)
class TenantFile:
    slugs: tuple[str, ...]
    removed: frozenset[str]


@dataclasses.dataclass(frozen=True)
class Record:
    """The host's last good: its commit, the red set it was good with, what was present."""

    commit: str
    red: tuple[Finding, ...]
    present: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class Verdict:
    commit: str
    health: str
    count: int


@dataclasses.dataclass(frozen=True)
class Request:
    commit: str
    mode: str
    manifest: Manifest | None
    state_dir: Path
    tenants_file: Path | None


@dataclasses.dataclass(frozen=True)
class UnitState:
    load: str
    active: str
    sub: str
    result: str
    restarts: int
    exit_status: int


@dataclasses.dataclass(frozen=True)
class ContainerState:
    service: str
    state: str
    health: str
    restarts: int
    exit_code: int
    policy: str = "no"


@dataclasses.dataclass(frozen=True)
class Listing:
    """A list of names read from the host, and the lines of it the reader could not parse."""

    names: frozenset[str]
    unparsed: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class Outcome:
    """What one judging came to, and whether its verdict is kept for the commit."""

    health: str
    reported: frozenset[Finding]
    read: Read | None

    @property
    def kept(self) -> bool:
        """A verdict resting on something seen on the host is kept, the gate's own trouble not."""
        return self.health != RED or keeps_verdict(self.reported)


@dataclasses.dataclass(frozen=True)
class Read:
    """What one full read of the host found."""

    findings: frozenset[Finding]
    restarts: Mapping[str, int]
    present: frozenset[str]


class Reader(Protocol):
    """The one small interface the gate reads a host through. Tests use a fake."""

    def unit(self, name: str) -> UnitState: ...

    def failed_units(self) -> Listing: ...

    def compose_instances(self) -> Listing: ...

    def containers_of(self, instance: str) -> tuple[ContainerState, ...]: ...

    def defined_services(self, instance: str) -> tuple[str, ...]: ...

    def listening_ports(self) -> frozenset[int]: ...


class Journal(Protocol):
    def write(self, line: str) -> None: ...


class SyslogJournal:
    """The host's journal, through syslog. Names go here and nowhere else."""

    def __init__(self) -> None:
        syslog.openlog(JOURNAL_TAG, 0, syslog.LOG_DAEMON)

    def write(self, line: str) -> None:
        with contextlib.suppress(OSError, ValueError):
            syslog.syslog(syslog.LOG_INFO, line)


# --- strict JSON ----------------------------------------------------------------------------------


def _pairs(items: list[tuple[str, object]]) -> dict[str, object]:
    keys = [key for key, _ in items]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(items)


def _refuse_constant(_name: str) -> object:
    raise ValueError("constant")


def load_json(text: str) -> object:
    """Parse JSON that has no duplicate key and no NaN or Infinity."""
    value: object = json.loads(text, object_pairs_hook=_pairs, parse_constant=_refuse_constant)
    return value


def _mapping(
    value: object, required: frozenset[str], optional: frozenset[str] = frozenset()
) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ManifestError("not a mapping")
    keys = set(value)
    if not required <= keys or not keys <= required | optional:
        raise ManifestError("keys are not the schema's")
    return {str(key): item for key, item in value.items()}


def _whole(value: object, low: int, high: int, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ManifestError(f"{what} is not a whole number from {low} to {high}")
    return value


def _names(value: object, pattern: re.Pattern[str], what: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ManifestError(f"{what} is not a list")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or pattern.fullmatch(item) is None:
            raise ManifestError(f"{what} holds a name of the wrong shape")
        out.append(item)
    if len(set(out)) != len(out):
        raise ManifestError(f"{what} names one thing twice")
    return tuple(out)


def _one(value: object, pattern: re.Pattern[str], what: str) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise ManifestError(f"{what} is of the wrong shape")
    return value


def _list_of_mappings(value: object, what: str) -> list[object]:
    if not isinstance(value, list):
        raise ManifestError(f"{what} is not a list")
    return list(value)


def parse_manifest(text: str) -> Manifest:
    """Return the manifest in ``text``, or refuse it. An unknown key or a wrong type is refused."""
    try:
        root = _mapping(
            load_json(text),
            frozenset(
                {"schema", "host", "units", "timers", "compose", "ports", "tenants", "removed"}
            ),
            frozenset({"window_seconds"}),
        )
        if _whole(root["schema"], SCHEMA, SCHEMA, "schema") != SCHEMA:
            raise ManifestError("schema")
        timers: list[TimerSpec] = []
        for entry in _list_of_mappings(root["timers"], "timers"):
            body = _mapping(entry, frozenset({"timer", "service"}), frozenset({"last_run"}))
            last_run: str | None = None
            if "last_run" in body:
                if body["last_run"] != LAST_RUN_OUTSIDE:
                    raise ManifestError("timer last_run is not outside")
                last_run = LAST_RUN_OUTSIDE
            timers.append(
                TimerSpec(
                    _one(body["timer"], TIMER_UNIT_PATTERN, "timer"),
                    _one(body["service"], SERVICE_UNIT_PATTERN, "timer service"),
                    last_run,
                )
            )
        compose: list[ComposeSpec] = []
        for entry in _list_of_mappings(root["compose"], "compose"):
            body = _mapping(entry, frozenset({"instance", "services"}))
            compose.append(
                ComposeSpec(
                    _one(body["instance"], INSTANCE_PATTERN, "instance"),
                    _names(body["services"], SERVICE_PATTERN, "services"),
                )
            )
        ports_value = root["ports"]
        if not isinstance(ports_value, list):
            raise ManifestError("ports is not a list")
        ports = tuple(_whole(port, 1, 65535, "a port") for port in ports_value)
        tenants = root["tenants"]
        if not isinstance(tenants, bool):
            raise ManifestError("tenants is not true or false")
        removed = _mapping(root["removed"], frozenset({"compose", "timers", "units", "ports"}))
        removed_ports_value = removed["ports"]
        if not isinstance(removed_ports_value, list):
            raise ManifestError("removed ports is not a list")
        removed_ports = tuple(
            _whole(port, 1, 65535, "a removed port") for port in removed_ports_value
        )
        if len(set(removed_ports)) != len(removed_ports):
            raise ManifestError("removed ports names one port twice")
        window = DEFAULT_WINDOW_SECONDS
        if "window_seconds" in root:
            window = _whole(
                root["window_seconds"], MIN_WINDOW_SECONDS, MAX_WINDOW_SECONDS, "window"
            )
        manifest = Manifest(
            host=_one(root["host"], HOST_PATTERN, "host"),
            units=_names(root["units"], SERVICE_UNIT_PATTERN, "units"),
            timers=tuple(timers),
            compose=tuple(compose),
            ports=ports,
            has_tenants=tenants,
            removed_compose=frozenset(
                _names(removed["compose"], INSTANCE_PATTERN, "removed compose")
            ),
            removed_timers=frozenset(
                _names(removed["timers"], TIMER_UNIT_PATTERN, "removed timers")
            ),
            removed_units=frozenset(
                _names(removed["units"], SERVICE_UNIT_PATTERN, "removed units")
            ),
            removed_ports=frozenset(removed_ports),
            window_seconds=window,
        )
    except ValueError as error:  # json errors are ValueError; ManifestError is a GateError
        raise ManifestError(f"not readable: {type(error).__name__}") from None
    declared_instances = {spec.instance for spec in manifest.compose}
    declared_timers = {spec.timer for spec in manifest.timers}
    if len(declared_instances) != len(manifest.compose) or len(declared_timers) != len(
        manifest.timers
    ):
        raise ManifestError("a compose instance or timer is declared twice")
    if (
        manifest.removed_compose & declared_instances
        or manifest.removed_timers & declared_timers
        or manifest.removed_units & set(manifest.units)
        or manifest.removed_ports & set(manifest.ports)
    ):
        raise ManifestError("a removed name is also declared")
    refuse_empty(manifest)
    return manifest


def refuse_empty(manifest: Manifest) -> None:
    """A manifest that judges nothing would pass any host: refuse it."""
    if not (manifest.units or manifest.timers or manifest.compose or manifest.ports):
        raise ManifestError("the manifest names nothing to judge")


def parse_tenants(text: str) -> TenantFile:
    """Return the desired tenant stacks ``tenant_compose`` wrote, or refuse the file."""
    try:
        root = _mapping(load_json(text), frozenset({"schema", "slugs", "removed"}))
        _whole(root["schema"], SCHEMA, SCHEMA, "schema")
        slugs = _names(root["slugs"], INSTANCE_PATTERN, "slugs")
        removed = _names(root["removed"], INSTANCE_PATTERN, "removed")
    except ValueError as error:
        raise ManifestError(f"not readable: {type(error).__name__}") from None
    if set(slugs) & set(removed):
        raise ManifestError("a stack is both desired and removed")
    return TenantFile(slugs, frozenset(removed))


# --- the files the gate keeps ---------------------------------------------------------------------


def ensure_private_dir(path: Path) -> None:
    """Make ``path`` (its parent must exist) a directory of this user that no one else can enter."""
    with contextlib.suppress(FileExistsError):
        path.mkdir(mode=0o700)
        path.chmod(0o700)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise StateError(f"{path.name} is not a private directory")


def read_private(path: Path, *, shared: bool = False) -> str | None:
    """Return the text of a root-only file, or None when there is none.

    No link is followed and the open descriptor is judged, not the path: a regular file of this
    user, no group or other bits, one name, a bounded size, ASCII. With ``shared`` (a file the
    release delivers, such as the manifest) others may read it but no one else may write it.
    """
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError:
        raise StateError(f"{path.name} is a link or unreadable") from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise StateError(f"{path.name} is not a regular file of this user")
        forbidden = 0o022 if shared else 0o177
        if info.st_mode & forbidden or (info.st_nlink != 1 and not shared):
            raise StateError(f"{path.name} is open to others or has another name")
        if info.st_size > MAX_FILE_BYTES:
            raise StateError(f"{path.name} is too large")
        data = os.read(descriptor, MAX_FILE_BYTES + 1)
    except OSError:
        raise StateError(f"{path.name} is unreadable") from None
    finally:
        os.close(descriptor)
    try:
        return data.decode("ascii")
    except UnicodeDecodeError:
        raise StateError(f"{path.name} is not ASCII") from None


def write_private(path: Path, text: str) -> None:
    """Replace ``path`` whole and durably at mode 0600: a synced temporary file, then a rename."""
    descriptor, name = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".new")
    pending = Path(name)
    try:
        with os.fdopen(descriptor, "w", encoding="ascii") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        pending.replace(path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        pending.unlink(missing_ok=True)
        raise


def _finding_from(value: object) -> Finding:
    body = _mapping(value, frozenset({"name", "signature"}))
    name, signature = body["name"], body["signature"]
    if (
        not isinstance(name, str)
        or not isinstance(signature, str)
        or NAME_PATTERN.fullmatch(name) is None
        or SIGNATURE_PATTERN.fullmatch(signature) is None
    ):
        raise ManifestError("a finding of the wrong shape")
    return Finding(name, signature)


class RecordStore:
    """The one last-good record of this host. Written only for a green or known-red verdict."""

    def __init__(self, state_dir: Path) -> None:
        self._dir = state_dir
        self._path = state_dir / RECORD_NAME

    def load(self) -> Record | None:
        text = read_private(self._path)
        if text is None:
            return None
        try:
            body = _mapping(load_json(text), frozenset({"schema", "commit", "red", "present"}))
            _whole(body["schema"], SCHEMA, SCHEMA, "schema")
            commit = _one(body["commit"], COMMIT_PATTERN, "commit")
            red = tuple(_finding_from(item) for item in _list_of_mappings(body["red"], "red"))
            present = _names(body["present"], PRESENT_PATTERN, "present")
        except (ValueError, GateError):
            raise StateError(f"{self._path.name} is not what the gate writes") from None
        return Record(commit, red, present)

    def save(self, record: Record) -> None:
        ensure_private_dir(self._dir)
        body = {
            "schema": SCHEMA,
            "commit": record.commit,
            "red": [{"name": f.name, "signature": f.signature} for f in record.red],
            "present": list(record.present),
        }
        write_private(self._path, json.dumps(body, sort_keys=True) + "\n")


class VerdictStore:
    """The verdict of each commit asked about, one file per commit."""

    def __init__(self, state_dir: Path) -> None:
        self._dir = state_dir / VERDICT_DIRECTORY

    def _path(self, commit: str) -> Path:
        if COMMIT_PATTERN.fullmatch(commit) is None:
            raise StateError("not a commit")
        return self._dir / f"{commit}.json"

    def load(self, commit: str) -> Verdict | None:
        text = read_private(self._path(commit))
        if text is None:
            return None
        try:
            body = _mapping(load_json(text), frozenset({"schema", "commit", "health", "count"}))
            _whole(body["schema"], SCHEMA, SCHEMA, "schema")
            health = body["health"]
            if body["commit"] != commit or health not in HEALTHS or not isinstance(health, str):
                raise ManifestError("verdict does not match its file")
            return Verdict(commit, health, _whole(body["count"], 0, 100_000, "count"))
        except (ValueError, GateError):
            raise StateError(f"{commit[:12]} verdict is not what the gate writes") from None

    def save(self, verdict: Verdict) -> None:
        ensure_private_dir(self._dir.parent)
        ensure_private_dir(self._dir)
        body = {
            "schema": SCHEMA,
            "commit": verdict.commit,
            "health": verdict.health,
            "count": verdict.count,
        }
        write_private(self._path(verdict.commit), json.dumps(body, sort_keys=True) + "\n")
        # A failure to prune is ignored: the verdict is saved, and the next save prunes again.
        with contextlib.suppress(OSError):
            self.prune()

    def prune(self) -> None:
        """Keep the newest VERDICT_KEEP verdict files and delete the rest, in this directory only.

        Only regular files named for a commit are counted or removed. A link, or anything else in
        the directory, is never followed and never removed.
        """
        suffix = ".json"
        found: list[tuple[int, str, Path]] = []
        with os.scandir(self._dir) as entries:
            for entry in entries:
                stem = entry.name[: -len(suffix)] if entry.name.endswith(suffix) else ""
                if COMMIT_PATTERN.fullmatch(stem) is None:
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
                moment = entry.stat(follow_symlinks=False).st_mtime_ns
                found.append((moment, entry.name, Path(entry.path)))
        found.sort(reverse=True)
        for _, _, path in found[VERDICT_KEEP:]:
            path.unlink(missing_ok=True)

    def discard(self, commit: str) -> None:
        """Delete the stored verdict of ``commit``, durably. No verdict is not an error."""
        path = self._path(commit)
        path.unlink(missing_ok=True)
        with contextlib.suppress(FileNotFoundError):
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)


def forget_verdict(store: VerdictStore, commit: str) -> None:
    """Delete the older verdict before a fresh judging starts. A failure here is the gate's red.

    Once a fresh judging has begun, a crash, a timeout or a kill must leave nothing to replay.
    """
    store.discard(commit)


# --- the clock, the process runner and the real reader --------------------------------------------


class Deadline:
    """The whole gate's time."""

    def __init__(self, clock: Callable[[], float], seconds: float) -> None:
        self._clock = clock
        self._end = clock() + seconds

    def remaining(self) -> float:
        return self._end - self._clock()

    def check(self) -> None:
        if self.remaining() <= 0:
            raise DeadlineExceededError("the gate's time is spent")


def kill_group(group: int) -> None:
    """Kill a whole process group: the command and anything it started."""
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(group, signal.SIGKILL)


class SubprocessRunner:
    """Run one read-only command, in its own process group, inside the gate's deadline."""

    def __init__(self, deadline: Deadline, read_timeout: float = READ_TIMEOUT_SECONDS) -> None:
        self._deadline = deadline
        self._read_timeout = read_timeout

    def run(self, argv: Sequence[str]) -> str:
        self._deadline.check()
        timeout = min(self._deadline.remaining(), self._read_timeout)
        process = subprocess.Popen(  # noqa: S603 - argv is built here from constants and checked names
            list(argv),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=dict(SAFE_ENVIRONMENT),
            start_new_session=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        try:
            out, _ = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            self._reap(process)
            self._deadline.check()
            raise ReadError("a read timed out") from None
        except BaseException:
            self._reap(process)
            raise
        if process.returncode != 0:
            raise ReadError(f"a read exited {process.returncode}")
        if len(out) > MAX_READ_OUTPUT_BYTES:
            raise ReadError("a read answered too much")
        return out

    @staticmethod
    def _reap(process: subprocess.Popen[str]) -> None:
        kill_group(process.pid)
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=KILL_WAIT_SECONDS)
        if process.stdout is not None:
            process.stdout.close()


def _word(text: str) -> str:
    """Make a value read from the host safe to keep in a signature."""
    return re.sub(r"[^A-Za-z0-9_=-]", "?", text)[:40] or "none"


def _number(text: str, what: str) -> int:
    if re.fullmatch(r"[0-9]{1,9}", text) is None:
        raise ReadError(f"{what} is not a number")
    return int(text)


class SystemReader:
    """Read a real host. ``run`` runs one command and returns what it printed."""

    def __init__(self, run: Callable[[Sequence[str]], str]) -> None:
        self._run = run

    def unit(self, name: str) -> UnitState:
        text = self._run(["systemctl", "show", f"--property={UNIT_PROPERTIES}", "--", name])
        values: dict[str, str] = {}
        for line in text.splitlines():
            key, separator, value = line.partition("=")
            if separator:
                values[key] = value
        if "LoadState" not in values or "ActiveState" not in values:
            raise ReadError("systemctl show did not answer")
        return UnitState(
            load=_word(values["LoadState"]),
            active=_word(values["ActiveState"]),
            sub=_word(values.get("SubState", "none")),
            result=_word(values.get("Result", "none")),
            restarts=_number(values.get("NRestarts", "0") or "0", "NRestarts"),
            exit_status=_number(values.get("ExecMainStatus", "0") or "0", "ExecMainStatus"),
        )

    def failed_units(self) -> Listing:
        text = self._run(
            [
                "systemctl",
                "list-units",
                "--failed",
                "--plain",
                "--no-legend",
                "--no-pager",
                "--type=service,timer",
            ]
        )
        return split_listing(text, ANY_UNIT_PATTERN)

    def compose_instances(self) -> Listing:
        text = self._run(
            [
                "systemctl",
                "list-units",
                "--all",
                "--plain",
                "--no-legend",
                "--no-pager",
                f"{COMPOSE_PREFIX}*.service",
            ]
        )
        listing = split_listing(text, COMPOSE_LISTING_PATTERN)
        instances: set[str] = set()
        for name in listing.names:
            match = COMPOSE_LISTING_PATTERN.fullmatch(name)
            if match:
                instances.add(match.group(1))
        return Listing(frozenset(instances), listing.unparsed)

    def defined_services(self, instance: str) -> tuple[str, ...]:
        """The services the stack's compose file defines, as Compose itself lists them."""
        if INSTANCE_PATTERN.fullmatch(instance) is None:
            raise ReadError("not an instance name")
        text = self._run(
            [
                "docker",
                "compose",
                "--project-name",
                instance,
                "--project-directory",
                f"{STACK_ROOT}/{instance}",
                "--env-file",
                f"{STACK_ENV_DIRECTORY}/{instance}.image.env",
                "config",
                "--services",
            ]
        )
        names = [line.strip() for line in text.splitlines() if line.strip()]
        if any(SERVICE_PATTERN.fullmatch(name) is None for name in names):
            raise ReadError("docker compose config gave a service name the gate does not know")
        return tuple(names)

    def containers_of(self, instance: str) -> tuple[ContainerState, ...]:
        if INSTANCE_PATTERN.fullmatch(instance) is None:
            raise ReadError("not an instance name")
        listing = self._run(
            [
                "docker",
                "ps",
                "-aq",
                "--filter",
                f"label=com.docker.compose.project={instance}",
            ]
        )
        ids = [line.strip() for line in listing.splitlines() if line.strip()]
        if not ids:
            return ()
        if any(CONTAINER_ID_PATTERN.fullmatch(item) is None for item in ids):
            raise ReadError("docker ps gave something that is not a container id")
        text = self._run(["docker", "inspect", "--format", CONTAINER_FORMAT, *ids])
        out: list[ContainerState] = []
        for line in text.splitlines():
            if not line.strip():
                continue
            fields = line.split("|")
            if len(fields) != 6 or SERVICE_PATTERN.fullmatch(fields[0]) is None:
                raise ReadError("docker inspect answered in a shape the gate does not know")
            out.append(
                ContainerState(
                    service=fields[0],
                    state=_word(fields[1]),
                    health=_word(fields[2]),
                    restarts=_number(fields[3], "RestartCount"),
                    exit_code=_number(fields[4], "ExitCode"),
                    policy=_word(fields[5]) if fields[5] else "no",
                )
            )
        return tuple(out)

    def listening_ports(self) -> frozenset[int]:
        text = self._run(["ss", "-H", "-ltn"])
        ports: set[int] = set()
        for line in text.splitlines():
            if not line.strip():
                continue
            fields = line.split()
            if len(fields) < 4 or ":" not in fields[3]:
                raise ReadError("ss answered in a shape the gate does not know")
            ports.add(_number(fields[3].rsplit(":", 1)[1], "a port"))
        return frozenset(ports)


def first_unit(line: str, pattern: re.Pattern[str]) -> str:
    """The first word of ``line`` that is a unit name of the shape ``pattern``, or empty."""
    for token in line.split():
        if pattern.fullmatch(token):
            return token
    return ""


def split_listing(text: str, pattern: re.Pattern[str]) -> Listing:
    """Split a systemctl listing into the unit names it holds and the lines it could not read.

    A line that has a word but no unit name is kept, not dropped, as its first word made safe to
    print; a compose unit's name is a tenant's, so it is kept only as a marker.
    """
    names: set[str] = set()
    unparsed: list[str] = []
    for line in text.splitlines():
        words = line.split()
        if not words:
            continue
        name = first_unit(line, pattern)
        if name:
            names.add(name)
            continue
        first = words[1] if words[0] in ("●", "*", "x") and len(words) > 1 else words[0]
        unparsed.append("compose-line" if first.startswith(COMPOSE_PREFIX) else _word(first))
    return Listing(frozenset(names), tuple(unparsed))


# --- judging one read -----------------------------------------------------------------------------


def unit_signature(state: UnitState) -> str:
    """How a unit fails, in words that stay the same while it fails the same way."""
    parts = [state.active, state.sub, state.result]
    if state.exit_status:
        parts.append(f"status={state.exit_status}")
    return ".".join(parts)


def baseline_of(record: Record | None) -> frozenset[Finding]:
    """The red set a release is judged against: the record's, never the host as it is now."""
    if record is None:
        return frozenset()
    return frozenset(record.red)


def is_known(finding: Finding, baseline: frozenset[Finding]) -> bool:
    """A red is known only with the same name and signature, and a loss (absent) is never known."""
    return finding.signature != ABSENT and finding in baseline


def vanished(
    recorded: Iterable[str], present: frozenset[str], removed: frozenset[str]
) -> frozenset[str]:
    """The names the record holds that the host lacks now and no removal list names."""
    return frozenset(name for name in recorded if name not in present and name not in removed)


class _Reading:
    def __init__(self) -> None:
        self.findings: set[Finding] = set()
        self.restarts: dict[str, int] = {}
        self.present: set[str] = set()
        self.judged: set[str] = set()

    def add(self, name: str, signature: str) -> None:
        self.findings.add(Finding(name, signature))


def clean_exit_is_good(item: ContainerState) -> bool:
    """A container that exited 0 is good only where its restart policy is "no" (a job)."""
    return item.policy == "no"


def _container_problem(item: ContainerState, *, clean_exit_ok: bool) -> str | None:
    if item.state == "running":
        return None if item.health in ("none", "healthy") else f"health.{item.health}"
    if item.state == "exited" and item.exit_code == 0 and clean_exit_ok:
        return None
    return item.state + (f".exit={item.exit_code}" if item.exit_code else "")


def tenant_services(reader: Reader, instance: str) -> tuple[str, ...]:
    """The services a tenant stack's compose file defines: what must exist, not what does."""
    return reader.defined_services(instance)


def _judge_containers(
    reading: _Reading,
    key: str,
    wanted: Sequence[str],
    found: Sequence[ContainerState],
    *,
    declared: bool,
    tenant: bool,
) -> None:
    for service in wanted:
        mine = [item for item in found if item.service == service]
        name = f"{key}/{service}"
        if not mine:
            reading.add(name, "missing")
            continue
        for item in mine:
            reading.restarts[name] = max(reading.restarts.get(name, 0), item.restarts)
            problem = _container_problem(item, clean_exit_ok=tenant and clean_exit_is_good(item))
            if problem:
                reading.add(name, problem)
    for item in found:
        if item.service in wanted:
            continue
        name = f"{key}/{item.service}"
        reading.restarts[name] = max(reading.restarts.get(name, 0), item.restarts)
        problem = _container_problem(item, clean_exit_ok=True)
        if problem:
            reading.add(name, problem)
    if declared and not wanted and (tenant or not found):
        reading.add(key, "no-services" if tenant else "no-containers")


def _judge_instance(
    reader: Reader,
    reading: _Reading,
    key: str,
    instance: str,
    wanted: Sequence[str] | None,
    *,
    declared: bool,
) -> None:
    """Judge one compose instance. ``wanted`` of None means a tenant stack: ask the compose file."""
    unit_name = COMPOSE_UNIT.format(instance)
    reading.judged.add(unit_name)
    state = reader.unit(unit_name)
    if state.load != "loaded":
        if declared:
            reading.add(key, ABSENT)
        return
    if declared:
        reading.present.add(key)
    reading.restarts[key] = state.restarts
    if state.active == "failed" or (declared and state.active != "active"):
        reading.add(key, unit_signature(state))
    elif state.active == "active":
        tenant = wanted is None
        services = tenant_services(reader, instance) if wanted is None else wanted
        _judge_containers(
            reading,
            key,
            services,
            reader.containers_of(instance),
            declared=declared,
            tenant=tenant,
        )


def unparsed_findings(lines: Sequence[str], source: str) -> frozenset[Finding]:
    """One red finding for each line of a listing the reader could not parse, named by position."""
    return frozenset(
        Finding(f"unparsed:{source}#{position}:{LABEL_PATTERN.sub('_', line)[:60]}", "unparsed")
        for position, line in enumerate(sorted(lines))
    )


def take_read(reader: Reader, manifest: Manifest, tenants: Sequence[str]) -> Read:
    """Read the host once and return every red thing found, with no baseline applied."""
    reading = _Reading()
    for name in manifest.units:
        reading.judged.add(name)
        reading.present.add(f"unit:{name}")
        state = reader.unit(name)
        if state.load != "loaded":
            reading.add(f"unit:{name}", ABSENT)
            continue
        reading.restarts[f"unit:{name}"] = state.restarts
        if state.active != "active":
            reading.add(f"unit:{name}", unit_signature(state))
    for spec in manifest.timers:
        key = f"timer:{spec.timer}"
        reading.judged.update((spec.timer, spec.service))
        timer = reader.unit(spec.timer)
        if timer.load != "loaded":
            reading.add(key, ABSENT)
            continue
        reading.present.add(key)
        if timer.active != "active":
            reading.add(key, unit_signature(timer))
        service = reader.unit(spec.service)
        if service.load != "loaded":
            reading.add(key, "service-absent")
        elif spec.last_run is None and (service.active == "failed" or service.result != "success"):
            reading.add(key, f"last-run.{service.result}")
    declared: dict[str, tuple[str, tuple[str, ...] | None]] = {}
    for spec_compose in manifest.compose:
        declared[f"compose:{spec_compose.instance}"] = (
            spec_compose.instance,
            spec_compose.services,
        )
    for slug in tenants:
        declared[f"tenant:{slug}"] = (slug, None)
    for key, (instance, wanted) in declared.items():
        _judge_instance(reader, reading, key, instance, wanted, declared=True)
    prefix = "tenant" if manifest.has_tenants else "compose"
    compose_listing = reader.compose_instances()
    reading.findings |= unparsed_findings(compose_listing.unparsed, "compose")
    for instance in sorted(compose_listing.names):
        if f"compose:{instance}" in declared or f"tenant:{instance}" in declared:
            continue
        _judge_instance(reader, reading, f"{prefix}:{instance}", instance, (), declared=False)
    listening = reader.listening_ports()
    for port in manifest.ports:
        reading.present.add(f"port:{port}")
        if port not in listening:
            reading.add(f"port:{port}", "closed")
    failed = reader.failed_units()
    reading.findings |= unparsed_findings(failed.unparsed, "failed")
    for name in sorted(failed.names)[:MAX_FAILED_UNITS]:
        if name in reading.judged or name.startswith(COMPOSE_PREFIX):
            continue
        reading.add(f"failed:{name}", unit_signature(reader.unit(name)))
    return Read(frozenset(reading.findings), dict(reading.restarts), frozenset(reading.present))


class _RestartClock:
    """Restart counts against their value at the first read, and the time since one last moved.

    Comparing only consecutive reads misses a unit that restarts every few reads, so each count
    is held against its first value. Any change starts the quiet time again, and the count held
    becomes the new value so one restart is one restart.
    """

    def __init__(self, now: float) -> None:
        self._first: dict[str, int] = {}
        self._moved_at = now

    def look(self, read: Read, now: float) -> frozenset[Finding]:
        moved = {
            name
            for name, count in read.restarts.items()
            if self._first.setdefault(name, count) != count
        }
        for name in moved:
            self._first[name] = read.restarts[name]
        if moved:
            self._moved_at = now
        return frozenset(Finding(name, "restarts-rising") for name in moved)

    def quiet(self, now: float) -> bool:
        return now - self._moved_at >= STABLE_SECONDS


def _absences(
    record: Record | None, read: Read, manifest: Manifest, tenants: TenantFile | None
) -> frozenset[Finding]:
    if record is None:
        return frozenset()
    removed = {f"compose:{name}" for name in manifest.removed_compose}
    removed |= {f"timer:{name}" for name in manifest.removed_timers}
    removed |= {f"unit:{name}" for name in manifest.removed_units}
    removed |= {f"port:{port}" for port in manifest.removed_ports}
    if tenants is not None:
        removed |= {f"tenant:{slug}" for slug in tenants.removed}
    recorded = [
        name for name in record.present if tenants is not None or not name.startswith("tenant:")
    ]
    gone = vanished(recorded, read.present, frozenset(removed))
    return frozenset(Finding(name, ABSENT) for name in gone)


# --- the gate -------------------------------------------------------------------------------------


@contextlib.contextmanager
def _locked(path: Path, deadline: Deadline, sleep: Callable[[float], None]) -> Iterator[None]:
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                deadline.check()
                sleep(LOCK_POLL_SECONDS)
        yield
    finally:
        os.close(descriptor)


def format_line(health: str, count: int) -> str:
    """The one line standard output carries."""
    return f"health={health} count={count}"


def tenant_index(names: Iterable[str]) -> dict[str, int]:
    slugs = sorted({n.split(":", 1)[1].split("/", 1)[0] for n in names if n.startswith("tenant:")})
    return {slug: position for position, slug in enumerate(slugs)}


def display(name: str, index: Mapping[str, int]) -> str:
    """The name as the journal shows it: a tenant stack is its index, never its name."""
    if not name.startswith("tenant:"):
        return name
    slug, _, rest = name.split(":", 1)[1].partition("/")
    return f"tenant#{index[slug]}" + (f"/{rest}" if rest else "")


def _journal_findings(
    journal: Journal, commit: str, label: str, findings: Iterable[Finding]
) -> None:
    ordered = sorted(findings)
    index = tenant_index(finding.name for finding in ordered)
    for finding in ordered:
        journal.write(
            f"commit={commit[:12]} {label} name={display(finding.name, index)} "
            f"signature={finding.signature}"
        )


def _tenant_file(request: Request) -> tuple[TenantFile | None, Finding | None]:
    manifest = request.manifest
    if manifest is None or not manifest.has_tenants:
        return TenantFile((), frozenset()), None
    if request.tenants_file is None:
        return None, Finding("gate:tenants", "missing")
    try:
        text = read_private(request.tenants_file)
        if text is None:
            return None, Finding("gate:tenants", "missing")
        return parse_tenants(text), None
    except GateError:
        return None, Finding("gate:tenants", "unreadable")


def _observe(
    request: Request,
    manifest: Manifest,
    reader: Reader,
    record: Record | None,
    tenants: TenantFile | None,
    tenant_problem: Finding | None,
    deadline: Deadline,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
) -> Outcome:
    """Settle, then read until three good reads in a row and a quiet minute, or the window ends.

    The quiet minute runs from the first read after the settle, and starts again whenever any
    restart count differs from the value it held at its first read.
    """
    baseline = baseline_of(record)

    def wait(seconds: float) -> None:
        deadline.check()
        sleep(min(seconds, deadline.remaining()))

    wait(SETTLE_SECONDS)
    window_end = clock() + manifest.window_seconds
    restarts = _RestartClock(clock())
    streak = 0
    previous: Read | None = None
    new: frozenset[Finding] = frozenset()
    known: frozenset[Finding] = frozenset()
    seen: frozenset[Finding] = frozenset()  # the reds of the latest complete read
    unreadable = False
    try:
        while True:
            deadline.check()
            try:
                read: Read | None = take_read(reader, manifest, tenants.slugs if tenants else ())
            except ReadError:
                read = None
            unreadable = read is None
            if read is None:
                found = frozenset({Finding("gate:read", "unreadable")})
            else:
                found = (
                    read.findings
                    | restarts.look(read, clock())
                    | _absences(record, read, manifest, tenants)
                )
                previous = read
            if tenant_problem is not None:
                found = found | {tenant_problem}
            new = frozenset(item for item in found if not is_known(item, baseline))
            known = found - new
            streak = 0 if new else streak + 1
            if read is not None:
                seen = new
            if (
                streak >= GOOD_READS_NEEDED and restarts.quiet(clock())
            ) or clock() + READ_INTERVAL_SECONDS > window_end:
                break
            wait(READ_INTERVAL_SECONDS)
    except DeadlineExceededError:
        trouble = frozenset({Finding("gate:deadline", "timeout")})
        return Outcome(RED, with_seen_red(seen, trouble), previous)
    if streak >= GOOD_READS_NEEDED and restarts.quiet(clock()):
        return Outcome(KNOWN_RED if known else GREEN, known, previous)
    if unreadable:
        return Outcome(RED, with_seen_red(seen, new), previous)
    return Outcome(RED, new or frozenset({Finding("gate:window", "unstable")}), previous)


def with_seen_red(seen: frozenset[Finding], trouble: frozenset[Finding]) -> frozenset[Finding]:
    """A run that ends in trouble (a timeout, an unreadable read) keeps the red it last saw.

    ``seen`` is the red of the latest complete read. A red seen early and followed by complete
    good reads leaves ``seen`` empty, so a slow start is not held against the commit.
    """
    return seen | trouble


def keeps_verdict(reported: Iterable[Finding]) -> bool:
    """Whether a red rests on something seen on the host. The gate's own trouble is not kept."""
    names = {finding.name for finding in reported}
    return bool(names) and not names <= UNSTORED_NAMES


def replayable(stored: Verdict, record: Record | None, mode: str) -> bool:
    """Whether a stored verdict may be answered again without reading the host.

    A red always may. A green or known-red may only while the last-good record exists, reads
    cleanly and names this very commit, and never for a return, which reads the host again.
    """
    if stored.health == RED:
        return True
    return mode != "return" and record is not None and record.commit == stored.commit


def return_allowed(record: Record | None, commit: str) -> bool:
    """A return may be good only for the commit the record already names."""
    return record is not None and record.commit == commit


def _judge_and_store(
    request: Request,
    reader: Reader,
    journal: Journal,
    deadline: Deadline,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
) -> Verdict:
    commit = request.commit
    verdicts = VerdictStore(request.state_dir)
    records = RecordStore(request.state_dir)
    try:
        stored = verdicts.load(commit)
    except StateError:
        journal.write(f"commit={commit[:12]} verdict file is damaged; answering red, file kept")
        return Verdict(commit, RED, 1)
    if stored is not None:
        try:
            held: Record | None = records.load()
        except StateError:
            held = None
        if replayable(stored, held, request.mode):
            journal.write(
                f"commit={commit[:12]} mode={request.mode} replayed "
                f"health={stored.health} count={stored.count}"
            )
            return stored
        forget_verdict(verdicts, commit)
    outcome = _outcome(request, reader, records, deadline, clock, sleep)
    health, reported, read = outcome.health, outcome.reported, outcome.read
    verdict = Verdict(commit, health, 0 if health == GREEN else len(reported))
    _journal_findings(journal, commit, "known" if health != RED else "red", reported)
    journal.write(f"commit={commit[:12]} mode={request.mode} health={health} count={verdict.count}")
    # The verdict first, then the record. A failure between them leaves a green verdict that no
    # record names, and a green is replayed only while the record names its commit.
    if outcome.kept:
        verdicts.save(verdict)
    if health != RED and read is not None:
        records.save(Record(commit, tuple(sorted(reported)), tuple(sorted(read.present))))
    return verdict


def _outcome(
    request: Request,
    reader: Reader,
    records: RecordStore,
    deadline: Deadline,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
) -> Outcome:
    manifest = request.manifest
    if manifest is None:
        return Outcome(RED, frozenset({Finding("gate:manifest", "unreadable")}), None)
    try:
        record = records.load()
    except StateError:
        return Outcome(RED, frozenset({Finding("gate:record", "unreadable")}), None)
    if request.mode == "return" and not return_allowed(record, request.commit):
        return Outcome(RED, frozenset({Finding("gate:return", "not-last-good")}), None)
    tenants, tenant_problem = _tenant_file(request)
    return _observe(
        request, manifest, reader, record, tenants, tenant_problem, deadline, clock, sleep
    )


def run_gate(
    request: Request,
    reader: Reader,
    journal: Journal,
    deadline: Deadline,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
) -> Verdict:
    """Judge the host and keep the files. Never raises and never answers green on a failure."""
    try:
        ensure_private_dir(request.state_dir)
        with _locked(request.state_dir / LOCK_NAME, deadline, sleep):
            return _judge_and_store(request, reader, journal, deadline, clock, sleep)
    except DeadlineExceededError:
        reason = Finding("gate:deadline", "timeout")
    except Exception as error:  # noqa: BLE001 - nothing may leave the gate as anything but red
        reason = Finding("gate:crash", _word(type(error).__name__))
    verdict = Verdict(request.commit, RED, 1)
    _journal_findings(journal, request.commit, "red", [reason])
    if keeps_verdict([reason]):
        with contextlib.suppress(Exception):
            VerdictStore(request.state_dir).save(verdict)
    return verdict


# --- the command line -----------------------------------------------------------------------------


def backstop(signum: int, frame: FrameType | None) -> None:
    """The last resort if the gate overruns its time: answer red and leave."""
    sys.stdout.write(format_line(RED, 1) + "\n")
    sys.stdout.flush()
    os._exit(EXIT_RED)


def _commit_argument(text: str) -> str:
    if COMMIT_PATTERN.fullmatch(text) is None:
        raise argparse.ArgumentTypeError("not a full commit")
    return text


def _parser() -> argparse.ArgumentParser:
    # No help and no abbreviations: standard output carries the one health line or nothing, so a
    # mistyped or help request ends on standard error with a non-zero status.
    parser = argparse.ArgumentParser(prog="health_gate.py", add_help=False, allow_abbrev=False)
    parser.add_argument("--mode", required=True, choices=MODES)
    parser.add_argument("--commit", required=True, type=_commit_argument)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--tenants-file", type=Path, default=Path(DEFAULT_TENANTS_FILE))
    return parser


def _read_manifest(path: Path, journal: Journal) -> Manifest | None:
    """The manifest, or None: no link followed, bounded, and not writable by anyone else."""
    try:
        text = read_private(path, shared=True)
        if text is None:
            raise ManifestError("missing")
        return parse_manifest(text)
    except GateError as error:
        journal.write(f"manifest not readable: {type(error).__name__}")
        return None


def main(
    argv: Sequence[str],
    *,
    reader: Reader | None = None,
    journal: Journal | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """Run the gate once. Returns the exit status; standard output is the one health line."""
    args = _parser().parse_args(argv)
    sink: Journal = journal if journal is not None else SyslogJournal()
    if args.mode == "check":
        sink.write(f"commit={args.commit[:12]} refused: the gate does not run in check mode")
        return EXIT_REFUSED
    deadline = Deadline(clock, GATE_DEADLINE_SECONDS)
    host: Reader = reader if reader is not None else SystemReader(SubprocessRunner(deadline).run)
    request = Request(
        args.commit,
        args.mode,
        _read_manifest(args.manifest, sink),
        args.state_dir,
        args.tenants_file,
    )
    verdict = run_gate(request, host, sink, deadline, clock, sleep)
    sys.stdout.write(format_line(verdict.health, verdict.count) + "\n")
    sys.stdout.flush()
    return EXIT_FOR[verdict.health]


def cli(argv: Sequence[str]) -> int:
    """The real entry: main, with the signal backstop armed just past the gate's own deadline."""
    signal.signal(signal.SIGALRM, backstop)
    signal.alarm(GATE_DEADLINE_SECONDS + BACKSTOP_MARGIN_SECONDS)
    try:
        return main(argv)
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    sys.exit(cli(sys.argv[1:]))
