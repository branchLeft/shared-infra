#!/usr/bin/python3
"""Copy each tenant's scanner metrics file into the one textfile directory the node exporter reads.

Each tenant volume is a Docker named volume called ghost-<slug>-metrics. Its file is scanner.prom
under the volume's data directory, <volume>/_data/scanner.prom. For every such volume this program
opens that file without following any link, checks it, keeps the series the monitoring's list
names whose tenant label equals the slug taken from the volume name, and writes <slug>.prom into
the output directory. Anything it refuses is dropped whole, counted, and the output for that slug
is removed, so an old file never looks fresh. Every run also writes reader.prom, a heartbeat with
no tenant label.

The program runs as root from a systemd timer. The tenant owns the volume, so nothing read from it
is trusted: every path component is opened relative to a directory already open, with no-follow.
"""

from __future__ import annotations

import argparse
import enum
import math
import os
import re
import stat
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

DEFAULT_VOLUMES_ROOT = "/var/lib/docker/volumes"
DEFAULT_OUTPUT = "/var/lib/branchleft/tenant-metrics-exporter"

VOLUME_PATTERN = re.compile(r"\Aghost-(?P<slug>[a-z](?:[a-z0-9-]*[a-z0-9])?)-metrics\Z")
MAX_SLUG_LENGTH = 26
# reader.prom is this program's heartbeat; a tenant with this slug would collide with it.
RESERVED_SLUGS = frozenset({"reader"})
DATA_DIRECTORY = "_data"
METRICS_FILE = "scanner.prom"
MAX_BYTES = 256 * 1024

HEARTBEAT_FILE = "reader.prom"
HEARTBEAT_METRIC = "branchleft_tenant_metrics_reader_run_timestamp_seconds"
STATE_METRIC = "branchleft_tenant_metrics_file_state"
STATES = ("ok", "missing", "refused")
# Tries at opening and reading a site's file when the site replaces it by rename in between.
READ_ATTEMPTS = 3
MARKER = "# written by branchleft_tenant_metrics_reader"
TENANT_LABEL = "tenant"

# The series the monitoring's own list names, each with the exact label names beyond `tenant` that
# the adapter writes on it (adapters/scanning-storage/src/metrics.md). A test holds the keys equal
# to the scanning_storage_ keys of EXTERNAL_METRICS in hetzner/monitoring/metricCrosscheck.ts.
SERIES_LABELS: dict[str, tuple[str, ...]] = {
    "scanning_storage_freeze_incomplete_total": (),
    "scanning_storage_held_stuck": (),
    "scanning_storage_metrics_written_timestamp_seconds": (),
    "scanning_storage_reporting_clock_started_timestamp_seconds": (),
    "scanning_storage_unconfigured_instances": (),
    "scanning_storage_uploads_refused_total": ("reason",),
    "scanning_storage_verdict_errors_total": ("kind",),
}
SERIES = frozenset(SERIES_LABELS)
# Bounds that keep every check linear: a line, the number of lines, and a value's characters.
MAX_LINE_BYTES = 1024
MAX_LINES = 1024
MAX_VALUE_CHARS = 32

SLUG_PATTERN = re.compile(r"\A[a-z](?:[a-z0-9-]*[a-z0-9])?\Z")
METRIC_NAME = re.compile(r"[a-zA-Z_:][a-zA-Z0-9_:]*")
LABEL_NAME = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]*")
SAMPLE_VALUE = re.compile(
    r"[+-]?(?:Inf|NaN|[0-9]+(?:\.[0-9]*)?(?:[eE][+-]?[0-9]+)?|\.[0-9]+(?:[eE][+-]?[0-9]+)?)"
)
SAMPLE_TIMESTAMP = re.compile(r"-?[0-9]+")
SAMPLE_TAIL = re.compile(r"[ \t]+(?P<value>\S+)(?:[ \t]+(?P<timestamp>\S+))?")
HELP_OR_TYPE = re.compile(
    r"# (?:HELP [a-zA-Z_:][a-zA-Z0-9_:]*(?: .*)?"
    r"|TYPE [a-zA-Z_:][a-zA-Z0-9_:]* (?:counter|gauge|histogram|summary|untyped))"
)


class Reason(enum.Enum):
    """Why a site's file is refused. The message names the rule and never the file's content."""

    OPEN_FAILED = "the path could not be opened without following links"
    NOT_REGULAR = "not a regular file"
    HARD_LINKED = "the file has more than one link"
    TOO_LARGE = "file is larger than 256 KiB"
    CHANGED = "the file changed while it was read"
    NOT_UTF8 = "the file is not valid UTF-8"
    NOT_A_SAMPLE = "a line is not a plain sample or a HELP or TYPE comment"
    TENANT_LABEL = "a series does not carry the tenant label of its volume"
    DUPLICATE_SERIES = "a series appears twice"
    LINE_TOO_LONG = "a line is longer than 1024 bytes"
    TOO_MANY_LINES = "the file has more than 1024 lines"
    LABEL_NOT_ALLOWED = "a series carries a label name its series may not carry"
    VALUE_NOT_ALLOWED = "a value is not a finite, non-negative number"


class RefusedError(Exception):
    """A site's file that must not be exported."""

    def __init__(self, reason: Reason) -> None:
        super().__init__(reason.value)
        self.reason = reason


class MissingError(Exception):
    """A site with no metrics file yet."""


class ReplacedError(Exception):
    """The file was replaced or changed under an open descriptor; a fresh open may succeed."""


@dataclass(frozen=True)
class Sample:
    name: str
    labels: tuple[tuple[str, str], ...]
    value: float


def open_directory(parent_fd: int, name: str) -> int:
    """Open one directory component relative to an open directory, without following a link."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    return os.open(name, flags, dir_fd=parent_fd)


def open_metrics_file(parent_fd: int) -> int:
    """Open the metrics file relative to its directory: no link followed, and never blocking."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    return os.open(METRICS_FILE, flags, dir_fd=parent_fd)


def read_pinned(fd: int) -> bytes:
    """Read one already open file: checked by its descriptor, read at most the limit plus one byte.

    A file the site replaced by rename (link count 0, or a moved ctime or identity) raises
    ReplacedError, so the caller opens it again. A link count above 1 is refused at once.

    Raises:
        ReplacedError: the open file was unlinked or changed while it was checked or read.
        RefusedError: not a regular file, hard-linked, or too large.
    """
    before = os.fstat(fd)
    if not stat.S_ISREG(before.st_mode):
        raise RefusedError(Reason.NOT_REGULAR)
    if before.st_nlink == 0:
        raise ReplacedError()
    if before.st_nlink > 1:
        raise RefusedError(Reason.HARD_LINKED)
    if before.st_size > MAX_BYTES:
        raise RefusedError(Reason.TOO_LARGE)
    chunks: list[bytes] = []
    total = 0
    while total <= MAX_BYTES:
        chunk = os.read(fd, MAX_BYTES + 1 - total)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    if total > MAX_BYTES:
        raise RefusedError(Reason.TOO_LARGE)
    after = os.fstat(fd)
    if _identity(after) != _identity(before):
        raise ReplacedError()
    return b"".join(chunks)


def _identity(status: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return (
        status.st_dev,
        status.st_ino,
        status.st_size,
        status.st_mtime_ns,
        status.st_ctime_ns,
        status.st_nlink,
    )


def read_site(root_fd: int, volume: str) -> bytes:
    """Return the bytes of one volume's metrics file, opening it again if the site replaced it.

    The site rewrites its file by rename every 15 seconds, so a read can race a rename. Each try
    opens the whole path again from the volume directory. READ_ATTEMPTS tries in all, then refused.

    Raises:
        MissingError: the volume holds no metrics file yet.
        RefusedError: a link, a non-regular file, a file that fails the read rules, or a file
            replaced on every try.
    """
    for _ in range(READ_ATTEMPTS):
        try:
            return read_once(root_fd, volume)
        except ReplacedError:
            continue
    raise RefusedError(Reason.CHANGED)


def read_once(root_fd: int, volume: str) -> bytes:
    """One try at read_site: open the path from its directory and read the file.

    Raises:
        MissingError: the volume holds no metrics file yet.
        RefusedError: a link, a non-regular file, or a file that fails the read rules.
        ReplacedError: the file was replaced while this try opened or read it.
    """
    try:
        volume_fd = open_directory(root_fd, volume)
    except OSError as error:
        raise RefusedError(Reason.OPEN_FAILED) from error
    try:
        try:
            data_fd = open_directory(volume_fd, DATA_DIRECTORY)
        except FileNotFoundError as error:
            raise MissingError() from error
        except OSError as error:
            raise RefusedError(Reason.OPEN_FAILED) from error
        try:
            try:
                fd = open_metrics_file(data_fd)
            except FileNotFoundError as error:
                raise MissingError() from error
            except OSError as error:
                raise RefusedError(Reason.OPEN_FAILED) from error
            try:
                return read_pinned(fd)
            finally:
                os.close(fd)
        finally:
            os.close(data_fd)
    finally:
        os.close(volume_fd)


def parse_labels(line: str, start: int) -> tuple[tuple[tuple[str, str], ...], int]:
    """Parse a {name="value",...} block at start. Return the labels and the next position.

    Raises:
        RefusedError: the block is not well formed, or a label name is repeated.
    """
    labels: list[tuple[str, str]] = []
    position = start + 1
    while True:
        if line[position : position + 1] == "}":
            return tuple(labels), position + 1
        name_match = LABEL_NAME.match(line, position)
        if name_match is None:
            raise RefusedError(Reason.NOT_A_SAMPLE)
        name = name_match.group()
        position = name_match.end()
        if line[position : position + 2] != '="':
            raise RefusedError(Reason.NOT_A_SAMPLE)
        position += 2
        characters: list[str] = []
        while True:
            if position >= len(line):
                raise RefusedError(Reason.NOT_A_SAMPLE)
            character = line[position]
            if character == '"':
                position += 1
                break
            if character == "\\":
                escaped = line[position + 1 : position + 2]
                decoded = {"\\": "\\", '"': '"', "n": "\n"}.get(escaped)
                if decoded is None:
                    raise RefusedError(Reason.NOT_A_SAMPLE)
                characters.append(decoded)
                position += 2
                continue
            characters.append(character)
            position += 1
        if any(existing == name for existing, _ in labels):
            raise RefusedError(Reason.NOT_A_SAMPLE)
        labels.append((name, "".join(characters)))
        separator = line[position : position + 1]
        if separator == ",":
            position += 1
        elif separator != "}":
            raise RefusedError(Reason.NOT_A_SAMPLE)


def parse_sample(line: str) -> Sample:
    """Parse one plain sample line, with its labels unescaped.

    Raises:
        RefusedError: the line is not a plain sample.
    """
    name_match = METRIC_NAME.match(line)
    if name_match is None:
        raise RefusedError(Reason.NOT_A_SAMPLE)
    name = name_match.group()
    position = name_match.end()
    labels: tuple[tuple[str, str], ...] = ()
    if line[position : position + 1] == "{":
        labels, position = parse_labels(line, position)
    tail = SAMPLE_TAIL.fullmatch(line, position)
    if tail is None:
        raise RefusedError(Reason.NOT_A_SAMPLE)
    number = tail.group("value")
    if len(number) > MAX_VALUE_CHARS or SAMPLE_VALUE.fullmatch(number) is None:
        raise RefusedError(Reason.NOT_A_SAMPLE)
    timestamp = tail.group("timestamp")
    if timestamp is not None and SAMPLE_TIMESTAMP.fullmatch(timestamp) is None:
        raise RefusedError(Reason.NOT_A_SAMPLE)
    return Sample(name=name, labels=labels, value=float(number))


def parse_text(text: str, slug: str) -> list[Sample]:
    """Return the kept samples of a file, or refuse the whole file.

    A series in SERIES must carry exactly its own label names, the tenant label equal to the
    slug, a finite non-negative value, and appear once. Any other series is checked only as a
    plain sample (length, count, grammar), then dropped.

    Raises:
        RefusedError: a line is too long or there are too many, a line is not a plain sample or a
            HELP or TYPE comment, a kept series' label or value is wrong, or a kept series appears
            twice.
    """
    lines = text.split("\n")
    if len(lines) > MAX_LINES:
        raise RefusedError(Reason.TOO_MANY_LINES)
    kept: list[Sample] = []
    seen: set[tuple[str, tuple[tuple[str, str], ...]]] = set()
    for line in lines:
        if line == "":
            continue
        if len(line.encode("utf-8")) > MAX_LINE_BYTES:
            raise RefusedError(Reason.LINE_TOO_LONG)
        if line.startswith("#"):
            if HELP_OR_TYPE.fullmatch(line) is None:
                raise RefusedError(Reason.NOT_A_SAMPLE)
            continue
        # Every line must be a plain sample in the exposition grammar; past that, a series outside
        # SERIES is dropped: its labels, tenant and value are neither judged nor copied, so the
        # adapter's other series cannot refuse the file.
        sample = parse_sample(line)
        if sample.name not in SERIES:
            continue
        tenants = [value for key, value in sample.labels if key == TENANT_LABEL]
        if tenants != [slug]:
            raise RefusedError(Reason.TENANT_LABEL)
        # The exact label names the series may carry: tenant, and the adapter's own labels for it.
        # A name beyond that set, a missing one, or a repeated one refuses the whole file.
        names = {key for key, _ in sample.labels}
        if names != {TENANT_LABEL, *SERIES_LABELS.get(sample.name, ())}:
            raise RefusedError(Reason.LABEL_NOT_ALLOWED)
        key = (sample.name, tuple(sorted(sample.labels)))
        if key in seen:
            raise RefusedError(Reason.DUPLICATE_SERIES)
        seen.add(key)
        if sample.name in SERIES:
            if not math.isfinite(sample.value) or sample.value < 0:
                raise RefusedError(Reason.VALUE_NOT_ALLOWED)
            kept.append(sample)
    return kept


def escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_tenant(slug: str, samples: list[Sample]) -> str:
    """Return the file the exporter reads for one tenant: a marker, then its kept samples."""
    lines = [MARKER]
    for sample in samples:
        # Built anew from the parsed values: the name, then tenant and the series' own labels in
        # their fixed order, each value escaped, then the parsed number. Nothing is copied as text.
        values = dict(sample.labels)
        ordered = [(TENANT_LABEL, slug)]
        ordered.extend((label, values[label]) for label in SERIES_LABELS[sample.name])
        labels = ",".join(f'{key}="{escape_label(value)}"' for key, value in ordered)
        lines.append(f"{sample.name}{{{labels}}} {sample.value!r}")
    return "\n".join(lines) + "\n"


def render_heartbeat(now: float, states: dict[str, str]) -> str:
    """Return reader.prom: the run time, then one state series per volume found.

    The slug is the volume's name, never the file's: a site that writes a bad file still gets a
    series, with state refused, so its page does not go quiet.
    """
    lines = [
        MARKER,
        f"# HELP {HEARTBEAT_METRIC} Unix time this reader last ran.",
        f"# TYPE {HEARTBEAT_METRIC} gauge",
        f"{HEARTBEAT_METRIC} {now:.3f}",
        f"# HELP {STATE_METRIC} State of each tenant metrics file this run: "
        "ok, missing or refused.",
        f"# TYPE {STATE_METRIC} gauge",
    ]
    for slug, state in sorted(states.items()):
        lines.append(f'{STATE_METRIC}{{tenant="{slug}",state="{state}"}} 1')
    return "\n".join(lines) + "\n"


def write_atomically(directory: Path, name: str, text: str) -> None:
    """Replace directory/name with text in one rename. The temporary name does not end in .prom."""
    stem = name[: -len(".prom")]
    handle_fd, temporary = tempfile.mkstemp(dir=directory, prefix=f".{stem}.", suffix=".tmp")
    try:
        with os.fdopen(handle_fd, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o644)
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, directory / name)
    except BaseException:
        if os.path.lexists(temporary):
            os.unlink(temporary)
        raise


def is_ours(path: Path) -> bool:
    """True only for a regular file whose first line is this program's marker."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return False
        head = os.read(fd, len(MARKER) + 1)
    finally:
        os.close(fd)
    return head.split(b"\n", 1)[0] == MARKER.encode("ascii")


def remove_stale(directory: Path, written: set[str]) -> list[str]:
    """Remove each tenant file this program wrote for a slug that was not written this run."""
    removed: list[str] = []
    for path in sorted(directory.iterdir()):
        if path.suffix != ".prom" or path.name == HEARTBEAT_FILE:
            continue
        if path.stem in written:
            continue
        if is_ours(path):
            path.unlink()
            removed.append(path.name)
    return removed


def list_volumes(root_fd: int) -> list[tuple[str, str]]:
    """Return (volume name, slug) for each tenant metrics volume, sorted by slug."""
    found: list[tuple[str, str]] = []
    for name in os.listdir(root_fd):
        match = VOLUME_PATTERN.fullmatch(name)
        if match is None:
            continue
        slug = match.group("slug")
        if len(slug) > MAX_SLUG_LENGTH:
            continue
        found.append((name, slug))
    return sorted(found, key=lambda item: item[1])


def run(volumes_root: Path, output: Path, now: float) -> tuple[int, list[str]]:
    """Export every valid site. Return (files written, one note per refused or missing site)."""
    notes: list[str] = []
    written: set[str] = set()
    states: dict[str, str] = {}
    try:
        root_fd = os.open(volumes_root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except FileNotFoundError:
        # A host with no Docker has no tenant volumes: no series, and the heartbeat still runs.
        return finish(output, written, states, notes, now)
    try:
        for volume, slug in list_volumes(root_fd):
            state = export_site(root_fd, volume, slug, output, notes)
            states[slug] = state
            if state == "ok":
                written.add(slug)
    finally:
        os.close(root_fd)
    return finish(output, written, states, notes, now)


def export_site(root_fd: int, volume: str, slug: str, output: Path, notes: list[str]) -> str:
    """Export one site and return its state: ok, missing or refused.

    Any error at this site, expected or not, ends this site only. The next site is still tried.
    """
    if slug in RESERVED_SLUGS:
        notes.append(f"{slug}: refused (the slug is reserved)")
        return "refused"
    try:
        text = read_site(root_fd, volume).decode("utf-8")
        samples = parse_text(text, slug)
        write_atomically(output, f"{slug}.prom", render_tenant(slug, samples))
    except UnicodeDecodeError:
        notes.append(f"{slug}: refused ({Reason.NOT_UTF8.value})")
        return "refused"
    except MissingError:
        notes.append(f"{slug}: no metrics file")
        return "missing"
    except RefusedError as refusal:
        notes.append(f"{slug}: refused ({refusal.reason.value})")
        return "refused"
    except Exception:  # noqa: BLE001 - one site's unexpected failure must not stop the others
        notes.append(f"{slug}: refused (an unexpected error at this site; the rest still ran)")
        return "refused"
    return "ok"


def finish(
    output: Path, written: set[str], states: dict[str, str], notes: list[str], now: float
) -> tuple[int, list[str]]:
    """Remove the output of every slug not written this run, then write the heartbeat last."""
    for name in remove_stale(output, written):
        notes.append(f"{name}: removed (its site was refused, missing or gone)")
    write_atomically(output, HEARTBEAT_FILE, render_heartbeat(now, states))
    return len(written), notes


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--volumes-root", type=Path, default=Path(DEFAULT_VOLUMES_ROOT))
    parser.add_argument("--output", type=Path, default=Path(DEFAULT_OUTPUT))
    args = parser.parse_args(argv)
    written, notes = run(args.volumes_root, args.output, time.time())
    for note in notes:
        print(note, file=sys.stderr)
    refused = sum(1 for note in notes if "refused" in note)
    print(f"written={written} refused={refused}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
