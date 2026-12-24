#!/usr/bin/python3
"""
Export whether each tenant's name is published on the edge, into the node exporter's textfile
directory.

The edge entry program keeps one descriptor per tenant as <descriptor dir>/<slug>.json, whose
siteUrl is https://<served host>, and it lists every served name in live-colours.txt, one line per
name, the host first. For each descriptor this program checks whether its served host is on a line
of that file, and writes <slug>.public.prom with one gauge,
branchleft_tenant_public_open{tenant="<slug>"}: 1 when it is, 0 when it is not. Nothing else in
the descriptors is read into a value, printed or stored.

If the live-colours file cannot be read, or a line of it is not the entry program's shape, this
program writes no gauge at all and removes its own earlier files, so an old value never looks
current. Every run also writes public-reader.prom, a heartbeat with no tenant label.
"""

from __future__ import annotations

import argparse
import enum
import json
import os
import re
import stat
import sys
import tempfile
import time
from pathlib import Path

DEFAULT_DESCRIPTOR_DIR = "/var/lib/branchleft/edge-descriptors"
DEFAULT_LIVE_COLOURS = "/etc/branchleft/edge-tenants/live-colours.txt"
DEFAULT_OUTPUT = "/var/lib/branchleft/tenant-metrics-exporter"
MAX_BYTES = 256 * 1024
MAX_LINES = 4096
SLUG_PATTERN = re.compile(r"\A[a-z0-9-]{1,63}\Z")
SITE_URL_PREFIX = "https://"

OUTPUT_SUFFIX = ".public.prom"
HEARTBEAT_FILE = "public-reader.prom"
MARKER = "# written by branchleft_tenant_public_reader"
TENANT_LABEL = "tenant"
OPEN_METRIC = "branchleft_tenant_public_open"
HEARTBEAT_METRIC = "branchleft_tenant_public_reader_run_timestamp_seconds"
FAILED_METRIC = "branchleft_tenant_public_reader_read_failed"


class Reason(enum.Enum):
    """Why the live-colours file cannot be used. The message never quotes the file."""

    UNREADABLE = "the live-colours file cannot be read"
    NOT_OWNED = "the live-colours file is not root's, or is writable by another user"
    TOO_LARGE = "the live-colours file is too large"
    NOT_UTF8 = "the live-colours file is not ASCII text"
    BAD_LINE = "a line of the live-colours file has not the entry program's shape"


class RefusedError(Exception):
    """The live-colours file cannot be trusted, so no gauge is written this run."""

    def __init__(self, reason: Reason) -> None:
        super().__init__(reason.value)
        self.reason = reason


def read_served_hosts(path: Path, owner_uid: int = 0) -> set[str]:
    """Return the served host names on the live-colours file.

    Raises:
        RefusedError: the file cannot be read, is not root's, or has a line of another shape.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as error:
        raise RefusedError(Reason.UNREADABLE) from error
    try:
        status = os.fstat(fd)
        if not stat.S_ISREG(status.st_mode) or status.st_uid != owner_uid or status.st_mode & 0o022:
            raise RefusedError(Reason.NOT_OWNED)
        if status.st_size > MAX_BYTES:
            raise RefusedError(Reason.TOO_LARGE)
        data = os.read(fd, MAX_BYTES + 1)
    except OSError as error:
        raise RefusedError(Reason.UNREADABLE) from error
    finally:
        os.close(fd)
    if len(data) > MAX_BYTES:
        raise RefusedError(Reason.TOO_LARGE)
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as error:
        raise RefusedError(Reason.NOT_UTF8) from error
    lines = text.split("\n")
    if len(lines) > MAX_LINES:
        raise RefusedError(Reason.TOO_LARGE)
    hosts: set[str] = set()
    for line in lines:
        if line == "" or line.startswith("#"):
            continue
        fields = line.split(" ")
        # host, live colour, routed port, live colour's port: four fields, the colour a or b.
        if len(fields) != 4 or fields[1] not in ("a", "b") or not fields[2].isdigit():
            raise RefusedError(Reason.BAD_LINE)
        hosts.add(fields[0])
    return hosts


def site_host(descriptor: object) -> str | None:
    """The served host of one descriptor, from its siteUrl, or None when it has none."""
    site_url = descriptor.get("siteUrl") if isinstance(descriptor, dict) else None
    if not isinstance(site_url, str) or not site_url.startswith(SITE_URL_PREFIX):
        return None
    host = site_url[len(SITE_URL_PREFIX) :].rstrip("/")
    return host if host and "/" not in host else None


def open_value(descriptor_dir: Path, hosts: set[str]) -> tuple[dict[str, int], bool]:
    """Return slug -> 1 or 0 for each readable descriptor, and whether any could not be read.

    A descriptor that cannot be read, or has no usable siteUrl, gets no gauge and counts as a
    failure: the entry program writes these files, so a missing one is not a normal state.
    """
    values: dict[str, int] = {}
    failed = False
    for path in sorted(descriptor_dir.glob("*.json")):
        slug = path.name[: -len(".json")]
        if SLUG_PATTERN.fullmatch(slug) is None:
            continue
        try:
            descriptor: object = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            failed = True
            continue
        host = site_host(descriptor)
        if host is None:
            failed = True
            continue
        values[slug] = 1 if host in hosts else 0
    return values, failed


def render_site(slug: str, value: int) -> str:
    """Return one site's textfile: a marker, the help lines, and one gauge with its tenant label."""
    help_text = "1 while the tenant's name is published on the edge, else 0."
    lines = [
        MARKER,
        f"# HELP {OPEN_METRIC} {help_text}",
        f"# TYPE {OPEN_METRIC} gauge",
        f'{OPEN_METRIC}{{{TENANT_LABEL}="{slug}"}} {value}',
    ]
    return "\n".join(lines) + "\n"


def render_heartbeat(now: float, failed: bool) -> str:
    """Return public-reader.prom: the run time, and whether the edge's files could not be judged.

    The failure gauge has no tenant label: a failure names no site, only that one happened.
    """
    lines = [
        MARKER,
        f"# HELP {HEARTBEAT_METRIC} Unix time this reader last ran.",
        f"# TYPE {HEARTBEAT_METRIC} gauge",
        f"{HEARTBEAT_METRIC} {now:.3f}",
        f"# HELP {FAILED_METRIC} 1 when the edge's list or a descriptor could not be read, else 0.",
        f"# TYPE {FAILED_METRIC} gauge",
        f"{FAILED_METRIC} {1 if failed else 0}",
    ]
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


def remove_ours(directory: Path, keep: set[str]) -> list[str]:
    """Remove each public-open file this program wrote whose slug is not in keep."""
    removed: list[str] = []
    for path in sorted(directory.iterdir()):
        if not path.name.endswith(OUTPUT_SUFFIX):
            continue
        slug = path.name[: -len(OUTPUT_SUFFIX)]
        if slug in keep:
            continue
        if is_ours(path):
            path.unlink()
            removed.append(path.name)
    return removed


def run(
    descriptor_dir: Path,
    live_colours: Path,
    output: Path,
    now: float,
    owner_uid: int = 0,
) -> tuple[int, list[str], bool]:
    """Export every descriptor's open state.

    Return the count written, the notes, and whether it failed.
    """
    notes: list[str] = []
    written: set[str] = set()
    failed = False
    try:
        hosts = read_served_hosts(live_colours, owner_uid)
    except RefusedError as refusal:
        notes.append(f"live-colours: refused ({refusal.reason.value}); no gauge written this run")
        for name in remove_ours(output, keep=set()):
            notes.append(f"{name}: removed (the edge's name list could not be read)")
        write_atomically(output, HEARTBEAT_FILE, render_heartbeat(now, failed=True))
        return 0, notes, True
    values, descriptors_failed = open_value(descriptor_dir, hosts)
    failed = descriptors_failed
    for slug, value in values.items():
        write_atomically(output, f"{slug}{OUTPUT_SUFFIX}", render_site(slug, value))
        written.add(slug)
    for name in remove_ours(output, keep=written):
        notes.append(f"{name}: removed (its descriptor is gone or unreadable this run)")
    write_atomically(output, HEARTBEAT_FILE, render_heartbeat(now, failed=failed))
    return len(written), notes, failed


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Export published-name gauges per tenant on the edge."
    )
    parser.add_argument("--descriptor-dir", type=Path, default=Path(DEFAULT_DESCRIPTOR_DIR))
    parser.add_argument("--live-colours", type=Path, default=Path(DEFAULT_LIVE_COLOURS))
    parser.add_argument("--output", type=Path, default=Path(DEFAULT_OUTPUT))
    args = parser.parse_args(argv)
    written, notes, _failed = run(args.descriptor_dir, args.live_colours, args.output, time.time())
    for note in notes:
        print(note, file=sys.stderr)
    print(f"written={written}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
