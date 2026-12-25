#!/usr/bin/python3
"""Export whether each tenant's name is published on the edge.

Each descriptor <descriptor dir>/<slug>.json has a siteUrl, https://<served host>; live-colours.txt
lists served hosts. <slug>.public.prom gets branchleft_tenant_public_open{tenant}: 1 when listed.
If live-colours cannot be trusted, no gauge is written and earlier files are removed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True  # no __pycache__ under /usr/local/sbin
sys.path.insert(0, str(Path(__file__).resolve().parent))
from branchleft_tenant_reader_common import (  # noqa: E402 - beside this file, not on the path
    RefusedError,
    Textfiles,
    open_file_nofollow,
    read_trusted,
)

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
OPEN_METRIC = "branchleft_tenant_public_open"
HEARTBEAT_METRIC = "branchleft_tenant_public_reader_run_timestamp_seconds"
FAILED_METRIC = "branchleft_tenant_public_reader_read_failed"
FILES = Textfiles(
    MARKER,
    OUTPUT_SUFFIX,
    OPEN_METRIC,
    "1 while the tenant's name is published on the edge, else 0.",
    HEARTBEAT_FILE,
    HEARTBEAT_METRIC,
    FAILED_METRIC,
    "1 when the edge's list or a descriptor could not be read, else 0.",
)


LIVE_UNREADABLE = "the live-colours file cannot be read"
LIVE_NOT_ASCII = "the live-colours file is not ASCII text"
LIVE_TOO_MANY_LINES = "the live-colours file has too many lines"
LIVE_BAD_LINE = "a line of the live-colours file has not the entry program's shape"


def read_served_hosts(path: Path, owner_uid: int = 0) -> set[str]:
    """Return the served host names on the live-colours file.

    Raises:
        RefusedError: When the live-colours file cannot be read or breaks a rule.
    """
    try:
        fd = open_file_nofollow(path)
        try:
            data = read_trusted(fd, owner_uid, MAX_BYTES, "the live-colours file")
        finally:
            os.close(fd)
        text = data.decode("ascii")
    except OSError as error:
        raise RefusedError(LIVE_UNREADABLE) from error
    except UnicodeDecodeError as error:
        raise RefusedError(LIVE_NOT_ASCII) from error
    lines = text.split("\n")
    if len(lines) > MAX_LINES:
        raise RefusedError(LIVE_TOO_MANY_LINES)
    hosts: set[str] = set()
    for line in lines:
        if line == "" or line.startswith("#"):
            continue
        # host, live colour (a or b), routed port, live colour's port: four fields.
        fields = line.split(" ")
        if len(fields) != 4 or fields[1] not in ("a", "b") or not fields[2].isdigit():
            raise RefusedError(LIVE_BAD_LINE)
        hosts.add(fields[0])
    return hosts


def site_host(descriptor: object) -> str | None:
    """The served host from a descriptor's siteUrl, or None."""
    site_url = descriptor.get("siteUrl") if isinstance(descriptor, dict) else None
    if not isinstance(site_url, str) or not site_url.startswith(SITE_URL_PREFIX):
        return None
    host = site_url[len(SITE_URL_PREFIX) :].rstrip("/")
    return host if host and "/" not in host else None


def read_descriptor(path: Path, owner_uid: int) -> object:
    """Parse a descriptor read with no-follow open and a trusted read; raise on any refusal."""
    fd = open_file_nofollow(path)
    try:
        data = read_trusted(fd, owner_uid, MAX_BYTES, "the descriptor")
    finally:
        os.close(fd)
    descriptor: object = json.loads(data.decode("utf-8"))
    return descriptor


def open_value(
    descriptor_dir: Path, hosts: set[str], owner_uid: int = 0
) -> tuple[dict[str, int], bool]:
    """Return slug -> 1 or 0 per descriptor, and whether any was unreadable (a failure)."""
    values: dict[str, int] = {}
    failed = False
    for path in sorted(descriptor_dir.glob("*.json")):
        slug = path.name[: -len(".json")]
        if SLUG_PATTERN.fullmatch(slug) is None:
            continue
        try:
            descriptor = read_descriptor(path, owner_uid)
        except (OSError, ValueError, RefusedError):
            failed = True
            continue
        host = site_host(descriptor)
        if host is None:
            failed = True
            continue
        values[slug] = 1 if host in hosts else 0
    return values, failed


def run(
    descriptor_dir: Path, live_colours: Path, output: Path, now: float, owner_uid: int = 0
) -> tuple[int, list[str], bool]:
    """Export every descriptor's open state. Return the count written, the notes, and failed."""
    notes: list[str] = []
    written: set[str] = set()
    try:
        hosts = read_served_hosts(live_colours, owner_uid)
    except RefusedError as refusal:
        notes.append(f"live-colours: refused ({refusal.rule}); no gauge written this run")
        for name in FILES.finish(output, set(), now, failed=True):
            notes.append(f"{name}: removed (the edge's name list could not be read)")
        return 0, notes, True
    values, failed = open_value(descriptor_dir, hosts, owner_uid)
    for slug, value in values.items():
        FILES.write_gauge(output, slug, value)
        written.add(slug)
    for name in FILES.finish(output, written, now, failed):
        notes.append(f"{name}: removed (its descriptor is gone or unreadable this run)")
    return len(written), notes, failed


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Export published-name gauges per tenant.")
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
