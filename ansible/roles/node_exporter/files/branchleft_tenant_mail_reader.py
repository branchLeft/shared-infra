#!/usr/bin/python3
"""Export whether each tenant site's mail is held (mail__transport is stub).

<opt root>/<slug>/compose.yml is the platform's JSON; ghost-a's environment carries mail__transport.
<slug>.mail.prom gets branchleft_tenant_mail_held: 1 for `stub`, 0 for `SMTP`; nothing else is read.
A site whose read fails writes no gauge and its file is removed. Runs as root from a systemd timer;
every path component is opened relative to an open directory, without following links.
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
    owned_by_only,
    read_trusted,
)

DEFAULT_OPT_ROOT = "/opt/branchleft"
DEFAULT_OUTPUT = "/var/lib/branchleft/tenant-metrics-exporter"

STACK_FILE = "compose.yml"
GHOST_SERVICE = "ghost-a"
MAIL_KEY = "mail__transport"
MAIL_STUB = "stub"
MAIL_SMTP = "SMTP"
MAX_BYTES = 256 * 1024
MAX_SLUG_LENGTH = 26
SLUG_PATTERN = re.compile(r"\A[a-z](?:[a-z0-9-]*[a-z0-9])?\Z")
# mail-reader is this program's heartbeat name; reader is the tenant metrics reader's own.
RESERVED_SLUGS = frozenset({"reader", "mail-reader"})

OUTPUT_SUFFIX = ".mail.prom"
HEARTBEAT_FILE = "mail-reader.prom"
MARKER = "# written by branchleft_tenant_mail_reader"
HELD_METRIC = "branchleft_tenant_mail_held"
HEARTBEAT_METRIC = "branchleft_tenant_mail_reader_run_timestamp_seconds"
FAILED_METRIC = "branchleft_tenant_mail_reader_read_failed"

FILES = Textfiles(
    MARKER,
    OUTPUT_SUFFIX,
    HELD_METRIC,
    "1 while the site's mail is held (mail__transport is stub), else 0.",
    HEARTBEAT_FILE,
    HEARTBEAT_METRIC,
    FAILED_METRIC,
    "1 when a site's settings could not be judged this run, else 0.",
)

OPEN_FAILED = "the path could not be opened without following links"
STACK_DIR_REFUSED = "the stack directory is not root's, or is writable by another user"
STACK_FILE_NOT_JSON = "the stack file is not the platform's JSON"
NO_GHOST_ENVIRONMENT = "the stack file has no ghost-a service with an environment"
NO_MAIL_TRANSPORT = "the ghost-a environment has no mail__transport value"
MAIL_TRANSPORT_UNKNOWN = "mail__transport is neither stub nor SMTP"


def read_held(opt_fd: int, slug: str, owner_uid: int) -> int | None:
    """Return 1 for stub, 0 for SMTP, None with no stack file.

    Raises:
        RefusedError: When the site or its stack file breaks a rule.
    """
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        site_fd = os.open(slug, directory_flags, dir_fd=opt_fd)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise RefusedError(OPEN_FAILED) from error
    try:
        if not owned_by_only(os.fstat(site_fd), owner_uid):
            raise RefusedError(STACK_DIR_REFUSED)
        try:
            fd = open_file_nofollow(STACK_FILE, dir_fd=site_fd)
        except FileNotFoundError:
            return None
        except OSError as error:
            raise RefusedError(OPEN_FAILED) from error
        try:
            return held_from_file(fd, owner_uid)
        finally:
            os.close(fd)
    finally:
        os.close(site_fd)


def held_from_file(fd: int, owner_uid: int) -> int:
    """Return the gauge value of one open stack file.

    Raises:
        RefusedError: When the stack file breaks a rule.
    """
    data = read_trusted(fd, owner_uid, MAX_BYTES, "the stack file")
    try:
        parsed: object = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        # The decoder's own message can quote the file, so it is dropped here.
        raise RefusedError(STACK_FILE_NOT_JSON) from error
    services = parsed.get("services") if isinstance(parsed, dict) else None
    ghost = services.get(GHOST_SERVICE) if isinstance(services, dict) else None
    environment = ghost.get("environment") if isinstance(ghost, dict) else None
    if not isinstance(environment, dict):
        raise RefusedError(NO_GHOST_ENVIRONMENT)
    if MAIL_KEY not in environment:
        raise RefusedError(NO_MAIL_TRANSPORT)
    if environment[MAIL_KEY] == MAIL_STUB:
        return 1
    if environment[MAIL_KEY] == MAIL_SMTP:
        return 0
    raise RefusedError(MAIL_TRANSPORT_UNKNOWN)


def list_sites(opt_fd: int) -> list[str]:
    """The sorted slugs naming an entry under the opt root."""
    names = [
        name
        for name in os.listdir(opt_fd)
        if SLUG_PATTERN.fullmatch(name)
        and len(name) <= MAX_SLUG_LENGTH
        and name not in RESERVED_SLUGS
    ]
    return sorted(names)


def run(opt_root: Path, output: Path, now: float, owner_uid: int) -> tuple[int, list[str], bool]:
    """Export every site under the opt root. A missing site is not a failure."""
    notes: list[str] = []
    written: set[str] = set()
    failed = False
    try:
        opt_fd = os.open(opt_root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except FileNotFoundError:
        pass  # A host with no platform stacks writes no gauge, and the heartbeat still runs.
    else:
        try:
            for slug in list_sites(opt_fd):
                try:
                    held = read_held(opt_fd, slug, owner_uid)
                    if held is not None:
                        FILES.write_gauge(output, slug, held)
                        written.add(slug)
                except RefusedError as refusal:
                    notes.append(f"{slug}: refused ({refusal.rule})")
                    failed = True
                except Exception:  # noqa: BLE001 - one site's failure must not stop the others
                    notes.append(f"{slug}: refused (an unexpected error; the rest still ran)")
                    failed = True
        finally:
            os.close(opt_fd)
    for name in FILES.finish(output, written, now, failed):
        notes.append(f"{name}: removed (its site was refused or missing this run)")
    return len(written), notes, failed


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Export held-mail gauges per tenant site.")
    parser.add_argument("--opt-root", type=Path, default=Path(DEFAULT_OPT_ROOT))
    parser.add_argument("--output", type=Path, default=Path(DEFAULT_OUTPUT))
    args = parser.parse_args(argv)
    written, notes, _failed = run(args.opt_root, args.output, time.time(), owner_uid=0)
    for note in notes:
        print(note, file=sys.stderr)
    refused = sum(1 for note in notes if "refused" in note)
    print(f"written={written} refused={refused}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
