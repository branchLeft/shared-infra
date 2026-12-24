#!/usr/bin/python3
"""Export whether each tenant site's installed settings hold its mail.

Each tenant's stack is <opt root>/<slug>/compose.yml, written by the platform itself as JSON. Its
Ghost service is `ghost-a`, and its environment carries `mail__transport`. For every site this
program opens that file without following any link, checks who owns it, and reads that one setting.
It writes <slug>.mail.prom holding one gauge, branchleft_tenant_mail_held: 1 while the setting is
`stub` (the site's mail is held), 0 when it is `SMTP`. Nothing else in the file is read into a
value, printed or stored.

A site whose read fails at any step writes no gauge: its file is removed, so an old value never
looks current. Every run also writes mail-reader.prom, a heartbeat with no tenant label, so a
stopped reader is visible. The program runs as root from a systemd timer, and nothing read from the
site's directory is trusted: each path component is opened relative to a directory already open,
with no-follow.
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
TENANT_LABEL = "tenant"
HELD_METRIC = "branchleft_tenant_mail_held"
HEARTBEAT_METRIC = "branchleft_tenant_mail_reader_run_timestamp_seconds"
FAILED_METRIC = "branchleft_tenant_mail_reader_read_failed"


class Reason(enum.Enum):
    """Why a site's read fails. The message names the rule and never the file's content."""

    OPEN_FAILED = "the path could not be opened without following links"
    NOT_REGULAR = "the stack file is not a regular file"
    NOT_OWNED = "the stack file or its directory is not root's, or is writable by another user"
    HARD_LINKED = "the stack file has more than one link"
    TOO_LARGE = "the stack file is larger than 256 KiB"
    NOT_JSON = "the stack file is not the platform's JSON"
    NO_GHOST = "the stack file has no ghost-a service with an environment"
    NO_SETTING = "the ghost-a environment has no mail__transport value"
    UNKNOWN_SETTING = "mail__transport is neither stub nor SMTP"


class RefusedError(Exception):
    """A site whose stack file must not be read into a gauge."""

    def __init__(self, reason: Reason) -> None:
        super().__init__(reason.value)
        self.reason = reason


class MissingError(Exception):
    """A site with no stack file, so no gauge."""


def open_directory(parent_fd: int, name: str) -> int:
    """Open one directory component relative to an open directory, without following a link."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    return os.open(name, flags, dir_fd=parent_fd)


def owned_by_only(status: os.stat_result, owner_uid: int) -> bool:
    """True when the entry belongs to owner_uid and no group or other user can write it."""
    return status.st_uid == owner_uid and status.st_mode & 0o022 == 0


def read_held(opt_fd: int, slug: str, owner_uid: int) -> int:
    """Return 1 when the site's installed mail setting is stub, 0 when it is SMTP.

    Raises:
        MissingError: the site has no stack directory or no stack file.
        RefusedError: any read rule fails. The file is never reported beyond the rule.
    """
    try:
        site_fd = open_directory(opt_fd, slug)
    except FileNotFoundError as error:
        raise MissingError() from error
    except OSError as error:
        raise RefusedError(Reason.OPEN_FAILED) from error
    try:
        if not owned_by_only(os.fstat(site_fd), owner_uid):
            raise RefusedError(Reason.NOT_OWNED)
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        try:
            fd = os.open(STACK_FILE, flags, dir_fd=site_fd)
        except FileNotFoundError as error:
            raise MissingError() from error
        except OSError as error:
            raise RefusedError(Reason.OPEN_FAILED) from error
        try:
            return held_from_file(fd, owner_uid)
        finally:
            os.close(fd)
    finally:
        os.close(site_fd)


def held_from_file(fd: int, owner_uid: int) -> int:
    """Read one already open stack file and return its mail gauge value.

    Raises:
        RefusedError: any read rule fails.
    """
    status = os.fstat(fd)
    if not stat.S_ISREG(status.st_mode):
        raise RefusedError(Reason.NOT_REGULAR)
    if not owned_by_only(status, owner_uid):
        raise RefusedError(Reason.NOT_OWNED)
    if status.st_nlink > 1:
        raise RefusedError(Reason.HARD_LINKED)
    if status.st_size > MAX_BYTES:
        raise RefusedError(Reason.TOO_LARGE)
    data = os.read(fd, MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise RefusedError(Reason.TOO_LARGE)
    try:
        parsed: object = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        # The decoder's own message can quote the file, so it is dropped here.
        raise RefusedError(Reason.NOT_JSON) from error
    return held_value(parsed)


def held_value(parsed: object) -> int:
    """The gauge value for one parsed stack: 1 for stub, 0 for SMTP, refused otherwise.

    Raises:
        RefusedError: the service, the setting, or its value is not one the reader knows.
    """
    services = parsed.get("services") if isinstance(parsed, dict) else None
    ghost = services.get(GHOST_SERVICE) if isinstance(services, dict) else None
    environment = ghost.get("environment") if isinstance(ghost, dict) else None
    if not isinstance(environment, dict):
        raise RefusedError(Reason.NO_GHOST)
    if MAIL_KEY not in environment:
        raise RefusedError(Reason.NO_SETTING)
    value = environment[MAIL_KEY]
    if value == MAIL_STUB:
        return 1
    if value == MAIL_SMTP:
        return 0
    raise RefusedError(Reason.UNKNOWN_SETTING)


def render_site(slug: str, held: int) -> str:
    """Return one site's textfile: a marker, the help lines, and one gauge with its tenant label."""
    help_text = (
        "1 while the site's installed settings hold its mail (mail__transport is stub), else 0."
    )
    lines = [
        MARKER,
        f"# HELP {HELD_METRIC} {help_text}",
        f"# TYPE {HELD_METRIC} gauge",
        f'{HELD_METRIC}{{{TENANT_LABEL}="{slug}"}} {held}',
    ]
    return "\n".join(lines) + "\n"


def render_heartbeat(now: float, failed: bool) -> str:
    """Return mail-reader.prom: the run time, and whether a site could not be judged.

    The failure gauge has no tenant label: a failure names no site, only that one happened.
    """
    lines = [
        MARKER,
        f"# HELP {HEARTBEAT_METRIC} Unix time this reader last ran.",
        f"# TYPE {HEARTBEAT_METRIC} gauge",
        f"{HEARTBEAT_METRIC} {now:.3f}",
        f"# HELP {FAILED_METRIC} 1 when a site's settings could not be judged this run, else 0.",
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


def remove_stale(directory: Path, written: set[str]) -> list[str]:
    """Remove each mail file this program wrote for a slug that was not written this run."""
    removed: list[str] = []
    for path in sorted(directory.iterdir()):
        if not path.name.endswith(OUTPUT_SUFFIX):
            continue
        slug = path.name[: -len(OUTPUT_SUFFIX)]
        if slug in written:
            continue
        if is_ours(path):
            path.unlink()
            removed.append(path.name)
    return removed


def list_sites(opt_fd: int) -> list[str]:
    """Return the slugs that name an entry under the opt root, sorted."""
    names = [
        name
        for name in os.listdir(opt_fd)
        if SLUG_PATTERN.fullmatch(name)
        and len(name) <= MAX_SLUG_LENGTH
        and name not in RESERVED_SLUGS
    ]
    return sorted(names)


def export_site(opt_fd: int, slug: str, output: Path, owner_uid: int, notes: list[str]) -> str:
    """Write one site's gauge and return its state: written, missing or refused.

    A missing site is silent. Any refusal is named by its rule, and the site's file is removed.
    """
    try:
        held = read_held(opt_fd, slug, owner_uid)
    except MissingError:
        return "missing"
    except RefusedError as refusal:
        notes.append(f"{slug}: refused ({refusal.reason.value})")
        return "refused"
    write_atomically(output, f"{slug}{OUTPUT_SUFFIX}", render_site(slug, held))
    return "written"


def run(opt_root: Path, output: Path, now: float, owner_uid: int) -> tuple[int, list[str], bool]:
    """Export every site under the opt root.

    Return the count written, the notes, and whether a site could not be judged (failed).
    A missing site is not a failure: a site with no stack is not a tenant yet.
    """
    notes: list[str] = []
    written: set[str] = set()
    failed = False
    try:
        opt_fd = os.open(opt_root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except FileNotFoundError:
        # A host with no platform stacks writes no gauge, and the heartbeat still runs.
        return finish(output, written, notes, now, failed=False)
    try:
        for slug in list_sites(opt_fd):
            try:
                state = export_site(opt_fd, slug, output, owner_uid, notes)
            except Exception:  # noqa: BLE001 - one site's failure must not stop the others
                notes.append(f"{slug}: refused (an unexpected error; the rest still ran)")
                state = "refused"
            if state == "written":
                written.add(slug)
            if state == "refused":
                failed = True
    finally:
        os.close(opt_fd)
    return finish(output, written, notes, now, failed=failed)


def finish(
    output: Path, written: set[str], notes: list[str], now: float, failed: bool
) -> tuple[int, list[str], bool]:
    """Remove the gauge of every site not written this run, then write the heartbeat last."""
    for name in remove_stale(output, written):
        notes.append(f"{name}: removed (its site was refused or missing this run)")
    write_atomically(output, HEARTBEAT_FILE, render_heartbeat(now, failed))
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
