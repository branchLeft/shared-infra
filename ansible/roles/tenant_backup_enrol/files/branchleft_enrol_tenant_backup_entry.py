#!/usr/bin/python3
"""Enrol one tenant in backups, for the provisioning controller's account. Root only.

Run through sudo, as the one program the controller's account may run as root (the sudoers rule
in this role). It takes exactly one argument, the tenant's slug, and nothing else: no option, no
path, no environment from the caller. It refuses unless the slug has the shared tenant-name shape
and the controller's own record of the tenant (the root-owned copy this role keeps) is a plain
file that only root can write, reached through directories only root can write. Then it hands
the slug and that record to the enrolment program, which checks the record again and refuses a
tenant it does not name. This program never reads the record's contents and never sees a key:
the enrolment prints one receipt line of public values, and that line is what it passes on.

Refusals are one fixed word and never echo the request. Exit 0 means the enrolment finished
(the receipt is on standard output); anything else is the enrolment's own code or 1 for a refusal.
"""

import os
import re
import stat
import sys
from collections.abc import Callable, Collection, Sequence
from typing import Final, NoReturn

PROGRAM_NAME: Final = "branchleft-enrol-tenant-backup-entry"
# The backup worker's release, whose `current` link the role points at a pinned commit. The
# enrolment program is one home of the code: this path is the release's, not a copy.
ENROL_SCRIPT: Final = "/opt/branchleft/backup-worker/current/infra/provisioning/scripts/enrol_tenant_backup.py"
RECORD_FILE: Final = "/etc/branchleft/tenant-backup-enrol/controller-stack.json"
PYTHON: Final = "/usr/bin/python3"
# The shared tenant-name rule (backup_worker.validate_tenant_name): lower case, a letter first,
# a letter or digit last, at most 26 characters so the database name fits.
SLUG_PATTERN: Final = re.compile(r"\A[a-z]([a-z0-9-]*[a-z0-9])?\Z")
MAX_SLUG_LENGTH: Final = 26
CHILD_ENVIRONMENT: Final = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"}
EXIT_REFUSED: Final = 1
ROOT_UID: Final = 0


def refuse(word: str) -> NoReturn:
    """Stop with one fixed word. Never the request, never a path's contents."""
    print(f"{PROGRAM_NAME}: refused: {word}", file=sys.stderr)
    sys.exit(EXIT_REFUSED)


def parse_slug(argv: Sequence[str]) -> str:
    """Exactly one argument, and it is a slug. Options, paths and empty arguments all fail the shape."""
    if len(argv) != 1:
        refuse("request-shape")
    slug = argv[0]
    if len(slug) > MAX_SLUG_LENGTH or SLUG_PATTERN.match(slug) is None:
        refuse("slug-shape")
    return slug


def check_root_file(path: str, *, owner_uids: Collection[int], follow_links: bool) -> None:
    """A regular file that root owns and nobody else can write."""
    try:
        info = os.stat(path) if follow_links else os.lstat(path)
    except OSError:
        refuse("record-missing")
    if not stat.S_ISREG(info.st_mode):
        refuse("record-not-a-file")
    if info.st_uid not in owner_uids or info.st_mode & 0o022:
        refuse("record-owner-or-mode")


def check_root_directories(path: str, *, owner_uids: Collection[int]) -> None:
    """Every directory from the root down to `path` is a real directory that root owns and
    nobody else can write. A link anywhere on the way is refused, so the controller's account
    cannot point the record or the program at a place of its own choosing."""
    parts = [p for p in path.split("/") if p]
    current = "/"
    for part in parts[:-1]:
        current = os.path.join(current, part)
        try:
            info = os.lstat(current)
        except OSError:
            refuse("path-missing")
        if not stat.S_ISDIR(info.st_mode):
            refuse("path-not-a-directory")
        if info.st_uid not in owner_uids or info.st_mode & 0o022:
            refuse("path-owner-or-mode")


def run(
    argv: Sequence[str],
    *,
    euid: int,
    owner_uids: Collection[int] = (ROOT_UID,),
    record: str = RECORD_FILE,
    script: str = ENROL_SCRIPT,
    execve: Callable[[str, list[str], dict[str, str]], NoReturn] = os.execve,
) -> int:
    """Checks, then replaces this process with the enrolment program. Returns only on a refusal."""
    if euid != ROOT_UID:
        refuse("must-run-as-root")
    slug = parse_slug(argv)
    check_root_directories(record, owner_uids=owner_uids)
    check_root_file(record, owner_uids=owner_uids, follow_links=False)
    check_root_directories(script, owner_uids=owner_uids)
    # The enrolment is run with its own directory on the import path (no -I): its modules sit beside
    # it, and that directory is checked above to be root's and writable by nobody else.
    check_root_file(script, owner_uids=owner_uids, follow_links=True)
    execve(
        PYTHON,
        [PYTHON, "-B", script, "--tenant", slug, "--controller-record", record],
        dict(CHILD_ENVIRONMENT),
    )
    return EXIT_REFUSED  # pragma: no cover -- execve does not return


if __name__ == "__main__":
    run(sys.argv[1:], euid=os.geteuid())
