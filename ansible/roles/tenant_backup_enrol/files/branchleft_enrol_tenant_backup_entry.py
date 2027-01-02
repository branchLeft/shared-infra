#!/usr/bin/python3
"""Enrol the tenants the provisioning controller has asked for in backups. Root only.

Run by the root oneshot unit (branchleft-enrol-tenant-backup.service), which a path unit starts
when the controller's request directory changes, and by a timer that starts it again so nothing
waits for a change that already happened. It takes no argument. For each request file the
controller wrote, it runs the enrolment program once, and writes one result file that the
controller can read but not write.

The controller's account holds no privilege here: it writes a request file (the slug and a request
id, nothing else) and reads a result file. Everything in the request directory is hostile input
until checked: every path component is checked without following links, a file is opened without
following a link, its size and the number of files are capped, and its shape is checked before any
slug is used. The enrolment program asks the database server whether the slug's database exists
(`--from-database-server`); the controller's record is not read here.

A request is {"id", "slug"}, or {"id", "slug", "bucket", "folder"} when the controller knows the
tenant's media. The pair is both or neither. With the pair, the program first records the line
`slug bucket folder` in the tenant-folders file the media backup reads (once: the same line again
changes nothing; a different line, or a folder another tenant holds, is refused and nothing runs).

Result files (results/<slug>.json, root-owned, mode 0644):
  {"code": <int>, "id": <request id>, "slug": <slug>, "status": ...,
   "dump"?: ..., "recipient"?: ...}
  status: enrolled (first dump verified), already-enrolled, incomplete (try again),
    refused (owner looks).
Nothing secret is written to a request, a result or a log line: the enrolment prints only public
values.
"""

import contextlib
import json
import os
import pwd
import re
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Final, Protocol

PROGRAM_NAME: Final = "branchleft-enrol-tenant-backup-entry"
ACCOUNT: Final = "provisioning-controller"
# Root's directory, beside the controller's state and not inside it: the controller owns its own
# state directory (0700), and root's checks refuse a path with a component the controller owns.
BASE: Final = "/var/lib/branchleft/backup-enrol"
REQUESTS: Final = BASE + "/requests"
RESULTS: Final = BASE + "/results"
# The backup worker's release: `current` is a link to the pinned release. It is resolved once, and
# the resolved path is what runs and what is checked.
ENROL_SCRIPT: Final = (
    "/opt/branchleft/backup-worker/current/infra/provisioning/scripts/enrol_tenant_backup.py"
)
PYTHON: Final = "/usr/bin/python3"
# /usr/local/bin first: host_age_identity puts the post-quantum-capable age there (1.3.2).
CHILD_ENVIRONMENT: Final = {
    "PATH": "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C.UTF-8",
}

SLUG_PATTERN: Final = re.compile(r"\A[a-z]([a-z0-9-]*[a-z0-9])?\Z")
REQUEST_NAME: Final = re.compile(r"\A([a-z][a-z0-9-]{0,25})\.json\Z")
ID_PATTERN: Final = re.compile(r"\A[0-9a-f]{32}\Z")
RECIPIENT_PATTERN: Final = re.compile(r"\Aage1[a-z0-9]{58}\Z")
DUMP_PATTERN: Final = re.compile(r"\A[a-z]+:[A-Za-z0-9/._-]{1,512}\Z")
RECEIPT_PREFIX: Final = "enrol_tenant_backup: receipt "
MAX_SLUG_LENGTH: Final = 26
# The same shapes the media backup's own reader accepts (media_backup_weekly.py: _BUCKET, _FOLDER).
BUCKET_PATTERN: Final = re.compile(r"\A[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\Z")
FOLDER_PATTERN: Final = re.compile(r"\A[A-Za-z0-9_-]{16,128}\Z")
NO_MEDIA_WORD: Final = "no-media"
MEDIA_FOLDERS_MAX_BYTES: Final = 64 * 1024
# At most this many pending requests are started in one run; the rest wait for the next.
MAX_REQUESTS: Final = 64
# At most this many names of the requests directory are looked at in one pass, finished or not.
MAX_NAMES_SCANNED: Final = 1024
MAX_REQUEST_BYTES: Final = 512
MAX_RESULT_BYTES: Final = 1024
# The first dump waits up to two hours and ten minutes; a request gets that plus a margin.
ENROL_TIMEOUT_S: Final = 2 * 3600 + 1200
# The oneshot's own limit is three hours. A new request starts only if it can finish inside that.
SERVICE_BUDGET_S: Final = 3 * 3600 - 300
EXIT_OK: Final = 0
EXIT_REFUSED: Final = 1
# The run finished its work, and an identity on the host has no listing for its tenant (see
# `unlisted_escrow`): a failing exit, so the unit shows as failed, and nothing else changes.
EXIT_UNLISTED_ESCROW: Final = 3
IDENTITY_DIR: Final = "/etc/branchleft/restore-drill/identities"
# The tenant-folders file the media backup reads. The same path as media_backup_folders_file in
# ansible/roles/media_backup/vars/main.yml; a test holds the two equal.
MEDIA_FOLDERS_FILE: Final = "/etc/branchleft/backup-worker-media-folders"
TENANTS_FILE: Final = "/etc/branchleft/backup-worker-tenants"
IDENTITY_NAME: Final = re.compile(r"\A([a-z][a-z0-9-]{0,25})\.key\Z")
# An identity younger than this may belong to an enrolment that is under way.
ENROL_IN_PROGRESS_S: Final = 6 * 3600
ROOT_UID: Final = 0
TIMEOUT_CODE: Final = 124
NO_STATUS_CODE: Final = 125
TERMINAL: Final = ("enrolled", "refused")


class FatalError(Exception):
    """The root side cannot run safely at all. Stops the whole run, with one fixed word."""

    def __init__(self, word: str, reason: str | None = None) -> None:
        super().__init__(word if reason is None else f"{word}: {reason}")


@dataclass(frozen=True)
class MediaFolder:
    """The shared bucket and the opaque folder that hold one tenant's media."""

    bucket: str
    folder: str


@dataclass(frozen=True)
class Request:
    slug: str
    id: str
    media: MediaFolder | None = None


class MediaFolderConflictError(Exception):
    """The tenant or its folder already has a different line: the owner looks."""


class MediaFolderUnavailableError(Exception):
    """The folders file cannot be read, written or understood now: the next run tries again."""


class Runner(Protocol):
    """Starts the enrolment program and returns its completed process. `subprocess.run` fits it;
    so does a test's fake."""

    def __call__(
        self,
        args: list[str],
        *,
        env: Mapping[str, str],
        stdin: int,
        stdout: int,
        text: bool,
        timeout: float,
        check: bool,
    ) -> subprocess.CompletedProcess[str]: ...


def log(message: str) -> None:
    print(f"{PROGRAM_NAME}: {message}", file=sys.stderr)


@dataclass(frozen=True)
class Paths:
    """Where everything is. `anchor` is the directory the checks start from ("/" in production);
    `root_uid` is the uid that owns the root-side files (0 in production). Tests point both at a
    temporary tree, so the same checks run on real links and real modes without faking root."""

    base: str = BASE
    requests: str = REQUESTS
    results: str = RESULTS
    identity_dir: str = IDENTITY_DIR
    tenants_file: str = TENANTS_FILE
    media_folders: str = MEDIA_FOLDERS_FILE
    script: str = ENROL_SCRIPT
    python: str = PYTHON
    anchor: str = "/"
    root_uid: int = ROOT_UID


@dataclass(frozen=True)
class Outcome:
    status: str
    code: int
    recipient: str | None = None
    dump: str | None = None


def check_chain(path: str, *, owner_uids: Sequence[int], word: str, anchor: str = "/") -> None:
    """Every component of `path` below `anchor` is a real directory (no link), owned by one of
    `owner_uids`, and not writable by group or others. Checked with lstat, so a link anywhere on the
    way is refused.

    Raises:
        FatalError: when a component is missing, is not a directory, or has the wrong owner or mode.
    """
    rest = os.path.relpath(path, anchor)
    current = anchor
    for part in [p for p in rest.split("/") if p and p != "."]:
        current = os.path.join(current, part)
        try:
            info = os.lstat(current)
        except OSError:
            raise FatalError(word, "path-missing") from None
        if not stat.S_ISDIR(info.st_mode):
            raise FatalError(word, "path-not-a-directory")
        if info.st_uid not in owner_uids or info.st_mode & 0o022:
            raise FatalError(word, "path-owner-or-mode")
    # The first component is the anchor itself, which the caller has chosen; it is not walked.


def controller_uid() -> int:
    try:
        return pwd.getpwnam(ACCOUNT).pw_uid
    except KeyError:
        raise FatalError("controller-account-missing") from None


def read_capped(path: str, *, limit: int, owner_uids: Sequence[int]) -> bytes | None:
    """A regular file, opened without following a link, of at most `limit` bytes, owned by one of
    `owner_uids`. None when it is absent. Anything else is refused by the caller.

    Raises:
        OSError: when the file cannot be opened, is not a regular file owned by one of
            `owner_uids`, or is larger than `limit`.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError:
        raise OSError("cannot-open") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in owner_uids:
            raise OSError("not-a-regular-owned-file")
        if info.st_size > limit:
            raise OSError("too-large")
        data = os.read(fd, limit + 1)
        if len(data) > limit:
            raise OSError("too-large")
        return data
    finally:
        os.close(fd)


def parse_request(raw: bytes, name_slug: str) -> Request | None:
    """The request when the file is {"id", "slug"}, or that with both "bucket" and "folder" in
    their shapes, for this name's slug; else None."""
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(value, dict) or set(value) not in (
        {"id", "slug"},
        {"id", "slug", "bucket", "folder"},
    ):
        return None
    if value["slug"] != name_slug or not isinstance(value["id"], str):
        return None
    if ID_PATTERN.match(value["id"]) is None:
        return None
    if "bucket" not in value:
        return Request(name_slug, value["id"])
    bucket, folder = value["bucket"], value["folder"]
    if not isinstance(bucket, str) or BUCKET_PATTERN.match(bucket) is None:
        return None
    if not isinstance(folder, str) or FOLDER_PATTERN.match(folder) is None:
        return None
    return Request(name_slug, value["id"], MediaFolder(bucket, folder))


def read_existing_result(paths: Paths, slug: str) -> dict[str, object] | None:
    try:
        raw = read_capped(
            os.path.join(paths.results, f"{slug}.json"),
            limit=MAX_RESULT_BYTES,
            owner_uids=[paths.root_uid],
        )
    except OSError:
        return None
    if raw is None:
        return None
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def read_media_folders(paths: Paths) -> tuple[str, os.stat_result]:
    """The folders file's text and its attributes, read without following a link. Only a root
    file the service cannot write (no group or other write bit) is read.

    Raises:
        MediaFolderUnavailableError: when the file is absent, a link, not such a file, too large, or
            not UTF-8.
    """
    try:
        fd = os.open(
            paths.media_folders, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        )
    except OSError:
        raise MediaFolderUnavailableError("folders-file-absent-or-link") from None
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid not in (ROOT_UID, paths.root_uid)
            or info.st_mode & 0o022
            or info.st_size > MEDIA_FOLDERS_MAX_BYTES
        ):
            raise MediaFolderUnavailableError("folders-file-shape")
        raw = os.read(fd, MEDIA_FOLDERS_MAX_BYTES + 1)
    except OSError:
        raise MediaFolderUnavailableError("folders-file-read") from None
    finally:
        os.close(fd)
    if len(raw) > MEDIA_FOLDERS_MAX_BYTES:
        raise MediaFolderUnavailableError("folders-file-too-large")
    try:
        return raw.decode("utf-8"), info
    except UnicodeDecodeError:
        raise MediaFolderUnavailableError("folders-file-not-utf8") from None


def write_media_folders(paths: Paths, text: str, like: os.stat_result) -> None:
    """Replaces the folders file with `text`, keeping its owner, group and mode: a temporary name
    beside it, synced, then renamed over it.

    Raises:
        MediaFolderUnavailableError: when the temporary file cannot be made, synced or renamed.
    """
    final = paths.media_folders
    tmp = os.path.join(os.path.dirname(final), f".{os.path.basename(final)}.tmp")
    try:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        fd = os.open(
            tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600
        )
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            os.fchown(handle.fileno(), like.st_uid, like.st_gid)
            os.fchmod(handle.fileno(), stat.S_IMODE(like.st_mode))
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, final)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise MediaFolderUnavailableError("folders-file-write") from None


def record_media_folder(paths: Paths, slug: str, media: MediaFolder) -> None:
    """Adds `slug bucket folder` to the folders file, once. Nothing changes when that exact line is
    already there. Every other line is kept, and a comment or a blank line too.

    Raises:
        MediaFolderConflictError: when the tenant has another line (a different folder, or
            `no-media`), or another tenant holds this folder.
        MediaFolderUnavailableError: when the file cannot be read, understood or written now.
    """
    try:
        check_chain(
            os.path.dirname(paths.media_folders),
            owner_uids=[ROOT_UID, paths.root_uid],
            word="media-folders-path",
            anchor=paths.anchor,
        )
    except FatalError:
        raise MediaFolderUnavailableError("folders-path") from None
    text, info = read_media_folders(paths)
    lines: dict[str, tuple[str, str, bool]] = {}
    claimed: dict[tuple[str, str], str] = {}
    for raw_line in text.split("\n"):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) not in (3, 4) or (len(fields) == 4 and fields[3] != NO_MEDIA_WORD):
            raise MediaFolderUnavailableError("folders-file-malformed")
        tenant, bucket, folder = fields[0], fields[1], fields[2]
        if tenant in lines:
            raise MediaFolderUnavailableError("folders-file-malformed")
        lines[tenant] = (bucket, folder, len(fields) == 4)
        claimed.setdefault((bucket, folder), tenant)
    existing = lines.get(slug)
    if existing is not None:
        if existing == (media.bucket, media.folder, False):
            return
        raise MediaFolderConflictError("tenant-has-another-line")
    holder = claimed.get((media.bucket, media.folder))
    if holder is not None:
        raise MediaFolderConflictError("folder-held-by-another-tenant")
    body = text if text == "" or text.endswith("\n") else text + "\n"
    write_media_folders(paths, f"{body}{slug} {media.bucket} {media.folder}\n", info)


def parse_receipt(stdout: str, slug: str) -> Outcome | None:
    """Reads the enrolment's one receipt line. Exact keys, the tenant named back, a public
    recipient."""
    lines = [line for line in stdout.split("\n") if line.startswith(RECEIPT_PREFIX)]
    if len(lines) != 1:
        return None
    try:
        value = json.loads(lines[0][len(RECEIPT_PREFIX) :])
    except ValueError:
        return None
    if not isinstance(value, dict) or value.get("tenant") != slug:
        return None
    keys = set(value)
    if (
        not keys <= {"tenant", "status", "recipient", "dump"}
        or not {"tenant", "status", "recipient"} <= keys
    ):
        return None
    recipient = value["recipient"]
    if not isinstance(recipient, str) or RECIPIENT_PATTERN.match(recipient) is None:
        return None
    if value["status"] == "already-enrolled" and "dump" not in keys:
        return Outcome("already-enrolled", 0, recipient=recipient)
    if (
        value["status"] == "enrolled"
        and isinstance(value.get("dump"), str)
        and DUMP_PATTERN.match(value["dump"])
    ):
        return Outcome("enrolled", 0, recipient=recipient, dump=value["dump"])
    return None


def map_exit(code: int | None, stdout: str, slug: str) -> Outcome:
    """The enrolment's exit codes, mapped to what the controller may do with them."""
    if code is None:
        return Outcome("incomplete", NO_STATUS_CODE)
    if code == 0:
        receipt = parse_receipt(stdout, slug)
        return receipt if receipt is not None else Outcome("incomplete", 0)
    if code in (5, 7):
        # 5: the first dump failed or was deferred. 7: a store could not be reached, nothing
        # changed.
        return Outcome("incomplete", code)
    # 1 refusal, 2 usage, 3 half enrolled (the owner resolves it), 4 wrong key, 6 rollback
    # incomplete.
    return Outcome("refused", code)


def resolve_script(paths: Paths) -> str:
    """Resolves `current` once. Every component of the resolved path is checked; the resolved path
    is the one that runs.

    Raises:
        FatalError: when the script is missing, or is not a root-owned regular file that only root
            can write, or a component of its path fails the same checks.
    """
    resolved = os.path.realpath(paths.script)
    check_chain(
        os.path.dirname(resolved),
        owner_uids=[ROOT_UID, paths.root_uid],
        word="script-path",
        anchor=paths.anchor,
    )
    try:
        info = os.lstat(resolved)
    except OSError:
        raise FatalError("script-missing") from None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != paths.root_uid or info.st_mode & 0o022:
        raise FatalError("script-owner-or-mode")
    return resolved


def run_enrolment(
    paths: Paths,
    slug: str,
    request_id: str,
    *,
    script: str,
    runner: Runner,
) -> Outcome:
    try:
        completed = runner(
            [paths.python, "-B", script, "--tenant", slug, "--from-database-server"],
            env=dict(CHILD_ENVIRONMENT),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            text=True,
            timeout=ENROL_TIMEOUT_S,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return Outcome("incomplete", TIMEOUT_CODE)
    return map_exit(completed.returncode, completed.stdout or "", slug)


def write_result(paths: Paths, slug: str, request_id: str, outcome: Outcome) -> None:
    value: dict[str, object] = {
        "code": outcome.code,
        "id": request_id,
        "slug": slug,
        "status": outcome.status,
    }
    if outcome.recipient is not None:
        value["recipient"] = outcome.recipient
    if outcome.dump is not None:
        value["dump"] = outcome.dump
    final = os.path.join(paths.results, f"{slug}.json")
    tmp = os.path.join(paths.results, f".{slug}.json.tmp")
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(value, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, final)


def process(
    paths: Paths,
    *,
    euid: int,
    uid_of_controller: Callable[[], int] = controller_uid,
    runner: Runner = subprocess.run,
    clock: Callable[[], float] = time.monotonic,
) -> int:
    if euid != paths.root_uid:
        raise FatalError("must-run-as-root")
    account = uid_of_controller()
    trusted = [ROOT_UID, paths.root_uid]
    check_chain(paths.base, owner_uids=trusted, word="base", anchor=paths.anchor)
    if os.lstat(paths.base).st_uid != paths.root_uid:
        raise FatalError("base-owner")
    try:
        req_info = os.lstat(paths.requests)
    except OSError:
        return EXIT_OK  # nothing has been requested yet
    if not stat.S_ISDIR(req_info.st_mode) or req_info.st_uid != account or req_info.st_mode & 0o022:
        raise FatalError("requests-owner-or-mode")
    check_chain(
        paths.requests,
        owner_uids=[*trusted, account],
        word="requests-path",
        anchor=paths.anchor,
    )
    if not os.path.isdir(paths.results):
        os.mkdir(paths.results, 0o755)
    check_chain(paths.results, owner_uids=trusted, word="results", anchor=paths.anchor)
    if os.lstat(paths.results).st_uid != paths.root_uid:
        raise FatalError("results-owner")
    script = resolve_script(paths)

    run_requests(paths, account, script=script, runner=runner, clock=clock)
    unlisted = unlisted_escrow(paths)
    return EXIT_UNLISTED_ESCROW if unlisted else EXIT_OK


def run_requests(
    paths: Paths,
    account: int,
    *,
    script: str,
    runner: Runner,
    clock: Callable[[], float],
) -> None:
    """Runs every pending request, and looks again when it is done, so a request that arrived while
    the run was going is taken in the same run. A request is tried once per run; an incomplete one
    waits for the next run."""
    started = clock()
    attempted: set[tuple[str, str]] = set()
    while True:
        pending = pending_requests(paths, account, attempted)
        if not pending:
            return
        for request in pending[:MAX_REQUESTS]:
            if clock() - started + ENROL_TIMEOUT_S > SERVICE_BUDGET_S:
                log("the run's time is spent; the rest wait for the next run")
                return
            attempted.add((request.slug, request.id))
            enrol_one(paths, request, script=script, runner=runner)
        if len(pending) > MAX_REQUESTS:
            log(
                f"{len(pending) - MAX_REQUESTS} pending request(s) beyond the cap wait for the "
                "next run"
            )
            return


def unlisted_escrow(paths: Paths) -> list[str]:
    """The tenants that have a private identity on this host and no line in the tenants file, the
    identity older than an enrolment takes. Such a tenant is backed up by nobody. Only reported:
    this reads, and never removes or changes anything. The nightly run cannot do it (it runs as the
    backup account, which cannot open the key directory), so root's oneshot does.

    Raises:
        FatalError: when the identity directory, or the tenants file with an identity present,
            cannot be read: an unreadable listing must not pass as all backed up.
    """
    try:
        names = sorted(os.listdir(paths.identity_dir))
    except FileNotFoundError:
        return []  # no identity directory: no identity can be escrowed
    except OSError:
        # Fail closed: an identity directory we cannot read may hold an unlisted tenant.
        raise FatalError("unlisted-escrow-unreadable", "identity directory") from None
    candidates = [
        match for match in (IDENTITY_NAME.match(name) for name in names) if match is not None
    ]
    if not candidates:
        return []
    try:
        with open(paths.tenants_file, encoding="utf-8") as handle:
            listed = {line.strip() for line in handle if line.strip()}
    except OSError:
        # Fail closed: without the tenants file no identity can be shown to have a listing.
        raise FatalError("unlisted-escrow-unreadable", "tenants file") from None
    now = time.time()
    found = []
    for match in candidates:
        if match.group(1) in listed:
            continue
        try:
            age = now - os.lstat(os.path.join(paths.identity_dir, match.string)).st_mtime
        except OSError:
            continue
        if age > ENROL_IN_PROGRESS_S:
            found.append(match.group(1))
    for slug in found:
        log(
            f"ALERT: {slug} has a private identity on this host and is not in the tenants file: "
            "nothing backs it up"
        )
    return found


def pending_requests(paths: Paths, account: int, attempted: set[tuple[str, str]]) -> list[Request]:
    """Each request that is well formed, has no finished result for its own id, and was not tried
    in this run. A request that arrived while the run was going is seen
    here on the next look. Names are read in order, and only a bounded number of them."""
    names = sorted(os.listdir(paths.requests))
    if len(names) > MAX_NAMES_SCANNED:
        log(
            f"{len(names) - MAX_NAMES_SCANNED} name(s) in the requests directory were not looked at"
        )
        names = names[:MAX_NAMES_SCANNED]
    found: list[Request] = []
    for name in names:
        match = REQUEST_NAME.match(name)
        if (
            match is None
            or len(match.group(1)) > MAX_SLUG_LENGTH
            or SLUG_PATTERN.match(match.group(1)) is None
        ):
            continue
        slug = match.group(1)
        try:
            raw = read_capped(
                os.path.join(paths.requests, name),
                limit=MAX_REQUEST_BYTES,
                owner_uids=[account],
            )
        except OSError:
            log(f"request for {slug} was skipped: not a plain file the controller wrote")
            continue
        if raw is None:
            continue
        request = parse_request(raw, slug)
        if request is None:
            log(f"request for {slug} was skipped: its shape is wrong")
            continue
        if (request.slug, request.id) in attempted:
            continue
        existing = read_existing_result(paths, slug)
        if (
            existing is not None
            and existing.get("id") == request.id
            and existing.get("status") in TERMINAL
        ):
            continue
        found.append(request)
    return found


def enrol_one(
    paths: Paths,
    request: Request,
    *,
    script: str,
    runner: Runner,
) -> None:
    """Records the request's media folder when it has one, then runs the database enrolment once
    for the slug, and writes the one result. A media folder that cannot be recorded never stops
    the database enrolment: a conflict is logged and the result is the enrolment's own; an
    unavailable folders file is logged and the result is made incomplete, so the next run tries
    again."""
    slug = request.slug
    media_waits = False
    if request.media is not None:
        try:
            record_media_folder(paths, slug, request.media)
        except MediaFolderConflictError as exc:
            log(
                f"request for {slug}: media folder not recorded, database enrolment still run "
                f"({exc})"
            )
        except MediaFolderUnavailableError as exc:
            media_waits = True
            log(
                f"request for {slug}: media folder not recorded, database enrolment still run, "
                f"request waits ({exc})"
            )
    outcome = run_enrolment(paths, slug, request.id, script=script, runner=runner)
    if media_waits:
        outcome = replace(outcome, status="incomplete", code=NO_STATUS_CODE)
    write_result(paths, slug, request.id, outcome)
    log(f"request for {slug}: {outcome.status} (code {outcome.code})")


def main(argv: Sequence[str]) -> int:
    if argv:
        log("refused: request-shape")
        return EXIT_REFUSED
    try:
        return process(Paths(), euid=os.geteuid())
    except FatalError as exc:
        log(f"refused: {exc}")
        return EXIT_REFUSED


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
