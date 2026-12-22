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
slug is used. The controller's record is copied here at request time and validated by the
enrolment program, which refuses a record it cannot match to exactly one entry for the slug.

Result files (results/<slug>.json, root-owned, mode 0644):
  {"code": <int>, "id": <request id>, "slug": <slug>, "status": ...,
   "dump"?: ..., "recipient"?: ...}
  status: enrolled (first dump verified), already-enrolled, incomplete (try again),
    refused (owner looks).
A controller record that cannot be read or is refused prints an ALERT line and the run exits 4.
Nothing secret is written to a request, a result or a log line: the enrolment prints only public
values.
"""

import json
import os
import pwd
import re
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Protocol

PROGRAM_NAME: Final = "branchleft-enrol-tenant-backup-entry"
ACCOUNT: Final = "provisioning-controller"
# Root's directory, beside the controller's state and not inside it: the controller owns its own
# state directory (0700), and root's checks refuse a path with a component the controller owns.
BASE: Final = "/var/lib/branchleft/backup-enrol"
REQUESTS: Final = BASE + "/requests"
RESULTS: Final = BASE + "/results"
# The controller's record: root's file in root's configuration folder, read by the controller's
# account through its group. provisioning_controller_host's vars name the same path, and a unit test
# holds the two to it.
CONTROLLER_STACK: Final = "/etc/branchleft/provisioning-controller/stack.json"
CANDIDATE_DIR: Final = "/run/branchleft-enrol-tenant-backup"
# The backup worker's release: `current` is a link to the pinned release. It is resolved once, and
# the resolved path is what runs and what is checked.
ENROL_SCRIPT: Final = (
    "/opt/branchleft/backup-worker/current/infra/provisioning/scripts/enrol_tenant_backup.py"
)
PYTHON: Final = "/usr/bin/python3"
CHILD_ENVIRONMENT: Final = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"}

SLUG_PATTERN: Final = re.compile(r"\A[a-z]([a-z0-9-]*[a-z0-9])?\Z")
REQUEST_NAME: Final = re.compile(r"\A([a-z][a-z0-9-]{0,25})\.json\Z")
ID_PATTERN: Final = re.compile(r"\A[0-9a-f]{32}\Z")
RECIPIENT_PATTERN: Final = re.compile(r"\Aage1[a-z0-9]{58}\Z")
DUMP_PATTERN: Final = re.compile(r"\A[a-z]+:[A-Za-z0-9/._-]{1,512}\Z")
RECEIPT_PREFIX: Final = "enrol_tenant_backup: receipt "
MAX_SLUG_LENGTH: Final = 26
# At most this many pending requests are started in one run; the rest wait for the next.
MAX_REQUESTS: Final = 64
# At most this many names of the requests directory are looked at in one pass, finished or not.
MAX_NAMES_SCANNED: Final = 1024
MAX_REQUEST_BYTES: Final = 512
MAX_RESULT_BYTES: Final = 1024
# The enrolment's own limit for the record it reads (MAX_CONFIG_BYTES there): a bigger copy would be
# refused by it for good, so none is made.
MAX_STACK_BYTES: Final = 256 * 1024
# The first dump waits up to two hours and ten minutes; a request gets that plus a margin.
ENROL_TIMEOUT_S: Final = 2 * 3600 + 1200
# The oneshot's own limit is three hours. A new request starts only if it can finish inside that.
SERVICE_BUDGET_S: Final = 3 * 3600 - 300
EXIT_OK: Final = 0
EXIT_REFUSED: Final = 1
# The run finished its work, and an identity on the host has no listing for its tenant (see
# `unlisted_escrow`): a failing exit, so the unit shows as failed, and nothing else changes.
EXIT_UNLISTED_ESCROW: Final = 3
# The controller's record could not be copied or was refused: an ALERT line names the step and the
# reason, the request's result stays incomplete, and the unit shows as failed.
EXIT_RECORD_ALERT: Final = 4
IDENTITY_DIR: Final = "/etc/branchleft/restore-drill/identities"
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
    stack: str = CONTROLLER_STACK
    candidate_dir: str = CANDIDATE_DIR
    identity_dir: str = IDENTITY_DIR
    tenants_file: str = TENANTS_FILE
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


def parse_request(raw: bytes, name_slug: str) -> str | None:
    """The request id when the file is exactly {"id", "slug"} for this name's slug; else None."""
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(value, dict) or sorted(value) != ["id", "slug"]:
        return None
    if value["slug"] != name_slug or not isinstance(value["id"], str):
        return None
    if ID_PATTERN.match(value["id"]) is None:
        return None
    return value["id"]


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


def copy_record(paths: Paths, slug: str, request_id: str, candidate_owner: int) -> str | None:
    """Reads the controller's record now, checks its path and its file, and writes root's candidate
    copy for this run. None when the record is absent. The enrolment validates the copy.

    Raises:
        OSError: when the record's path or file is refused. The argument is one fixed reason.
    """
    try:
        check_chain(
            os.path.dirname(paths.stack),
            owner_uids=[ROOT_UID, paths.root_uid, candidate_owner],
            word="record-path",
            anchor=paths.anchor,
        )
    except FatalError as exc:
        raise OSError(str(exc)) from None
    # Root owns the record. The controller's account writes nothing here, so it is not accepted.
    raw = read_capped(paths.stack, limit=MAX_STACK_BYTES, owner_uids=[paths.root_uid])
    if raw is None:
        return None
    candidate = os.path.join(paths.candidate_dir, f"{slug}-{request_id}.json")
    fd = os.open(
        candidate,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
    )
    with os.fdopen(fd, "wb") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())
    return candidate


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
    record: str,
    runner: Runner,
) -> Outcome:
    try:
        completed = runner(
            [paths.python, "-B", script, "--tenant", slug, "--controller-record", record],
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
    if not os.path.isdir(paths.candidate_dir):
        os.mkdir(paths.candidate_dir, 0o700)
    check_chain(paths.candidate_dir, owner_uids=trusted, word="candidate-dir", anchor=paths.anchor)
    script = resolve_script(paths)

    alerted = run_requests(paths, account, script=script, runner=runner, clock=clock)
    unlisted = unlisted_escrow(paths)
    if alerted:
        return EXIT_RECORD_ALERT
    return EXIT_UNLISTED_ESCROW if unlisted else EXIT_OK


def run_requests(
    paths: Paths,
    account: int,
    *,
    script: str,
    runner: Runner,
    clock: Callable[[], float],
) -> bool:
    """Runs every pending request, and looks again when it is done, so a request that arrived while
    the run was going is taken in the same run. A request is tried once per run; an incomplete one
    waits for the next run. True when a record could not be copied for any request."""
    started = clock()
    attempted: set[tuple[str, str]] = set()
    alerted = False
    while True:
        pending = pending_requests(paths, account, attempted)
        if not pending:
            return alerted
        for slug, request_id in pending[:MAX_REQUESTS]:
            if clock() - started + ENROL_TIMEOUT_S > SERVICE_BUDGET_S:
                log("the run's time is spent; the rest wait for the next run")
                return alerted
            attempted.add((slug, request_id))
            if enrol_one(paths, slug, request_id, account=account, script=script, runner=runner):
                alerted = True
        if len(pending) > MAX_REQUESTS:
            log(
                f"{len(pending) - MAX_REQUESTS} pending request(s) beyond the cap wait for the "
                "next run"
            )
            return alerted


def unlisted_escrow(paths: Paths) -> list[str]:
    """The tenants that have a private identity on this host and no line in the tenants file, the
    identity older than an enrolment takes. Such a tenant is backed up by nobody. Only reported:
    this reads, and never removes or changes anything. The nightly run cannot do it (it runs as the
    backup account, which cannot open the key directory), so root's oneshot does."""
    try:
        names = os.listdir(paths.identity_dir)
        with open(paths.tenants_file, encoding="utf-8") as handle:
            listed = {line.strip() for line in handle if line.strip()}
    except OSError:
        return []
    now = time.time()
    found = []
    for name in sorted(names):
        match = IDENTITY_NAME.match(name)
        if match is None or match.group(1) in listed:
            continue
        try:
            age = now - os.lstat(os.path.join(paths.identity_dir, name)).st_mtime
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


def pending_requests(
    paths: Paths, account: int, attempted: set[tuple[str, str]]
) -> list[tuple[str, str]]:
    """The (slug, request id) of each request that is well formed, has no finished result for its
    own id, and was not tried in this run. A request that arrived while the run was going is seen
    here on the next look. Names are read in order, and only a bounded number of them."""
    names = sorted(os.listdir(paths.requests))
    if len(names) > MAX_NAMES_SCANNED:
        log(
            f"{len(names) - MAX_NAMES_SCANNED} name(s) in the requests directory were not looked at"
        )
        names = names[:MAX_NAMES_SCANNED]
    found: list[tuple[str, str]] = []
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
        request_id = parse_request(raw, slug)
        if request_id is None:
            log(f"request for {slug} was skipped: its shape is wrong")
            continue
        if (slug, request_id) in attempted:
            continue
        existing = read_existing_result(paths, slug)
        if (
            existing is not None
            and existing.get("id") == request_id
            and existing.get("status") in TERMINAL
        ):
            continue
        found.append((slug, request_id))
    return found


def refuse_record(paths: Paths, slug: str, request_id: str, reason: str) -> None:
    """Alerts that the record could not be copied, and writes the step as incomplete. Names the
    step and the reason only, never the record's contents."""
    log(f"ALERT: enrolment of {slug} stopped at copy-record: {reason}")
    write_result(paths, slug, request_id, Outcome("incomplete", 1))


def enrol_one(
    paths: Paths,
    slug: str,
    request_id: str,
    *,
    account: int,
    script: str,
    runner: Runner,
) -> bool:
    """Copies the record, runs the enrolment once, and writes the one result. True when the record
    could not be copied (an ALERT line has been printed); the enrolment did not run."""
    try:
        record = copy_record(paths, slug, request_id, account)
    except OSError as exc:
        reason = exc.args[0] if exc.args and isinstance(exc.args[0], str) else "copy-failed"
        refuse_record(paths, slug, request_id, reason)
        return True
    if record is None:
        refuse_record(paths, slug, request_id, "missing")
        return True
    try:
        outcome = run_enrolment(
            paths, slug, request_id, script=script, record=record, runner=runner
        )
    finally:
        try:
            os.unlink(record)
        except OSError:
            pass
    write_result(paths, slug, request_id, outcome)
    log(f"request for {slug}: {outcome.status} (code {outcome.code})")
    return False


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
