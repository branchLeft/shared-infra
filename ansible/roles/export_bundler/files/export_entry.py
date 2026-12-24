#!/usr/bin/python3
"""The forced command of the demo host's export route: run one promotion export, and nothing else.

Two verbs, both reached only through the controller's pinned key and this forced command: the
existing `export-demo` (unchanged) and `export-approved`, which takes an approval document on stdin
and is switched off until the bundler image carrying the approval gate is released.

sshd runs this as root through `sudo -n` for the ops1 controller's key and leaves the client's
request in SSH_ORIGINAL_COMMAND, which is untrusted. It is accepted in one shape only,
`export-demo SLOT RECIPIENT ERASURE_DATE PORT REFERENCE`; anything else is refused before a file is
opened or a program run. For a valid request the pinned bundler runs once, with an argument list
built here: nothing in the request chooses a program, path, flag or lane.

Exit status: 0 exported, 1 the bundler failed, 2 refused request, 3 not ready, 4 busy, 70 the export
finished but its clean-up did not. The role's README ("The export route") has the full account.
"""

from __future__ import annotations

import base64
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
import pwd
import re
import select
import signal
import stat
import subprocess
import sys
import syslog
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from types import FrameType
from typing import Final

# ----- The request -----

COMMAND_WORD: Final = "export-demo"

# Longer than any valid request by a wide margin: a longer one is refused before it is matched, so a
# pattern never runs over unbounded input.
MAX_REQUEST_LENGTH: Final = 512

# \A and \Z, never ^ and $, because $ also matches before a trailing line break. [0-9], never \d,
# because \d also matches digits of other scripts.
SLOT_PATTERN: Final = r"demo-[0-9]{1,2}"
# The new site's slug: the tenant host's own slug, as the portal and tenant host sign it.
SITE_SLUG_PATTERN: Final = r"[a-z0-9][a-z0-9-]{0,62}"
# An age X25519 recipient: `age1` and 58 characters of the bech32 alphabet (no 1, b, i or o).
RECIPIENT_PATTERN: Final = r"age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}"
DATE_PATTERN: Final = r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
# 1000 to 65535, whole, with no leading zero. The range is checked again as a number.
PORT_PATTERN: Final = r"[1-9][0-9]{3,4}"
# Where the grant's evidence lives, as a short plain reference. It never starts with a hyphen, so it
# can never be read as a flag, and it has no space, quote, backslash or shell character.
REFERENCE_PATTERN: Final = r"[A-Za-z0-9][A-Za-z0-9._#/:-]{0,127}"

REQUEST_PATTERN: Final = re.compile(
    rf"\A{re.escape(COMMAND_WORD)}"
    rf" (?P<slot>{SLOT_PATTERN})"
    rf" (?P<recipient>{RECIPIENT_PATTERN})"
    rf" (?P<erasure_date>{DATE_PATTERN})"
    rf" (?P<port>{PORT_PATTERN})"
    rf" (?P<reference>{REFERENCE_PATTERN})\Z"
)

MIN_PORT: Final = 1024
MAX_PORT: Final = 65535

# ----- What it runs, and where -----

# The Node runtime the broker_deploy role installs. A test holds this path equal to that role's own.
NODE: Final = "/opt/branchleft/broker/node/bin/node"

# The bundler and its state directory, as the export_bundler role makes them. A test holds both
# equal to the role's own constants (a role may not import another, and this program is a file).
BUNDLER_DIR: Final = "/root/export-bundler"
STATE_DIR: Final = "/root/export-bundler-state"

# Free text the bundler writes into its audit record. Fixed, so a client cannot choose them.
REQUESTED_BY: Final = "promotion-controller"
DELIVERED_TO: Final = "ops1"

# A fixed environment for the child: nothing the client or sudo carried over.
CHILD_ENVIRONMENT: Final[Mapping[str, str]] = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "HOME": "/root",
    "LANG": "C.UTF-8",
}

# The approved-export verb stays off until the bundler that carries the approval gate is released an
# pinned. Off, it refuses before it reads the document.
APPROVED_ENABLED: Final = False
# The send and discard verbs for the finished bundle are off unless a test turns them on.
SEND_ENABLED: Final = False
APPROVED_COMMAND_WORD: Final = "export-approved"
MAX_DOCUMENT_BYTES: Final = 4096
# An approval is good for this long after the owner gave it, at most.
MAX_APPROVAL_WINDOW: Final = datetime.timedelta(hours=24)
DOCUMENT_KEYS: Final = frozenset(
    {
        "slug",
        "demo_id",
        "promotion_id",
        "attempt_id",
        "consent_record_id",
        "consent_recorded_at",
        "approval_id",
        "approved_at",
        "recipient",
        "expires_at",
    }
)
PROMOTION_PATTERN: Final = r"[A-Za-z0-9][A-Za-z0-9-]{7,63}"
ID_PATTERN: Final = r"[A-Za-z0-9][A-Za-z0-9._#/:-]{0,127}"
INSTANT_PATTERN: Final = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
ATTEMPT_PATTERN: Final = r"[A-Za-z0-9][A-Za-z0-9-]{7,63}"
APPROVED_REQUEST_PATTERN: Final = re.compile(
    rf"\Aexport-approved (?P<slot>{SLOT_PATTERN})"
    rf" (?P<attempt>{ATTEMPT_PATTERN})\Z"
)
# How long the approved verb waits for the document after the attempt is recorded.
DOCUMENT_WAIT_SECONDS: Final = 30.0
# One file per attempt under the state directory: the file's existence is the record it was used.
ATTEMPTS_DIR: Final = "attempts"
# The host's own slot records, root-only: each slot's demo id and loopback port.
SLOT_RECORDS_NAME: Final = "slot-records.json"
SLOT_RECORDS_VERSION: Final = 1
LIVE_COLOURS: Final = ("a", "b")
MAX_SLOT_RECORD_BYTES: Final = 64 * 1024
# The broker runs as this account, and writes its records directory (services/broker slotRecords.ts,
# mode 0644, swapped in by rename). The export reads the file as root and accepts only this account.
BROKER_ACCOUNT: Final = "broker"
BROKER_RECORDS_DIR: Final = "/var/lib/branchleft-broker/state/records"

# The two signatures. Off until both signers are live.
# The portal signs the approval; the tenant host signs its import-key answer. Each has its own
# namespace, in one signing format (OpenSSH SSHSIG, checked with `ssh-keygen -Y verify`).
APPROVAL_SIGNATURE_ENABLED: Final = False
PORTAL_NAMESPACE: Final = "branchleft-promotion-approval"
PORTAL_PRINCIPAL: Final = "portal-approval"
PORTAL_FIELDS: Final = (
    "approval_id",
    "approved_at",
    "demo_id",
    "expires_at",
    "promotion_id",
    "slug",
)
TENANT_NAMESPACE: Final = "branchleft-tenant-import"
TENANT_FIELDS: Final = (
    "approval_id",
    "attempt_id",
    "expires_at",
    "promotion_id",
    "recipient",
    "slug",
)
SIGNED_KEYS: Final = frozenset({"approval_signature", "tenant_signer", "tenant_signature"})
ALLOWED_SIGNERS_PATH: Final = "/etc/branchleft/approval-allowed-signers"
TENANT_ALLOWED_SIGNERS_PATH: Final = "/etc/branchleft/tenant-allowed-signers"
SSH_KEYGEN_PATH: Final = "/usr/bin/ssh-keygen"
SIGNATURE_TIMEOUT_SECONDS: Final = 10.0
# One file per promotion: the newest approval the host has accepted, so an older one is replaced.
APPROVALS_DIR: Final = "approvals"

# datetime.UTC is 3.11 and later; the host's Python is 3.9, so the zone is named here once.
UTC: Final = datetime.timezone.utc  # noqa: UP017 - 3.9 host, datetime.UTC is 3.11

LOCK_PATH: Final = "/run/lock/branchleft-export-entry.lock"
SYSLOG_IDENT: Final = "branchleft-export-entry"

EXIT_EXPORTED: Final = 0
EXIT_FAILED: Final = 1
EXIT_REFUSED: Final = 2
EXIT_NOT_READY: Final = 3
EXIT_BUSY: Final = 4
# The bundler's own code for an export that finished while a teardown step did not.
EXIT_CLEANUP_FAILED: Final = 70


def unread_is_not_drained(slot: str) -> bool:
    """The default reader: no reader is wired yet, so nothing is drained and no export runs.

    The drain state is the drain sidecar's `drain_sidecar_drained` (portal/data reading.ts) on the
    slot's colour. Until that reader is wired here, every slot counts as not drained.
    """
    del slot
    return False


class RefusalError(Exception):
    """A request the program will not serve: a fixed reason code and the exit status it carries."""

    def __init__(self, reason: str, status: int) -> None:
        super().__init__(reason)
        self.reason = reason
        self.status = status


@dataclass(frozen=True)
class Paths:
    """Where the program looks: the host's paths by default, a scratch tree in a test."""

    node: str = NODE
    bundler_dir: str = BUNDLER_DIR
    state_dir: str = STATE_DIR
    # The broker's records directory, and the broker's account uid (None: looked up by name).
    records_dir: str = BROKER_RECORDS_DIR
    broker_uid: int | None = None
    lock: str = LOCK_PATH
    # Only root may own what the program runs or reads. A test owns its scratch tree itself.
    owner_uid: int = 0
    # The approved-export verb is off unless a test (or a later release) turns it on.
    approved_enabled: bool = APPROVED_ENABLED
    send_enabled: bool = SEND_ENABLED
    # Whether a slot's demo is drained, read from the demo host. A failure to read is "not drained".
    drained_check: Callable[[str], bool] = unread_is_not_drained
    # Whether the approval must carry the portal's signature, and the signers it is checked against.
    approval_signature_enabled: bool = APPROVAL_SIGNATURE_ENABLED
    allowed_signers: str = ALLOWED_SIGNERS_PATH
    tenant_allowed_signers: str = TENANT_ALLOWED_SIGNERS_PATH
    ssh_keygen: str = SSH_KEYGEN_PATH


@dataclass(frozen=True)
class Request:
    """A request that passed every check."""

    slot: str
    recipient: str
    erasure_date: str
    port: int
    reference: str
    colour: str = ""
    hostname: str = ""


# Runs one fixed argument list with a fixed environment, with the program's own standard streams,
# and returns the exit status. The default is `run_child`; the tests pass a stand-in.
Runner = Callable[[Sequence[str], Mapping[str, str]], int]
Log = Callable[[str], None]


# ----- Parsing -----


def parse_request(original: str | None) -> Request:
    """The request in SSH_ORIGINAL_COMMAND, or a refusal.

    Raises:
        RefusalError: the request is absent, too long, not the one command in its one shape, or
            holds a date that is not on the calendar or a port outside the unprivileged range.
    """
    if original is None or original == "":
        raise RefusalError("no-command", EXIT_REFUSED)
    if len(original) > MAX_REQUEST_LENGTH:
        raise RefusalError("request-too-long", EXIT_REFUSED)
    match = REQUEST_PATTERN.match(original)
    if match is None:
        raise RefusalError("bad-command", EXIT_REFUSED)
    erasure_date = match.group("erasure_date")
    try:
        datetime.date.fromisoformat(erasure_date)
    except ValueError:
        raise RefusalError("bad-date", EXIT_REFUSED) from None
    port = int(match.group("port"))
    if not MIN_PORT <= port <= MAX_PORT:
        raise RefusalError("bad-port", EXIT_REFUSED)
    return Request(
        slot=match.group("slot"),
        recipient=match.group("recipient"),
        erasure_date=erasure_date,
        port=port,
        reference=match.group("reference"),
    )


def descriptor_path(paths: Paths, slot: str) -> str:
    """The slot's descriptor, a fixed name under the state directory."""
    return f"{paths.state_dir}/{slot}.descriptor.json"


def build_argv(paths: Paths, request: Request) -> list[str]:
    """The bundler's whole argument list. The request fills five values and picks nothing else."""
    return [
        paths.node,
        f"{paths.bundler_dir}/dist/cli.js",
        "--grant-lane",
        "consented",
        "--grant-reference",
        request.reference,
        "--descriptor",
        descriptor_path(paths, request.slot),
        "--age-recipient",
        request.recipient,
        "--promotion-recipient",
        request.recipient,
        "--requested-by",
        REQUESTED_BY,
        "--delivered-to",
        DELIVERED_TO,
        "--dest-dir",
        f"{paths.state_dir}/out",
        "--flag-dir",
        f"{paths.state_dir}/flags",
        "--audit-log",
        f"{paths.state_dir}/audit.jsonl",
        "--loopback-port",
        str(request.port),
        "--erasure-date",
        request.erasure_date,
        "--carry-media-files",
    ]


# ----- What must be there before anything runs -----


def _plain_file(path: str, owner_uid: int, *, private: bool) -> bool:
    """Whether `path` is a regular file (not a link) of the owner, closed to everyone else when
    `private`, and not writable by anyone else otherwise."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    if not os.path.isfile(path) or os.path.islink(path) or info.st_uid != owner_uid:
        return False
    forbidden = 0o077 if private else 0o022
    return info.st_mode & forbidden == 0


def check_ready(paths: Paths, request: Request) -> None:
    """Refuse unless the runtime, the bundler's entry point and the slot's descriptor are as the
    role and the owner leave them.

    Raises:
        RefusalError: one of the three is missing, is a link, is not the owner's, or can be
            written (or, for the descriptor, read) by anyone else.
    """
    if not _plain_file(paths.node, paths.owner_uid, private=False):
        raise RefusalError("no-node", EXIT_NOT_READY)
    if not _plain_file(f"{paths.bundler_dir}/dist/cli.js", paths.owner_uid, private=True):
        raise RefusalError("no-bundler", EXIT_NOT_READY)
    if not _plain_file(descriptor_path(paths, request.slot), paths.owner_uid, private=True):
        raise RefusalError("no-descriptor", EXIT_NOT_READY)


# ----- One export at a time -----


def take_lock(path: str) -> int:
    """Hold the lock for the life of the process, or refuse as busy. The file descriptor is
    returned so the caller keeps it open; it is closed when the process ends.

    Raises:
        RefusalError: another export holds the lock, or the lock cannot be made.
    """
    try:
        descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError:
        raise RefusalError("no-lock", EXIT_NOT_READY) from None
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(descriptor)
        raise RefusalError("busy", EXIT_BUSY) from None
    return descriptor


# ----- Running it -----


def run_child(argv: Sequence[str], environment: Mapping[str, str]) -> int:
    """Run the bundler with this process's own standard streams, and pass a stop signal on to it.

    The bundler cleans up after itself on a signal. The program does not decide anything while it
    waits: it forwards the signal and returns what the child returned.
    """
    child = subprocess.Popen(list(argv), env=dict(environment), cwd="/")  # noqa: S603

    def forward(signum: int, _frame: FrameType | None) -> None:
        del signum
        child.send_signal(signal.SIGTERM)

    previous = {
        number: signal.signal(number, forward)
        for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)
    }
    try:
        return child.wait()
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


def exit_status_of(child_status: int) -> int:
    """The program's own status for what the bundler returned. Statuses 2 to 4 are this program's
    refusals, so the bundler's other failures are all reported as one."""
    if child_status == EXIT_EXPORTED:
        return EXIT_EXPORTED
    if child_status == EXIT_CLEANUP_FAILED:
        return EXIT_CLEANUP_FAILED
    return EXIT_FAILED


def stdout_line(text: str) -> None:
    """The answer the controller reads from standard output, one line."""
    print(text, flush=True)


def stderr_line(text: str) -> None:
    """The send's answer, on standard error: standard output carries the bundle itself."""
    print(text, file=sys.stderr, flush=True)


def syslog_line(text: str) -> None:
    """One line to the system log. Never the request, the recipient or the reference."""
    syslog.openlog(SYSLOG_IDENT, syslog.LOG_PID, syslog.LOG_AUTH)
    syslog.syslog(syslog.LOG_NOTICE, text)
    syslog.closelog()


def serve(
    environment: Mapping[str, str],
    paths: Paths,
    runner: Runner,
    log: Log,
) -> int:
    """Serve one request and return the exit status.

    Raises:
        RefusalError: the request is refused, or the host is not ready, or an export is running.
    """
    if paths.approved_enabled:
        # With the approved verb on, the old verb is refused: nothing exports without an approval.
        raise RefusalError("superseded-by-approval", EXIT_REFUSED)
    request = parse_request(environment.get("SSH_ORIGINAL_COMMAND"))
    check_ready(paths, request)
    descriptor = take_lock(paths.lock)
    try:
        log(f"started slot={request.slot}")
        status = exit_status_of(runner(build_argv(paths, request), CHILD_ENVIRONMENT))
        log(f"finished slot={request.slot} status={status}")
        return status
    finally:
        os.close(descriptor)


def main() -> int:
    """The program's entry point: serve the request in this process's environment."""
    if sys.argv[1:] == ["--sweep"]:
        return sweep_main(Paths(), _utc_now())
    try:
        original = os.environ.get("SSH_ORIGINAL_COMMAND") or ""
        if original.startswith(f"{SEND_COMMAND_WORD} "):
            return serve_send(
                os.environ, Paths(), sys.stdout.fileno(), syslog_line, _utc_now, stderr_line
            )
        if original.startswith(f"{DISCARD_COMMAND_WORD} "):
            return discard_bundle(os.environ, Paths(), syslog_line, _utc_now)
        if original.startswith(f"{APPROVED_COMMAND_WORD} "):
            return serve_approved(
                os.environ,
                read_stdin,
                Paths(),
                run_child,
                syslog_line,
                lambda: datetime.datetime.now(UTC),
                stdout_line,
            )
        return serve(os.environ, Paths(), run_child, syslog_line)
    except RefusalError as refusal:
        syslog_line(f"refused reason={refusal.reason}")
        print(f"{SYSLOG_IDENT}: refused reason={refusal.reason}", file=sys.stderr)
        return refusal.status


# ----- The approved export: the attempt, the slot record and the approval document -----


@dataclass(frozen=True)
class ApprovalDocument:
    """An approval that passed every check: what the controller says the owner approved."""

    slug: str
    demo_id: str
    promotion_id: str
    attempt_id: str
    consent_record_id: str
    consent_recorded_at: datetime.datetime
    approval_id: str
    approved_at: datetime.datetime
    recipient: str
    expires_at: datetime.datetime
    # The two signatures and the tenant host that made the second; None when the check is off.
    approval_signature: str | None = None
    tenant_signer: str | None = None
    tenant_signature: str | None = None


@dataclass(frozen=True)
class ApprovedRequest:
    """The approved verb's command line after the parse: the slot and the attempt."""

    slot: str
    attempt: str


@dataclass(frozen=True)
class SlotRecord:
    """The host's own record of a slot: the demo it holds, its live port, colour and hostname."""

    demo_id: str
    port: int
    colour: str
    hostname: str


def parse_approved_request(original: str | None) -> ApprovedRequest:
    """The approved verb's command line, or a refusal.

    Raises:
        RefusalError: the command is not the approved verb in its one shape, or the attempt or
            the date is not valid.
    """
    if original is None or original == "":
        raise RefusalError("no-command", EXIT_REFUSED)
    if len(original) > MAX_REQUEST_LENGTH:
        raise RefusalError("request-too-long", EXIT_REFUSED)
    match = APPROVED_REQUEST_PATTERN.match(original)
    if match is None:
        raise RefusalError("bad-command", EXIT_REFUSED)
    return ApprovedRequest(slot=match.group("slot"), attempt=match.group("attempt"))


# The erasure date is worked out here, never passed in: seven days from the attempt, in UTC.
ERASURE_DAYS: Final = 7


def erasure_date_for(now: datetime.datetime) -> str:
    """The date the demo's public addresses stop working: ERASURE_DAYS after now, YYYY-MM-DD."""
    return (now + datetime.timedelta(days=ERASURE_DAYS)).strftime("%Y-%m-%d")


def _broker_uid(paths: Paths) -> int:
    """The broker's account uid: the test's own, or the account named BROKER_ACCOUNT on the host.

    Raises:
        RefusalError: the account does not exist.
    """
    if paths.broker_uid is not None:
        return paths.broker_uid
    try:
        return pwd.getpwnam(BROKER_ACCOUNT).pw_uid
    except KeyError:
        raise RefusalError("no-slot-record", EXIT_NOT_READY) from None


def _read_broker_record(paths: Paths) -> bytes:
    """The record's bytes, read through open file descriptors so no link is followed and the
    checks hold on the very file read.

    The records directory must be owned by the broker or root and not writable by group or others.
    The file must be a regular file with one link, owned by the broker, not writable by group or
    others, and no larger than MAX_SLOT_RECORD_BYTES.

    Raises:
        RefusalError: any of those fails (`no-slot-record`), or the file is too big
            (`slot-record-too-big`).
    """
    broker_uid = _broker_uid(paths)
    try:
        dir_fd = os.open(paths.records_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        raise RefusalError("no-slot-record", EXIT_NOT_READY) from None
    try:
        dir_info = os.fstat(dir_fd)
        if dir_info.st_uid not in (broker_uid, 0) or dir_info.st_mode & 0o022:
            raise RefusalError("no-slot-record", EXIT_NOT_READY)
        try:
            file_fd = os.open(SLOT_RECORDS_NAME, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
        except OSError:
            raise RefusalError("no-slot-record", EXIT_NOT_READY) from None
    finally:
        os.close(dir_fd)
    try:
        info = os.fstat(file_fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != broker_uid
            or info.st_mode & 0o022
        ):
            raise RefusalError("no-slot-record", EXIT_NOT_READY)
        if info.st_size > MAX_SLOT_RECORD_BYTES:
            raise RefusalError("slot-record-too-big", EXIT_NOT_READY)
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(file_fd, 64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_SLOT_RECORD_BYTES:
                raise RefusalError("slot-record-too-big", EXIT_NOT_READY)
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(file_fd)


def read_slot_record(paths: Paths, slot: str) -> SlotRecord:
    """The slot's record from the broker's file, for the export slot name `demo-N` (the broker's
    slot N). The port comes from here, never from the request, so a request cannot point at another
    demo's port. The record is a hint that can only refuse: the approval names the demo's UUID and
    must equal the record's `demo_id`, which the caller checks.

    Raises:
        RefusalError: the record is missing or not the broker's own plain file, is too big, is not
            the format (version 1, `demo-N` entries), or names no port in range (`no-slot-record`);
            an entry with no `demo_id` refuses by name (`no-demo-id`).
    """
    data = _read_broker_record(paths)
    try:
        records = json.loads(data.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
        if not isinstance(records, dict) or records.get("version") != SLOT_RECORDS_VERSION:
            raise RefusalError("no-slot-record", EXIT_NOT_READY)  # noqa: TRY301 - caught below, by design
        entry = records[slot]
        port = entry["port"]
        demo_id = entry.get("demo_id")
    except (UnicodeDecodeError, ValueError, KeyError, TypeError, AttributeError, RefusalError):
        raise RefusalError("no-slot-record", EXIT_NOT_READY) from None
    if not isinstance(port, int) or isinstance(port, bool) or not MIN_PORT <= port <= MAX_PORT:
        raise RefusalError("no-slot-record", EXIT_NOT_READY)
    if demo_id is None:
        raise RefusalError("no-demo-id", EXIT_NOT_READY)
    if not isinstance(demo_id, str) or re.fullmatch(ID_PATTERN, demo_id) is None:
        raise RefusalError("no-slot-record", EXIT_NOT_READY)
    colour = entry.get("colour")
    if colour not in LIVE_COLOURS:
        raise RefusalError("no-slot-record", EXIT_NOT_READY)
    hostname = entry.get("hostname")
    if not isinstance(hostname, str) or hostname == "":
        raise RefusalError("no-slot-record", EXIT_NOT_READY)
    return SlotRecord(demo_id=demo_id, port=port, colour=colour, hostname=hostname)


def _same_slot(paths: Paths, slot: str, record: SlotRecord) -> bool:
    """Whether the slot's record still says what it said: same demo id, port, live colour and
    hostname. A record that cannot be read now is not the same."""
    try:
        now = read_slot_record(paths, slot)
    except RefusalError:
        return False
    return (now.demo_id, now.port, now.colour, now.hostname) == (
        record.demo_id,
        record.port,
        record.colour,
        record.hostname,
    )


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """The object as a dict.

    Raises:
        RefusalError: a key is given twice.
    """
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise RefusalError("bad-document", EXIT_REFUSED)
        result[key] = value
    return result


def _instant(value: object) -> datetime.datetime:
    """An instant written as `YYYY-MM-DDTHH:MM:SSZ`, in UTC.

    Raises:
        RefusalError: the value is not that shape or not a real instant.
    """
    if not isinstance(value, str) or re.fullmatch(INSTANT_PATTERN, value) is None:
        raise RefusalError("bad-document", EXIT_REFUSED)
    try:
        return datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        raise RefusalError("bad-document", EXIT_REFUSED) from None


def parse_document(
    raw: bytes,
    request: ApprovedRequest,
    record: SlotRecord,
    now: datetime.datetime,
    signed: bool = False,
) -> ApprovalDocument:
    """The approval document, checked whole. Called only after the attempt is recorded.

    Raises:
        RefusalError: the document is too long, not one JSON object with exactly the ten fields,
            names another demo or another attempt (`wrong-demo`, `wrong-attempt`), was approved
            after `now`, has expired, or holds a recipient that is not one well-formed age key.
    """
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise RefusalError("document-too-long", EXIT_REFUSED)
    try:
        decoded = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, ValueError):
        raise RefusalError("bad-document", EXIT_REFUSED) from None
    expected_keys = DOCUMENT_KEYS | SIGNED_KEYS if signed else DOCUMENT_KEYS
    if not isinstance(decoded, dict) or set(decoded) != expected_keys:
        raise RefusalError("bad-document", EXIT_REFUSED)
    signed_values: dict[str, str | None] = {}
    for name in sorted(SIGNED_KEYS):
        value = decoded.get(name)
        if signed and (not isinstance(value, str) or value == ""):
            raise RefusalError("bad-document", EXIT_REFUSED)
        signed_values[name] = value if signed else None
    # The demo is the slot's own demo id. The slug is the new site's, named by both signatures.
    if decoded["demo_id"] != record.demo_id:
        raise RefusalError("wrong-demo", EXIT_REFUSED)
    slug = decoded["slug"]
    if not isinstance(slug, str) or re.fullmatch(SITE_SLUG_PATTERN, slug) is None:
        raise RefusalError("bad-document", EXIT_REFUSED)
    if decoded["attempt_id"] != request.attempt:
        raise RefusalError("wrong-attempt", EXIT_REFUSED)
    recipient = decoded["recipient"]
    if not isinstance(recipient, str) or re.fullmatch(RECIPIENT_PATTERN, recipient) is None:
        raise RefusalError("bad-key", EXIT_REFUSED)
    for name, pattern in (
        ("promotion_id", PROMOTION_PATTERN),
        ("consent_record_id", ID_PATTERN),
        ("approval_id", ID_PATTERN),
    ):
        value = decoded[name]
        if not isinstance(value, str) or re.fullmatch(pattern, value) is None:
            raise RefusalError("bad-document", EXIT_REFUSED)
    consent_at = _instant(decoded["consent_recorded_at"])
    approved_at = _instant(decoded["approved_at"])
    expires_at = _instant(decoded["expires_at"])
    if approved_at > now:
        raise RefusalError("not-yet-approved", EXIT_REFUSED)
    if consent_at > approved_at:
        raise RefusalError("bad-document", EXIT_REFUSED)
    if expires_at <= now or expires_at - approved_at > MAX_APPROVAL_WINDOW:
        raise RefusalError("expired", EXIT_REFUSED)
    return ApprovalDocument(
        slug=decoded["slug"],
        demo_id=decoded["demo_id"],
        promotion_id=decoded["promotion_id"],
        attempt_id=decoded["attempt_id"],
        consent_record_id=decoded["consent_record_id"],
        consent_recorded_at=consent_at,
        approval_id=decoded["approval_id"],
        approved_at=approved_at,
        recipient=recipient,
        expires_at=expires_at,
        approval_signature=signed_values["approval_signature"],
        tenant_signer=signed_values["tenant_signer"],
        tenant_signature=signed_values["tenant_signature"],
    )


def record_attempt(paths: Paths, attempt: str, slot: str) -> None:
    """Record the attempt durably (written and synced) before anything is read. An attempt is used
    once: a second use is refused as a replay, and nothing else runs.

    Raises:
        RefusalError: the attempt was used before, or the record cannot be made.
    """
    directory = f"{paths.state_dir}/{ATTEMPTS_DIR}"
    try:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        # The directory's name lives in its parent: sync that too, so the first record is durable.
        _sync_directory(paths.state_dir)
        descriptor = os.open(
            f"{directory}/{attempt}",
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
        )
    except FileExistsError:
        raise RefusalError("replayed", EXIT_REFUSED) from None
    except OSError:
        raise RefusalError("no-record", EXIT_NOT_READY) from None
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as record:
            record.write(f"slot={slot}\n")
            record.flush()
            os.fsync(record.fileno())
        _sync_directory(directory)
    except OSError:
        # The name exists, so the attempt counts as used; nothing runs.
        raise RefusalError("no-record", EXIT_NOT_READY) from None


def _sync_directory(path: str) -> None:
    """Make the new name durable too: sync the directory that holds the attempt record."""
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def build_approved_argv(paths: Paths, request: Request, document: ApprovalDocument) -> list[str]:
    """The bundler's argument list for an approved export: the existing list, plus the values the
    approval gate checks (slot, demo id, attempt, promotion, recipient). Nothing else is added.
    The gate takes the slot (`demo-N`), which the host's own record checks; the site slug is for
    the signatures only."""
    return [
        *build_argv(paths, request),
        "--approval-slug",
        request.slot,
        "--approval-demo-id",
        document.demo_id,
        "--approval-attempt",
        document.attempt_id,
        "--approval-promotion",
        document.promotion_id,
        "--approval-recipient",
        document.recipient,
        "--live-colour",
        request.colour,
        "--live-hostname",
        request.hostname,
    ]


def serve_approved(
    environment: Mapping[str, str],
    stdin: Callable[[int], bytes],
    paths: Paths,
    runner: Runner,
    log: Log,
    now: Callable[[], datetime.datetime],
    answer: Callable[[str], None] | None = None,
) -> int:
    """Serve one approved export and return the exit status.

    Order: the command, the slot's own record, the attempt recorded durably, then the document is
    read and checked, then the host's readiness, then the lock and the run.

    Raises:
        RefusalError: the verb is off, the command or document is refused, the host is not ready,
            the attempt was used, or an export is running.
    """
    if not paths.approved_enabled:
        raise RefusalError("not-enabled", EXIT_NOT_READY)
    approved = parse_approved_request(environment.get("SSH_ORIGINAL_COMMAND"))
    record = read_slot_record(paths, approved.slot)
    record_attempt(paths, approved.attempt, approved.slot)
    raw = stdin(MAX_DOCUMENT_BYTES + 1)
    # The clock is read once the document has arrived: a document that expired in the wait fails.
    current = now()
    sweep_finished(paths, current)
    document = parse_document(
        raw, approved, record, current, signed=paths.approval_signature_enabled
    )
    request = Request(
        slot=approved.slot,
        recipient=document.recipient,
        erasure_date=erasure_date_for(current),
        port=record.port,
        reference=document.consent_record_id,
        colour=record.colour,
        hostname=record.hostname,
    )
    check_ready(paths, request)
    if not _drained(paths, approved.slot):
        raise RefusalError("not-drained", EXIT_REFUSED)
    if paths.approval_signature_enabled:
        verify_signatures(paths, document)
        record_approval(paths, document)
    descriptor = take_lock(paths.lock)
    try:
        # The record is read again right before the bundler reads the container, and after it.
        if not _same_slot(paths, request.slot, record):
            raise RefusalError("record-changed", EXIT_REFUSED)
        argv = build_approved_argv(paths, request, document)
        before = _archives(paths)
        log(f"started approved slot={request.slot} attempt={approved.attempt}")
        kept = False
        try:
            status = exit_status_of(runner(argv, CHILD_ENVIRONMENT))
            if status == EXIT_EXPORTED and not _same_slot(paths, request.slot, record):
                raise RefusalError("record-changed", EXIT_REFUSED)
            if status == EXIT_EXPORTED:
                figures = record_finished(
                    paths, request.slot, approved.attempt, document, current, before, log
                )
                kept = figures is not None
                if figures is not None and answer is not None:
                    answer(
                        figures_line("export-finished", request.slot, approved.attempt, *figures)
                    )
            log(f"finished approved slot={request.slot} attempt={approved.attempt} status={status}")
            return status
        finally:
            # Only an archive that has a finished record is kept; any other run leaves none in out/.
            if not kept:
                _discard_new_archives(paths, before)
    finally:
        os.close(descriptor)


def canonical_payload(document: ApprovalDocument, names: tuple[str, ...]) -> bytes:
    """The bytes a signer signed: the named fields, sorted by name, compact, ASCII."""
    values = {
        "approval_id": document.approval_id,
        "approved_at": _stamp(document.approved_at),
        "attempt_id": document.attempt_id,
        "demo_id": document.demo_id,
        "expires_at": _stamp(document.expires_at),
        "promotion_id": document.promotion_id,
        "recipient": document.recipient,
        "slug": document.slug,
    }
    return json.dumps(
        {name: values[name] for name in sorted(names)}, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def _stamp(moment: datetime.datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _principals(path: str) -> set[str]:
    """The principals on an allowed-signers file: the first word of each line.

    Raises:
        RefusalError: the file cannot be read (`approval-key-missing`).
    """
    try:
        with open(path, encoding="utf-8") as handle:
            return {line.split()[0] for line in handle if line.strip() and not line.startswith("#")}
    except OSError:
        raise RefusalError("approval-key-missing", EXIT_NOT_READY) from None


def _verifies(
    paths: Paths, signers: str, principal: str, namespace: str, signature: str, payload: bytes
) -> bool:
    """Whether `ssh-keygen -Y verify` accepts the signature for the principal and namespace."""
    with tempfile.TemporaryDirectory(prefix="approval-verify-") as directory:
        signature_path = os.path.join(directory, "signature.sig")
        descriptor = os.open(
            signature_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
        )
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(signature)
        try:
            result = subprocess.run(  # noqa: S603 - fixed argv from the host's own paths, input on stdin
                [
                    paths.ssh_keygen,
                    "-Y",
                    "verify",
                    "-f",
                    signers,
                    "-I",
                    principal,
                    "-n",
                    namespace,
                    "-s",
                    signature_path,
                ],
                input=payload,
                capture_output=True,
                timeout=SIGNATURE_TIMEOUT_SECONDS,
                env=dict(CHILD_ENVIRONMENT),
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return False
    return result.returncode == 0


def verify_signatures(paths: Paths, document: ApprovalDocument) -> None:
    """Check both signatures: the portal's over the approval, and the tenant host's over its answer
    (base64 of its SSHSIG text, as the tenant host's import-sign prints it).
    The answering tenant host must be on its list, and the two must name the same request,
    approval and slug (each payload is built from the document's own fields). Nothing is logged.

    Raises:
        RefusalError: a list is missing (`approval-key-missing`), a field is absent
            (`bad-document`),
            the tenant host is not listed (`signer-not-listed`), or a signature does not verify
            (`bad-signature`).
    """
    if document.approval_signature is None or document.tenant_signer is None:
        raise RefusalError("bad-document", EXIT_REFUSED)
    if document.tenant_signature is None:
        raise RefusalError("bad-document", EXIT_REFUSED)
    if not os.path.isfile(paths.allowed_signers):
        raise RefusalError("approval-key-missing", EXIT_NOT_READY)
    if document.tenant_signer not in _principals(paths.tenant_allowed_signers):
        raise RefusalError("signer-not-listed", EXIT_REFUSED)
    if not _verifies(
        paths,
        paths.allowed_signers,
        PORTAL_PRINCIPAL,
        PORTAL_NAMESPACE,
        document.approval_signature,
        canonical_payload(document, PORTAL_FIELDS),
    ):
        raise RefusalError("bad-signature", EXIT_REFUSED)
    try:
        tenant_armor = base64.b64decode(document.tenant_signature, validate=True).decode("ascii")
    except (ValueError, UnicodeDecodeError):
        raise RefusalError("bad-signature", EXIT_REFUSED) from None
    if not _verifies(
        paths,
        paths.tenant_allowed_signers,
        document.tenant_signer,
        TENANT_NAMESPACE,
        tenant_armor,
        canonical_payload(document, TENANT_FIELDS),
    ):
        raise RefusalError("bad-signature", EXIT_REFUSED)


def record_approval(paths: Paths, document: ApprovalDocument) -> None:
    """Keep the newest approval the host has accepted for this promotion, and refuse an older one.

    Raises:
        RefusalError: an older approval, or another approval given at the same instant (`replaced`),
            or the record cannot be written (`no-record`).
    """
    directory = os.path.join(paths.state_dir, APPROVALS_DIR)
    name = f"{document.slug}--{document.promotion_id}"
    path = os.path.join(directory, name)
    newest = _stamp(document.approved_at)
    try:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        held = _held_approval(path)
    except OSError:
        raise RefusalError("no-record", EXIT_NOT_READY) from None
    if held is not None:
        held_at, held_id = held
        if held_at > newest or (held_at == newest and held_id != document.approval_id):
            raise RefusalError("replaced", EXIT_REFUSED)
        if held_at == newest:
            return
    try:
        temporary = f"{path}.tmp"
        descriptor = os.open(
            temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600
        )
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(f"{newest} {document.approval_id}\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        _sync_directory(directory)
    except OSError:
        raise RefusalError("no-record", EXIT_NOT_READY) from None


def _held_approval(path: str) -> tuple[str, str] | None:
    """The stamp and approval id the host holds for this promotion, or None if it holds none."""
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as handle:
        held_at, _, held_id = handle.read().strip().partition(" ")
    return held_at, held_id


def _drained(paths: Paths, slot: str) -> bool:
    """Whether the slot is drained. A reader that fails, or says nothing clear, is "not drained"."""
    try:
        return paths.drained_check(slot) is True
    except (OSError, ValueError, RuntimeError):
        return False


def read_document(fd: int, limit: int, timeout_seconds: float = DOCUMENT_WAIT_SECONDS) -> bytes:
    """Up to `limit` bytes from `fd`, waiting at most `timeout_seconds` in all; the caller refuses a
    longer document. A document that never arrives is refused `document-timeout`.

    Raises:
        RefusalError: nothing arrives in time.
    """
    chunks: list[bytes] = []
    received = 0
    deadline = datetime.datetime.now(UTC).timestamp() + timeout_seconds
    while received <= limit:
        remaining = deadline - datetime.datetime.now(UTC).timestamp()
        if remaining <= 0:
            raise RefusalError("document-timeout", EXIT_REFUSED)
        ready, _, _ = select.select([fd], [], [], remaining)
        if not ready:
            raise RefusalError("document-timeout", EXIT_REFUSED)
        chunk = os.read(fd, limit + 1 - received)
        if chunk == b"":
            break
        chunks.append(chunk)
        received += len(chunk)
    return b"".join(chunks)


def read_stdin(limit: int) -> bytes:
    """The approval document from standard input, bounded in time and size."""
    return read_document(sys.stdin.fileno(), limit)


# ----- The finished bundle: sent once to the controller, deleted by this program -----

SEND_COMMAND_WORD: Final = "send-bundle"
DISCARD_COMMAND_WORD: Final = "discard-bundle"
FINISHED_DIR: Final = "finished"
# The program deletes a finished bundle after this long, whatever the controller says.
BUNDLE_KEEP: Final = datetime.timedelta(days=7)
SEND_PATTERN: Final = re.compile(
    rf"\Asend-bundle (?P<slot>{SLOT_PATTERN}) (?P<promotion>{PROMOTION_PATTERN})"
    rf" (?P<attempt>{ATTEMPT_PATTERN})\Z"
)
DISCARD_PATTERN: Final = re.compile(
    rf"\Adiscard-bundle (?P<slot>{SLOT_PATTERN}) (?P<promotion>{PROMOTION_PATTERN})"
    rf" (?P<attempt>{ATTEMPT_PATTERN})\Z"
)
# A transfer may take at most this long in all, and may sit with no bytes taken this long. The
# controller's run is 25 minutes; a transfer cut short is started again at the next pass.
TRANSFER_SECONDS: float = 900.0
IDLE_SECONDS: float = 60.0
STREAM_CHUNK: Final = 65536


@dataclass(frozen=True)
class SendRequest:
    slot: str
    promotion: str
    attempt: str


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(UTC)


def _digest_file(path: str) -> tuple[int, str]:
    """The size in bytes and the sha256 (hex) of the file, read once."""
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(STREAM_CHUNK), b""):
            digest.update(chunk)
            size += len(chunk)
    return size, digest.hexdigest()


def _out_dir(paths: Paths) -> str:
    return f"{paths.state_dir}/out"


def _finished_path(paths: Paths, attempt: str) -> str:
    return f"{paths.state_dir}/{FINISHED_DIR}/{attempt}.json"


def _write_record(path: str, record: Mapping[str, object], *, create: bool) -> None:
    """Write the record atomically, root-only, and sync it. `create` refuses an existing record.

    Raises:
        FileExistsError: `create` is set and a record already exists at `path`.
    """
    if create and os.path.lexists(path):
        raise FileExistsError(path)
    directory = os.path.dirname(path)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    temp = f"{path}.tmp"
    descriptor = os.open(
        temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600
    )
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(dict(record), sort_keys=True))
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temp, path)
    _sync_directory(directory)


def _record_or_none(paths: Paths, attempt: str) -> dict[str, object] | None:
    """The finished record for an attempt, or None when there is none or it is not a finished
    record the owner wrote root-only."""
    path = _finished_path(paths, attempt)
    if not _plain_file(path, paths.owner_uid, private=True):
        return None
    try:
        with open(path, encoding="utf-8") as handle:
            loaded = json.load(handle, object_pairs_hook=_reject_duplicate_keys)
    except (OSError, ValueError, RefusalError):
        return None
    if not isinstance(loaded, dict) or loaded.get("state") != "finished":
        return None
    return loaded


def _bundle_inside_out(paths: Paths, path: object) -> str | None:
    """The bundle's path when it is a plain file directly in the out directory, else None."""
    if not isinstance(path, str) or os.path.dirname(path) != _out_dir(paths):
        return None
    return path if _plain_file(path, paths.owner_uid, private=False) else None


def _remove_finished(paths: Paths, attempt: str, record: Mapping[str, object]) -> None:
    """Delete the bundle the record names (only inside the out directory) and the record itself."""
    bundle = record.get("bundle")
    if isinstance(bundle, str) and os.path.dirname(bundle) == _out_dir(paths):
        with contextlib.suppress(FileNotFoundError):
            os.remove(bundle)
    with contextlib.suppress(FileNotFoundError):
        os.remove(_finished_path(paths, attempt))


def sweep_finished(paths: Paths, now: datetime.datetime) -> None:
    """Delete every finished bundle older than BUNDLE_KEEP, and its record. Runs on every verb that
    reads or writes a finished bundle, so no bundle outlives its seven days."""
    directory = f"{paths.state_dir}/{FINISHED_DIR}"
    if not os.path.isdir(directory):
        return
    for name in sorted(os.listdir(directory)):
        if not name.endswith(".json"):
            continue
        attempt = name[: -len(".json")]
        record = _record_or_none(paths, attempt)
        if record is None:
            continue
        try:
            finished = _instant(record.get("finished_at"))
        except RefusalError:
            continue
        if now - finished > BUNDLE_KEEP:
            _remove_finished(paths, attempt, record)


def _archives(paths: Paths) -> set[str]:
    """The names of the archives in the out directory, as the bundler leaves them."""
    directory = _out_dir(paths)
    if not os.path.isdir(directory):
        return set()
    return {
        name
        for name in os.listdir(directory)
        if name.endswith(".tar.age")
        and _plain_file(f"{directory}/{name}", paths.owner_uid, private=False)
    }


def _discard_new_archives(paths: Paths, before: set[str]) -> None:
    """A run that did not export leaves no archive behind: the new ones are deleted."""
    for name in _archives(paths) - before:
        with contextlib.suppress(FileNotFoundError):
            os.remove(f"{_out_dir(paths)}/{name}")


def record_finished(
    paths: Paths,
    slot: str,
    attempt: str,
    document: ApprovalDocument,
    finished: datetime.datetime,
    before: set[str],
    log: Log,
) -> tuple[int, str] | None:
    """Record the finished bundle the export just made: its path, size, sha256 and the approval's
    expiry. Exactly one new archive must exist; with none or several, no record is made and the
    send verb has nothing to send for this attempt.

    Returns the size and sha256 recorded, or None."""
    new = sorted(_archives(paths) - before)
    if len(new) != 1:
        log(f"no finished record slot={slot} attempt={attempt} archives={len(new)}")
        return None
    bundle = f"{_out_dir(paths)}/{new[0]}"
    try:
        size, sha256 = _digest_file(bundle)
        _write_record(
            _finished_path(paths, attempt),
            {
                "state": "finished",
                "slot": slot,
                "promotion_id": document.promotion_id,
                "demo_id": document.demo_id,
                "attempt": attempt,
                "bundle": bundle,
                "bundle_size": size,
                "bundle_sha256": sha256,
                "expires_at": document.expires_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "finished_at": finished.strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
            create=True,
        )
    except (OSError, FileExistsError):
        log(f"no finished record slot={slot} attempt={attempt} reason=record")
        return None
    return size, sha256


def figures_line(verb: str, slot: str, attempt: str, size: int, sha256: str) -> str:
    """The answer line the controller records before any transfer: fixed names, fixed order."""
    return f"{verb} slot={slot} attempt={attempt} bundle_size={size} bundle_sha256={sha256}"


def parse_send(original: str | None) -> SendRequest:
    """The send verb's command line, or a refusal.

    Raises:
        RefusalError: the command line is not exactly the send verb with no argument.
    """
    if original is None or original == "":
        raise RefusalError("no-command", EXIT_REFUSED)
    if len(original) > MAX_REQUEST_LENGTH:
        raise RefusalError("request-too-long", EXIT_REFUSED)
    match = SEND_PATTERN.match(original)
    if match is None:
        raise RefusalError("bad-command", EXIT_REFUSED)
    return SendRequest(
        slot=match.group("slot"),
        promotion=match.group("promotion"),
        attempt=match.group("attempt"),
    )


def _write_all(fd: int, data: bytes, end: float) -> None:
    """Write every byte before `end` (a monotonic instant), refusing when the reader has gone or
    takes no bytes for IDLE_SECONDS.

    Raises:
        RefusalError: the deadline passes, the reader is idle too long, or the reader has gone.
    """
    view = memoryview(data)
    while view:
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise RefusalError("transfer-timeout", EXIT_FAILED)
        _, writable, _ = select.select([], [fd], [], min(remaining, IDLE_SECONDS))
        if not writable:
            raise RefusalError("transfer-timeout", EXIT_FAILED)
        try:
            written = os.write(fd, view[:STREAM_CHUNK])
        except OSError:
            raise RefusalError("reader-closed", EXIT_FAILED) from None
        view = view[written:]


def serve_send(
    environment: Mapping[str, str],
    paths: Paths,
    out_fd: int,
    log: Log,
    now: Callable[[], datetime.datetime],
    answer: Callable[[str], None] | None = None,
) -> int:
    """Write the finished bundle of one promotion and attempt to `out_fd`, and return the status.

    The bundle is checked against its recorded size and sha256 before the first byte is sent: a
    changed or short file sends nothing. A reader that closes early keeps the bundle for a retry.

    Raises:
        RefusalError: the verb is off, the request or record does not match, the approval has
            expired, the bundle changed, or the reader went away.
    """
    if not paths.send_enabled:
        raise RefusalError("not-enabled", EXIT_NOT_READY)
    current = now()
    sweep_finished(paths, current)
    request = parse_send(environment.get("SSH_ORIGINAL_COMMAND"))
    record = _record_or_none(paths, request.attempt)
    if record is None:
        raise RefusalError("no-finished-bundle", EXIT_REFUSED)
    if record.get("slot") != request.slot:
        raise RefusalError("wrong-slot", EXIT_REFUSED)
    if record.get("promotion_id") != request.promotion:
        raise RefusalError("wrong-promotion", EXIT_REFUSED)
    # A bundle made before its demo was reopened is never sent again.
    if read_slot_record(paths, request.slot).demo_id != record.get("demo_id"):
        raise RefusalError("demo-changed", EXIT_REFUSED)
    if _instant(record.get("expires_at")) <= current:
        raise RefusalError("expired", EXIT_REFUSED)
    bundle = _bundle_inside_out(paths, record.get("bundle"))
    if bundle is None:
        raise RefusalError("no-finished-bundle", EXIT_REFUSED)
    size, sha256 = _digest_file(bundle)
    if size != record.get("bundle_size") or sha256 != record.get("bundle_sha256"):
        raise RefusalError("bundle-changed", EXIT_REFUSED)
    if answer is not None:
        # Before the first byte: the controller has the size and sha256 before the transfer.
        answer(figures_line("send-bundle", request.slot, request.attempt, size, sha256))
    end = time.monotonic() + TRANSFER_SECONDS
    with open(bundle, "rb") as handle:
        for chunk in iter(lambda: handle.read(STREAM_CHUNK), b""):
            _write_all(out_fd, chunk, end)
    log(f"sent slot={request.slot} attempt={request.attempt}")
    return EXIT_EXPORTED


def discard_bundle(
    environment: Mapping[str, str],
    paths: Paths,
    log: Log,
    now: Callable[[], datetime.datetime],
) -> int:
    """The controller's word that the attempt is over (PROMOTED, a final failure, or a reopen): the
    program deletes that attempt's bundle and record. Repeating it is harmless.

    Raises:
        RefusalError: the verb is off, the command is not that shape, or a record names another
            slot or promotion.
    """
    if not paths.send_enabled:
        raise RefusalError("not-enabled", EXIT_NOT_READY)
    sweep_finished(paths, now())
    original = environment.get("SSH_ORIGINAL_COMMAND")
    if original is None or len(original) > MAX_REQUEST_LENGTH:
        raise RefusalError("bad-command", EXIT_REFUSED)
    match = DISCARD_PATTERN.match(original)
    if match is None:
        raise RefusalError("bad-command", EXIT_REFUSED)
    record = _record_or_none(paths, match.group("attempt"))
    if record is None:
        return EXIT_EXPORTED
    if record.get("slot") != match.group("slot") or record.get("promotion_id") != match.group(
        "promotion"
    ):
        raise RefusalError("wrong-promotion", EXIT_REFUSED)
    _remove_finished(paths, match.group("attempt"), record)
    log(f"discarded slot={match.group('slot')} attempt={match.group('attempt')}")
    return EXIT_EXPORTED


def sweep_main(paths: Paths, now: datetime.datetime) -> int:
    """The demo server's own seven-day timer runs `export_entry.py --sweep` as root. sshd's forced
    command never passes that argument, so a controller cannot reach it."""
    sweep_finished(paths, now)
    return EXIT_EXPORTED


if __name__ == "__main__":
    sys.exit(main())
