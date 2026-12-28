#!/usr/bin/python3
"""One pass of the provisioning controller: run the executor for every approval not yet complete.

The provisioning API records each owner approval in a ledger file. The executor (the bundle's
program) takes one approval id and runs that tenant's onboarding to the end or to the step that
stopped it, and it appends a `run-complete` record to its state file when the run is done. This
program is what turns the first into the second without a person typing an id: it reads the
ledger, reads the state file, and runs the executor once for each approval that has no
`run-complete` record. An approval that is complete is never run again.

It holds no secret and reads none: the ledger and the state file hold identifiers and event names.
It prints identifiers, counts and exit codes, never the executor's output (the executor's streams
go to the journal as they are). A refusal is a fixed code and a path.

The executor exits 1 both when a step failed for good and when one is only waiting, for up to
WAITING_LIMIT, for something outside the controller. The state file tells them apart: see
`_verdict`, and the role's README.

Exit status: 0 when every pending run completed or is only waiting, or none is pending; 1 when a
run has stopped (the next pass takes it up again); 3 when an input file is refused; 4 when the
executor could not be started.

With `--metrics FILE`, each pass that gets as far as running writes a textfile gauge that names the
tenant and the step of every run it judged stopped. See `write_metrics`.
"""

import argparse
import contextlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

EXIT_OK = 0
EXIT_STOPPED = 1
# How long a step may wait for something outside the controller before the pass counts it as
# stopped. The first backup of a new tenant takes at most a day.
WAITING_LIMIT = timedelta(hours=36)
# The step key the executor writes is `TENANT/STEP`. Only a key of this shape is printed.
STEP_KEY = re.compile(r"[A-Za-z0-9._-]{1,128}/[a-z0-9-]{1,64}\Z")
EXIT_REFUSED = 3
EXIT_NOT_STARTED = 4
# The executor's own command line takes this shape of identifier and no other, so one that does
# not match is a ledger the executor would refuse: this program refuses it first.
APPROVAL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
MAX_FILE_BYTES = 4_194_304
GROUP_OR_OTHER_WRITE = 0o022
# The longest one run may take. The executor's own retry policy is far shorter.
RUN_TIMEOUT_SECONDS = 1500
FIXED_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"
METRICS_MODE = 0o644
UNKNOWN_LABEL = "unknown"
# One gauge line as `write_metrics` writes it; its two labels are the printable key's parts.
GAUGE_LINE = re.compile(
    r'provisioning_step_stopped\{tenant="([A-Za-z0-9._-]{1,128})",step="([a-z0-9-]{1,64})"\} 1\Z'
)


class RefusalError(Exception):
    """An input file is not fit to act on. It holds a fixed code and the path, never content."""

    def __init__(self, code: str, path: str) -> None:
        """Hold the code and the path."""
        super().__init__(f"{code}: {path}")
        self.code = code
        self.path = path


@dataclass(frozen=True)
class Settings:
    """What one pass is given: the executor, its configuration, the ledger and its state file."""

    program: str
    config: str
    approvals: str
    state: str


def _read_regular(path: str, *, must_not_be_shared: bool) -> bytes | None:
    """Return a file's bytes, or None when it does not exist.

    The checks are on the open descriptor, so nothing swapped in afterwards is read. A link, a
    file that is not regular, one another user owns, one others can write (or, for the state file,
    reach) and one that is too big are refused.

    Raises:
        RefusalError: for any of those.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise RefusalError("E-OPEN", path) from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise RefusalError("E-NOT-REGULAR", path)
        if info.st_uid != os.geteuid():
            raise RefusalError("E-OWNER", path)
        limit = 0o077 if must_not_be_shared else GROUP_OR_OTHER_WRITE
        if info.st_mode & limit:
            raise RefusalError("E-MODE", path)
        if info.st_size > MAX_FILE_BYTES:
            raise RefusalError("E-SIZE", path)
        return os.read(fd, MAX_FILE_BYTES + 1)
    finally:
        os.close(fd)


def recorded_approvals(path: str) -> list[str]:
    """Return the approval ids in the ledger, in its order. An absent ledger is no approvals.

    Raises:
        RefusalError: when the ledger is unfit, is not JSON, has no `approvals` list, holds an entry
            without a usable `approvalId`, or holds one id twice.
    """
    data = _read_regular(path, must_not_be_shared=False)
    if data is None:
        return []
    try:
        document = json.loads(data)
    except ValueError as error:
        raise RefusalError("E-LEDGER-FORM", path) from error
    entries = document.get("approvals") if isinstance(document, dict) else None
    if not isinstance(entries, list):
        raise RefusalError("E-LEDGER-FORM", path)
    ids: list[str] = []
    for entry in entries:
        approval_id = entry.get("approvalId") if isinstance(entry, dict) else None
        if not isinstance(approval_id, str) or not APPROVAL_ID.match(approval_id):
            raise RefusalError("E-LEDGER-ENTRY", path)
        if approval_id in ids:
            raise RefusalError("E-LEDGER-DUPLICATE", path)
        ids.append(approval_id)
    return ids


def read_records(path: str) -> list[dict[str, object]]:
    """Return the state file's records, in order. A missing file is an empty history.

    The file is one JSON record per line; a last line with no newline is a write that never
    finished and is ignored, as the executor ignores it.

    Raises:
        RefusalError: when the file is unfit or a whole line is not a record with an approval id.
    """
    data = _read_regular(path, must_not_be_shared=True)
    if data is None:
        return []
    lines = data.decode("utf-8", errors="replace").split("\n")
    lines.pop()
    records: list[dict[str, object]] = []
    for line in lines:
        try:
            record = json.loads(line)
        except ValueError as error:
            raise RefusalError("E-STATE-FORM", path) from error
        if not isinstance(record, dict) or not isinstance(record.get("approvalId"), str):
            raise RefusalError("E-STATE-FORM", path)
        records.append(record)
    return records


def completed_approvals(records: list[dict[str, object]]) -> set[str]:
    """Return the approval ids the state records show as run to completion."""
    return {str(r["approvalId"]) for r in records if r.get("event") == "run-complete"}


def pending(settings: Settings) -> list[str]:
    """Return the recorded approvals that have no run-complete record, in the ledger's order.

    Raises:
        RefusalError: when either file is refused.
    """
    done = completed_approvals(read_records(settings.state))
    return [i for i in recorded_approvals(settings.approvals) if i not in done]


def _stamp(value: object) -> datetime | None:
    """Return a record's `at` as an aware time, or None when it is not one."""
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value)
    except ValueError:
        return None
    return stamp if stamp.tzinfo is not None else None


def _waiting(mine: list[dict[str, object]], now: datetime) -> bool:
    """Whether a run whose last record is `attempt-failed` is waiting rather than stopped.

    The clock starts at the first `attempt-failed` for the same step key since the approval's last
    `complete` or `not-applicable` record. A clock that cannot be read counts as stopped.
    """
    last = mine[-1]
    key = last.get("key")
    start = 0
    for index, record in enumerate(mine):
        if record.get("event") in ("complete", "not-applicable"):
            start = index + 1
    first = next(
        (
            r
            for r in mine[start:]
            if key is not None and r.get("event") == "attempt-failed" and r.get("key") == key
        ),
        None,
    )
    since = _stamp(first.get("at")) if first is not None else None
    return since is not None and now - since <= WAITING_LIMIT


def _printable_key(record: dict[str, object] | None) -> str | None:
    """Return the record's step key when it has the printed shape, else None."""
    key = record.get("key") if record is not None else None
    if isinstance(key, str) and STEP_KEY.match(key):
        return key
    return None


def _verdict(
    records: list[dict[str, object]], approval_id: str, before: int, now: datetime
) -> tuple[bool, dict[str, object] | None]:
    """Return (waiting, last record) for an approval whose run exited 1.

    `before` is how many records the approval had before the run; a run that wrote none is stopped.
    """
    mine = [r for r in records if r.get("approvalId") == approval_id]
    if not mine or len(mine) == before:
        return False, None
    last = mine[-1]
    if last.get("event") != "attempt-failed":
        return False, last
    return _waiting(mine, now), last


Runner = Callable[[Sequence[str], dict[str, str]], int]


def _utc_now() -> datetime:
    """Return the current time, timezone-aware (UTC)."""
    return datetime.now(UTC)


def _run_executor(argv: Sequence[str], env: dict[str, str]) -> int:
    """Run the executor, its streams left to the journal, and return its exit status.

    Raises:
        OSError: when it cannot be started.
        subprocess.TimeoutExpired: when it runs past the limit.
    """
    return subprocess.run(  # noqa: S603 - a fixed program and an id the pattern checked
        list(argv), env=env, check=False, timeout=RUN_TIMEOUT_SECONDS
    ).returncode


def _labels(key: str | None) -> tuple[str, str]:
    """Return the (tenant, step) label values for a printable step key, else both unknown."""
    if key is None:
        return UNKNOWN_LABEL, UNKNOWN_LABEL
    tenant, step = key.split("/", 1)
    return tenant, step


def write_metrics(path: str, stopped: set[tuple[str, str]]) -> None:
    """Write the textfile gauge: one `provisioning_step_stopped` line per stopped (tenant, step).

    The file is written whole, to a temporary file beside it that is then renamed over it, so a
    reader sees the old file or the new one and never half of either. It is mode 0644 whatever the
    unit's umask, because node_exporter reads it as another account. An empty set writes only the
    HELP and TYPE lines, which clears the alert. The values are the tenant and step only: never an
    approval id, a reason or any other text.

    Raises:
        OSError: when the file cannot be written. The temporary file is removed first.
    """
    lines = [
        "# HELP provisioning_step_stopped Provisioning runs judged stopped, by tenant and step.",
        "# TYPE provisioning_step_stopped gauge",
    ]
    for tenant, step in sorted(stopped):
        lines.append(f'provisioning_step_stopped{{tenant="{tenant}",step="{step}"}} 1')
    directory = os.path.dirname(path)
    descriptor, temporary = tempfile.mkstemp(
        dir=directory, prefix=f".{os.path.basename(path)}.", suffix=".tmp"
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), METRICS_MODE)
            handle.write("\n".join(lines) + "\n")
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise


def _judged_key(state: str, approval_id: str, before: int, now: datetime) -> str | None:
    """Return the printable step key a run left in the state, or None when it cannot be read.

    Read the same way a stopped run is judged (see `_verdict`): the last record the run wrote.
    """
    try:
        records = read_records(state)
    except RefusalError:
        return None
    _, last = _verdict(records, approval_id, before, now)
    return _printable_key(last)


def _last_key(records: list[dict[str, object]], approval_id: str) -> str | None:
    """Return the printable step key of an approval's last record, or None when it has none."""
    mine = [r for r in records if r.get("approvalId") == approval_id]
    return _printable_key(mine[-1]) if mine else None


def read_gauge_lines(path: str) -> set[tuple[str, str]]:
    """Return the (tenant, step) pairs of the gauge lines, in the shape `write_metrics` writes.

    Only a line of exactly that shape counts. Every other line, the HELP and TYPE lines included,
    is dropped, and so is a line that is not UTF-8. A file that is missing, is not a regular file
    or is larger than MAX_FILE_BYTES gives none. Nothing here raises.
    """
    try:
        with open(path, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                return set()
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError:
        return set()
    if len(data) > MAX_FILE_BYTES:
        return set()
    pairs: set[tuple[str, str]] = set()
    for raw in data.split(b"\n"):
        try:
            match = GAUGE_LINE.match(raw.decode("utf-8"))
        except UnicodeDecodeError:
            continue
        if match is not None:
            pairs.add((match.group(1), match.group(2)))
    return pairs


def run_pass(
    settings: Settings,
    runner: Runner = _run_executor,
    clock: Callable[[], datetime] = _utc_now,
    metrics: str | None = None,
) -> int:
    """Run the executor for each pending approval and return the exit status of the pass.

    A run that exits 1 is judged by the records it wrote (see `_verdict`); a waiting run ends the
    pass with 0, and a stopped one with 1. A run that times out is stopped, and it is named by the
    step its records give. The journal line names the step key when it is printable, and the word
    waiting or stopped; the record's reason is never printed.

    When `metrics` names a file, a pass that gets as far as running rewrites it. It is rewritten
    after each run that was reached, with the runs judged stopped so far plus the lines the file
    held before the pass for the runs not reached yet. A line the file held for a reached run is
    dropped, because that run has moved on or finished. The last rewrite holds only the runs
    judged stopped, plus the old lines of any pending run that could not be started. A pass refused
    before it runs leaves the file as it was. A failure to write it is printed and never changes
    the status.
    """
    try:
        records = read_records(settings.state)
        done = completed_approvals(records)
        todo = [i for i in recorded_approvals(settings.approvals) if i not in done]
    except RefusalError as refusal:
        print(f"pass: refused {refusal}")
        return EXIT_REFUSED
    print(f"pass: {len(todo)} approval(s) pending")
    env = {"PATH": FIXED_PATH}
    status = EXIT_OK
    kept = read_gauge_lines(metrics) if metrics is not None else set()
    start_keys = {i: k for i in todo if (k := _last_key(records, i)) is not None}
    judged: dict[str, tuple[str, str]] = {}
    reached: set[str] = set()

    def publish(approval_id: str, label: tuple[str, str] | None) -> None:
        reached.add(approval_id)
        if label is None:
            judged.pop(approval_id, None)
        else:
            judged[approval_id] = label
        if metrics is None:
            return
        moved_on = {_labels(start_keys[i]) for i in reached if i in start_keys}
        _write_gauge(metrics, set(judged.values()) | (kept - moved_on))

    for approval_id in todo:
        before = sum(1 for r in records if r.get("approvalId") == approval_id)
        argv = [settings.program, "--config", settings.config, "--approval-id", approval_id]
        try:
            code = runner(argv, env)
        except OSError as error:
            print(f"pass: approval {approval_id} not run ({type(error).__name__})")
            status = max(status, EXIT_NOT_STARTED)
            continue
        except subprocess.TimeoutExpired as error:
            print(f"pass: approval {approval_id} stopped ({type(error).__name__})")
            # A run that hung before it wrote anything is named by the last record it had.
            key = _judged_key(settings.state, approval_id, before, clock())
            key = key if key is not None else start_keys.get(approval_id)
            status = max(status, EXIT_STOPPED)
            publish(approval_id, _labels(key))
            continue
        if code == 0:
            print(f"pass: approval {approval_id} executor exit 0")
            publish(approval_id, None)
            continue
        try:
            records = read_records(settings.state)
            waiting, last = _verdict(records, approval_id, before, clock())
        except RefusalError:
            waiting, last = False, None
        if code != 1:
            waiting = False
        word = "waiting" if waiting else "stopped"
        key = _printable_key(last)
        suffix = f" {word}" + (f" step {key}" if key is not None else "")
        print(f"pass: approval {approval_id} executor exit {code}{suffix}")
        if waiting:
            publish(approval_id, None)
        else:
            status = max(status, EXIT_STOPPED)
            publish(approval_id, _labels(key))
    if metrics is not None:
        unreached = {_labels(start_keys[i]) for i in todo if i not in reached and i in start_keys}
        _write_gauge(metrics, set(judged.values()) | (kept & unreached))
    return status


def _write_gauge(path: str, stopped: set[tuple[str, str]]) -> None:
    """Write the gauge with `write_metrics`; a failure is printed and never changes the status."""
    try:
        write_metrics(path, stopped)
    except OSError as error:
        print(f"pass: metrics not written ({type(error).__name__})")


def main(argv: Sequence[str] | None = None) -> int:
    """Parse the four paths and run one pass."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    for name in ("program", "config", "approvals", "state"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--metrics", default=None)
    args = parser.parse_args(argv)
    paths = [args.program, args.config, args.approvals, args.state]
    if args.metrics is not None:
        paths.append(args.metrics)
    for value in paths:
        if not os.path.isabs(value):
            print("pass: every path must be absolute")
            return EXIT_REFUSED
    return run_pass(
        Settings(args.program, args.config, args.approvals, args.state), metrics=args.metrics
    )


if __name__ == "__main__":
    sys.exit(main())
