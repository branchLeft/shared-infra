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
"""

import argparse
import json
import os
import re
import stat
import subprocess
import sys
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
# A customer's slug, as the register stores it, is the label the alert names the customer by. A
# slug that is not this plain shape is not printed: the stop then names the step alone.
TENANT_LABEL = re.compile(r"[A-Za-z0-9._-]{1,128}\Z")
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
    # The node_exporter textfile the pass writes for the stopped run, or None to write none.
    textfile: str | None = None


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
        RefusalError: as `_ledger`.
    """
    return [approval_id for approval_id, _ in _ledger(path)]


def recorded_tenants(path: str) -> dict[str, str]:
    """Return each approval id in the ledger with its tenant id. An absent ledger is empty.

    Raises:
        RefusalError: as `_ledger`.
    """
    return dict(_ledger(path))


def _ledger(path: str) -> list[tuple[str, str]]:
    """Return (approval id, tenant id) for each ledger entry, in the ledger's order.

    A tenant id that is missing or not text is read as empty: the stop it labels then names the
    step only.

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
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    for entry in entries:
        approval_id = entry.get("approvalId") if isinstance(entry, dict) else None
        if not isinstance(approval_id, str) or not APPROVAL_ID.match(approval_id):
            raise RefusalError("E-LEDGER-ENTRY", path)
        if approval_id in seen:
            raise RefusalError("E-LEDGER-DUPLICATE", path)
        seen.add(approval_id)
        tenant = entry.get("tenantId")
        found.append((approval_id, tenant if isinstance(tenant, str) else ""))
    return found


def tenant_slugs(config: str) -> dict[str, str]:
    """Return each registered tenant id's slug, read from the register the configuration names.

    The configuration's `registerFile` is the register the executor reads. A tenant with no slug,
    a slug that is not a plain name, or a configuration or register that cannot be read gives no
    entry, so its stop names the step alone. The executor refuses those files itself; the pass
    only labels.
    """
    try:
        raw = _read_regular(config, must_not_be_shared=False)
        if raw is None:
            return {}
        register_path = json.loads(raw).get("registerFile")
        if not isinstance(register_path, str):
            return {}
        data = _read_regular(register_path, must_not_be_shared=False)
        document = json.loads(data) if data is not None else {}
    except (RefusalError, ValueError, AttributeError):
        return {}
    entries = document.get("entries") if isinstance(document, dict) else None
    if not isinstance(entries, list):
        return {}
    slugs: dict[str, str] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        tenant, slug = entry.get("tenantId"), entry.get("slug")
        if isinstance(tenant, str) and isinstance(slug, str) and TENANT_LABEL.match(slug):
            slugs[tenant] = slug
    return slugs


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


def _run_key(records: list[dict[str, object]], approval_id: str, before: int) -> str | None:
    """Return the printable step key of this run's last record that carries one, or None.

    `before` is how many of the approval's records were there before the run; only the run's own
    records are read, so an earlier run's step is never named for this one.
    """
    mine = [r for r in records if r.get("approvalId") == approval_id][before:]
    keys = [k for k in (_printable_key(r) for r in mine) if k is not None]
    return keys[-1] if keys else None


def _stopped_label(key: str | None, tenant_id: str, slugs: dict[str, str]) -> tuple[str, str]:
    """Return the (customer slug, step) a stopped run's textfile sample carries.

    The customer is the approval's tenant, named by its slug; empty when the register gives none.
    The step is the key's step, empty when the run wrote no printable key. The tenant id is never
    printed: the owner knows a customer by the slug.
    """
    step = key.partition("/")[2] if key is not None else ""
    return slugs.get(tenant_id, ""), step


def render_textfile(stopped: Sequence[tuple[str, str]]) -> str:
    """Return the textfile for a pass: one sample per stopped run, or none when none stopped.

    Each stopped run is its own sample, so a shared cause that stops two customers names both: the
    rule joins every sample to the controller unit's failed state. A distinct (tenant, step) is
    written once. A stop that names neither customer nor step is written only when no stop names
    either, so it never hides or duplicates a named one.
    """
    named = list(dict.fromkeys(label for label in stopped if label != ("", "")))
    samples = named or ([("", "")] if stopped else [])
    return "".join(
        'provisioning_controller_run_stopped{name="provisioning-controller.service",'
        f'tenant="{tenant}",step="{step}"}} 1\n'
        for tenant, step in samples
    )


def write_textfile(path: str, text: str) -> None:
    """Replace the textfile with `text` atomically, mode 0644 so node_exporter reads it.

    The temporary file ends in `.tmp`, which node_exporter does not read. A path that is a link
    or not a regular file is refused by the open or the rename failing, and the pass says so.
    """
    temporary = f"{path}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        # The unit's UMask=0077 would strip the group and other bits the open asked for, and
        # node_exporter reads the file as its own account, so the mode is set explicitly.
        os.fchmod(handle.fileno(), 0o644)
        handle.write(text)
    os.replace(temporary, path)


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


def run_pass(
    settings: Settings,
    runner: Runner = _run_executor,
    clock: Callable[[], datetime] = _utc_now,
    hosts_finished: Callable[[], set[str]] | None = None,
) -> int:
    """Run the executor for each pending approval and return the exit status of the pass.

    A run that exits 1 is judged by the records it wrote (see `_verdict`); a waiting run ends the
    pass with 0, and a stopped one with 1. The journal line names the step key when it is
    printable, and the word waiting or stopped; the record's reason is never printed.

    `hosts_finished` names the approvals the hosts report as already provisioned. After a restore
    of the run record to an earlier minute, an approval can look pending while its hosts are done;
    such an approval is never run, and the pass ends with 1 so a person sees it.
    """
    try:
        records = read_records(settings.state)
        done = completed_approvals(records)
        todo = [i for i in recorded_approvals(settings.approvals) if i not in done]
    except RefusalError as refusal:
        print(f"pass: refused {refusal}")
        return EXIT_REFUSED
    print(f"pass: {len(todo)} approval(s) pending")
    finished = hosts_finished() if hosts_finished is not None else set()
    env = {"PATH": FIXED_PATH}
    status = EXIT_OK
    stopped: list[tuple[str, str]] = []
    try:
        tenants = recorded_tenants(settings.approvals)
    except RefusalError:
        tenants = {}
    slugs = tenant_slugs(settings.config)
    for approval_id in todo:
        tenant_id = tenants.get(approval_id, "")
        if approval_id in finished:
            print(f"pass: approval {approval_id} not run (its hosts report it finished)")
            status = max(status, EXIT_STOPPED)
            stopped.append(_stopped_label(None, tenant_id, slugs))
            continue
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
            status = max(status, EXIT_STOPPED)
            try:
                timed_out = read_records(settings.state)
            except RefusalError:
                timed_out = []
            key = _run_key(timed_out, approval_id, before)
            stopped.append(_stopped_label(key, tenant_id, slugs))
            continue
        if code == 0:
            print(f"pass: approval {approval_id} executor exit 0")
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
        if not waiting:
            status = max(status, EXIT_STOPPED)
            stopped.append(_stopped_label(_run_key(records, approval_id, before), tenant_id, slugs))
    if settings.textfile is not None:
        try:
            write_textfile(settings.textfile, render_textfile(stopped))
        except OSError as error:
            print(f"pass: textfile not written ({type(error).__name__})")
    return status


def main(argv: Sequence[str] | None = None) -> int:
    """Parse the four paths and run one pass."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    for name in ("program", "config", "approvals", "state"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--textfile", default=None)
    args = parser.parse_args(argv)
    for value in (args.program, args.config, args.approvals, args.state, args.textfile):
        if value is not None and not os.path.isabs(value):
            print("pass: every path must be absolute")
            return EXIT_REFUSED
    return run_pass(Settings(args.program, args.config, args.approvals, args.state, args.textfile))


if __name__ == "__main__":
    sys.exit(main())
