#!/usr/bin/python3
"""Relay the provisioning API's recorded approvals into the controller's ledger on ops1.

The provisioning API writes `approvals.json` into its own state directory, closed to everyone but
its container's uid. The controller refuses a ledger another user owns. This program runs as root,
reads the API's file without following a link, checks each entry's shape, and adds the entries the
ledger lacks. The ledger is replaced by a rename, owned by the controller's account, mode 0644.

A departure approval (the one scope `departure`, alone) is not an onboarding: it is read, checked
and counted, and not copied, so the other approvals still relay. Departures have their own route.

The ledger follows the API's file. An approval the file no longer lists is removed from the ledger
(the API clears an approval when its run fails), and an approval the file lists that the ledger
lacks is added. An approval id that comes back with different content is refused with nothing
written. An absent file removes nothing, because only a file the API wrote can remove an approval.
When no entry is added or removed, nothing is written at all, so the controller's own path unit
does not fire for nothing.

It holds no secret. It prints fixed codes and counts, never a file's content.

With `--owners` it copies the API's owners file instead (an owner address per tenant): see the role
README, "The owners file".

Exit status: 0 when the ledger is up to date (or the API has written no ledger yet), 3 when an
input is refused, 4 when the ledger cannot be written.
"""

import argparse
import contextlib
import errno
import json
import os
import pwd
import re
import stat
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass

EXIT_OK = 0
EXIT_REFUSED = 3
EXIT_WRITE_FAILED = 4

API_SOURCE = "/var/lib/branchleft/control-plane/provisioning/approvals.json"
LEDGER = "/var/lib/branchleft/provisioning-controller/approvals.json"
OWNERS_SOURCE = "/var/lib/branchleft/control-plane/provisioning/owners.json"
OWNERS_TARGET = "/var/lib/branchleft/provisioning-controller/inputs/owners.json"
ACCOUNT = "provisioning-controller"
# The API's container runs as this uid, and the directory it writes is 1000:1000 mode 0700
# (hetzner/control-plane/stack/compose.yml). A source another uid owns is refused.
SOURCE_OWNER_UID = 1000
LEDGER_MODE = 0o644
# The owners file: the API writes it 0600, and the controller refuses it unless it is 0600 or
# tighter in the group and other bits (its own rule: no group or other write, no other read).
OWNERS_MODE = 0o600
OWNERS_FORBIDDEN_BITS = 0o077
# The controller's own pattern for a Ghost owner address (ownerAddresses.ts), held the same.
PLAIN_ADDRESS = re.compile(
    r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\.[A-Za-z]{2,}\Z"
)
# The controller's own pattern for an approval id (provisioning_controller_pass.py): a relayed id
# the controller would refuse is refused here first.
APPROVAL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
SCOPES = frozenset({"setup", "web-address", "first-deploy"})
# The scope of a departure approval, which is never combined with another.
DEPARTURE_SCOPES = ["departure"]
FIELDS = ("approvalId", "tenantId", "approvedAt", "scopes")
MAX_FILE_BYTES = 4_194_304


class RefusalError(Exception):
    """An input is not fit to relay. It holds a fixed code and a path, never content."""

    def __init__(self, code: str, path: str) -> None:
        """Hold the code and the path."""
        super().__init__(f"{code}: {path}")
        self.code = code
        self.path = path


@dataclass(frozen=True)
class Outcome:
    """What one relay did: entries added, entries the ledger kept, removed, and departures left out.

    `held` counts the entries the ledger held before the run that are still in it after.
    """

    added: int
    held: int
    departures: int = 0
    removed: int = 0


@dataclass(frozen=True)
class Merged:
    """The ledger after a merge, with the number of entries added and removed."""

    entries: list[dict[str, object]]
    added: int
    removed: int


def account_ids(account: str) -> tuple[int, int]:
    """Return the uid and gid of the controller's account.

    Raises:
        RefusalError: E-ACCOUNT when the account does not exist on this host.
    """
    try:
        entry = pwd.getpwnam(account)
    except KeyError as error:
        raise RefusalError("E-ACCOUNT", account) from error
    return entry.pw_uid, entry.pw_gid


def read_document(path: str, owner_uid: int, forbidden_bits: int = 0) -> object | None:
    """Return the parsed JSON of a file the given uid owns, or None when the file does not exist.

    The checks are made on the open descriptor, so nothing swapped in afterwards is read.
    `forbidden_bits` are mode bits the file must not have set (0 checks nothing).

    Raises:
        RefusalError: E-SYMLINK for a link, E-OPEN when it cannot be opened, E-NOT-REGULAR for a
            file that is not regular, E-OWNER for one another uid owns, E-MODE for one with a
            forbidden mode bit, E-SIZE for one too big, E-FORM for text that is not JSON.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as error:
        code = "E-SYMLINK" if error.errno == errno.ELOOP else "E-OPEN"
        raise RefusalError(code, path) from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise RefusalError("E-NOT-REGULAR", path)
        if info.st_uid != owner_uid:
            raise RefusalError("E-OWNER", path)
        if info.st_mode & forbidden_bits:
            raise RefusalError("E-MODE", path)
        if info.st_size > MAX_FILE_BYTES:
            raise RefusalError("E-SIZE", path)
        data = os.read(fd, MAX_FILE_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_FILE_BYTES:
        raise RefusalError("E-SIZE", path)
    document: object
    try:
        document = json.loads(data)
    except ValueError as error:
        raise RefusalError("E-FORM", path) from error
    return document


def parse_entries(
    document: object, path: str, departures: list[dict[str, object]] | None = None
) -> list[dict[str, object]]:
    """Return the onboarding approvals of a document, each checked for shape, in the file's order.

    A departure approval is checked the same way, then set aside into `departures` when that list
    is given and refused as an entry of the wrong shape when it is not (the ledger takes none).

    Raises:
        RefusalError: E-FORM when there is no `approvals` list, E-ENTRY for an entry of the wrong
            shape, E-DUPLICATE when an approval id appears twice.
    """
    entries = document.get("approvals") if isinstance(document, dict) else None
    if not isinstance(entries, list):
        raise RefusalError("E-FORM", path)
    seen: set[str] = set()
    parsed: list[dict[str, object]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise RefusalError("E-ENTRY", path)
        approval_id = entry.get("approvalId")
        tenant_id = entry.get("tenantId")
        approved_at = entry.get("approvedAt")
        scopes = entry.get("scopes")
        if not (
            isinstance(approval_id, str)
            and APPROVAL_ID.match(approval_id)
            and isinstance(tenant_id, str)
            and tenant_id
            and isinstance(approved_at, str)
            and approved_at
            and isinstance(scopes, list)
            and (
                all(isinstance(scope, str) and scope in SCOPES for scope in scopes)
                or (departures is not None and scopes == DEPARTURE_SCOPES)
            )
        ):
            raise RefusalError("E-ENTRY", path)
        if approval_id in seen:
            raise RefusalError("E-DUPLICATE", path)
        seen.add(approval_id)
        if departures is not None and scopes == DEPARTURE_SCOPES:
            departures.append(entry)
        else:
            parsed.append(entry)
    return parsed


def same_record(held: dict[str, object], incoming: dict[str, object]) -> bool:
    """Return whether two entries agree on every field the controller reads."""
    return all(held.get(field) == incoming.get(field) for field in FIELDS)


def merge(
    existing: list[dict[str, object]], incoming: list[dict[str, object]], ledger: str
) -> Merged:
    """Return the ledger after the API's file: the held entries the file still lists, in their
    order, then the file's entries the ledger lacks, in the file's order.

    An entry the file no longer lists is dropped. An entry the file lists with different content
    refuses the whole merge, and nothing is dropped or added.

    Raises:
        RefusalError: E-CHANGED when an id held in the ledger comes back with different content.
    """
    listed = {str(entry["approvalId"]): entry for entry in incoming}
    kept: list[dict[str, object]] = []
    for entry in existing:
        current = listed.get(str(entry["approvalId"]))
        if current is None:
            continue
        if not same_record(entry, current):
            raise RefusalError("E-CHANGED", ledger)
        kept.append(entry)
    held = {str(entry["approvalId"]) for entry in existing}
    added = [entry for entry in incoming if str(entry["approvalId"]) not in held]
    return Merged(
        entries=[*kept, *added],
        added=len(added),
        removed=len(existing) - len(kept),
    )


def write_ledger(path: str, entries: list[dict[str, object]], uid: int, gid: int) -> None:
    """Replace the ledger atomically: a temporary file in its directory, owned as given, renamed.

    Raises:
        RefusalError: E-WRITE when any step fails. The ledger is then unchanged.
    """
    body = (json.dumps({"approvals": entries}, indent=2) + "\n").encode("utf-8")
    write_file(path, body, uid, gid, LEDGER_MODE)


def write_file(path: str, body: bytes, uid: int, gid: int, mode: int) -> None:
    """Replace a file atomically: a temporary file in its directory, owned and moded, renamed.

    Raises:
        RefusalError: E-WRITE when any step fails. The file is then unchanged.
    """
    try:
        fd, temp = tempfile.mkstemp(prefix=".relay-", suffix=".tmp", dir=os.path.dirname(path))
    except OSError as error:
        raise RefusalError("E-WRITE", path) from error
    try:
        os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    except OSError as error:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temp)
        raise RefusalError("E-WRITE", path) from error
    directory = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def relay(source: str, ledger: str, account: str, source_uid: int) -> Outcome:
    """Make the ledger hold the API's onboarding approvals: add the new ones, remove the ones the
    API's file no longer lists, owned by the account. An absent source changes nothing.

    The ledger is written only when an entry was added or removed.

    Raises:
        RefusalError: for any refused input or a ledger that cannot be written.
    """
    uid, gid = account_ids(account)
    document = read_document(source, source_uid)
    if document is None:
        return Outcome(added=0, held=0)
    departures: list[dict[str, object]] = []
    incoming = parse_entries(document, source, departures)
    existing_document = read_document(ledger, uid)
    existing = [] if existing_document is None else parse_entries(existing_document, ledger)
    merged = merge(existing, incoming, ledger)
    if merged.added or merged.removed:
        write_ledger(ledger, merged.entries, uid, gid)
    return Outcome(
        added=merged.added,
        held=len(existing) - merged.removed,
        departures=len(departures),
        removed=merged.removed,
    )


def parse_owners(document: object, path: str) -> list[dict[str, str]]:
    """Return the owners file's entries, each checked for shape, in the file's order.

    The file is `{ "owners": [ { "tenantId", "address" } ] }`: exactly those keys, a tenant once,
    and one plain address per entry. Nothing here quotes an address in an error.

    Raises:
        RefusalError: E-FORM when the document is not that shape, E-ENTRY for an entry of the wrong
            shape or an address that is not one plain address, E-DUPLICATE when a tenant appears
            twice.
    """
    if not (isinstance(document, dict) and set(document) == {"owners"}):
        raise RefusalError("E-FORM", path)
    entries = document["owners"]
    if not isinstance(entries, list):
        raise RefusalError("E-FORM", path)
    seen: set[str] = set()
    parsed: list[dict[str, str]] = []
    for entry in entries:
        if not (
            isinstance(entry, dict)
            and set(entry) == {"tenantId", "address"}
            and isinstance(entry["tenantId"], str)
            and entry["tenantId"]
            and isinstance(entry["address"], str)
            and PLAIN_ADDRESS.match(entry["address"])
        ):
            raise RefusalError("E-ENTRY", path)
        if entry["tenantId"] in seen:
            raise RefusalError("E-DUPLICATE", path)
        seen.add(entry["tenantId"])
        parsed.append({"tenantId": entry["tenantId"], "address": entry["address"]})
    return parsed


def owners_current(target: str, uid: int, gid: int, body: bytes) -> bool:
    """Return whether the target already holds these bytes, owned by the account, mode 0600.

    Only then is the target left alone; any other state is rewritten, so a wrong owner or mode on
    the copy is put right by the next run rather than left for the controller to refuse.
    """
    try:
        info = os.stat(target, follow_symlinks=False)
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_gid != gid:
        return False
    if stat.S_IMODE(info.st_mode) != OWNERS_MODE:
        return False
    try:
        with open(target, "rb") as handle:
            return handle.read(MAX_FILE_BYTES + 1) == body
    except OSError:
        return False


def relay_owners(source: str, target: str, account: str, source_uid: int) -> int:
    """Copy the API's owners file to the controller's inputs, whole, when it differs.

    Returns the number of entries the target holds after the run. An absent source writes nothing
    and returns 0. A refused source leaves the target as it was.

    Raises:
        RefusalError: for any refused input or a target that cannot be written.
    """
    uid, gid = account_ids(account)
    document = read_document(source, source_uid, OWNERS_FORBIDDEN_BITS)
    if document is None:
        return 0
    entries = parse_owners(document, source)
    body = (json.dumps({"owners": entries}, indent=2) + "\n").encode("utf-8")
    if not owners_current(target, uid, gid, body):
        write_file(target, body, uid, gid, OWNERS_MODE)
    return len(entries)


def main(argv: Sequence[str]) -> int:
    """Run one relay and print a fixed line: its counts, or the refusal's code and path."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument(
        "--owners", action="store_true", help="copy the owners file, not the ledger"
    )
    parser.add_argument("--source")
    parser.add_argument("--ledger", default=LEDGER)
    parser.add_argument("--target", default=OWNERS_TARGET)
    parser.add_argument("--account", default=ACCOUNT)
    parser.add_argument("--source-uid", type=int, default=SOURCE_OWNER_UID)
    args = parser.parse_args(list(argv))
    if args.owners:
        try:
            count = relay_owners(
                args.source or OWNERS_SOURCE, args.target, args.account, args.source_uid
            )
        except RefusalError as error:
            print(f"relay refused: {error}", file=sys.stderr)
            return EXIT_WRITE_FAILED if error.code == "E-WRITE" else EXIT_REFUSED
        print(f"owners relay: {count} owner entr(ies) held in the controller's copy")
        return EXIT_OK
    try:
        outcome = relay(args.source or API_SOURCE, args.ledger, args.account, args.source_uid)
    except RefusalError as error:
        print(f"relay refused: {error}", file=sys.stderr)
        return EXIT_WRITE_FAILED if error.code == "E-WRITE" else EXIT_REFUSED
    if outcome.added == 0 and outcome.removed == 0:
        print(f"relay: ledger up to date, {outcome.held} approval(s) held")
    else:
        print(f"relay: {outcome.added} new approval(s) added, {outcome.held} already held")
    if outcome.removed:
        print(f"relay: {outcome.removed} approval(s) no longer listed removed from the ledger")
    if outcome.departures:
        print(f"relay: {outcome.departures} departure(s) left out of the ledger")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
