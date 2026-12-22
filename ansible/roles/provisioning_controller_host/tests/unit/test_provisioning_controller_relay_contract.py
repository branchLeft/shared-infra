"""The contract between the provisioning service's output, the relay and the pass program.

The three fixtures are the service's own `approvals.json` after each step of one request's life
(see fixtures/provisioning-service-approvals/SOURCE.md). They are fed, in order, to the relay, and
after each stage the pass program is asked what it would run. The contract: what is pending is
exactly what the file lists; a cleared approval is not pending; and no tenant has two pending
approvals at once.
"""

import contextlib
import hashlib
import json
import os
import re
import shutil
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

import provisioning_controller_pass as program
import provisioning_controller_relay as relay

FIXTURES = Path(__file__).parent / "fixtures" / "provisioning-service-approvals"
SOURCE_NOTES = FIXTURES / "SOURCE.md"
STAGES = ("1-approved.json", "2-failed-and-cleared.json", "3-approved-afresh.json")


def fixture_entries(name: str) -> list[dict[str, str]]:
    """Return the approvals one fixture lists, as the service wrote them."""
    data = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    entries: list[dict[str, str]] = data["approvals"]
    return entries


def add_only_merge(
    existing: list[dict[str, object]], incoming: list[dict[str, object]], ledger: str
) -> relay.Merged:
    """An add-only merge, the fault the contract must catch: keep every held entry, append new
    ones, remove nothing.

    Raises:
        RefusalError: E-CHANGED when an id held in the ledger comes back changed.
    """
    held = {str(entry["approvalId"]): entry for entry in existing}
    added: list[dict[str, object]] = []
    for entry in incoming:
        known = held.get(str(entry["approvalId"]))
        if known is None:
            added.append(entry)
        elif not relay.same_record(known, entry):
            raise relay.RefusalError("E-CHANGED", ledger)
    return relay.Merged(entries=[*existing, *added], added=len(added), removed=0)


MergeFunction = Callable[[list[dict[str, object]], list[dict[str, object]], str], relay.Merged]


def contract_violations(merge: MergeFunction | None = None) -> list[str]:
    """Run the three stages through the relay and the pass program; return what breaks the contract.

    An empty list means the contract holds. Each stage is checked after its relay run.
    """
    violations: list[str] = []
    uid, gid = os.geteuid(), os.getegid()
    with tempfile.TemporaryDirectory() as holder:
        root = Path(holder)
        source = root / "approvals.json"
        ledger = root / "ledger" / "approvals.json"
        ledger.parent.mkdir()
        state = root / "run-state.jsonl"
        settings = program.Settings("/exec", "/config.json", str(ledger), str(state))
        with contextlib.ExitStack() as patches:
            patches.enter_context(mock.patch.object(relay, "account_ids", return_value=(uid, gid)))
            if merge is not None:
                patches.enter_context(mock.patch.object(relay, "merge", merge))
            for stage in STAGES:
                shutil.copyfile(FIXTURES / stage, source)
                relay.relay(str(source), str(ledger), "ignored", uid)
                pending = program.pending(settings)
                listed = {entry["approvalId"] for entry in fixture_entries(stage)}
                tenants = {
                    entry["approvalId"]: entry["tenantId"]
                    for entry in json.loads(ledger.read_text(encoding="utf-8"))["approvals"]
                }
                for approval_id in pending:
                    if approval_id not in listed:
                        violations.append(
                            f"after {stage}: approval {approval_id} is still pending although "
                            "the service no longer lists it"
                        )
                for approval_id in listed:
                    if approval_id not in pending:
                        violations.append(
                            f"after {stage}: listed approval {approval_id} is not pending"
                        )
                by_tenant: dict[str, list[str]] = {}
                for approval_id in pending:
                    by_tenant.setdefault(tenants[approval_id], []).append(approval_id)
                for tenant, ids in by_tenant.items():
                    if len(ids) > 1:
                        violations.append(
                            f"after {stage}: {len(ids)} pending approvals name tenant {tenant}"
                        )
                if stage == STAGES[-1] and len(pending) != 1:
                    violations.append(
                        f"after {stage}: {len(pending)} approval(s) pending, expected exactly 1"
                    )
    return violations


def recorded_sums() -> dict[str, str]:
    """Return the sha256 of each fixture as SOURCE.md's table records it."""
    sums: dict[str, str] = {}
    for line in SOURCE_NOTES.read_text(encoding="utf-8").splitlines():
        match = re.search(r"`([^`]+\.json)`.*`([0-9a-f]{64})`", line)
        if match:
            sums[match.group(1)] = match.group(2)
    return sums


class ContractTests(unittest.TestCase):
    """The relay as shipped keeps the contract, and an add-only relay breaks it."""

    def test_the_contract_holds_on_the_relay_as_shipped(self) -> None:
        self.assertEqual(contract_violations(), [])

    def test_an_add_only_relay_breaks_the_contract(self) -> None:
        violations = contract_violations(merge=add_only_merge)
        self.assertTrue(any("still pending although" in text for text in violations), violations)
        self.assertTrue(
            any("pending approvals name tenant" in text for text in violations), violations
        )

    def test_the_fixtures_are_the_bytes_source_md_records(self) -> None:
        sums = recorded_sums()
        self.assertEqual(sorted(sums), sorted(STAGES))
        for stage in STAGES:
            with self.subTest(stage):
                digest = hashlib.sha256((FIXTURES / stage).read_bytes()).hexdigest()
                self.assertEqual(digest, sums[stage])


if __name__ == "__main__":
    unittest.main()
