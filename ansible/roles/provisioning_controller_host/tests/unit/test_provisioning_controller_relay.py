"""Unit tests for the approvals relay: what it copies, how it writes, and what it refuses.

Each control a test names was run red on a sabotaged copy and green on the file as shipped (the
pull request records both). The relay is imported as a module and runs as the test's own user, so
the ownership it hands the ledger to is that user's, and the source's owner is passed in.
"""

import contextlib
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import provisioning_controller_relay as relay

API_UID = 4242
SCOPES = ["setup", "web-address"]


def approval(
    approval_id: str, tenant: str = "tenant-a", at: str = "2026-11-01T10:00:00Z"
) -> dict[str, object]:
    """Return one approval as the API records it."""
    return {"approvalId": approval_id, "tenantId": tenant, "approvedAt": at, "scopes": SCOPES}


class Case(unittest.TestCase):
    """A source and a ledger in a directory of the test's own, and the account it runs as."""

    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        self.source = self.root / "approvals.json"
        self.ledger = self.root / "ledger" / "approvals.json"
        self.ledger.parent.mkdir()
        self.uid = os.geteuid()
        self.gid = os.getegid()

    def write(self, path: Path, body: object, mode: int = 0o644) -> None:
        """Write a JSON document (or raw text) and set its mode."""
        text = body if isinstance(body, str) else json.dumps(body)
        path.write_text(text, encoding="utf-8")
        path.chmod(mode)

    def run_relay(self, source_uid: int | None = None) -> relay.Outcome:
        """Run one relay as this test's account, with the source owned by the API uid."""
        with mock.patch.object(relay, "account_ids", return_value=(self.uid, self.gid)):
            return relay.relay(
                str(self.source), str(self.ledger), "ignored", source_uid or self.uid
            )

    def ledger_ids(self) -> list[str]:
        """Return the approval ids the ledger holds, in order."""
        data = json.loads(self.ledger.read_text(encoding="utf-8"))
        return [entry["approvalId"] for entry in data["approvals"]]


class CopyTests(Case):
    """Which approvals reach the ledger."""

    def test_new_approvals_are_added_and_held_ones_are_kept(self) -> None:
        self.write(self.ledger, {"approvals": [approval("a-1")]})
        self.write(self.source, {"approvals": [approval("a-1"), approval("a-2")]})
        outcome = self.run_relay()
        self.assertEqual((outcome.added, outcome.held), (1, 1))
        self.assertEqual(self.ledger_ids(), ["a-1", "a-2"])

    def test_an_absent_source_is_no_approvals_and_writes_nothing(self) -> None:
        self.assertEqual(self.run_relay(), relay.Outcome(added=0, held=0))
        self.assertFalse(self.ledger.exists())

    def test_nothing_new_writes_nothing_at_all(self) -> None:
        """The ledger keeps its inode and bytes, so the controller's path unit does not fire."""
        self.write(self.ledger, {"approvals": [approval("a-1")]})
        self.write(self.source, {"approvals": [approval("a-1")]})
        before = self.ledger.stat().st_ino
        text = self.ledger.read_text(encoding="utf-8")
        self.assertEqual(self.run_relay().added, 0)
        self.assertEqual(self.ledger.stat().st_ino, before)
        self.assertEqual(self.ledger.read_text(encoding="utf-8"), text)

    def test_the_ledger_is_created_when_it_does_not_exist(self) -> None:
        self.write(self.source, {"approvals": [approval("a-1")]})
        self.assertEqual(self.run_relay().added, 1)
        self.assertEqual(self.ledger_ids(), ["a-1"])


class RemovalTests(Case):
    """The ledger follows the API's file: an approval the file no longer lists is removed."""

    def test_an_approval_the_source_no_longer_lists_is_removed_and_the_rest_kept_in_order(
        self,
    ) -> None:
        self.write(
            self.ledger,
            {"approvals": [approval("a-1", "t-1"), approval("a-2", "t-2"), approval("a-3", "t-3")]},
        )
        self.write(self.source, {"approvals": [approval("a-3", "t-3"), approval("a-1", "t-1")]})
        outcome = self.run_relay()
        self.assertEqual((outcome.added, outcome.held, outcome.removed), (0, 2, 1))
        self.assertEqual(self.ledger_ids(), ["a-1", "a-3"])

    def test_a_removal_and_an_addition_in_one_run(self) -> None:
        self.write(self.ledger, {"approvals": [approval("old", "t-9"), approval("kept", "t-4")]})
        self.write(
            self.source,
            {"approvals": [approval("kept", "t-4"), approval("new-1", "t-5"), approval("new-2")]},
        )
        outcome = self.run_relay()
        self.assertEqual((outcome.added, outcome.held, outcome.removed), (2, 1, 1))
        self.assertEqual(self.ledger_ids(), ["kept", "new-1", "new-2"])

    def test_a_source_that_lists_nothing_empties_a_ledger_that_held_approvals(self) -> None:
        self.write(self.ledger, {"approvals": [approval("a-1"), approval("a-2", "t-2")]})
        self.write(self.source, {"approvals": []})
        outcome = self.run_relay()
        self.assertEqual((outcome.added, outcome.held, outcome.removed), (0, 0, 2))
        self.assertEqual(self.ledger_ids(), [])

    def test_an_absent_source_leaves_the_ledger_bytes_untouched(self) -> None:
        self.write(self.ledger, {"approvals": [approval("a-1"), approval("a-2", "t-2")]})
        text = self.ledger.read_text(encoding="utf-8")
        self.assertEqual(self.run_relay(), relay.Outcome(added=0, held=0))
        self.assertEqual(self.ledger.read_text(encoding="utf-8"), text)

    def test_a_refused_source_leaves_the_ledger_bytes_untouched(self) -> None:
        self.write(self.ledger, {"approvals": [approval("a-1"), approval("a-2", "t-2")]})
        text = self.ledger.read_text(encoding="utf-8")
        self.write(self.source, {"approvals": [{**approval("a-1"), "scopes": "setup"}]})
        with self.assertRaises(relay.RefusalError) as caught:
            self.run_relay()
        self.assertEqual(caught.exception.code, "E-ENTRY")
        self.assertEqual(self.ledger.read_text(encoding="utf-8"), text)

    def test_a_changed_id_is_refused_and_nothing_is_removed_even_when_another_is_gone(self) -> None:
        self.write(
            self.ledger,
            {"approvals": [approval("gone", "t-1"), approval("changed", "t-2")]},
        )
        text = self.ledger.read_text(encoding="utf-8")
        self.write(self.source, {"approvals": [approval("changed", "t-7")]})
        with self.assertRaises(relay.RefusalError) as caught:
            self.run_relay()
        self.assertEqual(caught.exception.code, "E-CHANGED")
        self.assertEqual(self.ledger.read_text(encoding="utf-8"), text)

    def test_nothing_added_or_removed_keeps_the_ledger_inode(self) -> None:
        """Same ids in another order: nothing changes, so nothing is written."""
        self.write(self.ledger, {"approvals": [approval("a-1"), approval("a-2", "t-2")]})
        self.write(self.source, {"approvals": [approval("a-2", "t-2"), approval("a-1")]})
        inode = self.ledger.stat().st_ino
        outcome = self.run_relay()
        self.assertEqual((outcome.added, outcome.held, outcome.removed), (0, 2, 0))
        self.assertEqual(self.ledger.stat().st_ino, inode)
        self.assertEqual(self.ledger_ids(), ["a-1", "a-2"])

    def test_main_prints_the_removed_line_after_the_count_line(self) -> None:
        self.write(self.ledger, {"approvals": [approval("a-1"), approval("a-2", "t-2")]})
        self.write(self.source, {"approvals": [approval("a-2", "t-2")]})
        out = io.StringIO()
        with (
            mock.patch.object(relay, "account_ids", return_value=(self.uid, self.gid)),
            contextlib.redirect_stdout(out),
        ):
            code = relay.main(
                [
                    "--source",
                    str(self.source),
                    "--ledger",
                    str(self.ledger),
                    "--source-uid",
                    str(self.uid),
                ]
            )
        self.assertEqual(code, relay.EXIT_OK)
        self.assertEqual(
            out.getvalue().splitlines(),
            [
                "relay: 0 new approval(s) added, 1 already held",
                "relay: 1 approval(s) no longer listed removed from the ledger",
            ],
        )

    def test_main_keeps_the_up_to_date_line_when_nothing_changes(self) -> None:
        self.write(self.ledger, {"approvals": [approval("a-1")]})
        self.write(self.source, {"approvals": [approval("a-1")]})
        out = io.StringIO()
        with (
            mock.patch.object(relay, "account_ids", return_value=(self.uid, self.gid)),
            contextlib.redirect_stdout(out),
        ):
            relay.main(
                [
                    "--source",
                    str(self.source),
                    "--ledger",
                    str(self.ledger),
                    "--source-uid",
                    str(self.uid),
                ]
            )
        self.assertEqual(out.getvalue(), "relay: ledger up to date, 1 approval(s) held\n")


def departure(
    approval_id: str, tenant: str = "tenant-a", at: str = "2026-11-02T10:00:00Z"
) -> dict[str, object]:
    """Return one departure approval as the API records it: the one scope `departure`, alone."""
    return {
        "approvalId": approval_id,
        "tenantId": tenant,
        "approvedAt": at,
        "scopes": ["departure"],
    }


class DepartureTests(Case):
    """A recorded departure is left out of the ledger and does not stop the other approvals."""

    def test_a_departure_beside_an_onboarding_does_not_stop_the_onboarding(self) -> None:
        self.write(self.source, {"approvals": [departure("d-1"), approval("a-1")]})
        outcome = self.run_relay()
        self.assertEqual((outcome.added, outcome.held, outcome.departures), (1, 0, 1))
        self.assertEqual(self.ledger_ids(), ["a-1"])

    def test_a_departure_is_never_written_to_the_ledger(self) -> None:
        self.write(self.source, {"approvals": [approval("a-1"), departure("d-1")]})
        self.run_relay()
        text = self.ledger.read_text(encoding="utf-8")
        self.assertNotIn("d-1", text)
        self.assertNotIn("departure", text)

    def test_a_source_of_departures_alone_writes_nothing_at_all(self) -> None:
        self.write(self.source, {"approvals": [departure("d-1"), departure("d-2")]})
        outcome = self.run_relay()
        self.assertEqual((outcome.added, outcome.held, outcome.departures), (0, 0, 2))
        self.assertFalse(self.ledger.exists())

    def test_a_departure_added_later_leaves_the_ledger_untouched(self) -> None:
        """The ledger keeps its inode and bytes, so the controller's path unit does not fire."""
        self.write(self.ledger, {"approvals": [approval("a-1")]})
        self.write(self.source, {"approvals": [approval("a-1"), departure("d-1")]})
        before = self.ledger.stat().st_ino
        text = self.ledger.read_text(encoding="utf-8")
        self.assertEqual(self.run_relay().added, 0)
        self.assertEqual(self.ledger.stat().st_ino, before)
        self.assertEqual(self.ledger.read_text(encoding="utf-8"), text)

    def test_the_onboardings_around_a_departure_all_relay_in_order(self) -> None:
        self.write(
            self.source,
            {"approvals": [approval("a-1"), departure("d-1"), approval("a-2"), departure("d-2")]},
        )
        self.assertEqual(self.run_relay().added, 2)
        self.assertEqual(self.ledger_ids(), ["a-1", "a-2"])

    def test_a_departure_is_held_to_the_shape_of_every_other_entry(self) -> None:
        cases = [
            {**departure("d-1"), "scopes": ["departure", "setup"]},
            {**departure("d-1"), "scopes": ["setup", "departure"]},
            {**departure("d-1"), "scopes": ["departure", "departure"]},
            {**departure("../x")},
            {**departure("d-1"), "tenantId": ""},
            {**departure("d-1"), "approvedAt": None},
        ]
        for entry in cases:
            with self.subTest(entry):
                self.write(self.source, {"approvals": [approval("a-1"), entry]})
                with self.assertRaises(relay.RefusalError) as caught:
                    self.run_relay()
                self.assertEqual(caught.exception.code, "E-ENTRY")
                self.assertFalse(self.ledger.exists())

    def test_a_departure_id_that_repeats_an_onboarding_id_is_refused(self) -> None:
        self.write(self.source, {"approvals": [approval("x-1"), departure("x-1")]})
        with self.assertRaises(relay.RefusalError) as caught:
            self.run_relay()
        self.assertEqual(caught.exception.code, "E-DUPLICATE")

    def test_a_departure_in_the_ledger_is_still_refused(self) -> None:
        """The ledger is the onboarding queue: the relay never writes a departure there."""
        self.write(self.ledger, {"approvals": [departure("d-1")]})
        self.write(self.source, {"approvals": [approval("a-1")]})
        with self.assertRaises(relay.RefusalError) as caught:
            self.run_relay()
        self.assertEqual(caught.exception.code, "E-ENTRY")

    def test_the_run_says_how_many_departures_it_left_out_and_never_which(self) -> None:
        self.write(self.source, {"approvals": [approval("a-1"), departure("d-secret")]})
        out = io.StringIO()
        with (
            mock.patch.object(relay, "account_ids", return_value=(self.uid, self.gid)),
            contextlib.redirect_stdout(out),
        ):
            code = relay.main(
                [
                    "--source",
                    str(self.source),
                    "--ledger",
                    str(self.ledger),
                    "--source-uid",
                    str(self.uid),
                ]
            )
        self.assertEqual(code, relay.EXIT_OK)
        self.assertIn("1 new approval(s) added", out.getvalue())
        self.assertIn("1 departure(s) left out", out.getvalue())
        self.assertNotIn("d-secret", out.getvalue())


class WriteTests(Case):
    """How the ledger is written: atomically, owned by the account, mode the controller accepts."""

    def test_the_written_ledger_is_owned_by_the_account_with_mode_0644(self) -> None:
        self.write(self.source, {"approvals": [approval("a-1")]})
        calls: list[tuple[int, int, int]] = []
        real_chown = os.fchown

        def record(fd: int, uid: int, gid: int) -> None:
            calls.append((fd, uid, gid))
            real_chown(fd, uid, gid)

        with mock.patch.object(os, "fchown", side_effect=record):
            self.run_relay()
        self.assertEqual([(uid, gid) for _, uid, gid in calls], [(self.uid, self.gid)])
        self.assertEqual(stat.S_IMODE(self.ledger.stat().st_mode), 0o644)

    def test_a_failed_replace_leaves_the_ledger_as_it_was_and_no_temporary_file(self) -> None:
        """Atomicity: the old ledger survives a failed rename, and no temporary file is left."""
        self.write(self.ledger, {"approvals": [approval("a-1")]})
        self.write(self.source, {"approvals": [approval("a-2")]})
        before = self.ledger.read_text(encoding="utf-8")
        with mock.patch.object(os, "replace", side_effect=OSError("disk gone")):
            with self.assertRaises(relay.RefusalError) as caught:
                self.run_relay()
        self.assertEqual(caught.exception.code, "E-WRITE")
        self.assertEqual(self.ledger.read_text(encoding="utf-8"), before)
        self.assertEqual([p.name for p in self.ledger.parent.iterdir()], ["approvals.json"])

    def test_the_ledger_is_written_whole_as_valid_json_the_controller_reads(self) -> None:
        self.write(self.source, {"approvals": [approval("a-1"), approval("a-2")]})
        self.run_relay()
        data = json.loads(self.ledger.read_text(encoding="utf-8"))
        self.assertEqual(data["approvals"][1]["tenantId"], "tenant-a")


class RefusalTests(Case):
    """Refused input writes nothing and names a fixed code."""

    def assert_refused(self, code: str, source_uid: int | None = None) -> None:
        before = self.ledger.read_text(encoding="utf-8") if self.ledger.exists() else None
        with self.assertRaises(relay.RefusalError) as caught:
            self.run_relay(source_uid)
        self.assertEqual(caught.exception.code, code)
        after = self.ledger.read_text(encoding="utf-8") if self.ledger.exists() else None
        self.assertEqual(before, after)

    def test_a_source_that_is_a_link_is_refused(self) -> None:
        real = self.root / "real.json"
        self.write(real, {"approvals": [approval("a-1")]})
        self.source.symlink_to(real)
        self.assert_refused("E-SYMLINK")

    def test_a_source_that_is_not_a_regular_file_is_refused(self) -> None:
        self.source.mkdir()
        self.assert_refused("E-NOT-REGULAR")

    def test_a_source_another_uid_owns_is_refused(self) -> None:
        self.write(self.source, {"approvals": [approval("a-1")]})
        self.assert_refused("E-OWNER", source_uid=API_UID)

    def test_malformed_json_is_refused(self) -> None:
        self.write(self.source, "{not json")
        self.assert_refused("E-FORM")

    def test_a_missing_approvals_list_is_refused(self) -> None:
        self.write(self.source, {"approval": []})
        self.assert_refused("E-FORM")

    def test_an_id_the_controller_would_refuse_is_refused(self) -> None:
        for bad in ("", "../x", "a b", "-lead", "x" * 129):
            with self.subTest(bad):
                self.write(self.source, {"approvals": [approval(bad)]})
                self.assert_refused("E-ENTRY")

    def test_an_entry_without_tenant_time_or_known_scopes_is_refused(self) -> None:
        cases = [
            {**approval("a-1"), "tenantId": ""},
            {**approval("a-1"), "approvedAt": None},
            {**approval("a-1"), "scopes": ["root-shell"]},
            {**approval("a-1"), "scopes": "setup"},
        ]
        for entry in cases:
            with self.subTest(entry):
                self.write(self.source, {"approvals": [entry]})
                self.assert_refused("E-ENTRY")

    def test_a_duplicate_id_in_the_source_is_refused(self) -> None:
        self.write(self.source, {"approvals": [approval("a-1"), approval("a-1")]})
        self.assert_refused("E-DUPLICATE")

    def test_an_id_held_with_different_content_is_refused_and_nothing_is_written(self) -> None:
        self.write(self.ledger, {"approvals": [approval("a-1", tenant="tenant-a")]})
        self.write(
            self.source, {"approvals": [approval("a-2"), approval("a-1", tenant="tenant-b")]}
        )
        self.assert_refused("E-CHANGED")

    def test_a_ledger_another_user_owns_is_refused(self) -> None:
        self.write(self.ledger, {"approvals": []})
        self.write(self.source, {"approvals": [approval("a-1")]})
        with mock.patch.object(relay, "account_ids", return_value=(self.uid + 1, self.gid)):
            with self.assertRaises(relay.RefusalError) as caught:
                relay.relay(str(self.source), str(self.ledger), "x", self.uid)
        self.assertEqual(caught.exception.code, "E-OWNER")
        self.assertFalse(
            any(p.name.startswith(".approvals-") for p in self.ledger.parent.iterdir())
        )

    def test_an_unknown_account_is_refused(self) -> None:
        with self.assertRaises(relay.RefusalError) as caught:
            relay.account_ids("no-such-account-for-relay-tests")
        self.assertEqual(caught.exception.code, "E-ACCOUNT")


class ExitTests(Case):
    """The exit status the unit's journal shows."""

    def test_a_refusal_exits_3_and_a_failed_write_exits_4(self) -> None:
        self.write(self.source, "{not json")
        with mock.patch.object(relay, "account_ids", return_value=(self.uid, self.gid)):
            self.assertEqual(
                relay.main(["--source", str(self.source), "--ledger", str(self.ledger)]),
                relay.EXIT_REFUSED,
            )
        self.write(self.source, {"approvals": [approval("a-1")]})
        with (
            mock.patch.object(relay, "account_ids", return_value=(self.uid, self.gid)),
            mock.patch.object(os, "replace", side_effect=OSError("disk gone")),
        ):
            self.assertEqual(
                relay.main(
                    [
                        "--source",
                        str(self.source),
                        "--ledger",
                        str(self.ledger),
                        "--source-uid",
                        str(self.uid),
                    ]
                ),
                relay.EXIT_WRITE_FAILED,
            )

    def test_an_absent_source_exits_0(self) -> None:
        with mock.patch.object(relay, "account_ids", return_value=(self.uid, self.gid)):
            self.assertEqual(
                relay.main(
                    [
                        "--source",
                        str(self.source),
                        "--ledger",
                        str(self.ledger),
                        "--source-uid",
                        str(self.uid),
                    ]
                ),
                relay.EXIT_OK,
            )
        self.assertFalse(self.ledger.exists())

    def test_a_good_run_exits_0(self) -> None:
        self.write(self.source, {"approvals": [approval("a-1")]})
        with mock.patch.object(relay, "account_ids", return_value=(self.uid, self.gid)):
            self.assertEqual(
                relay.main(
                    [
                        "--source",
                        str(self.source),
                        "--ledger",
                        str(self.ledger),
                        "--source-uid",
                        str(self.uid),
                    ]
                ),
                relay.EXIT_OK,
            )


OWNER_A = "owner-a@example.com"
OWNER_B = "owner-b@example.com"


def owners(*pairs: tuple[str, str]) -> dict[str, object]:
    """Return an owners file as the API writes it."""
    return {"owners": [{"tenantId": t, "address": a} for t, a in pairs]}


class OwnersTests(Case):
    """The owners file: copied whole, held to the controller's rules, and never printed."""

    def setUp(self) -> None:
        super().setUp()
        self.source = self.root / "owners.json"
        self.target = self.root / "inputs" / "owners.json"
        self.target.parent.mkdir()

    def run_owners(self, source_uid: int | None = None) -> int:
        with mock.patch.object(relay, "account_ids", return_value=(self.uid, self.gid)):
            return relay.relay_owners(
                str(self.source), str(self.target), "ignored", source_uid or self.uid
            )

    def target_document(self) -> object:
        return json.loads(self.target.read_text(encoding="utf-8"))

    def assert_refused(self, code: str, source_uid: int | None = None) -> None:
        before = self.target.read_bytes() if self.target.exists() else None
        with self.assertRaises(relay.RefusalError) as caught:
            self.run_owners(source_uid)
        self.assertEqual(caught.exception.code, code)
        after = self.target.read_bytes() if self.target.exists() else None
        self.assertEqual(before, after)

    def test_the_whole_file_is_copied_with_mode_0600_owned_by_the_account(self) -> None:
        self.write(self.source, owners(("demo-tenant", OWNER_A)), mode=0o600)
        self.assertEqual(self.run_owners(), 1)
        self.assertEqual(self.target_document(), owners(("demo-tenant", OWNER_A)))
        info = self.target.stat()
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
        self.assertEqual((info.st_uid, info.st_gid), (self.uid, self.gid))

    def test_an_absent_source_writes_nothing_and_leaves_the_target_alone(self) -> None:
        self.assertEqual(self.run_owners(), 0)
        self.assertFalse(self.target.exists())
        self.write(self.target, owners(("t", OWNER_A)), mode=0o600)
        self.assertEqual(self.run_owners(), 0)
        self.assertEqual(self.target_document(), owners(("t", OWNER_A)))

    def test_a_second_run_with_the_same_file_writes_nothing(self) -> None:
        """Idempotence: the target keeps its inode and bytes, so nothing downstream fires."""
        self.write(self.source, owners(("demo-tenant", OWNER_A)), mode=0o600)
        self.run_owners()
        inode = self.target.stat().st_ino
        text = self.target.read_text(encoding="utf-8")
        self.run_owners()
        self.assertEqual(self.target.stat().st_ino, inode)
        self.assertEqual(self.target.read_text(encoding="utf-8"), text)

    def test_a_changed_source_replaces_the_copy(self) -> None:
        self.write(self.source, owners(("a", OWNER_A)), mode=0o600)
        self.run_owners()
        self.write(self.source, owners(("a", OWNER_A), ("b", OWNER_B)), mode=0o600)
        self.run_owners()
        self.assertEqual(len(self.target_document()["owners"]), 2)  # type: ignore[index]

    def test_a_copy_with_the_wrong_mode_is_put_right_on_the_next_run(self) -> None:
        self.write(self.source, owners(("a", OWNER_A)), mode=0o600)
        self.write(self.target, owners(("a", OWNER_A)), mode=0o644)
        self.run_owners()
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o600)

    def test_a_source_another_uid_owns_is_refused(self) -> None:
        self.write(self.source, owners(("a", OWNER_A)), mode=0o600)
        self.assert_refused("E-OWNER", source_uid=API_UID)

    def test_a_source_readable_or_writable_by_others_is_refused(self) -> None:
        for mode in (0o644, 0o640, 0o620, 0o604):
            with self.subTest(oct(mode)):
                self.write(self.source, owners(("a", OWNER_A)), mode=mode)
                self.assert_refused("E-MODE")

    def test_a_source_that_is_a_link_is_refused(self) -> None:
        real = self.root / "real.json"
        self.write(real, owners(("a", OWNER_A)), mode=0o600)
        self.source.symlink_to(real)
        self.assert_refused("E-SYMLINK")

    def test_an_entry_with_extra_fields_or_no_address_is_refused(self) -> None:
        cases: list[dict[str, object]] = [
            {"owners": [{"tenantId": "a", "address": OWNER_A, "name": "x"}]},
            {"owners": [{"tenantId": "a"}]},
            {"owners": [{"tenantId": "", "address": OWNER_A}]},
            {"owners": [{"tenantId": "a", "address": None}]},
            {"owners": [], "extra": 1},
        ]
        for body in cases:
            with self.subTest(body):
                self.write(self.source, body, mode=0o600)
                self.assert_refused("E-FORM" if "extra" in body else "E-ENTRY")

    def test_an_address_that_is_not_one_plain_address_is_refused(self) -> None:
        for bad in ("a b@example.com", "x@y.com>", "<x@y.com>", "x@y.com,z@y.com", "x@", "@y.com"):
            with self.subTest(bad):
                self.write(self.source, owners(("a", bad)), mode=0o600)
                self.assert_refused("E-ENTRY")

    def test_a_tenant_appearing_twice_is_refused(self) -> None:
        self.write(self.source, owners(("a", OWNER_A), ("a", OWNER_B)), mode=0o600)
        self.assert_refused("E-DUPLICATE")

    def test_the_program_output_never_holds_an_address(self) -> None:
        """No value in a log: the success line and every refusal print no address."""
        cases: list[tuple[str, object, int | None]] = [
            ("ok", owners(("demo-tenant", OWNER_A)), None),
            ("bad-entry", owners(("a", OWNER_A), ("a", OWNER_B)), None),
            ("bad-mode", owners(("a", OWNER_A)), None),
        ]
        for label, body, _ in cases:
            with self.subTest(label):
                self.write(self.source, body, mode=0o600 if label != "bad-mode" else 0o644)
                out, err = io.StringIO(), io.StringIO()
                with (
                    mock.patch.object(relay, "account_ids", return_value=(self.uid, self.gid)),
                    contextlib.redirect_stdout(out),
                    contextlib.redirect_stderr(err),
                ):
                    relay.main(
                        [
                            "--owners",
                            "--source",
                            str(self.source),
                            "--target",
                            str(self.target),
                            "--source-uid",
                            str(self.uid),
                        ]
                    )
                for text in (out.getvalue(), err.getvalue()):
                    self.assertNotIn(OWNER_A, text)
                    self.assertNotIn(OWNER_B, text)
                    self.assertNotIn("owner-a", text)

    def test_the_target_is_written_by_the_same_atomic_path_as_the_ledger(self) -> None:
        self.write(self.source, owners(("a", OWNER_A)), mode=0o600)
        with mock.patch.object(os, "replace", side_effect=OSError("disk gone")):
            with self.assertRaises(relay.RefusalError) as caught:
                self.run_owners()
        self.assertEqual(caught.exception.code, "E-WRITE")
        self.assertFalse(self.target.exists())
        self.assertEqual([p.name for p in self.target.parent.iterdir()], [])
