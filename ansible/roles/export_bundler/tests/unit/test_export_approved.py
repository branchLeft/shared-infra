"""The approved-export verb: the approval document, its checks, the replay record, the gate's argv.

The bundler is not run: a stand-in runner records what it was given. The document arrives on stdin,
as the forced command receives it from the controller's pinned connection.
"""

from __future__ import annotations

import datetime
import json
import os
import stat
from collections.abc import Mapping
from dataclasses import replace

import export_entry as entry
from export_entry import RefusalError
from test_export_entry import RECIPIENT, Recorder, Scratch

SLOT = "demo-3"
UTC = datetime.timezone.utc  # noqa: UP017 - the host Python is 3.9
NOW = datetime.datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)
COMMAND = f"export-approved {SLOT} 2027-03-01 18123"
OTHER_RECIPIENT = "age1" + "p" * 58


def stamp(moment: datetime.datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def document(**changes: object) -> dict[str, object]:
    """A valid approval document for SLOT, with any field replaced by `changes`."""
    doc: dict[str, object] = {
        "slug": SLOT,
        "promotion_id": "promo-2026-12-20a",
        "consent_record_id": "consent/2026-12-19#4",
        "consent_recorded_at": stamp(NOW - datetime.timedelta(hours=3)),
        "approval_id": "approval-88",
        "approved_at": stamp(NOW - datetime.timedelta(hours=1)),
        "recipient": RECIPIENT,
        "expires_at": stamp(NOW + datetime.timedelta(hours=2)),
    }
    doc.update(changes)
    return doc


def raw_of(doc: Mapping[str, object] | bytes) -> bytes:
    return doc if isinstance(doc, bytes) else json.dumps(doc).encode("utf-8")


class Approved(Scratch):
    """The approved verb served on the scratch tree, with the verb switched on."""

    def setUp(self) -> None:
        super().setUp()
        self.paths = replace(self.paths, approved_enabled=True)
        self.runner = Recorder(status=0)

    def send(self, doc: Mapping[str, object] | bytes, command: str = COMMAND) -> int:
        return entry.serve_approved(
            {"SSH_ORIGINAL_COMMAND": command},
            lambda limit: raw_of(doc)[:limit],
            self.paths,
            self.runner,
            self.log.append,
            lambda: NOW,
        )

    def refused(
        self, reason: str, doc: Mapping[str, object] | bytes, command: str = COMMAND
    ) -> None:
        calls_before = len(self.runner.calls)
        with self.assertRaises(RefusalError) as caught:
            self.send(doc, command)
        self.assertEqual(caught.exception.reason, reason)
        self.assertEqual(len(self.runner.calls), calls_before)


class SwitchedOff(Approved):
    def test_off_by_default_and_refuses_before_reading(self) -> None:
        self.assertFalse(entry.Paths().approved_enabled)
        paths = replace(self.paths, approved_enabled=False)
        reads: list[int] = []

        def reader(limit: int) -> bytes:
            reads.append(limit)
            return b"{}"

        with self.assertRaises(RefusalError) as caught:
            entry.serve_approved(
                {"SSH_ORIGINAL_COMMAND": COMMAND},
                reader,
                paths,
                self.runner,
                self.log.append,
                lambda: NOW,
            )
        self.assertEqual(caught.exception.reason, "not-enabled")
        self.assertEqual(reads, [])


class GoodDocument(Approved):
    def test_a_good_document_exports_once_with_the_gate_values(self) -> None:
        self.assertEqual(self.send(document()), 0)
        self.assertEqual(len(self.runner.calls), 1)
        argv, env = self.runner.calls[0]
        self.assertEqual(env, entry.CHILD_ENVIRONMENT)

        def value(flag: str) -> str:
            return argv[argv.index(flag) + 1]

        self.assertEqual(value("--approval-slug"), SLOT)
        self.assertEqual(value("--approval-promotion"), "promo-2026-12-20a")
        self.assertEqual(value("--approval-recipient"), RECIPIENT)
        self.assertEqual(value("--age-recipient"), RECIPIENT)
        self.assertEqual(value("--grant-reference"), "consent/2026-12-19#4")

    def test_the_document_is_recorded_root_only_under_the_promotion(self) -> None:
        self.send(document())
        record = os.path.join(self.paths.state_dir, "approvals", "promo-2026-12-20a.json")
        self.assertEqual(stat.S_IMODE(os.stat(record).st_mode), 0o600)
        with open(record, "rb") as handle:
            self.assertEqual(json.loads(handle.read()), document())


class Replay(Approved):
    def test_a_promotion_used_before_is_refused_and_nothing_runs(self) -> None:
        self.send(document())
        self.assertEqual(len(self.runner.calls), 1)
        self.refused("replayed", document())
        self.assertEqual(len(self.runner.calls), 1)

    def test_a_run_that_fails_still_uses_the_promotion(self) -> None:
        self.runner = Recorder(status=1)
        self.assertEqual(self.send(document()), 1)
        self.runner = Recorder(status=0)
        self.refused("replayed", document())


class WrongDemo(Approved):
    def test_a_document_for_another_demo_is_refused(self) -> None:
        self.refused("wrong-demo", document(slug="demo-4"))

    def test_a_slug_with_a_space_is_refused(self) -> None:
        self.refused("wrong-demo", document(slug="demo-3 "))


class Expiry(Approved):
    def test_an_expired_document_is_refused(self) -> None:
        self.refused("expired", document(expires_at=stamp(NOW - datetime.timedelta(seconds=1))))

    def test_a_window_longer_than_a_day_is_refused(self) -> None:
        self.refused(
            "expired",
            document(
                approved_at=stamp(NOW - datetime.timedelta(hours=1)),
                expires_at=stamp(NOW + datetime.timedelta(hours=24)),
            ),
        )

    def test_an_approval_in_the_future_is_refused(self) -> None:
        self.refused(
            "not-yet-approved", document(approved_at=stamp(NOW + datetime.timedelta(minutes=5)))
        )

    def test_consent_after_the_approval_is_refused(self) -> None:
        self.refused("bad-document", document(consent_recorded_at=stamp(NOW)))


class Keys(Approved):
    def test_another_well_formed_key_is_accepted_by_shape(self) -> None:
        # Shape only: the approval record is what names the key, and the gate checks it there.
        self.assertEqual(self.send(document(recipient=OTHER_RECIPIENT)), 0)
        self.assertIn(OTHER_RECIPIENT, self.runner.calls[0][0])

    def test_malformed_keys_are_refused(self) -> None:
        bad: list[object] = [
            "age1" + "q" * 57,
            "age1" + "q" * 59,
            "AGE1" + "q" * 58,
            "age1" + "b" * 58,
            RECIPIENT + "\n",
            RECIPIENT + " " + OTHER_RECIPIENT,
            "ssh-ed25519 AAAA",
            "",
            None,
            12345,
        ]
        for recipient in bad:
            with self.subTest(recipient=recipient):
                self.refused("bad-key", document(recipient=recipient))


class Shape(Approved):
    def test_a_missing_field_is_refused(self) -> None:
        doc = document()
        del doc["approval_id"]
        self.refused("bad-document", doc)

    def test_an_extra_field_is_refused(self) -> None:
        self.refused("bad-document", document(note="x"))

    def test_a_duplicated_key_is_refused(self) -> None:
        self.refused("bad-document", b'{"slug": "demo-3", "slug": "demo-3"}')

    def test_not_json_is_refused(self) -> None:
        self.refused("bad-document", b"slug=demo-3")

    def test_an_oversized_document_is_refused(self) -> None:
        self.refused("document-too-long", b" " * (entry.MAX_DOCUMENT_BYTES + 1))

    def test_a_bad_command_is_refused_before_the_document_is_read(self) -> None:
        self.refused("bad-command", document(), command=f"export-approved {SLOT} 2027-03-01 80")
        self.refused("no-command", document(), command="")


class Ready(Approved):
    def test_no_bundler_means_nothing_is_recorded(self) -> None:
        os.remove(os.path.join(self.root, "bundler", "dist", "cli.js"))
        with self.assertRaises(RefusalError) as caught:
            self.send(document())
        self.assertEqual(caught.exception.reason, "no-bundler")
        self.assertFalse(os.path.exists(os.path.join(self.paths.state_dir, "approvals")))
