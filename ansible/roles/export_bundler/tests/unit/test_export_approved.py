"""The approved-export verb: attempt first, slot record, approval document, gate.

The bundler is not run: a stand-in runner records what it was given. The document arrives on stdin,
as the forced command receives it from the controller's pinned connection.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import stat
import unittest.mock
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace

import export_entry as entry
from export_entry import RefusalError
from test_export_entry import RECIPIENT, Recorder, Scratch

UTC = datetime.timezone.utc  # noqa: UP017 - the host Python is 3.9, where datetime.UTC does not exist
SLOT = "demo-3"
DEMO_ID = "demo-uuid-3"
PORT = 18123
HOSTNAME = "slot3.example.test"
PINNED_GOLDEN_SHA256 = "ac931337ad078f160963f6d5ca97009f606a866b21d7ad109d05f63622de38dd"
ATTEMPT = "attempt-0001"
NOW = datetime.datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)
COMMAND = f"export-approved {SLOT} {ATTEMPT}"
OTHER_RECIPIENT = "age1" + "p" * 58


def stamp(moment: datetime.datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def document(**changes: object) -> dict[str, object]:
    """A valid approval document for SLOT and ATTEMPT, with any field replaced by `changes`."""
    doc: dict[str, object] = {
        "slug": SLOT,
        "demo_id": DEMO_ID,
        "promotion_id": "promo-2026-12-20a",
        "attempt_id": ATTEMPT,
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
    """The approved verb on the scratch tree, switched on, with the slot's own record in place."""

    def setUp(self) -> None:
        super().setUp()
        records_dir = os.path.join(self.root, "records")
        os.mkdir(records_dir, 0o755)
        self.paths = replace(
            self.paths,
            approved_enabled=True,
            drained_check=lambda slot: True,
            records_dir=records_dir,
            broker_uid=os.getuid(),
        )
        self.runner = Recorder(status=0)
        self.reads: list[int] = []
        self.write_record({SLOT: {"demo_id": DEMO_ID, "port": PORT}})

    def write_record(self, records: object, mode: int = 0o644) -> None:
        """Write the broker's slot-records.json; a dict gets the format's version 1 at the top."""
        if isinstance(records, dict):
            records = {
                "version": entry.SLOT_RECORDS_VERSION,
                **{
                    k: {"colour": "a", "hostname": HOSTNAME, **v} if isinstance(v, dict) else v
                    for k, v in records.items()
                },
            }
        path = os.path.join(self.paths.records_dir, entry.SLOT_RECORDS_NAME)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(records if isinstance(records, str) else json.dumps(records))
        os.chmod(path, mode)

    def reader(self, doc: Mapping[str, object] | bytes) -> Callable[[int], bytes]:
        def read(limit: int) -> bytes:
            self.reads.append(limit)
            return raw_of(doc)[:limit]

        return read

    def next_attempt(self) -> str:
        self.attempts = getattr(self, "attempts", 0) + 1
        return f"attempt-{self.attempts:04d}"

    def send(
        self,
        doc: Mapping[str, object] | bytes,
        attempt: str | None = None,
        command: str | None = None,
    ) -> int:
        attempt = attempt or self.next_attempt()
        if isinstance(doc, Mapping) and doc.get("attempt_id") == ATTEMPT:
            doc = {**doc, "attempt_id": attempt}
        if command is None:
            command = f"export-approved {SLOT} {attempt}"
        return entry.serve_approved(
            {"SSH_ORIGINAL_COMMAND": command},
            self.reader(doc),
            self.paths,
            self.runner,
            self.log.append,
            lambda: NOW,
        )

    def refused(
        self,
        reason: str,
        doc: Mapping[str, object] | bytes,
        attempt: str | None = None,
        command: str | None = None,
    ) -> None:
        calls_before = len(self.runner.calls)
        with self.assertRaises(RefusalError) as caught:
            self.send(doc, attempt, command)
        self.assertEqual(caught.exception.reason, reason)
        self.assertEqual(len(self.runner.calls), calls_before)


class SwitchedOff(Approved):
    def test_off_by_default_and_refuses_before_anything(self) -> None:
        self.assertFalse(entry.Paths().approved_enabled)
        paths = replace(self.paths, approved_enabled=False)
        with self.assertRaises(RefusalError) as caught:
            entry.serve_approved(
                {"SSH_ORIGINAL_COMMAND": COMMAND},
                self.reader(document()),
                paths,
                self.runner,
                self.log.append,
                lambda: NOW,
            )
        self.assertEqual(caught.exception.reason, "not-enabled")
        self.assertEqual(self.reads, [])
        self.assertFalse(os.path.exists(os.path.join(self.paths.state_dir, entry.ATTEMPTS_DIR)))


class GoodDocument(Approved):
    def test_a_good_document_exports_once_with_the_gate_values(self) -> None:
        self.assertEqual(self.send(document()), 0)
        self.assertEqual(len(self.runner.calls), 1)
        argv, env = self.runner.calls[0]
        self.assertEqual(env, entry.CHILD_ENVIRONMENT)

        def value(flag: str) -> str:
            return argv[argv.index(flag) + 1]

        self.assertEqual(value("--approval-slug"), SLOT)
        self.assertEqual(value("--approval-demo-id"), DEMO_ID)
        self.assertEqual(value("--approval-attempt"), ATTEMPT)
        self.assertEqual(value("--approval-promotion"), "promo-2026-12-20a")
        self.assertEqual(value("--approval-recipient"), RECIPIENT)
        self.assertEqual(value("--age-recipient"), RECIPIENT)
        self.assertEqual(value("--grant-reference"), "consent/2026-12-19#4")

    def test_the_port_comes_from_the_slot_record_not_the_request(self) -> None:
        self.send(document())
        argv = self.runner.calls[0][0]
        self.assertEqual(argv[argv.index("--loopback-port") + 1], str(PORT))

    def test_the_attempt_is_recorded_root_only_and_synced_with_the_slot(self) -> None:
        self.send(document())
        record = os.path.join(self.paths.state_dir, entry.ATTEMPTS_DIR, ATTEMPT)
        self.assertEqual(stat.S_IMODE(os.stat(record).st_mode), 0o600)
        with open(record, encoding="utf-8") as handle:
            self.assertIn(f"slot={SLOT}", handle.read())


class Attempts(Approved):
    def test_an_attempt_used_before_is_refused_before_anything_is_read(self) -> None:
        self.send(document(), attempt=ATTEMPT)
        self.reads.clear()
        self.refused("replayed", document(), attempt=ATTEMPT)
        self.assertEqual(self.reads, [])

    def test_a_retry_is_a_new_attempt_under_the_same_approval(self) -> None:
        self.send(document(), attempt=ATTEMPT)
        self.assertEqual(self.send(document(), attempt="attempt-0002"), 0)
        self.assertEqual(len(self.runner.calls), 2)

    def test_a_refused_document_still_uses_its_attempt(self) -> None:
        self.refused("wrong-demo", document(demo_id="demo-uuid-9"), attempt=ATTEMPT)
        self.refused("replayed", document(), attempt=ATTEMPT)

    def test_a_run_that_fails_still_uses_the_attempt(self) -> None:
        self.runner = Recorder(status=1)
        self.assertEqual(self.send(document(), attempt=ATTEMPT), 1)
        self.runner = Recorder(status=0)
        self.refused("replayed", document(), attempt=ATTEMPT)


class SlotRecord(Approved):
    def test_a_missing_slot_record_refuses_before_the_attempt_is_recorded(self) -> None:
        os.remove(os.path.join(self.paths.records_dir, entry.SLOT_RECORDS_NAME))
        self.refused("no-slot-record", document())
        self.assertFalse(os.path.exists(os.path.join(self.paths.state_dir, entry.ATTEMPTS_DIR)))

    def test_a_record_for_another_slot_is_no_record_for_this_one(self) -> None:
        self.write_record({"demo-4": {"demo_id": DEMO_ID, "port": PORT}})
        self.refused("no-slot-record", document())

    def test_a_record_that_is_not_root_only_is_refused(self) -> None:
        self.write_record({SLOT: {"demo_id": DEMO_ID, "port": PORT}}, mode=0o666)
        self.refused("no-slot-record", document())

    def test_a_port_out_of_range_or_a_duplicate_key_is_refused(self) -> None:
        self.write_record({SLOT: {"demo_id": DEMO_ID, "port": 80}})
        self.refused("no-slot-record", document())
        self.write_record('{"demo-3": {"demo_id": "a", "demo_id": "b", "port": 18123}}')
        self.refused("no-slot-record", document())

    def test_a_request_cannot_carry_an_erasure_date_or_a_port(self) -> None:
        self.refused(
            "bad-command", document(), command=f"export-approved {SLOT} {ATTEMPT} 2027-03-01"
        )
        self.refused("bad-command", document(), command=f"export-approved {SLOT} {ATTEMPT} {PORT}")


class WrongDemo(Approved):
    def test_the_site_slug_is_not_the_slot(self) -> None:
        # The slug is the new site's, named by the signatures; the demo is the slot's demo id.
        self.assertEqual(self.send(document(slug="example-tenant")), 0)

    def test_the_gate_gets_the_slot_not_the_site_slug(self) -> None:
        self.assertEqual(self.send(document(slug="example-tenant")), 0)
        argv, _ = self.runner.calls[0]
        self.assertEqual(argv[argv.index("--approval-slug") + 1], SLOT)

    def test_a_site_slug_of_the_wrong_shape_is_refused(self) -> None:
        self.refused("bad-document", document(slug="Demo 4"))

    def test_a_document_with_another_demo_id_is_refused(self) -> None:
        self.refused("wrong-demo", document(demo_id="demo-uuid-9"))

    def test_a_document_for_another_attempt_is_refused(self) -> None:
        self.refused("wrong-attempt", {**document(), "attempt_id": "attempt-0009"}, attempt=ATTEMPT)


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
        # Shape only: the approval names the key, and the gate checks it there.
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
        del doc["demo_id"]
        self.refused("bad-document", doc)

    def test_an_extra_field_is_refused(self) -> None:
        self.refused("bad-document", document(note="x"))

    def test_a_duplicated_key_is_refused(self) -> None:
        self.refused("bad-document", b'{"slug": "demo-3", "slug": "demo-3"}')

    def test_not_json_is_refused(self) -> None:
        self.refused("bad-document", b"slug=demo-3")

    def test_an_oversized_document_is_refused(self) -> None:
        self.refused("document-too-long", b" " * (entry.MAX_DOCUMENT_BYTES + 1))

    def test_a_bad_command_or_attempt_is_refused(self) -> None:
        self.refused("no-command", document(), command="")
        self.refused("bad-command", document(), command=f"export-approved {SLOT} x")


class Erasure(Approved):
    def test_the_erasure_date_is_seven_days_from_the_attempt_and_is_not_an_operand(self) -> None:
        self.send(document(), attempt=ATTEMPT)
        argv = self.runner.calls[0][0]
        self.assertEqual(argv[argv.index("--erasure-date") + 1], "2026-12-27")


class Ready(Approved):
    def test_no_bundler_means_nothing_runs(self) -> None:
        os.remove(os.path.join(self.root, "bundler", "dist", "cli.js"))
        with self.assertRaises(RefusalError) as caught:
            self.send(document())
        self.assertEqual(caught.exception.reason, "no-bundler")
        self.assertEqual(self.runner.calls, [])


class ClockAfterDocument(Approved):
    def test_the_clock_is_read_after_the_document_arrives(self) -> None:
        order: list[str] = []

        def read(limit: int) -> bytes:
            order.append("document")
            return raw_of(document())[:limit]

        def clock() -> datetime.datetime:
            order.append("clock")
            return NOW

        entry.serve_approved(
            {"SSH_ORIGINAL_COMMAND": COMMAND}, read, self.paths, self.runner, self.log.append, clock
        )
        self.assertEqual(order, ["document", "clock"])


class DocumentWait(Approved):
    def test_a_document_that_never_arrives_is_refused_after_a_bounded_wait(self) -> None:
        read_end, write_end = os.pipe()
        self.addCleanup(os.close, read_end)
        self.addCleanup(os.close, write_end)
        with self.assertRaises(RefusalError) as caught:
            entry.read_document(read_end, entry.MAX_DOCUMENT_BYTES + 1, timeout_seconds=0.2)
        self.assertEqual(caught.exception.reason, "document-timeout")

    def test_a_document_that_arrives_is_read_whole(self) -> None:
        read_end, write_end = os.pipe()
        self.addCleanup(os.close, read_end)
        os.write(write_end, b"{}")
        os.close(write_end)
        self.assertEqual(entry.read_document(read_end, 10, timeout_seconds=5), b"{}")


class SyncParents(Approved):
    def test_the_state_directory_is_synced_as_well_as_the_attempts_directory(self) -> None:
        synced: list[str] = []
        with unittest.mock.patch.object(entry, "_sync_directory", side_effect=synced.append):
            self.send(document(), attempt=ATTEMPT)
        self.assertIn(self.paths.state_dir, synced)
        self.assertIn(os.path.join(self.paths.state_dir, entry.ATTEMPTS_DIR), synced)


class LegacyVerb(Approved):
    def test_the_old_export_demo_verb_is_refused_once_the_approved_verb_is_on(self) -> None:
        command = f"export-demo {SLOT} {RECIPIENT} 2027-03-01 18123 consent/2026-12-19#4"
        with self.assertRaises(RefusalError) as caught:
            entry.serve({"SSH_ORIGINAL_COMMAND": command}, self.paths, self.runner, self.log.append)
        self.assertEqual(caught.exception.reason, "superseded-by-approval")
        self.assertEqual(self.runner.calls, [])


class Drained(Approved):
    def test_a_demo_that_is_not_drained_is_refused_and_nothing_runs(self) -> None:
        self.paths = replace(self.paths, drained_check=lambda slot: False)
        self.refused("not-drained", document(), attempt=ATTEMPT)

    def test_an_unreadable_drain_state_counts_as_not_drained(self) -> None:
        def broken(slot: str) -> bool:
            raise OSError("no sidecar answer")

        self.paths = replace(self.paths, drained_check=broken)
        self.refused("not-drained", document(), attempt=ATTEMPT)

    def test_the_default_reader_refuses_until_a_real_reader_is_wired(self) -> None:
        self.paths = replace(self.paths, drained_check=entry.unread_is_not_drained)
        self.refused("not-drained", document(), attempt=ATTEMPT)


class AnswerLine(Approved):
    """The export's answer names the finished bundle's size and sha256, in a fixed golden line."""

    def test_the_export_answer_line_is_golden(self) -> None:
        import hashlib

        payload = b"ciphertext-for-the-answer"

        def run(argv: Sequence[str], env: Mapping[str, str]) -> int:
            del argv, env
            os.makedirs(os.path.join(self.paths.state_dir, "out"), exist_ok=True)
            out = os.path.join(self.paths.state_dir, "out", "tenant-export-1.tar.age")
            with open(out, "wb") as f:
                f.write(payload)
            return 0

        answers: list[str] = []
        status = entry.serve_approved(
            {"SSH_ORIGINAL_COMMAND": COMMAND},
            self.reader(document()),
            self.paths,
            run,
            self.log.append,
            lambda: NOW,
            answers.append,
        )
        self.assertEqual(0, status)
        digest = hashlib.sha256(payload).hexdigest()
        self.assertEqual(
            [
                "export-finished slot=demo-3 attempt=attempt-0001 "
                f"bundle_size={len(payload)} bundle_sha256={digest}"
            ],
            answers,
        )


class SlotRecordFormat(Approved):
    """The broker's real record (services/broker slotRecords.ts): `demo-N` is the broker's slot N,
    the demo id may be missing, and the file's owner, mode, links and size are checked on the open
    file."""

    def record_path(self) -> str:
        return os.path.join(self.paths.records_dir, entry.SLOT_RECORDS_NAME)

    def golden(self) -> bytes:
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "fixtures", "slot-records.golden.json"), "rb") as handle:
            return handle.read()

    def test_the_real_writers_output_is_read_for_its_slot(self) -> None:
        with open(self.record_path(), "wb") as handle:
            handle.write(self.golden())
        os.chmod(self.record_path(), 0o644)
        record = entry.read_slot_record(self.paths, "demo-3")
        self.assertEqual(record.demo_id, "6f1c2a9e-3b4d-4e8f-9a0b-1c2d3e4f5a6b")
        self.assertEqual(record.port, 4006)

    def test_a_real_writers_slot_without_a_demo_id_refuses_by_name(self) -> None:
        with open(self.record_path(), "wb") as handle:
            handle.write(self.golden())
        os.chmod(self.record_path(), 0o644)
        with self.assertRaises(RefusalError) as caught:
            entry.read_slot_record(self.paths, "demo-4")
        self.assertEqual(caught.exception.reason, "no-demo-id")

    def test_a_missing_demo_id_refuses_by_name_before_the_attempt_is_recorded(self) -> None:
        self.write_record({SLOT: {"port": PORT}})
        self.refused("no-demo-id", document())
        self.assertFalse(os.path.exists(os.path.join(self.paths.state_dir, entry.ATTEMPTS_DIR)))

    def test_a_slot_whose_customer_changed_is_refused_for_the_old_demo_id(self) -> None:
        self.write_record({SLOT: {"demo_id": "new-customer-uuid", "port": PORT}})
        self.refused("wrong-demo", document(demo_id=DEMO_ID))

    def test_a_bare_number_is_not_the_slot_entry(self) -> None:
        self.write_record({"3": {"demo_id": DEMO_ID, "port": PORT}})
        self.refused("no-slot-record", document())

    def test_a_record_without_the_version_is_refused(self) -> None:
        with open(self.record_path(), "w", encoding="utf-8") as handle:
            handle.write(json.dumps({SLOT: {"demo_id": DEMO_ID, "port": PORT}}))
        os.chmod(self.record_path(), 0o644)
        self.refused("no-slot-record", document())

    def test_a_link_in_place_of_the_record_is_refused(self) -> None:
        target = os.path.join(self.root, "elsewhere.json")
        with open(target, "w", encoding="utf-8") as handle:
            json.dump({"version": 1, SLOT: {"demo_id": DEMO_ID, "port": PORT}}, handle)
        os.chmod(target, 0o644)
        os.remove(self.record_path())
        os.symlink(target, self.record_path())
        self.refused("no-slot-record", document())

    def test_a_hard_link_to_the_record_is_refused(self) -> None:
        self.write_record({SLOT: {"demo_id": DEMO_ID, "port": PORT}})
        os.link(self.record_path(), os.path.join(self.root, "second-name.json"))
        self.refused("no-slot-record", document())

    def test_a_record_of_another_account_is_refused(self) -> None:
        self.write_record({SLOT: {"demo_id": DEMO_ID, "port": PORT}})
        other = replace(self.paths, broker_uid=os.getuid() + 1)
        with self.assertRaises(RefusalError) as caught:
            entry.read_slot_record(other, SLOT)
        self.assertEqual(caught.exception.reason, "no-slot-record")

    def test_a_group_or_other_writable_record_is_refused(self) -> None:
        self.write_record({SLOT: {"demo_id": DEMO_ID, "port": PORT}}, mode=0o664)
        self.refused("no-slot-record", document())

    def test_a_record_over_the_size_limit_is_refused(self) -> None:
        self.write_record(
            {SLOT: {"demo_id": DEMO_ID, "port": PORT, "pad": "x" * entry.MAX_SLOT_RECORD_BYTES}}
        )
        self.refused("slot-record-too-big", document())


class RecordChanger(Recorder):
    """A runner that rewrites the slot record during the run, as a broker change would."""

    def __init__(self, write: Callable[[object], None], records: object) -> None:
        super().__init__(status=0)
        self.write = write
        self.records = records

    def __call__(self, argv: Sequence[str], environment: Mapping[str, str]) -> int:
        self.write(self.records)
        return super().__call__(argv, environment)


class LiveColour(Approved):
    """The record's live colour is `a` or `b`; the bundler is told which, and a change during the
    run is refused."""

    def test_a_record_with_no_live_colour_or_another_one_is_refused(self) -> None:
        self.write_record({SLOT: {"demo_id": DEMO_ID, "port": PORT, "colour": "c"}})
        self.refused("no-slot-record", document())

    def test_a_record_with_no_hostname_is_refused(self) -> None:
        self.write_record({SLOT: {"demo_id": DEMO_ID, "port": PORT, "colour": "a", "hostname": ""}})
        self.refused("no-slot-record", document())

    def test_the_bundler_is_told_the_live_hostname_of_the_record(self) -> None:
        self.write_record({SLOT: {"demo_id": DEMO_ID, "port": PORT, "colour": "a"}})
        self.assertEqual(self.send(document()), 0)
        argv = self.runner.calls[-1][0]
        self.assertEqual(argv[argv.index("--live-hostname") + 1], HOSTNAME)

    def test_the_bundler_is_told_the_live_colour_of_the_record(self) -> None:
        self.write_record({SLOT: {"demo_id": DEMO_ID, "port": PORT, "colour": "b"}})
        self.assertEqual(self.send(document()), 0)
        argv = self.runner.calls[-1][0]
        self.assertEqual(argv[argv.index("--live-colour") + 1], "b")

    def test_each_field_changed_after_the_export_refuses_by_name(self) -> None:
        """Demo id, port and colour are each compared after the run: a change to any one refuses."""
        changes = {
            "demo_id": {"demo_id": "new-customer-uuid", "port": PORT, "colour": "a"},
            "port": {"demo_id": DEMO_ID, "port": PORT + 1, "colour": "a"},
            "colour": {"demo_id": DEMO_ID, "port": PORT, "colour": "b"},
            "hostname": {
                "demo_id": DEMO_ID,
                "port": PORT,
                "colour": "a",
                "hostname": "other.example.test",
            },
        }
        for field, changed in changes.items():
            with self.subTest(field=field):
                self.write_record({SLOT: {"demo_id": DEMO_ID, "port": PORT, "colour": "a"}})
                self.runner = RecordChanger(self.write_record, {SLOT: changed})
                with self.assertRaises(RefusalError) as caught:
                    self.send(document())
                self.assertEqual(caught.exception.reason, "record-changed")


class ArchiveWriter(RecordChanger):
    """A bundler that writes its archive, then the record changes as a broker change would."""

    def __init__(self, write: Callable[[object], None], records: object, out_dir: str) -> None:
        super().__init__(write, records)
        self.out_dir = out_dir

    def __call__(self, argv: Sequence[str], environment: Mapping[str, str]) -> int:
        with open(os.path.join(self.out_dir, "bundle-demo-3.tar.age"), "wb") as handle:
            handle.write(b"tenant data")
        return super().__call__(argv, environment)


class ArchiveOnRecordChange(Approved):
    def test_an_archive_written_before_the_record_changes_is_discarded(self) -> None:
        self.write_record({SLOT: {"demo_id": DEMO_ID, "port": PORT, "colour": "a"}})
        out_dir = entry._out_dir(self.paths)
        os.makedirs(out_dir, exist_ok=True)
        self.runner = ArchiveWriter(
            self.write_record, {SLOT: {"demo_id": DEMO_ID, "port": PORT, "colour": "b"}}, out_dir
        )
        with self.assertRaises(RefusalError) as caught:
            self.send(document())
        self.assertEqual(caught.exception.reason, "record-changed")
        self.assertEqual(entry._archives(self.paths), set())


class CommandLine(Approved):
    """The bundler's one command line for an approved export, pinned as a golden line generated by
    running `build_approved_argv` on a fixed request. The approval slug is the request's slot."""

    # The golden line is one argv pinned byte for byte, so it stays on one line.
    GOLDEN = "--grant-lane consented --grant-reference consent/2026-12-19#4 --descriptor /root/export-bundler-state/demo-3.descriptor.json --age-recipient age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq --promotion-recipient age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq --requested-by promotion-controller --delivered-to ops1 --dest-dir /root/export-bundler-state/out --flag-dir /root/export-bundler-state/flags --audit-log /root/export-bundler-state/audit.jsonl --loopback-port 4006 --erasure-date 2026-12-27 --carry-media-files --approval-slug demo-3 --approval-demo-id 6f1c2a9e-3b4d-4e8f-9a0b-1c2d3e4f5a6b --approval-attempt attempt-0001 --approval-promotion promo-2026-12-20a --approval-recipient age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq --live-colour a --live-hostname slot3.example.test"  # noqa: E501

    def test_the_bundler_command_line_is_golden(self) -> None:
        document = entry.ApprovalDocument(
            slug=SLOT,
            demo_id="6f1c2a9e-3b4d-4e8f-9a0b-1c2d3e4f5a6b",
            promotion_id="promo-2026-12-20a",
            attempt_id="attempt-0001",
            consent_record_id="consent/2026-12-19#4",
            consent_recorded_at=NOW,
            approval_id="approval-88",
            approved_at=NOW,
            recipient=RECIPIENT,
            expires_at=NOW,
        )
        request = entry.Request(
            slot=SLOT,
            recipient=RECIPIENT,
            erasure_date="2026-12-27",
            port=4006,
            reference="consent/2026-12-19#4",
            colour="a",
            hostname=HOSTNAME,
        )
        argv = entry.build_approved_argv(entry.Paths(), request, document)
        # The demo host's test pins the same hash (ghost-platform#1561): a change on either side
        # fails both.
        pinned = hashlib.sha256((json.dumps(argv[2:], indent=2) + "\n").encode()).hexdigest()
        self.assertEqual(pinned, PINNED_GOLDEN_SHA256)
        self.assertEqual(" ".join(argv[2:]), self.GOLDEN)
