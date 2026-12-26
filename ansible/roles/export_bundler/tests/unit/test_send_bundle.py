"""The demo server's `send-bundle`, `discard-bundle` and the seven-day sweep: the finished bundle's
delivery, its refusals, and its clean-up. Off by default (SEND_ENABLED is False); a test turns it on
in its own scratch tree. The stream goes to a pipe the test reads.
"""

from __future__ import annotations

import datetime
import json
import os
import unittest
from dataclasses import replace
from unittest import mock

import export_entry as entry
from export_entry import RefusalError
from test_export_entry import Scratch

PROMOTION = "promo-0001"
ATTEMPT = "attempt-0001"
SLOT = "demo-3"
NOW = datetime.datetime(2026, 12, 20, 11, 0, tzinfo=datetime.UTC)
EXPIRES = "2026-12-21T10:00:00Z"
FINISHED = "2026-12-20T10:30:00Z"
PAYLOAD = b"age-encryption.org/v1\n" + b"ciphertext" * 90
HOSTNAME = "slot3.example.test"
DEMO_ID = "11111111-2222-4333-8444-555555555555"


def _at(text: str) -> datetime.datetime:
    return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.UTC)


class SendFixture(Scratch):
    def setUp(self) -> None:
        super().setUp()
        # The broker's records directory and uid are the scratch tree's own: on a CI runner there
        # is no broker account to look up, and the slot record is read from the records directory.
        records_dir = os.path.join(self.root, "records")
        os.mkdir(records_dir, 0o755)
        self.paths = replace(
            self.paths,
            send_enabled=True,
            records_dir=records_dir,
            broker_uid=os.getuid(),
        )
        os.makedirs(f"{self.paths.state_dir}/out", mode=0o700)
        slots = f"{self.paths.records_dir}/{entry.SLOT_RECORDS_NAME}"
        with open(slots, "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "version": entry.SLOT_RECORDS_VERSION,
                    SLOT: {"colour": "a", "hostname": HOSTNAME, "demo_id": DEMO_ID, "port": 18123},
                },
                handle,
            )
        os.chmod(slots, 0o600)

    def make_bundle(
        self,
        *,
        attempt: str = ATTEMPT,
        promotion: str = PROMOTION,
        expires: str = EXPIRES,
        finished: str = FINISHED,
        data: bytes = PAYLOAD,
    ) -> str:
        """A finished bundle in out/, and the record the approved export leaves beside it."""
        bundle = f"{self.paths.state_dir}/out/{SLOT}-export-{attempt}.tar.age"
        with open(bundle, "wb") as handle:
            handle.write(data)
        size, sha = entry._digest_file(bundle)
        entry._write_record(
            entry._finished_path(self.paths, attempt),
            {
                "state": "finished",
                "slot": SLOT,
                "promotion_id": promotion,
                "demo_id": DEMO_ID,
                "attempt": attempt,
                "bundle": bundle,
                "bundle_size": size,
                "bundle_sha256": sha,
                "expires_at": expires,
                "finished_at": finished,
            },
            create=True,
        )
        return bundle

    def send(
        self, command: str, *, now: datetime.datetime = NOW, reader_open: bool = True
    ) -> tuple[int, bytes]:
        read_end, write_end = os.pipe()
        if not reader_open:
            os.close(read_end)
        try:
            status = entry.serve_send(
                {"SSH_ORIGINAL_COMMAND": command},
                self.paths,
                write_end,
                self.log.append,
                lambda: now,
            )
        finally:
            os.close(write_end)
        received = b""
        if reader_open:
            while chunk := os.read(read_end, 65536):
                received += chunk
            os.close(read_end)
        return status, received

    def send_command(self, promotion: str = PROMOTION, attempt: str = ATTEMPT) -> str:
        return f"send-bundle {SLOT} {promotion} {attempt}"

    def refused(self, command: str, reason: str, *, now: datetime.datetime = NOW) -> None:
        with self.assertRaises(RefusalError) as caught:
            self.send(command, now=now)
        self.assertEqual(reason, caught.exception.reason)


class OffByDefault(Scratch):
    def test_the_verb_is_off_until_it_is_switched_on(self) -> None:
        self.assertIs(False, entry.Paths().send_enabled)
        r, w = os.pipe()
        try:
            with self.assertRaises(RefusalError) as caught:
                entry.serve_send(
                    {"SSH_ORIGINAL_COMMAND": f"send-bundle {SLOT} {PROMOTION} {ATTEMPT}"},
                    self.paths,
                    w,
                    self.log.append,
                    lambda: NOW,
                )
        finally:
            os.close(r)
            os.close(w)
        self.assertEqual("not-enabled", caught.exception.reason)


class SendTheBundle(SendFixture):
    def test_the_finished_bundle_is_written_to_the_reader_byte_for_byte(self) -> None:
        self.make_bundle()
        status, received = self.send(self.send_command())
        self.assertEqual(entry.EXIT_EXPORTED, status)
        self.assertEqual(PAYLOAD, received)

    def test_another_promotion_is_refused_and_nothing_is_sent(self) -> None:
        self.make_bundle()
        self.refused(self.send_command(promotion="promo-0002"), "wrong-promotion")

    def test_another_attempt_with_no_finished_bundle_is_refused(self) -> None:
        self.make_bundle()
        self.refused(self.send_command(attempt="attempt-0002"), "no-finished-bundle")

    def test_an_attempt_that_has_not_finished_is_refused(self) -> None:
        self.refused(self.send_command(), "no-finished-bundle")

    def test_an_expired_approval_is_refused(self) -> None:
        self.make_bundle(expires="2026-12-20T10:45:00Z")
        self.refused(self.send_command(), "expired")

    def test_a_reader_that_closes_early_ends_the_send_and_keeps_the_bundle_for_a_retry(
        self,
    ) -> None:
        bundle = self.make_bundle()
        with self.assertRaises(RefusalError) as caught:
            self.send(self.send_command(), reader_open=False)
        self.assertEqual("reader-closed", caught.exception.reason)
        self.assertTrue(os.path.exists(bundle))
        status, received = self.send(self.send_command())
        self.assertEqual(PAYLOAD, received)
        self.assertEqual(entry.EXIT_EXPORTED, status)

    def test_a_send_can_be_asked_again_until_the_bundle_is_discarded(self) -> None:
        self.make_bundle()
        self.assertEqual(PAYLOAD, self.send(self.send_command())[1])
        self.assertEqual(PAYLOAD, self.send(self.send_command())[1])

    def test_a_demo_reopened_since_the_export_is_never_sent(self) -> None:
        self.make_bundle()
        slots = f"{self.paths.records_dir}/{entry.SLOT_RECORDS_NAME}"
        with open(slots, "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "version": entry.SLOT_RECORDS_VERSION,
                    SLOT: {
                        "colour": "a",
                        "hostname": HOSTNAME,
                        "demo_id": "99999999-2222-4333-8444-555555555555",
                        "port": 18123,
                    },
                },
                handle,
            )
        self.refused(self.send_command(), "demo-changed")

    def test_a_transfer_that_takes_no_bytes_for_the_idle_limit_ends(self) -> None:
        self.make_bundle(data=b"x" * (4 * 1024 * 1024))
        read_end, write_end = os.pipe()  # the reader never reads, so the pipe fills
        try:
            with mock.patch.object(entry, "IDLE_SECONDS", 0.2):
                with self.assertRaises(RefusalError) as caught:
                    entry.serve_send(
                        {"SSH_ORIGINAL_COMMAND": self.send_command()},
                        self.paths,
                        write_end,
                        self.log.append,
                        lambda: NOW,
                    )
        finally:
            os.close(read_end)
            os.close(write_end)
        self.assertEqual("transfer-timeout", caught.exception.reason)

    def test_a_transfer_longer_than_its_limit_ends(self) -> None:
        self.make_bundle(data=b"x" * (4 * 1024 * 1024))
        read_end, write_end = os.pipe()
        try:
            with mock.patch.object(entry, "TRANSFER_SECONDS", 0.0):
                with self.assertRaises(RefusalError) as caught:
                    entry.serve_send(
                        {"SSH_ORIGINAL_COMMAND": self.send_command()},
                        self.paths,
                        write_end,
                        self.log.append,
                        lambda: NOW,
                    )
        finally:
            os.close(read_end)
            os.close(write_end)
        self.assertEqual("transfer-timeout", caught.exception.reason)

    def test_a_bundle_that_changed_on_disk_is_refused(self) -> None:
        bundle = self.make_bundle()
        with open(bundle, "r+b") as handle:
            handle.write(b"X")
        with self.assertRaises(RefusalError) as caught:
            self.send(self.send_command())
        self.assertEqual("bundle-changed", caught.exception.reason)


class CleanUp(SendFixture):
    def discard(self, promotion: str = PROMOTION, attempt: str = ATTEMPT) -> int:
        return entry.discard_bundle(
            {"SSH_ORIGINAL_COMMAND": f"discard-bundle {SLOT} {promotion} {attempt}"},
            self.paths,
            self.log.append,
            lambda: NOW,
        )

    def test_discarding_after_promoted_deletes_the_bundle_and_the_send_is_refused_after(
        self,
    ) -> None:
        bundle = self.make_bundle()
        self.assertEqual(entry.EXIT_EXPORTED, self.discard())
        self.assertFalse(os.path.exists(bundle))
        self.refused(self.send_command(), "no-finished-bundle")

    def test_discarding_after_a_final_failure_deletes_the_bundle(self) -> None:
        bundle = self.make_bundle()
        self.discard()
        self.assertFalse(os.path.exists(bundle))

    def test_discarding_again_is_harmless(self) -> None:
        self.make_bundle()
        self.discard()
        self.assertEqual(entry.EXIT_EXPORTED, self.discard())

    def test_discarding_another_promotion_is_refused_and_deletes_nothing(self) -> None:
        bundle = self.make_bundle()
        with self.assertRaises(RefusalError) as caught:
            self.discard(promotion="promo-0002")
        self.assertEqual("wrong-promotion", caught.exception.reason)
        self.assertTrue(os.path.exists(bundle))

    def test_the_seven_day_sweep_runs_from_its_own_entry_and_deletes_the_bundle(self) -> None:
        bundle = self.make_bundle(finished="2026-12-12T10:00:00Z")
        self.assertEqual(entry.EXIT_EXPORTED, entry.sweep_main(self.paths, NOW))
        self.assertFalse(os.path.exists(bundle))


class AnswerAndExpiry(SendFixture):
    def test_the_send_answer_line_is_golden_and_comes_before_the_first_byte(self) -> None:
        import hashlib

        self.make_bundle()
        answers: list[str] = []
        read_end, write_end = os.pipe()
        try:
            entry.serve_send(
                {"SSH_ORIGINAL_COMMAND": self.send_command()},
                self.paths,
                write_end,
                self.log.append,
                lambda: NOW,
                answers.append,
            )
        finally:
            os.close(write_end)
        received = os.read(read_end, 1 << 20)
        os.close(read_end)
        digest = hashlib.sha256(PAYLOAD).hexdigest()
        self.assertEqual(
            [
                f"send-bundle slot={SLOT} attempt={ATTEMPT} "
                f"bundle_size={len(PAYLOAD)} bundle_sha256={digest}"
            ],
            answers,
        )
        self.assertEqual(PAYLOAD, received)

    def test_the_expiry_comes_from_the_finished_record_and_send_reads_no_approval(self) -> None:
        import inspect

        self.assertNotIn("stdin", inspect.signature(entry.serve_send).parameters)
        self.make_bundle(expires="2026-12-20T10:45:00Z")
        self.refused(self.send_command(), "expired")


if __name__ == "__main__":
    unittest.main()
