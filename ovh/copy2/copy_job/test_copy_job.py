"""Offline tests for the copy-2 job: the nightly copy, the freshness check and the drill.

They run against the in-memory store with made-up data only. They import no
third-party package and contact nothing.
"""

from __future__ import annotations

import datetime
import unittest

import copy_job
from store import MemoryStore, StoreError

SOURCE = "source-bucket"
DEST = "copy-two-bucket"
NOW = datetime.datetime(2026, 12, 20, 3, 0, tzinfo=datetime.UTC)
MADE_UP = copy_job.AGE_HEADER + b"made-up backup, not a tenant's data\n"


def stores(
    *, refuse_puts: bool = False
) -> tuple[MemoryStore, MemoryStore]:
    source = MemoryStore()
    dest = MemoryStore(refuse_puts=refuse_puts)
    return source, dest


class EncryptedOnlyTests(unittest.TestCase):
    def test_an_age_file_with_the_age_header_is_an_encrypted_backup(self) -> None:
        self.assertTrue(copy_job.is_encrypted_backup("a.age", MADE_UP))

    def test_a_plaintext_file_named_age_is_refused(self) -> None:
        self.assertFalse(copy_job.is_encrypted_backup("a.age", b"CREATE TABLE users;"))

    def test_an_encrypted_body_without_the_suffix_is_not_a_backup_file(self) -> None:
        self.assertFalse(copy_job.is_encrypted_backup("a.sql", MADE_UP))


class CopyTests(unittest.TestCase):
    def test_copies_only_encrypted_backup_files_and_skips_other_keys(self) -> None:
        source, dest = stores()
        source.objects[(SOURCE, "2026-12-19.age")] = (MADE_UP, {}, NOW)
        source.objects[(SOURCE, "notes.txt")] = (b"not a backup", {}, NOW)

        report = copy_job.copy_new(source, SOURCE, dest, DEST)

        self.assertTrue(report.ok)
        self.assertEqual(report.copied, ["2026-12-19.age"])
        self.assertIn((DEST, "2026-12-19.age"), dest.objects)
        self.assertNotIn((DEST, "notes.txt"), dest.objects)

    def test_a_plaintext_object_with_the_suffix_is_refused_and_reported(self) -> None:
        source, dest = stores()
        source.objects[(SOURCE, "bad.age")] = (b"plaintext dump", {}, NOW)

        report = copy_job.copy_new(source, SOURCE, dest, DEST)

        self.assertFalse(report.ok)
        self.assertEqual(report.refused, ["bad.age"])
        self.assertNotIn((DEST, "bad.age"), dest.objects)

    def test_an_object_already_in_copy_two_is_not_written_again(self) -> None:
        source, dest = stores()
        source.objects[(SOURCE, "2026-12-19.age")] = (MADE_UP, {}, NOW)
        first = copy_job.copy_new(source, SOURCE, dest, DEST)
        second = copy_job.copy_new(source, SOURCE, dest, DEST)

        self.assertEqual(first.copied, ["2026-12-19.age"])
        self.assertEqual(second.copied, [])
        self.assertEqual(second.already_there, ["2026-12-19.age"])

    def test_the_copy_records_the_sha256_of_the_bytes_it_wrote(self) -> None:
        source, dest = stores()
        source.objects[(SOURCE, "2026-12-19.age")] = (MADE_UP, {}, NOW)
        copy_job.copy_new(source, SOURCE, dest, DEST)

        _, metadata, _ = dest.objects[(DEST, "2026-12-19.age")]
        self.assertEqual(metadata[copy_job.SHA_META], copy_job.sha256_hex(MADE_UP))

    def test_a_refused_write_is_reported_as_a_failure_never_as_success(self) -> None:
        # Sabotage: copy two rejects the writer's credential.
        source, dest = stores(refuse_puts=True)
        source.objects[(SOURCE, "2026-12-19.age")] = (MADE_UP, {}, NOW)

        report = copy_job.copy_new(source, SOURCE, dest, DEST)

        self.assertFalse(report.ok)
        self.assertIn("2026-12-19.age", report.failed)
        self.assertEqual(report.copied, [])

    def test_the_copy_job_never_needs_a_delete_operation(self) -> None:
        # The writer's credential has no delete, so the store contract has none.
        self.assertFalse(hasattr(MemoryStore, "delete_object"))
        self.assertFalse(hasattr(copy_job.BotoStore, "delete_object"))


class FreshnessTests(unittest.TestCase):
    def test_an_empty_copy_two_is_not_fresh(self) -> None:
        _, dest = stores()
        fresh, detail = copy_job.freshness(dest, DEST, NOW)
        self.assertFalse(fresh)
        self.assertIn("no encrypted backup", detail)

    def test_a_copy_two_hours_old_is_fresh(self) -> None:
        _, dest = stores()
        dest.objects[(DEST, "2026-12-20.age")] = (
            MADE_UP,
            {},
            NOW - datetime.timedelta(hours=2),
        )
        fresh, detail = copy_job.freshness(dest, DEST, NOW)
        self.assertTrue(fresh)
        self.assertIn("2026-12-20.age", detail)

    def test_a_copy_older_than_the_limit_is_stale(self) -> None:
        _, dest = stores()
        dest.objects[(DEST, "2026-12-18.age")] = (
            MADE_UP,
            {},
            NOW - datetime.timedelta(hours=37),
        )
        fresh, _ = copy_job.freshness(dest, DEST, NOW)
        self.assertFalse(fresh)

    def test_the_newest_copy_decides_not_the_oldest(self) -> None:
        _, dest = stores()
        dest.objects[(DEST, "old.age")] = (MADE_UP, {}, NOW - datetime.timedelta(days=9))
        dest.objects[(DEST, "new.age")] = (MADE_UP, {}, NOW - datetime.timedelta(hours=1))
        fresh, _ = copy_job.freshness(dest, DEST, NOW)
        self.assertTrue(fresh)


class DrillTests(unittest.TestCase):
    def test_the_drill_passes_on_made_up_data_copied_from_source(self) -> None:
        source, dest = stores()
        source.objects[(SOURCE, "2026-12-19.age")] = (MADE_UP, {}, NOW)
        copy_job.copy_new(source, SOURCE, dest, DEST)

        result = copy_job.drill(dest, DEST)

        self.assertTrue(result.ok, result.detail)
        self.assertEqual(result.key, "2026-12-19.age")

    def test_the_drill_fails_when_the_stored_bytes_no_longer_match_the_record(self) -> None:
        # Sabotage: a copy whose bytes were changed after the write.
        _, dest = stores()
        dest.objects[(DEST, "2026-12-19.age")] = (
            MADE_UP + b"tampered",
            {copy_job.SHA_META: copy_job.sha256_hex(MADE_UP)},
            NOW,
        )
        result = copy_job.drill(dest, DEST)
        self.assertFalse(result.ok)
        self.assertIn("sha256", result.detail)

    def test_the_drill_fails_on_an_empty_copy_two(self) -> None:
        _, dest = stores()
        self.assertFalse(copy_job.drill(dest, DEST).ok)

    def test_the_drill_runs_a_decrypt_step_when_one_is_given(self) -> None:
        source, dest = stores()
        source.objects[(SOURCE, "2026-12-19.age")] = (MADE_UP, {}, NOW)
        copy_job.copy_new(source, SOURCE, dest, DEST)

        seen: list[bytes] = []

        def decrypt(body: bytes) -> bytes:
            seen.append(body)
            return b"CREATE TABLE posts;"

        result = copy_job.drill(dest, DEST, decrypt=decrypt)

        self.assertTrue(result.ok, result.detail)
        self.assertEqual(seen, [MADE_UP])

    def test_a_decrypt_step_that_returns_nothing_fails_the_drill(self) -> None:
        source, dest = stores()
        source.objects[(SOURCE, "2026-12-19.age")] = (MADE_UP, {}, NOW)
        copy_job.copy_new(source, SOURCE, dest, DEST)

        result = copy_job.drill(dest, DEST, decrypt=lambda _body: b"")
        self.assertFalse(result.ok)


class SelfTestTests(unittest.TestCase):
    def test_the_selftest_runs_copy_check_and_drill_on_made_up_data(self) -> None:
        self.assertEqual(copy_job.selftest(NOW), 0)

    def test_the_cli_copy_exits_non_zero_when_the_writer_is_refused(self) -> None:
        # Sabotage through the command line: a dead writer credential.
        source = MemoryStore()
        source.objects[(SOURCE, "2026-12-19.age")] = (MADE_UP, {}, NOW)
        code = copy_job.run_copy(source, SOURCE, MemoryStore(refuse_puts=True), DEST)
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
