"""The orphan sweep: earlier runs' empty probe buckets are removed; nothing else is touched."""

from __future__ import annotations

import unittest

import probe
from probe_s3 import S3Error, VersionRef

LIVE = "zz-probe-a-r2a1"
ORPHAN_EMPTY = "zz-probe-b-r51943075886a1"
ORPHAN_FULL = "zz-probe-c-r9a1"
ORPHAN_UNLISTABLE = "zz-probe-a-r8a1"
OTHER = "customer-bucket"
NOT_PROBE = "zz-probe-b-notarun"


class Admin:
    def __init__(self, names: list[str]) -> None:
        self.names = names
        self.deleted: list[str] = []

    def list_buckets(self) -> list[str]:
        return list(self.names)

    def list_versions(self, bucket: str) -> list[VersionRef]:
        if bucket == ORPHAN_UNLISTABLE:
            raise S3Error("AccessDenied", "", 403)
        if bucket == ORPHAN_FULL:
            return [VersionRef("k", "v1")]
        return []

    def delete_bucket(self, bucket: str) -> None:
        self.deleted.append(bucket)


class Sweep(unittest.TestCase):
    def run_sweep(self, admin: Admin) -> list[str]:
        return probe.sweep_orphans(admin, in_state={LIVE})

    def test_an_empty_earlier_run_bucket_is_removed(self) -> None:
        admin = Admin([LIVE, ORPHAN_EMPTY])
        notes = self.run_sweep(admin)
        self.assertEqual([ORPHAN_EMPTY], admin.deleted)
        self.assertEqual([], notes)

    def test_a_non_empty_orphan_is_reported_and_kept(self) -> None:
        admin = Admin([ORPHAN_FULL])
        notes = self.run_sweep(admin)
        self.assertEqual([], admin.deleted)
        self.assertTrue(any(ORPHAN_FULL in note for note in notes))

    def test_an_unlistable_orphan_is_reported_and_kept(self) -> None:
        admin = Admin([ORPHAN_UNLISTABLE])
        notes = self.run_sweep(admin)
        self.assertEqual([], admin.deleted)
        self.assertTrue(any(ORPHAN_UNLISTABLE in note for note in notes))

    def test_names_outside_the_exact_pattern_are_never_touched(self) -> None:
        admin = Admin([OTHER, NOT_PROBE])
        notes = self.run_sweep(admin)
        self.assertEqual([], admin.deleted)
        self.assertEqual([], notes)


if __name__ == "__main__":
    unittest.main()
