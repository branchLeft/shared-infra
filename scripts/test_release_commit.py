"""Tests for release_commit.py: the commit-building logic, with no network."""

from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import release_commit  # noqa: E402
from release_commit import (  # noqa: E402
    Change,
    ReleaseCommitError,
    check_made_commit,
    commit_payload,
    local_changes,
    parse_raw_diff,
    tree_entries,
    upload_blob,
)

BLOB_A = "a" * 40
BLOB_B = "b" * 40
ZERO = "0" * 40


def record(src_mode: str, dst_mode: str, dst_sha: str, status: str, path: str) -> bytes:
    return f":{src_mode} {dst_mode} {ZERO} {dst_sha} {status}\0{path}\0".encode()


class ParseRawDiffTest(unittest.TestCase):
    def test_modify_add_and_delete(self) -> None:
        raw = (
            record("100644", "100644", BLOB_A, "M", "packages/x/package.json")
            + record("000000", "100644", BLOB_B, "A", "packages/x/CHANGELOG.md")
            + record("100644", "000000", ZERO, "D", ".changeset/gone.md")
        )
        self.assertEqual(
            parse_raw_diff(raw),
            [
                Change("packages/x/package.json", "100644", BLOB_A),
                Change("packages/x/CHANGELOG.md", "100644", BLOB_B),
                Change(".changeset/gone.md", "100644", None),
            ],
        )

    def test_empty_diff_has_no_changes(self) -> None:
        self.assertEqual(parse_raw_diff(b""), [])

    def test_submodule_entry_is_refused(self) -> None:
        raw = record("000000", "160000", BLOB_A, "A", "vendor/sub")
        with self.assertRaises(ReleaseCommitError):
            parse_raw_diff(raw)

    def test_symlink_is_kept(self) -> None:
        raw = record("000000", "120000", BLOB_A, "A", "link")
        self.assertEqual(parse_raw_diff(raw), [Change("link", "120000", BLOB_A)])


def blob_id(content: bytes) -> str:
    """The full id git, and so GitHub, gives a blob with this content."""
    return hashlib.sha1(b"blob %d\0" % len(content) + content, usedforsecurity=False).hexdigest()


class RealRepositoryTest(unittest.TestCase):
    """The ids come from git itself: made-up 40-character ids hid an abbreviated one."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repo = Path(directory.name)
        self.git("init", "-q")
        (self.repo / "package.json").write_text('{"version": "0.1.0"}\n', encoding="utf-8")
        (self.repo / "gone.md").write_text("a changeset\n", encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "base")
        (self.repo / "package.json").write_text('{"version": "0.1.1"}\n', encoding="utf-8")
        (self.repo / "CHANGELOG.md").write_text("## 0.1.1\n", encoding="utf-8")
        (self.repo / "gone.md").unlink()

    def git(self, *args: str) -> None:
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
        subprocess.run(["git", "-C", str(self.repo), *identity, *args], check=True, capture_output=True)

    def test_each_changed_file_uploads_under_the_full_id_github_answers_with(self) -> None:
        def api(token: str, method: str, path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
            return 201, {"sha": blob_id(release_commit.base64.b64decode(body["content"]))}

        changes, _tree = local_changes(str(self.repo))
        written = [change for change in changes if change.blob is not None]
        self.assertEqual([change.path for change in written], ["CHANGELOG.md", "package.json"])
        with mock.patch.object(release_commit, "api", api):
            for change in written:
                sent = upload_blob("token", "/repos/o/r", str(self.repo), str(change.blob))
                self.assertEqual(sent, blob_id((self.repo / change.path).read_bytes()))


class PayloadTest(unittest.TestCase):
    def test_payload_names_no_author_or_committer(self) -> None:
        payload = commit_payload("chore: version packages", "t" * 40, "p" * 40)
        self.assertEqual(
            payload,
            {"message": "chore: version packages", "tree": "t" * 40, "parents": ["p" * 40]},
        )
        self.assertNotIn("author", payload)
        self.assertNotIn("committer", payload)

    def test_deletion_is_a_null_sha_entry(self) -> None:
        entries = tree_entries([Change(".changeset/gone.md", "100644", None)])
        self.assertEqual(
            entries,
            [{"path": ".changeset/gone.md", "mode": "100644", "type": "blob", "sha": None}],
        )


class CheckMadeCommitTest(unittest.TestCase):
    TREE = "c" * 40

    def reply(self, tree: str = TREE, verified: object = True) -> dict[str, object]:
        return {
            "sha": "d" * 40,
            "tree": {"sha": tree},
            "verification": {"verified": verified, "reason": "valid"},
        }

    def test_verified_matching_commit_is_returned(self) -> None:
        self.assertEqual(check_made_commit(self.reply(), self.TREE), "d" * 40)

    def test_unverified_commit_is_refused(self) -> None:
        with self.assertRaises(ReleaseCommitError):
            check_made_commit(self.reply(verified=False), self.TREE)

    def test_tree_mismatch_is_refused(self) -> None:
        with self.assertRaises(ReleaseCommitError):
            check_made_commit(self.reply(tree="e" * 40), self.TREE)


if __name__ == "__main__":
    unittest.main()
