"""Unit tests for scripts/hetzner_host_release_tag.py. The GitHub calls are replaced by fakes."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import hetzner_host_release_tag as release_tag  # noqa: E402
from hetzner_host_release_tag import ReleaseError, decide  # noqa: E402

SHA = "a" * 40
OTHER = "b" * 40
RELEASE_PULL = {
    "head": {"ref": "changeset-release/hetzner-host", "repo": {"full_name": "branchLeft/shared-infra"}},
    "base": {"ref": "main", "repo": {"full_name": "branchLeft/shared-infra"}},
    "merged_at": "2026-12-19T10:00:00Z",
    "merge_commit_sha": SHA,
}
APP_TAGGER = {"name": "branchleft-release[bot]", "email": "1+branchleft-release[bot]@users.noreply.github.com"}


class DecideTest(unittest.TestCase):
    def test_release_merge_cuts_the_package_tag(self) -> None:
        self.assertEqual(decide([RELEASE_PULL], SHA, "0.5.1", False, 0).tag, "hetzner-host-v0.5.1")

    def test_ordinary_merge_cuts_nothing(self) -> None:
        self.assertFalse(decide([RELEASE_PULL], OTHER, "0.5.1", False, 0).cut)
        self.assertFalse(decide([], SHA, "0.5.1", False, 0).cut)

    def test_fork_branch_with_the_release_name_does_not_count(self) -> None:
        fork = json.loads(json.dumps(RELEASE_PULL))
        fork["head"]["repo"]["full_name"] = "someone/shared-infra"
        self.assertFalse(decide([fork], SHA, "0.5.1", False, 0).cut)

    def test_unmerged_pull_request_does_not_count(self) -> None:
        unmerged = dict(RELEASE_PULL, merged_at=None)
        self.assertFalse(decide([unmerged], SHA, "0.5.1", False, 0).cut)

    def test_pending_changesets_refuse(self) -> None:
        with self.assertRaisesRegex(ReleaseError, "pending"):
            decide([RELEASE_PULL], SHA, "0.5.1", False, 1)

    def test_existing_tag_refuses(self) -> None:
        with self.assertRaisesRegex(ReleaseError, "already exists"):
            decide([RELEASE_PULL], SHA, "0.5.1", True, 0)

    def test_non_plain_version_refuses(self) -> None:
        with self.assertRaisesRegex(ReleaseError, "not plain"):
            decide([RELEASE_PULL], SHA, "0.5.1-rc.1", False, 0)


class CutTest(unittest.TestCase):
    def _root(self, version: str) -> Path:
        directory = Path(tempfile.mkdtemp())
        (directory / "hetzner-host").mkdir(parents=True)
        (directory / "hetzner-host/package.json").write_text(json.dumps({"version": version}))
        return directory

    def _run(self, *, head: str = SHA, tag: str = "hetzner-host-v0.5.1", version: str = "0.5.1",
             tagger: dict[str, str] = APP_TAGGER, calls: list[tuple[str, str]] | None = None) -> None:
        calls = calls if calls is not None else []

        def fake_api(method: str, endpoint: str, fields: dict[str, str]) -> object:
            calls.append((method, endpoint))
            if endpoint.endswith("/pulls"):
                return [RELEASE_PULL]
            if endpoint.endswith("/git/tags") and method == "POST":
                return {"sha": "t" * 40}
            if endpoint.endswith("/git/tags/" + "t" * 40):
                return {"tagger": tagger}
            if endpoint.endswith("/git/refs") and method == "POST":
                return {}
            raise AssertionError(endpoint)

        root = self._root(version)
        with mock.patch.object(release_tag, "checkout_head", return_value=head), \
             mock.patch.object(release_tag, "tag_exists", return_value=False), \
             mock.patch.object(release_tag, "gh_api", side_effect=fake_api):
            release_tag.cut("branchLeft/shared-infra", SHA, tag, root)

    def test_cut_creates_tag_and_ref_once(self) -> None:
        calls: list[tuple[str, str]] = []
        self._run(calls=calls)
        self.assertIn(("POST", "repos/branchLeft/shared-infra/git/refs"), calls)

    def test_tag_that_disagrees_with_package_json_refuses(self) -> None:
        calls: list[tuple[str, str]] = []
        with self.assertRaisesRegex(ReleaseError, "not the tag package.json names"):
            self._run(tag="hetzner-host-v0.5.2", calls=calls)
        self.assertNotIn(("POST", "repos/branchLeft/shared-infra/git/tags"), calls)

    def test_checkout_not_at_sha_refuses(self) -> None:
        with self.assertRaisesRegex(ReleaseError, "checkout HEAD"):
            self._run(head=OTHER)

    def test_non_app_tagger_creates_no_ref(self) -> None:
        calls: list[tuple[str, str]] = []
        with self.assertRaisesRegex(ReleaseError, "tagger is not"):
            self._run(tagger={"name": "someone", "email": "x@example.com"}, calls=calls)
        self.assertNotIn(("POST", "repos/branchLeft/shared-infra/git/refs"), calls)


if __name__ == "__main__":
    unittest.main()
