"""Tests for push_carry_branch.py: every refusal stops before the first GitHub write.

A fake command runner answers git status and records each gh call, so a refusal test can assert
that no GitHub write happened. Each refusal test changes one thing in an otherwise good carry.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import cast

import push_carry_branch as tool

VERSION = "0.2.2"
BASE = "0123456789abcdef0123456789abcdef01234567"
COMMIT = "fedcba9876543210fedcba9876543210fedcba98"
ROLE = "ansible/roles/broker_deploy/"
MAIN = ROLE + "defaults/main.yml"
ARCHIVE = ROLE + "files/releases/0.2.2/broker-bundle-0.2.2.tar.gz"
NOTES = ROLE + "files/releases/0.2.2/notes.yml"
WORKFLOW = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "broker-carry.yml"


def sha(data: bytes) -> str:
    """Return the sha256 hex digest of the bytes."""
    return hashlib.sha256(data).hexdigest()


def status(*entries: bytes) -> bytes:
    """Return git status --porcelain=v1 -z output for the given entries."""
    return b"".join(entry + b"\0" for entry in entries)


def make_bundle(
    source: Path, files: dict[str, bytes], manifest: dict[str, str] | None = None
) -> str:
    """Write the files and a manifest.json under source; return the manifest's sha256."""
    for path, data in files.items():
        target = source / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    if manifest is None:
        manifest = {path: sha(data) for path, data in files.items()}
    raw = json.dumps(manifest, sort_keys=True, indent=2).encode("utf-8") + b"\n"
    source.mkdir(parents=True, exist_ok=True)
    (source / "manifest.json").write_bytes(raw)
    return sha(raw)


class FakeGitHub:
    """A stand-in for the command runner: it answers git status and records each gh call."""

    def __init__(
        self,
        git_status: bytes = b"",
        create_ok: bool = True,
        reset_ok: bool = True,
        git_ok: bool = True,
        commit_ok: bool = True,
        reply: bytes | None = None,
    ) -> None:
        self.git_status = git_status
        self.create_ok = create_ok
        self.reset_ok = reset_ok
        self.git_ok = git_ok
        self.commit_ok = commit_ok
        self.reply = reply
        self.gh_calls: list[tuple[str, ...]] = []
        self.graphql: dict[str, object] = {}

    def __call__(self, args: Sequence[str], stdin: bytes | None, cwd: Path) -> tool.Outcome:
        """Answer one command: git status from the fixture, gh calls from the flags given."""
        if args[0] == "git":
            return tool.Outcome(ok=self.git_ok, stdout=self.git_status)
        self.gh_calls.append(tuple(args))
        if "graphql" in args:
            self.graphql = json.loads(stdin or b"{}")
            good = {"data": {"createCommitOnBranch": {"commit": {"oid": COMMIT}}}}
            body = self.reply if self.reply is not None else json.dumps(good).encode("utf-8")
            return tool.Outcome(ok=self.commit_ok, stdout=body)
        if "POST" in args:
            return tool.Outcome(ok=self.create_ok, stdout=b"{}")
        return tool.Outcome(ok=self.reset_ok, stdout=b"{}")

    def additions(self) -> list[dict[str, str]]:
        """Return the file additions of the createCommitOnBranch input."""
        file_changes = cast(dict[str, object], commit_input(self.graphql)["fileChanges"])
        return cast(list[dict[str, str]], file_changes["additions"])


def commit_input(graphql: dict[str, object]) -> dict[str, object]:
    """Return the createCommitOnBranch input from a recorded GraphQL request."""
    variables = cast(dict[str, object], graphql["variables"])
    return cast(dict[str, object], variables["input"])


class CarryTestCase(unittest.TestCase):
    """Gives each test an empty workspace directory of its own."""

    def setUp(self) -> None:
        """Create a temporary workspace that is removed after the test."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def push_refused(
        self,
        reason: str,
        github: FakeGitHub,
        *,
        version: str = VERSION,
        repo: str = tool.REPO,
        base_sha: str = BASE,
        manifest_sha256: str,
        source: Path,
    ) -> None:
        """Assert push refuses with the reason and made no gh call."""
        with self.assertRaises(tool.RefusedError) as caught:
            tool.push(version, repo, base_sha, manifest_sha256, source, github)
        self.assertEqual(caught.exception.reason, reason)
        self.assertEqual(github.gh_calls, [])


class PushTests(CarryTestCase):
    """The push subcommand: the happy path, the branch reset, and each refusal."""

    def setUp(self) -> None:
        """Make a good carry bundle in the workspace."""
        super().setUp()
        self.source = self.root / "carry-in"
        self.good = {MAIN: b"pin\n", ARCHIVE: b"bundle bytes\n"}
        self.manifest_sha = make_bundle(self.source, self.good)

    def test_push_makes_one_commit_on_the_branch(self) -> None:
        """A good bundle: the branch is created at the base, then one commit is made on it."""
        github = FakeGitHub()
        branch, commit = tool.push(VERSION, tool.REPO, BASE, self.manifest_sha, self.source, github)
        self.assertEqual((branch, commit), ("broker-carry-0.2.2", COMMIT))
        self.assertEqual(
            github.gh_calls,
            [
                (
                    "gh",
                    "api",
                    "--method",
                    "POST",
                    f"repos/{tool.REPO}/git/refs",
                    "-f",
                    "ref=refs/heads/broker-carry-0.2.2",
                    "-f",
                    f"sha={BASE}",
                ),
                ("gh", "api", "graphql", "--input", "-"),
            ],
        )
        request = commit_input(github.graphql)
        branch_input = cast(dict[str, object], request["branch"])
        message_input = cast(dict[str, object], request["message"])
        self.assertEqual(request["expectedHeadOid"], BASE)
        self.assertEqual(branch_input["branchName"], "broker-carry-0.2.2")
        self.assertEqual(
            message_input["headline"],
            "broker_deploy: carry broker 0.2.2 (Refs branchLeft/workspace#5159)",
        )
        self.assertEqual(
            [(item["path"], base64.b64decode(item["contents"])) for item in github.additions()],
            sorted(self.good.items()),
        )

    def test_existing_branch_is_reset_to_the_base(self) -> None:
        """When the branch exists, the create fails and the branch is reset to the base, forced."""
        github = FakeGitHub(create_ok=False)
        tool.push(VERSION, tool.REPO, BASE, self.manifest_sha, self.source, github)
        self.assertEqual(
            github.gh_calls[1],
            (
                "gh",
                "api",
                "--method",
                "PATCH",
                f"repos/{tool.REPO}/git/refs/heads/broker-carry-0.2.2",
                "-f",
                f"sha={BASE}",
                "-F",
                "force=true",
            ),
        )
        self.assertEqual(github.gh_calls[2], ("gh", "api", "graphql", "--input", "-"))

    def test_version_not_major_minor_patch_refuses(self) -> None:
        """A version with a suffix is refused before anything is read or written."""
        self.push_refused(
            "version_not_major_minor_patch",
            FakeGitHub(),
            version="0.2.2-rc1",
            manifest_sha256=self.manifest_sha,
            source=self.source,
        )

    def test_base_sha_malformed_refuses(self) -> None:
        """A base commit that is not 40 lower-case hex digits is refused."""
        self.push_refused(
            "base_sha_malformed",
            FakeGitHub(),
            base_sha=BASE.upper(),
            manifest_sha256=self.manifest_sha,
            source=self.source,
        )

    def test_manifest_digest_malformed_refuses(self) -> None:
        """A manifest digest that is not 64 lower-case hex digits is refused before any read."""
        self.push_refused(
            "manifest_digest_malformed",
            FakeGitHub(),
            manifest_sha256="ABC",
            source=self.source,
        )

    def test_manifest_malformed_refuses(self) -> None:
        """A manifest that names no file is refused, even when its own digest matches."""
        empty = make_bundle(self.source, {}, manifest={})
        self.push_refused(
            "manifest_malformed", FakeGitHub(), manifest_sha256=empty, source=self.source
        )

    # The three refusals below come after the first GitHub write was attempted, so they assert
    # which calls were made, not that none was: the branch is never committed to.

    def test_branch_write_failed_refuses(self) -> None:
        """When both the create and the reset of the branch fail, no commit is attempted."""
        github = FakeGitHub(create_ok=False, reset_ok=False)
        with self.assertRaises(tool.RefusedError) as caught:
            tool.push(VERSION, tool.REPO, BASE, self.manifest_sha, self.source, github)
        self.assertEqual(caught.exception.reason, "branch_write_failed")
        self.assertEqual([call[3] for call in github.gh_calls], ["POST", "PATCH"])

    def test_commit_failed_refuses(self) -> None:
        """When GitHub refuses the commit, the run stops with commit_failed."""
        github = FakeGitHub(commit_ok=False)
        with self.assertRaises(tool.RefusedError) as caught:
            tool.push(VERSION, tool.REPO, BASE, self.manifest_sha, self.source, github)
        self.assertEqual(caught.exception.reason, "commit_failed")
        self.assertEqual(github.gh_calls[-1], ("gh", "api", "graphql", "--input", "-"))

    def test_commit_reply_malformed_refuses(self) -> None:
        """A commit reply without a 40-character commit id is refused."""
        github = FakeGitHub(reply=b'{"data": {}}')
        with self.assertRaises(tool.RefusedError) as caught:
            tool.push(VERSION, tool.REPO, BASE, self.manifest_sha, self.source, github)
        self.assertEqual(caught.exception.reason, "commit_reply_malformed")
        self.assertEqual(github.gh_calls[-1], ("gh", "api", "graphql", "--input", "-"))

    def test_repo_differs_refuses(self) -> None:
        """A repository other than shared-infra is refused."""
        self.push_refused(
            "repo_differs",
            FakeGitHub(),
            repo="branchLeft/ghost-platform",
            manifest_sha256=self.manifest_sha,
            source=self.source,
        )

    def test_manifest_digest_differs_refuses(self) -> None:
        """A manifest whose bytes do not hash to the digest the first job passed is refused."""
        self.push_refused(
            "manifest_digest_differs",
            FakeGitHub(),
            manifest_sha256="0" * 64,
            source=self.source,
        )

    def test_file_digest_differs_refuses(self) -> None:
        """A file whose bytes differ from the digest the manifest names is refused."""
        make_bundle(
            self.source, self.good, manifest={MAIN: sha(b"other"), ARCHIVE: sha(b"bundle bytes\n")}
        )
        self.push_refused(
            "file_digest_differs",
            FakeGitHub(),
            manifest_sha256=self.manifest_sha_of_current(),
            source=self.source,
        )

    def manifest_sha_of_current(self) -> str:
        """Return the sha256 of the manifest.json now on disk."""
        return sha((self.source / "manifest.json").read_bytes())

    def test_extra_file_not_named_refuses(self) -> None:
        """A file in the directory that the manifest does not name is refused."""
        (self.source / ROLE / "extra.yml").write_bytes(b"not in the manifest\n")
        self.push_refused(
            "file_set_differs",
            FakeGitHub(),
            manifest_sha256=self.manifest_sha,
            source=self.source,
        )

    def test_manifest_file_missing_on_disk_refuses(self) -> None:
        """A path the manifest names but the directory lacks is refused."""
        (self.source / ARCHIVE).unlink()
        self.push_refused(
            "file_set_differs",
            FakeGitHub(),
            manifest_sha256=self.manifest_sha,
            source=self.source,
        )

    def test_path_outside_role_in_manifest_refuses(self) -> None:
        """A manifest path outside the broker_deploy role is refused."""
        other = make_bundle(self.source, {}, manifest={"ansible/roles/other/x.yml": sha(b"x")})
        self.push_refused(
            "path_outside_role", FakeGitHub(), manifest_sha256=other, source=self.source
        )

    def test_absolute_path_in_manifest_refuses(self) -> None:
        """An absolute path in the manifest is refused as unsafe."""
        other = make_bundle(self.source, {}, manifest={"/" + MAIN: sha(b"x")})
        self.push_refused("path_unsafe", FakeGitHub(), manifest_sha256=other, source=self.source)

    def test_dotdot_path_in_manifest_refuses(self) -> None:
        """A '..' part in a manifest path is refused as unsafe."""
        other = make_bundle(self.source, {}, manifest={ROLE + "../x.yml": sha(b"x")})
        self.push_refused("path_unsafe", FakeGitHub(), manifest_sha256=other, source=self.source)

    def test_symlink_in_directory_refuses(self) -> None:
        """A symbolic link in the directory is refused, though the manifest does not name it."""
        target = self.source / "target.txt"
        target.write_bytes(b"x")
        (self.source / ROLE).mkdir(parents=True, exist_ok=True)
        os.symlink(target, self.source / ROLE / "link.yml")
        self.push_refused(
            "symlink_refused",
            FakeGitHub(),
            manifest_sha256=self.manifest_sha,
            source=self.source,
        )


class CollectTests(CarryTestCase):
    """The collect subcommand: the carry's own changes are handed over, anything else refuses."""

    def make_tree(self) -> None:
        """Write the three files a good carry changes into the workspace."""
        for path, data in ((MAIN, b"pin\n"), (ARCHIVE, b"bundle\n"), (NOTES, b"notes\n")):
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_bytes(data)

    def test_collect_hands_over_only_the_carried_files(self) -> None:
        """Modified, added and untracked role files are copied, with a manifest of their digests."""
        self.make_tree()
        out = self.root / "out"
        github = FakeGitHub(
            status(b" M " + MAIN.encode(), b"A  " + ARCHIVE.encode(), b"?? " + NOTES.encode())
        )
        manifest_sha256 = tool.collect(self.root, out, github)
        raw = (out / "manifest.json").read_bytes()
        self.assertEqual(sha(raw), manifest_sha256)
        self.assertEqual(
            json.loads(raw),
            {MAIN: sha(b"pin\n"), ARCHIVE: sha(b"bundle\n"), NOTES: sha(b"notes\n")},
        )
        self.assertEqual((out / MAIN).read_bytes(), b"pin\n")
        self.assertEqual(github.gh_calls, [])

    def test_collect_then_push_uses_the_collected_digest(self) -> None:
        """The digest collect prints is the one push checks, so the two jobs agree."""
        self.make_tree()
        out = self.root / "out"
        manifest_sha256 = tool.collect(
            self.root,
            out,
            FakeGitHub(status(b" M " + MAIN.encode())),
        )
        github = FakeGitHub()
        tool.push(VERSION, tool.REPO, BASE, manifest_sha256, out, github)
        self.assertEqual(github.gh_calls[-1], ("gh", "api", "graphql", "--input", "-"))

    def test_deletion_refuses(self) -> None:
        """A deleted file is refused, and nothing is copied."""
        self.make_tree()
        self.collect_refused("deletion_refused", status(b" D " + MAIN.encode()))

    def test_status_unreadable_refuses(self) -> None:
        """When git status cannot be read, collect refuses rather than guess at the changes."""
        self.make_tree()
        github = FakeGitHub(git_ok=False)
        with self.assertRaises(tool.RefusedError) as caught:
            tool.collect(self.root, self.root / "out", github)
        self.assertEqual(caught.exception.reason, "status_unreadable")
        self.assertEqual(github.gh_calls, [])

    def test_unknown_status_refuses(self) -> None:
        """A status code the carry never writes, such as an unmerged one, is refused."""
        self.make_tree()
        self.collect_refused("status_refused", status(b"UU " + MAIN.encode()))

    def test_rename_refuses(self) -> None:
        """A rename is refused: its old name in the next field would be read as a path."""
        self.make_tree()
        renamed = b"R  " + NOTES.encode() + b"\0" + MAIN.encode()
        self.collect_refused("rename_refused", status(renamed))

    def test_no_change_refuses(self) -> None:
        """A carry that changed nothing is refused."""
        self.make_tree()
        self.collect_refused("no_change", b"")

    def test_path_outside_role_refuses(self) -> None:
        """A change outside the broker_deploy role is refused."""
        other = self.root / "ansible/roles/other/x.yml"
        other.parent.mkdir(parents=True, exist_ok=True)
        other.write_bytes(b"x")
        self.collect_refused("path_outside_role", status(b" M ansible/roles/other/x.yml"))

    def test_symlink_in_role_refuses(self) -> None:
        """An untracked symbolic link under the role is refused, not followed."""
        self.make_tree()
        os.symlink(self.root / MAIN, self.root / ROLE / "link.yml")
        self.collect_refused("symlink_refused", status(b"?? " + ROLE.encode() + b"link.yml"))

    def collect_refused(self, reason: str, git_status: bytes) -> None:
        """Assert collect refuses with the reason, copies nothing and touches no GitHub endpoint."""
        github = FakeGitHub(git_status)
        out = self.root / "out"
        with self.assertRaises(tool.RefusedError) as caught:
            tool.collect(self.root, out, github)
        self.assertEqual(caught.exception.reason, reason)
        self.assertFalse(out.exists())
        self.assertEqual(github.gh_calls, [])


class WorkflowTests(unittest.TestCase):
    """Reads the workflow as text: the job split and what each job may hold."""

    def setUp(self) -> None:
        """Read the workflow file."""
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_no_schedule_no_app_secret_no_pull_request_create(self) -> None:
        """No schedule trigger, no App secret or token step, and no gh pr create."""
        self.assertNotIn("schedule:", self.text)
        self.assertNotIn("BROKER_CARRY_APP", self.text)
        self.assertNotIn("create-github-app-token", self.text)
        self.assertNotIn("gh pr create", self.text)

    def test_only_the_push_job_holds_contents_write(self) -> None:
        """Only the push job grants contents: write, and it runs only on main after carry."""
        blocks: dict[str, str] = {}
        current = ""
        in_jobs = False
        for line in self.text.splitlines():
            if line == "jobs:":
                in_jobs = True
                continue
            if not in_jobs:
                continue
            header = re.match(r"^  ([A-Za-z_-]+):\s*$", line)
            if header:
                current = header.group(1)
                blocks[current] = ""
            else:
                blocks[current] += line + "\n"
        self.assertEqual(set(blocks), {"carry", "push"})
        self.assertNotIn("contents: write", blocks["carry"])
        self.assertIn("contents: write", blocks["push"])
        self.assertIn("needs: carry", blocks["push"])
        self.assertIn("github.ref == 'refs/heads/main'", blocks["push"])


if __name__ == "__main__":
    unittest.main()
