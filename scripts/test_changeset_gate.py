"""Tests for changeset_gate.py: the rule with no git, then the gate red and green on a real repository."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import changeset_gate  # noqa: E402
from changeset_gate import decide  # noqa: E402

PR = {"EVENT_NAME": "pull_request", "HEAD_REF": "feature/x", "PR_AUTHOR": "someone"}
RELEASE = {"EVENT_NAME": "pull_request", "HEAD_REF": "changeset-release/main", "PR_AUTHOR": "branchleft-release[bot]"}
HETZNER_RELEASE = {"EVENT_NAME": "pull_request", "HEAD_REF": "changeset-release/hetzner-host", "PR_AUTHOR": "branchleft-release[bot]"}


class DecideTest(unittest.TestCase):
    def test_push_passes(self) -> None:
        self.assertTrue(decide({"EVENT_NAME": "push"}, ["scripts/x.py"], []).ok)

    def test_shipped_change_without_changeset_is_red(self) -> None:
        verdict = decide(PR, ["scripts/x.py"], [])
        self.assertFalse(verdict.ok)
        self.assertIn("scripts/x.py", verdict.message)

    def test_shipped_change_with_added_changeset_is_green(self) -> None:
        self.assertTrue(decide(PR, ["scripts/x.py", ".changeset/brave-dogs.md"], [".changeset/brave-dogs.md"]).ok)

    def test_readme_does_not_count_as_a_changeset(self) -> None:
        self.assertFalse(decide(PR, ["scripts/x.py"], [".changeset/README.md"]).ok)

    def test_existing_changeset_does_not_count_unless_added(self) -> None:
        self.assertFalse(decide(PR, ["scripts/x.py", ".changeset/old.md"], []).ok)

    def test_docs_and_markdown_only_pass(self) -> None:
        self.assertTrue(decide(PR, ["docs/a.txt", ".claude/b.json", "README.md", ".github/c.yml"], []).ok)

    def test_release_pull_request_with_version_bump_passes(self) -> None:
        changed = ["package.json", "CHANGELOG.md", ".changeset/gone.md"]
        self.assertTrue(decide(RELEASE, changed, []).ok)

    def test_release_pull_request_with_other_shipped_path_is_red(self) -> None:
        self.assertFalse(decide(RELEASE, ["package.json", "scripts/x.py"], []).ok)

    def test_hetzner_host_release_pull_request_with_version_bump_passes(self) -> None:
        changed = ["hetzner-host/package.json", "hetzner-host/CHANGELOG.md", "hetzner-host/.changeset/gone.md"]
        self.assertTrue(decide(HETZNER_RELEASE, changed, []).ok)

    def test_hetzner_host_release_pull_request_with_other_path_is_red(self) -> None:
        self.assertFalse(decide(HETZNER_RELEASE, ["hetzner-host/package.json", "scripts/x.py"], []).ok)

    def test_hetzner_host_release_pull_request_with_readme_change_is_red(self) -> None:
        self.assertFalse(decide(HETZNER_RELEASE, ["hetzner-host/package.json", "hetzner-host/.changeset/README.md"], []).ok)

    def test_hetzner_host_release_head_from_another_author_is_not_exempt(self) -> None:
        spoof = dict(HETZNER_RELEASE, PR_AUTHOR="someone")
        self.assertFalse(decide(spoof, ["hetzner-host/package.json", "hetzner-host/CHANGELOG.md"], []).ok)

    def test_same_branch_from_another_author_is_not_exempt(self) -> None:
        spoof = dict(RELEASE, PR_AUTHOR="someone")
        self.assertFalse(decide(spoof, ["package.json", "CHANGELOG.md"], []).ok)


class RealRepositoryTest(unittest.TestCase):
    """The gate's git reads, against a repository with a real base and a pull request branch."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repo = Path(directory.name)
        self.git("init", "-q", "-b", "main")
        (self.repo / "scripts").mkdir()
        (self.repo / "scripts" / "x.py").write_text("print(1)\n", encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "base")
        self.git("branch", "base-ref")
        self.git("checkout", "-q", "-b", "pr")
        (self.repo / "scripts" / "x.py").write_text("print(2)\n", encoding="utf-8")

    def git(self, *args: str) -> None:
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
        subprocess.run(["git", "-C", str(self.repo), *identity, *args], check=True, capture_output=True)

    def gate(self) -> int:
        cwd = os.getcwd()
        os.chdir(self.repo)
        try:
            return changeset_gate.main(["--base", "base-ref"])
        finally:
            os.chdir(cwd)

    def test_red_then_green_on_real_git(self) -> None:
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "shipped change")
        with PullRequestEnv(PR):
            self.assertEqual(self.gate(), 1)
            (self.repo / ".changeset").mkdir()
            (self.repo / ".changeset" / "brave-dogs.md").write_text('---\n"x": patch\n---\n\nFix.\n', encoding="utf-8")
            self.git("add", "-A")
            self.git("commit", "-q", "-m", "add changeset")
            self.assertEqual(self.gate(), 0)


class PullRequestEnv:
    """Sets the pull request variables for one block, then restores the environment."""

    def __init__(self, values: dict[str, str]) -> None:
        self.values = values
        self.saved: dict[str, str | None] = {}

    def __enter__(self) -> None:
        for key, value in self.values.items():
            self.saved[key] = os.environ.get(key)
            os.environ[key] = value

    def __exit__(self, *exc: object) -> None:
        for key, value in self.saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


if __name__ == "__main__":
    unittest.main()
