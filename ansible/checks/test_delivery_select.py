"""Tests for the git helpers the release checks share (delivery_select.py).

The helpers are shown on a real temporary repository, because a helper that answers wrongly there
would let a release check read the wrong commit or the wrong files.
"""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

import delivery_select

NULL_COMMIT = "0" * 40
SAMPLE_COMMIT = "0123456789abcdef0123456789abcdef01234567"


def run_git(root: Path, *args: str) -> str:
    """Run one git command in ``root`` with a fixed identity and no signing; return its output."""
    done = subprocess.run(  # noqa: S603
        [  # noqa: S607
            "git",
            "-C",
            str(root),
            "-c",
            "commit.gpgsign=false",
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            *args,
        ],
        capture_output=True,
        check=True,
        stdin=subprocess.DEVNULL,
        text=True,
    )
    return done.stdout.strip()


def commit_files(root: Path, files: dict[str, str], message: str) -> str:
    """Write ``files`` under ``root``, commit them, and return the new commit's id."""
    for name, text in files.items():
        (root / name).write_text(text, encoding="utf-8")
    run_git(root, "add", "--all")
    run_git(root, "commit", "-q", "-m", message)
    return run_git(root, "rev-parse", "HEAD")


class IsCommitTests(unittest.TestCase):
    """A commit id is 40 lowercase hex digits and never the all-zero null commit."""

    def test_forty_lowercase_hex_digits_are_a_commit(self) -> None:
        self.assertTrue(delivery_select.is_commit(SAMPLE_COMMIT))

    def test_anything_else_is_not_a_commit(self) -> None:
        for value in (
            NULL_COMMIT,
            SAMPLE_COMMIT.upper(),
            SAMPLE_COMMIT[:39],
            SAMPLE_COMMIT + "0",
            "g" * 40,
            "",
            "main",
        ):
            with self.subTest(value=value):
                self.assertFalse(delivery_select.is_commit(value))


class GitTests(unittest.TestCase):
    """git returns the standard output of a command that succeeds and refuses one that fails."""

    def test_the_standard_output_of_a_command_is_returned(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run_git(root, "init", "-q")
            self.assertEqual(
                b"true\n", delivery_select.git(root, "rev-parse", "--is-inside-work-tree")
            )

    def test_a_failing_command_raises_selection_error_naming_the_command(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run_git(root, "init", "-q")
            with self.assertRaises(delivery_select.SelectionError) as raised:
                # A full 40-digit id passes --verify unchecked, so a missing branch is the failure.
                delivery_select.git(root, "rev-parse", "--verify", "--quiet", "refs/heads/missing")
        self.assertIn("git rev-parse failed", str(raised.exception))


class ChangedSinceTests(unittest.TestCase):
    """changed_since lists the files that differ between two commits, a rename as two files."""

    def test_the_files_that_differ_are_listed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run_git(root, "init", "-q")
            first = commit_files(root, {"a.txt": "one\n", "b.txt": "two\n"}, "first")
            second = commit_files(root, {"a.txt": "changed\n", "c.txt": "three\n"}, "second")
            changed = delivery_select.changed_since(root, first, second)
        self.assertEqual(["a.txt", "c.txt"], sorted(changed))

    def test_a_rename_is_a_delete_and_an_add(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run_git(root, "init", "-q")
            first = commit_files(root, {"b.txt": "two\n"}, "first")
            run_git(root, "mv", "b.txt", "d.txt")
            second = commit_files(root, {}, "rename")
            changed = delivery_select.changed_since(root, first, second)
        self.assertEqual(["b.txt", "d.txt"], sorted(changed))

    def test_a_commit_git_does_not_hold_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run_git(root, "init", "-q")
            head = commit_files(root, {"a.txt": "one\n"}, "first")
            with self.assertRaises(delivery_select.SelectionError):
                delivery_select.changed_since(root, SAMPLE_COMMIT, head)


if __name__ == "__main__":
    unittest.main()
