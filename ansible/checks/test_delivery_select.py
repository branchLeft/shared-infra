"""Tests for the choice of Molecule shards of a delivery run (delivery_select.py).

See test_delivery_select.comments.md, block 1.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import check_delivery
import ci_select
import delivery_select

ROOT = Path(__file__).resolve().parents[2]

# One role, one pattern and one document that exist on the real tree, named once.
ROLE_FILE = "ansible/roles/ci_login/tasks/main.yml"
PATTERN_FILE = "ansible/patterns/files_and_units/README.md"
DOCUMENT = "docs/ansible-handbook.md"
COMMENT_ONLY = "ansible/playbooks/demo1.yml"


def real_shards() -> list[dict[str, str]]:
    """Return the shards of the real tree, listed by the program the workflow runs."""
    return delivery_select.listed_shards(ROOT)


FULL = "\n".join(delivery_select.FULL_DIRECTORIES)


class ChooseTest(unittest.TestCase):
    """What the pull request rules, applied to the diff since the base, ask the delivery to run."""

    shards: list[dict[str, str]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.shards = real_shards()

    def choose(self, *changed: str) -> delivery_select.Selection:
        return delivery_select.choose(list(changed), self.shards, ROOT)

    def test_a_role_change_selects_that_role_and_nothing_wider(self) -> None:
        selection = self.choose(ROLE_FILE)
        self.assertTrue(selection.run_shards)
        self.assertIn("roles/ci_login", selection.directories)
        self.assertLess(len(selection.directories), 10)

    def test_a_pattern_change_selects_that_pattern(self) -> None:
        selection = self.choose(PATTERN_FILE)
        self.assertTrue(selection.run_shards)
        self.assertIn("patterns/files_and_units", selection.directories)

    def test_a_document_or_comment_only_change_selects_no_shard(self) -> None:
        for path in (DOCUMENT, COMMENT_ONLY):
            with self.subTest(path=path):
                selection = self.choose(path)
                self.assertFalse(selection.run_shards)
                # The reusable workflow still lists its shards, so the globs stay full.
                self.assertEqual(delivery_select.FULL_DIRECTORIES, selection.directories)

    def test_a_change_to_the_harness_or_the_lock_selects_every_shard(self) -> None:
        for path in ("ansible/harness/run_harness.py", "ansible/requirements.txt"):
            with self.subTest(path=path):
                selection = self.choose(path)
                self.assertTrue(selection.run_shards)
                self.assertEqual(delivery_select.FULL_DIRECTORIES, selection.directories)

    def test_a_change_to_the_delivery_caller_or_this_program_selects_every_shard(self) -> None:
        for path in delivery_select.EVERY_SHARD:
            with self.subTest(path=path):
                selection = self.choose(DOCUMENT, path)
                self.assertTrue(selection.run_shards)
                self.assertEqual(delivery_select.FULL_DIRECTORIES, selection.directories)

    def test_an_unknown_file_under_ansible_selects_every_shard(self) -> None:
        selection = self.choose("ansible/new_kind_of_file.cfg")
        self.assertTrue(selection.run_shards)
        self.assertEqual(delivery_select.FULL_DIRECTORIES, selection.directories)

    def test_a_change_only_to_the_skeleton_selects_no_delivery_shard(self) -> None:
        # The delivery's globs (roles/*, patterns/*) never matched the skeleton, so it is not
        # a shard the delivery ran before this program either.
        selection = self.choose("ansible/role_skeleton/tasks/main.yml")
        self.assertFalse(selection.run_shards)

    def test_every_selected_directory_is_one_the_reusable_workflow_accepts(self) -> None:
        for path in (ROLE_FILE, PATTERN_FILE):
            for name in self.choose(path).directories:
                self.assertRegex(name, delivery_select.DIRECTORY.pattern)
                self.assertTrue((ROOT / "ansible" / name).is_dir(), name)

    def test_the_full_directories_are_the_globs_the_delivery_checker_pins(self) -> None:
        self.assertEqual(
            list(delivery_select.FULL_DIRECTORIES), list(check_delivery.ROLE_DIRECTORIES)
        )


class SabotageTest(unittest.TestCase):
    """The guards above go red when the selection is broken, so they are not blind."""

    def guard_role_change_runs_its_shard(self) -> None:
        """The guard: a role change must select that role.

        See test_delivery_select.comments.md, block 3.

        Raises:
            AssertionError: the role change selected nothing.
        """
        shards = real_shards()
        selection = delivery_select.choose([ROLE_FILE], shards, ROOT)
        if "roles/ci_login" not in selection.directories or not selection.run_shards:
            message = "a role change selected nothing"
            raise AssertionError(message)

    def test_the_guard_passes_on_the_real_selection(self) -> None:
        self.guard_role_change_runs_its_shard()

    def test_the_guard_fails_when_the_selection_selects_nothing(self) -> None:
        with mock.patch.object(ci_select, "select", lambda *_: []):
            with self.assertRaises(AssertionError):
                self.guard_role_change_runs_its_shard()

    def test_the_guard_fails_when_the_selection_forgets_the_role(self) -> None:
        def only_patterns(
            _event: str, _changed: object, shards: list[dict[str, str]], _root: Path
        ) -> list[dict[str, str]]:
            return [shard for shard in shards if shard["kind"] != "role"]

        with mock.patch.object(ci_select, "select", only_patterns):
            with self.assertRaises(AssertionError):
                self.guard_role_change_runs_its_shard()


class CommentOnlyEditTest(unittest.TestCase):
    """A lint setting edited only in comments or blank lines does not run every shard.

    ``.ansible-lint`` and ``.yamllint`` are read by every shard, so a real change to either runs
    every shard. Left to the path alone, a one-word edit to a comment did too, and the delivery
    queued about 80 container jobs for a change no shard can see.
    """

    PLAIN = "# note\nprofile: production\nstrict: true\nwarn_list:\n  - yaml[line-length]\n"

    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.git("init", "-q", "-b", "main")

    def git(self, *args: str) -> str:
        done = subprocess.run(  # noqa: S603
            ["git", "-C", str(self.root), *args],  # noqa: S607
            capture_output=True,
            check=True,
            text=True,
            env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull},
        )
        return done.stdout

    def commit(self, text: str | None, name: str = ".ansible-lint") -> str:
        if text is None:
            self.git("rm", "-q", "--ignore-unmatch", name)
        else:
            (self.root / name).write_text(text, encoding="utf-8")
            self.git("add", "-A")
        self.git(
            "-c", "user.name=t", "-c", "user.email=t@example.test",
            "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "c",
        )  # fmt: skip
        return self.git("rev-parse", "HEAD").strip()

    def judged(self, before: str | None, after: str | None, name: str = ".ansible-lint") -> bool:
        base = self.commit(before, name)
        sha = self.commit(after, name)
        return delivery_select.is_comment_only_edit(self.root, base, sha, name)

    def test_a_comment_or_blank_line_edit_is_not_a_change(self) -> None:
        edited = self.PLAIN.replace("# note", "# a different note\n\n    # indented")
        self.assertTrue(self.judged(self.PLAIN, edited))

    def test_a_setting_edit_is_a_change(self) -> None:
        self.assertFalse(self.judged(self.PLAIN, self.PLAIN.replace("true", "false")))

    def test_a_setting_added_removed_or_moved_is_a_change(self) -> None:
        self.assertFalse(self.judged(self.PLAIN, self.PLAIN + "skip_list: []\n"))
        self.assertFalse(self.judged(self.PLAIN, self.PLAIN.replace("strict: true\n", "")))
        lines = self.PLAIN.splitlines()
        self.assertFalse(self.judged(self.PLAIN, "\n".join([lines[0], lines[2], lines[1]]) + "\n"))

    def test_a_setting_commented_out_is_a_change(self) -> None:
        self.assertFalse(
            self.judged(self.PLAIN, self.PLAIN.replace("strict: true", "# strict: true"))
        )

    def test_a_file_that_appears_or_disappears_is_a_change(self) -> None:
        self.assertFalse(self.judged(None, self.PLAIN))
        self.assertFalse(self.judged(self.PLAIN, None))

    def test_a_block_scalar_or_open_quote_cannot_be_shown_and_counts_as_a_change(self) -> None:
        block = "key: |\n  text\n  # content\n"
        self.assertFalse(self.judged(block, block.replace("# content", "# other")))
        quoted = "key: 'one\n# content\n  two'\n"
        self.assertFalse(self.judged(quoted, quoted.replace("# content", "# other")))

    def test_an_indentation_edit_is_a_change(self) -> None:
        nested = "rules:\n  line-length:\n    max: 160\n"
        self.assertFalse(self.judged(nested, nested.replace("    max", "      max")))
        self.assertFalse(self.judged(nested, nested.replace("    max", "\tmax")))

    def test_an_open_double_quote_or_escaped_quote_counts_as_a_change(self) -> None:
        opened = 'key: "one\n# content\n  two"\n'
        self.assertFalse(self.judged(opened, opened.replace("# content", "# other")))
        escaped = 'key: "a\\"b\n# content\n  c\\""\n'
        self.assertFalse(self.judged(escaped, escaped.replace("# content", "# other")))

    def test_each_quote_guard_refuses_on_its_own(self) -> None:
        # Same indentation on every line, so the plain-scalar rule cannot be what refuses.
        cases = {
            "odd double quote": 'a: "one\nb: two"\n',
            "odd single quote": "a: 'one\nb: two'\n",
            "escaped double quote that balances the count": 'a: "p\\"q\nb: r\\""\n',
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                self.assertIsNone(delivery_select.settings_lines(text))

    def test_plain_settings_are_read_without_comments_or_blank_lines(self) -> None:
        text = "# c\n\nrules:\n  # d\n  line-length:\n    max: 160  \n"
        expected = ["rules:", "  line-length:", "    max: 160"]
        self.assertEqual(expected, delivery_select.settings_lines(text))

    def test_a_blank_line_inside_a_plain_scalar_is_a_change(self) -> None:
        plain = "key: one\n  two\n"
        self.assertFalse(self.judged(plain, "key: one\n\n  two\n"))
        self.assertFalse(self.judged(plain, "key: one\n# note\n  two\n"))

    def test_text_that_is_not_utf8_counts_as_a_change(self) -> None:
        base = self.commit(self.PLAIN)
        (self.root / ".ansible-lint").write_bytes(b"strict: true\n# \xfe\n")
        self.git("add", "-A")
        self.git(
            "-c", "user.name=t", "-c", "user.email=t@example.test",
            "-c", "commit.gpgsign=false", "commit", "-q", "-m", "bad",
        )  # fmt: skip
        sha = self.git("rev-parse", "HEAD").strip()
        name = ".ansible-lint"
        self.assertFalse(delivery_select.is_comment_only_edit(self.root, base, sha, name))

    def test_only_the_two_lint_settings_are_judged(self) -> None:
        other = "ansible/harness/run_harness.py"
        changed = [".ansible-lint", other]
        with mock.patch.object(delivery_select, "is_comment_only_edit", lambda *_args: True):
            kept = delivery_select.without_comment_only_edits(self.root, "x", "y", changed)
        self.assertEqual([other], kept)

    def test_an_unreadable_commit_keeps_the_file_as_changed(self) -> None:
        kept = delivery_select.without_comment_only_edits(
            self.root, "e" * 40, "f" * 40, [".ansible-lint"]
        )
        self.assertEqual([".ansible-lint"], kept)


class GitTest(unittest.TestCase):
    """The two git reads, on a repository made here."""

    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.shas: list[str] = []
        self.git("init", "-q", "-b", "main")
        for number, name in enumerate(("a", "b with space", "c")):
            (self.root / name).write_text(str(number), encoding="utf-8")
            self.git("add", "-A")
            self.git(
                "-c", "user.name=t", "-c", "user.email=t@example.test",
                "-c", "commit.gpgsign=false", "commit", "-q", "-m", name,
            )  # fmt: skip
            self.shas.append(self.git("rev-parse", "HEAD").strip())

    def git(self, *args: str) -> str:
        done = subprocess.run(  # noqa: S603
            ["git", "-C", str(self.root), *args],  # noqa: S607
            capture_output=True,
            check=True,
            text=True,
            env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull},
        )
        return done.stdout

    def test_the_history_is_newest_first(self) -> None:
        self.assertEqual(self.shas[::-1], delivery_select.history_of(self.root, self.shas[2]))

    def test_the_diff_lists_every_file_between_the_base_and_the_push(self) -> None:
        names = delivery_select.changed_since(self.root, self.shas[0], self.shas[2])
        self.assertEqual(["b with space", "c"], sorted(names))

    def test_an_unknown_commit_raises(self) -> None:
        with self.assertRaises(delivery_select.SelectionError):
            delivery_select.history_of(self.root, "e" * 40)
        with self.assertRaises(delivery_select.SelectionError):
            delivery_select.changed_since(self.root, "e" * 40, self.shas[2])
