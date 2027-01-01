"""Tests for release_record.py: parsing, grouping, rendering, and a gather over a local repo."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from release_record import (
    Changeset,
    Entry,
    gather,
    parse_changeset,
    parse_hosts,
    parse_subject,
    path_matches,
    render,
)

GIT_ENV_ARGS = [
    "-c",
    "user.name=test",
    "-c",
    "user.email=test@example.invalid",
    "-c",
    "commit.gpgsign=false",
]


def _entry(pr: int | None, title: str, summary: str, touched: set[str]) -> Entry:
    return Entry(pr, title, Changeset((), summary), frozenset(touched))


class ParseChangesetTests(unittest.TestCase):
    def test_reads_bumps_and_summary(self) -> None:
        text = '---\n"@branchleft/x": patch\n---\n\nThe edge now reloads.\nSecond line.\n'
        changeset = parse_changeset(text)
        self.assertEqual(changeset.bumps, (("@branchleft/x", "patch"),))
        self.assertEqual(changeset.summary, "The edge now reloads.\nSecond line.")

    def test_empty_front_matter_is_a_release_free_change(self) -> None:
        changeset = parse_changeset("---\n---\n\nDocs only.\n")
        self.assertEqual(changeset.bumps, ())
        self.assertEqual(changeset.summary, "Docs only.")

    def test_missing_front_matter_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            parse_changeset("No front matter here.\n")

    def test_unclosed_front_matter_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            parse_changeset('---\n"@x": patch\nno closing fence\n')

    def test_bad_front_matter_line_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            parse_changeset("---\njust words\n---\nbody\n")


class ParseSubjectTests(unittest.TestCase):
    def test_squash_subject_gives_number_and_title(self) -> None:
        self.assertEqual(parse_subject("Fix the edge reload (#101)"), (101, "Fix the edge reload"))

    def test_merge_subject_keeps_its_text_as_title(self) -> None:
        subject = "Merge pull request #12 from owner/branch"
        self.assertEqual(parse_subject(subject), (12, subject))

    def test_plain_subject_has_no_number(self) -> None:
        self.assertEqual(parse_subject("Direct commit"), (None, "Direct commit"))


class HostMappingTests(unittest.TestCase):
    def test_parses_host_to_paths(self) -> None:
        hosts = parse_hosts('{"edge1": ["hetzner/edge/", "sites/sites.ts"]}')
        self.assertEqual(hosts, {"edge1": ("hetzner/edge/", "sites/sites.ts")})

    def test_refuses_a_non_object(self) -> None:
        with self.assertRaises(ValueError):
            parse_hosts('["edge1"]')

    def test_refuses_a_non_list_of_paths(self) -> None:
        with self.assertRaises(ValueError):
            parse_hosts('{"edge1": "hetzner/edge/"}')


class PathMatchTests(unittest.TestCase):
    def test_directory_pattern_matches_below_it_only_by_segment(self) -> None:
        self.assertTrue(path_matches("hetzner/edge/render.ts", "hetzner/edge/"))
        self.assertFalse(path_matches("hetzner/edgeX/render.ts", "hetzner/edge/"))

    def test_file_pattern_matches_exact_path_only(self) -> None:
        self.assertTrue(path_matches("sites/sites.ts", "sites/sites.ts"))
        self.assertFalse(path_matches("old/sites/sites.ts", "sites/sites.ts"))


class RenderTests(unittest.TestCase):
    def test_flat_list_keeps_merge_order_and_pr_numbers(self) -> None:
        entries = [
            _entry(11, "First change", "Edge reloads on a site change.", {"sites/sites.ts"}),
            _entry(None, "Second change", "", {"mail/x"}),
        ]
        text = render(entries, "a..b")
        self.assertIn("# Release record: a..b", text)
        self.assertLess(text.index("First change (#11)"), text.index("Second change"))
        self.assertIn("  Edge reloads on a site change.", text)
        self.assertIn("(no summary given)", text)

    def test_empty_range_says_so(self) -> None:
        self.assertIn("No changesets in this range.", render([], "a..b"))

    def test_grouped_entry_lands_under_each_host_and_untied_last(self) -> None:
        entries = [
            _entry(1, "Both hosts", "Shared.", {"sites/sites.ts", "mail/x"}),
            _entry(2, "Edge only", "Edge.", {"hetzner/edge/render.ts"}),
            _entry(3, "Nothing matched", "Lone.", {"README.md"}),
        ]
        hosts = {"edge1": ("hetzner/edge/", "sites/sites.ts"), "mail1": ("mail/",)}
        text = render(entries, "a..b", hosts)
        self.assertLess(text.index("## edge1"), text.index("## mail1"))
        self.assertLess(text.index("## mail1"), text.index("## Not tied to a host"))
        edge = text[text.index("## edge1") : text.index("## mail1")]
        mail = text[text.index("## mail1") : text.index("## Not tied to a host")]
        untied = text[text.index("## Not tied to a host") :]
        self.assertIn("Both hosts", edge)
        self.assertIn("Edge only", edge)
        self.assertIn("Both hosts", mail)
        self.assertNotIn("Edge only", mail)
        self.assertIn("Nothing matched", untied)


class GatherTests(unittest.TestCase):
    """Gather over a local repository built in a temporary directory: no network."""

    def _git(self, repo: Path, *args: str) -> str:
        done = subprocess.run(  # noqa: S603 - argv is fixed, no shell
            ["git", *GIT_ENV_ARGS, "-C", str(repo), *args],  # noqa: S607 - fixed git argv
            capture_output=True,
            text=True,
            check=True,
        )
        return done.stdout.strip()

    def _commit_files(self, repo: Path, files: dict[str, str | None], message: str) -> None:
        for path, content in files.items():
            target = repo / path
            if content is None:
                self._git(repo, "rm", "-q", path)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            self._git(repo, "add", path)
        self._git(repo, "commit", "-q", "-m", message)

    def test_gathers_changesets_in_merge_order_with_pr_numbers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._git(repo, "init", "-q", "-b", "main")
            self._commit_files(repo, {"base.txt": "base\n"}, "Base commit")
            base = self._git(repo, "rev-parse", "HEAD")

            # Squash-merged pull request 11 adds a changeset and touches the edge.
            self._commit_files(
                repo,
                {
                    ".changeset/a.md": '---\n"@x/y": patch\n---\n\nEdge reloads.\n',
                    "hetzner/edge/render.ts": "one\n",
                },
                "Add edge reload (#11)",
            )
            # A commit with no changeset contributes no entry.
            self._commit_files(repo, {"notes.txt": "plain\n"}, "Plain commit (#12)")

            # Pull request 13 is a merge commit from a feature branch that adds a changeset.
            self._git(repo, "checkout", "-q", "-b", "feature")
            self._commit_files(
                repo,
                {".changeset/b.md": "---\n---\n\nMail host only.\n", "mail/x": "m\n"},
                "Feature commit",
            )
            self._git(repo, "checkout", "-q", "main")
            self._git(
                repo,
                "merge",
                "-q",
                "--no-ff",
                "-m",
                "Merge pull request #13 from owner/feature",
                "feature",
            )

            entries = gather(repo, base, "HEAD")
            self.assertEqual([e.pr for e in entries], [11, 13])
            self.assertEqual(entries[0].title, "Add edge reload")
            self.assertEqual(entries[0].changeset.summary, "Edge reloads.")
            self.assertEqual(entries[1].changeset.summary, "Mail host only.")
            self.assertIn("hetzner/edge/render.ts", entries[0].touched)
            self.assertNotIn(".changeset/a.md", entries[0].touched)

            text = render(entries, f"{base}..HEAD")
            self.assertIn("Add edge reload (#11)", text)
            self.assertIn("- Merge pull request #13 from owner/feature\n", text)
