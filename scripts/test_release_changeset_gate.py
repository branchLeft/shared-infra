"""Unit tests for scripts/release_changeset_gate.py."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from release_changeset_gate import (  # noqa: E402
    fragment_problem,
    is_fragment,
    missing_fragment_message,
)

DOCKERFILE = "hetzner/edge/Dockerfile"
FRAGMENT = ".release/quiet-owls.md"
VALID = "---\nbump: patch\n---\nCaddy image: a summary.\n"


class IsFragmentTest(unittest.TestCase):
    def test_slug_markdown_is_a_fragment(self) -> None:
        self.assertTrue(is_fragment(FRAGMENT))

    def test_readme_is_not_a_fragment(self) -> None:
        self.assertFalse(is_fragment(".release/README.md"))

    def test_nested_or_other_dir_is_not_a_fragment(self) -> None:
        self.assertFalse(is_fragment(".release/sub/a.md"))
        self.assertFalse(is_fragment("hetzner/.release/a.md"))


class FragmentProblemTest(unittest.TestCase):
    def test_valid_fragment_passes(self) -> None:
        self.assertIsNone(fragment_problem(VALID))

    def test_bump_none_is_a_valid_opt_out(self) -> None:
        self.assertIsNone(fragment_problem("---\nbump: none\n---\nA comment only.\n"))

    def test_missing_front_matter_fails(self) -> None:
        self.assertIsNotNone(fragment_problem("bump: patch\nsummary\n"))

    def test_unclosed_front_matter_fails(self) -> None:
        self.assertIsNotNone(fragment_problem("---\nbump: patch\nsummary\n"))

    def test_unknown_bump_fails(self) -> None:
        self.assertIsNotNone(fragment_problem("---\nbump: huge\n---\nText.\n"))

    def test_extra_front_matter_key_fails(self) -> None:
        text = "---\nbump: patch\nsurface: x\n---\nText.\n"
        self.assertIsNotNone(fragment_problem(text))

    def test_empty_summary_fails(self) -> None:
        self.assertIsNotNone(fragment_problem("---\nbump: minor\n---\n\n  \n"))


class MissingFragmentMessageTest(unittest.TestCase):
    def test_no_surface_change_passes(self) -> None:
        self.assertIsNone(missing_fragment_message(["docs/x.md"], []))

    def test_surface_change_without_fragment_fails(self) -> None:
        self.assertIsNotNone(missing_fragment_message([DOCKERFILE], []))

    def test_surface_change_with_valid_added_fragment_passes(self) -> None:
        self.assertIsNone(missing_fragment_message([DOCKERFILE, FRAGMENT], [FRAGMENT]))

    def test_sibling_of_dockerfile_is_not_the_surface(self) -> None:
        self.assertIsNone(missing_fragment_message(["hetzner/edge/render.ts"], []))

    def test_hetzner_host_change_is_not_this_gate(self) -> None:
        self.assertIsNone(missing_fragment_message(["hetzner-host/src/host.ts"], []))

    def test_fragment_alone_passes_without_surface(self) -> None:
        self.assertIsNone(missing_fragment_message([FRAGMENT], [FRAGMENT]))


if __name__ == "__main__":
    unittest.main()
