"""Tests for the choice of lint legs. See lint_select.md."""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from io import StringIO
from pathlib import Path
from unittest import mock

import ci_select
import lint_select

ROOT = Path(__file__).resolve().parents[2]
EVERY = list(lint_select.PARTS)
NO_ROLE_TESTS = ["static", "checks", "rest", "slow"]

# (what changed, the paths, the legs a pull request runs)
TABLE: tuple[tuple[str, list[str], list[str]], ...] = (
    ("a role", ["ansible/roles/pull_trigger/tasks/main.yml"], EVERY),
    ("a role's README", ["ansible/roles/storage_gateway/README.md"], EVERY),
    ("a pattern", ["ansible/patterns/typed_module/library/x.py"], EVERY),
    ("a check", ["ansible/checks/check_pins.py"], EVERY),
    ("a tool", ["ansible/tools/host_look.py"], EVERY),
    ("a playbook", ["ansible/playbooks/ops1.yml"], EVERY),
    ("the lock", ["ansible/requirements.txt"], EVERY),
    ("a hetzner file", ["hetzner/provision/x.service"], EVERY),
    ("the address plan", ["hetzner-host/addressPlan.ts"], EVERY),
    ("the site list", ["sites/sites.ts"], EVERY),
    ("a mail runbook", ["mail/RUNBOOK-mx1-provision.md"], EVERY),
    ("the lint config", [".ansible-lint"], EVERY),
    ("this workflow", [".github/workflows/ansible.yml"], EVERY),
    ("the release workflow", [".github/workflows/release.yml"], EVERY),
    ("a new top-level place", ["newdir/x"], EVERY),
    ("a new top-level file", ["package.json"], EVERY),
    ("a top-level page", ["README.md"], NO_ROLE_TESTS),
    ("a docs page", ["docs/RELEASING.md"], NO_ROLE_TESTS),
    ("another workflow and a script", [".github/workflows/ci.yml", "scripts/x.py"], NO_ROLE_TESTS),
    ("a release fragment", [".release/x.md"], NO_ROLE_TESTS),
    ("a page beside a role", ["README.md", "ansible/roles/ci_jump/tasks/main.yml"], EVERY),
    ("nothing at all", [], EVERY),
)

DOCSTRING = re.compile(r'\A(?:\s|#[^\n]*\n)*"""(?:.*?)"""', re.DOTALL)
PLACES = r"(?:scripts|docs|\.release|\.github)"
NAMED = re.compile(rf"(?<![\w./-]){PLACES}(?:/[\w.-]+)+")
JOINED = re.compile(rf"""((?:/\s*["']{PLACES}["']\s*)(?:/\s*["'][\w.-]+["']\s*)*)""")
PAGE = re.compile(
    r"""(?:REPO|ROOT|REPOSITORY|REPO_ROOT|parents\[[0-9]\])\s*/\s*["']([\w.-]+\.md)"""
)


def named_unread(text: str, root: Path) -> set[str]:
    """Return the existing paths a source names that ``lint_select`` calls unread."""
    text = ci_select.without_comments_for_links(DOCSTRING.sub("", text, count=1))
    found = {match.group(0).rstrip(".") for match in NAMED.finditer(text)}
    for match in JOINED.finditer(text):
        found.add("/".join(re.findall(r"""["']([^"']+)["']""", match.group(1))))
    found |= set(PAGE.findall(text))
    return {p for p in found if lint_select.read_by_no_role_test(p) and (root / p).exists()}


def role_test_sources(root: Path) -> list[Path]:
    """Return what the role unit test legs run: the tests, their support and the tools they name."""
    ansible = root / "ansible"
    found = [*ansible.glob("roles/*/tests/**/*.py"), *ansible.glob("patterns/*/tests/**/*.py")]
    found += ansible.glob("tests/**/*.py")
    tools = [p for p in ansible.glob("tools/*.py") if not p.name.startswith("test_")]
    added = True
    while added:
        text = "\n".join(p.read_text(encoding="utf-8") for p in found)
        named = [p for p in tools if p not in found and re.search(rf"\b{p.stem}\b", text)]
        found += named
        added = bool(named)
    return sorted(found)


class LintPartsTest(unittest.TestCase):
    def test_a_pull_request_runs_the_legs_the_table_says(self) -> None:
        for label, paths, expected in TABLE:
            with self.subTest(row=label):
                self.assertEqual(expected, lint_select.lint_parts("pull_request", paths, True))

    def test_every_other_event_and_an_unknown_diff_run_every_leg(self) -> None:
        for event in ("merge_group", "schedule", "workflow_dispatch", "push", ""):
            with self.subTest(event=event):
                self.assertEqual(EVERY, lint_select.lint_parts(event, ["README.md"], True))
        self.assertEqual(EVERY, lint_select.lint_parts("pull_request", None, True))

    def test_the_switch_off_runs_every_leg_for_every_row(self) -> None:
        for label, paths, _ in TABLE:
            with self.subTest(row=label):
                self.assertEqual(EVERY, lint_select.lint_parts("pull_request", paths, False))

    def test_the_program_prints_the_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            changed = Path(tmp) / "changed"
            changed.write_bytes(b"README.md\0docs/a.md\0")
            args = ["--event", "pull_request", "--changed-file", str(changed), "--by-path", "true"]
            with mock.patch("sys.stdout", new_callable=StringIO) as out:
                self.assertEqual(0, lint_select.main(args))
        self.assertEqual(NO_ROLE_TESTS, json.loads(out.getvalue().removeprefix("parts=")))

    def test_no_role_test_names_a_file_the_rule_calls_unread(self) -> None:
        sources = role_test_sources(ROOT)
        self.assertGreater(len(sources), 100, "a control: the scan found the role tests")
        found = {
            path.relative_to(ROOT).as_posix(): named
            for path in sources
            if (named := named_unread(path.read_text(encoding="utf-8"), ROOT))
        }
        self.assertEqual({}, found, "cover the path in lint_select.py")

    def test_the_scan_sees_a_read_written_either_way(self) -> None:
        # The control of the test above.
        for text in (
            'P = REPO / "scripts" / "ci_skip.py"\n',
            'P = "scripts/ci_skip.py"\n',
            'P = ROOT / ".github" / "workflows" / "ci.yml"\n',
            'P = REPO / "README.md"\n',
        ):
            with self.subTest(text=text):
                self.assertNotEqual(set(), named_unread(text, ROOT))
        self.assertEqual(set(), named_unread('P = ROLE / "README.md"  # docs/RELEASING.md\n', ROOT))


if __name__ == "__main__":
    unittest.main()
