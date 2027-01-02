#!/usr/bin/env python3
"""Require a Changeset for a pull request that changes shipped code.

Shipped means any path outside docs/, .claude/, .github/ and .changeset/, and any
Markdown file. The release pull requests (author branchleft-release[bot]) are exempt
only while their diff holds nothing but the version bump: for the root package,
head changeset-release/main with package.json, CHANGELOG.md and deleted changeset
files; for hetzner-host, head changeset-release/hetzner-host with
hetzner-host/package.json, hetzner-host/CHANGELOG.md and hetzner-host/.changeset/*.md.
Any other path in either goes through the normal rule.

Usage: changeset_gate.py [--base REF]   (REF defaults to origin/main)
The pull request's event, branch and author come from the environment: EVENT_NAME,
HEAD_REF and PR_AUTHOR. A non-pull-request event passes.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

RELEASE_HEAD = "changeset-release/main"
HETZNER_RELEASE_HEAD = "changeset-release/hetzner-host"
RELEASE_AUTHOR = "branchleft-release[bot]"
EXEMPT_PREFIXES = (".changeset/", "docs/", ".claude/", ".github/")
RELEASE_FILES = frozenset({"package.json", "CHANGELOG.md"})
HETZNER_RELEASE_FILES = frozenset({"hetzner-host/package.json", "hetzner-host/CHANGELOG.md"})
ADDED_CHANGESET = re.compile(r"^\.changeset/[^/]+\.md$")


@dataclass(frozen=True)
class Verdict:
    ok: bool
    message: str


def is_shipped(path: str) -> bool:
    return not path.startswith(EXEMPT_PREFIXES) and not path.endswith(".md")


def is_release_path(path: str) -> bool:
    return path in RELEASE_FILES or (path.startswith(".changeset/") and path.endswith(".md"))


def is_hetzner_release_path(path: str) -> bool:
    return path in HETZNER_RELEASE_FILES or (
        path.startswith("hetzner-host/.changeset/") and path.endswith(".md") and path != "hetzner-host/.changeset/README.md"
    )


def decide(env: Mapping[str, str], changed: Sequence[str], added: Sequence[str]) -> Verdict:
    """The gate's rule, with no git and no network. `changed` and `added` are repository paths."""
    if env.get("EVENT_NAME", "") != "pull_request":
        return Verdict(True, "changeset gate: ok (not a pull request)")
    if env.get("HEAD_REF") == RELEASE_HEAD and env.get("PR_AUTHOR") == RELEASE_AUTHOR:
        if all(is_release_path(path) for path in changed):
            return Verdict(True, "changeset gate: ok (release pull request, version bump only)")
    if env.get("HEAD_REF") == HETZNER_RELEASE_HEAD and env.get("PR_AUTHOR") == RELEASE_AUTHOR:
        if all(is_hetzner_release_path(path) for path in changed):
            return Verdict(True, "changeset gate: ok (hetzner-host release pull request, version bump only)")
    shipped = [path for path in changed if is_shipped(path)]
    if not shipped:
        return Verdict(True, "changeset gate: ok (no shipped code changed)")
    new_changesets = [path for path in added if ADDED_CHANGESET.match(path) and path != ".changeset/README.md"]
    if new_changesets:
        return Verdict(True, f"changeset gate: ok (changeset added: {' '.join(new_changesets)})")
    return Verdict(
        False,
        "::error::shipped code changed with no changeset added. Run 'npx @changesets/cli@3 add' "
        "(or '--empty' to opt out) and commit the .changeset/*.md file. Changed: " + " ".join(shipped),
    )


def git_paths(base: str, diff_filter: str) -> list[str]:
    done = subprocess.run(
        ["git", "diff", "--name-only", f"--diff-filter={diff_filter}", f"{base}...HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode != 0:
        raise SystemExit(f"changeset gate: git diff failed: {done.stderr.strip()}")
    return [line for line in done.stdout.splitlines() if line]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Require a changeset for shipped-code changes.")
    parser.add_argument("--base", default="origin/main")
    args = parser.parse_args(argv)
    env = dict(os.environ)
    if env.get("EVENT_NAME", "") != "pull_request":
        verdict = decide(env, [], [])
    else:
        verdict = decide(env, git_paths(args.base, "ACDMR"), git_paths(args.base, "A"))
    print(verdict.message, file=sys.stderr if not verdict.ok else sys.stdout)
    return 0 if verdict.ok else 1


if __name__ == "__main__":
    sys.exit(main())
