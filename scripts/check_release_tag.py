#!/usr/bin/env python3
"""Decide whether a release tag may publish.

A tag is accepted when it is an annotated tag and either:

- its own signature verifies (`git tag -s`), or
- all four hold for an annotated tag that the branchleft-release GitHub App
  created: the tagger names that App's noreply identity, the push that created
  it was sent by that App, the commit it points at is verified by GitHub, and
  that commit is reachable from main.

The sender is not read from the tag. The caller passes the workflow event's
sender login, which GitHub sets and a tag author cannot write. A lightweight
tag is always refused. The App path exists because the API cannot sign a tag,
so CI cuts the release tag through the App instead (hetzner-host-release.yml).

Usage: check_release_tag.py --repo ORG/REPO --tag TAG --sender LOGIN
The token is read from GH_TOKEN by gh. Exit 0 accepts, 1 refuses, 2 when the
tag cannot be read from GitHub. Stdlib only, plus gh on PATH.
Tests: scripts/test_check_release_tag.py (run by the scripts-tests job in ci.yml).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

APP_LOGIN = "branchleft-release[bot]"
APP_TAGGER_NAME = "branchleft-release[bot]"
APP_TAGGER_EMAIL_SUFFIX = "+branchleft-release[bot]@users.noreply.github.com"

# A runner takes a REST endpoint and returns the decoded JSON object it answers.
Runner = Callable[[str], dict[str, Any]]


class Unreadable(Exception):
    """GitHub did not answer for the tag. The caller reports it; it is never judged."""


@dataclass(frozen=True)
class TagFacts:
    """What is known about one tag push. Fields that do not apply are False or empty."""

    annotated: bool
    tag_signed: bool
    tag_reason: str
    tagger_name: str
    tagger_email: str
    sender: str
    commit_verified: bool
    on_main: bool


@dataclass(frozen=True)
class Verdict:
    accepted: bool
    message: str


def judge(facts: TagFacts) -> Verdict:
    """The publish decision for one tag. Pure: no network, so the tests judge facts directly."""
    if not facts.annotated:
        return Verdict(False, "lightweight tag; release tags must be annotated")
    if facts.tag_signed:
        return Verdict(True, "signed annotated tag")
    tagger_is_app = (
        facts.tagger_name == APP_TAGGER_NAME
        and facts.tagger_email.endswith(APP_TAGGER_EMAIL_SUFFIX)
    )
    if not tagger_is_app:
        return Verdict(
            False,
            f"tag's own signature did not verify ({facts.tag_reason}) and its tagger is not branchleft-release",
        )
    if facts.sender != APP_LOGIN:
        return Verdict(
            False, f"tag was pushed by {facts.sender!r}, not by branchleft-release"
        )
    if not facts.commit_verified:
        return Verdict(
            False,
            "branchleft-release tag points at a commit GitHub does not report as verified",
        )
    if not facts.on_main:
        return Verdict(
            False, "branchleft-release tag points at a commit that is not on main"
        )
    return Verdict(
        True, "annotated tag created by branchleft-release on a verified commit on main"
    )


def gh_runner(endpoint: str) -> dict[str, Any]:
    """Call the GitHub REST API through gh, raising Unreadable when it does not answer."""
    result = subprocess.run(
        ["gh", "api", endpoint], capture_output=True, text=True, check=False
    )
    if result.returncode != 0:
        raise Unreadable(f"gh api {endpoint} failed: {result.stderr.strip()}")
    loaded = json.loads(result.stdout)
    if not isinstance(loaded, dict):
        raise Unreadable(f"gh api {endpoint}: expected a JSON object")
    return loaded


def fetch(repo: str, tag: str, sender: str, run: Runner) -> TagFacts:
    """Read the tag's facts from GitHub. A lightweight tag stops early: its commit is not judged."""
    ref = run(f"repos/{repo}/git/ref/tags/{tag}")
    ref_object = ref.get("object", {})
    if ref_object.get("type") != "tag":
        return TagFacts(False, False, "", "", "", sender, False, False)
    tag_object = run(f"repos/{repo}/git/tags/{ref_object['sha']}")
    verification = tag_object.get("verification", {})
    tagger = tag_object.get("tagger", {})
    target = tag_object.get("object", {})
    commit_sha = target.get("sha", "")
    commit_verified = False
    on_main = False
    if target.get("type") == "commit" and commit_sha:
        commit = run(f"repos/{repo}/commits/{commit_sha}")
        commit_verified = (
            commit.get("commit", {}).get("verification", {}).get("verified") is True
        )
        # main...commit is "behind" or "identical" exactly when the commit is an ancestor of main.
        comparison = run(f"repos/{repo}/compare/main...{commit_sha}")
        on_main = comparison.get("status") in ("behind", "identical")
    return TagFacts(
        annotated=True,
        tag_signed=verification.get("verified") is True,
        tag_reason=str(verification.get("reason", "")),
        tagger_name=str(tagger.get("name", "")),
        tagger_email=str(tagger.get("email", "")),
        sender=sender,
        commit_verified=commit_verified,
        on_main=on_main,
    )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Decide whether a release tag may publish."
    )
    parser.add_argument("--repo", required=True, help="ORG/REPO")
    parser.add_argument("--tag", required=True, help="the tag name, e.g. v0.4.0")
    parser.add_argument(
        "--sender", required=True, help="the workflow event's sender login"
    )
    args = parser.parse_args(argv)
    try:
        facts = fetch(args.repo, args.tag, args.sender, gh_runner)
    except Unreadable as error:
        print(f"::error::{args.tag}: cannot read the tag from GitHub: {error}")
        return 2
    verdict = judge(facts)
    if not verdict.accepted:
        print(f"::error::{args.tag}: {verdict.message}.")
        return 1
    print(f"{args.tag}: accepted, {verdict.message}.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
