#!/usr/bin/env python3
"""Detect or cut the hetzner-host release tag for a merged release pull request.

  detect --repo ORG/REPO --sha SHA [--root DIR]
      prints cut=true and tag=hetzner-host-vX.Y.Z, or cut=false.
  cut --repo ORG/REPO --sha SHA --tag TAG [--root DIR]
      creates the annotated tag TAG on SHA with the release App's token.

The version is hetzner-host/package.json's. A cut refuses: when HEAD of the
checkout is not SHA, when SHA is not the merge commit of a merged release pull request
into main, when changesets are still pending, when the tag is not the one package.json
names, when the version is not plain X.Y.Z, and when the tag already exists. The tag
ref is only created after GitHub reports the tag object's tagger as the release App, so
a refused tag never burns its version. Tests: scripts/test_hetzner_host_release_tag.py.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

PACKAGE_DIR = "hetzner-host"
RELEASE_HEAD = "changeset-release/hetzner-host"
TAG_PREFIX = "hetzner-host-v"
SEMVER = re.compile(r"\d+\.\d+\.\d+")
APP_TAGGER_NAME = "branchleft-release[bot]"
APP_TAGGER_EMAIL_SUFFIX = "+branchleft-release[bot]@users.noreply.github.com"


class ReleaseError(Exception):
    """A release that must not be cut; the message says why."""


@dataclass(frozen=True)
class Decision:
    cut: bool
    tag: str = ""


def is_release_merge(pulls: list[dict[str, object]], sha: str) -> bool:
    """Whether sha is the merge commit of a merged release pull request into main."""
    for pull in pulls:
        head = pull.get("head")
        base = pull.get("base")
        if not isinstance(head, dict) or not isinstance(base, dict):
            continue
        head_repo = head.get("repo")
        base_repo = base.get("repo")
        if not isinstance(head_repo, dict) or not isinstance(base_repo, dict):
            continue
        same_repo = head_repo.get("full_name") == base_repo.get("full_name")
        if (
            same_repo
            and head.get("ref") == RELEASE_HEAD
            and base.get("ref") == "main"
            and bool(pull.get("merged_at"))
            and pull.get("merge_commit_sha") == sha
        ):
            return True
    return False


def package_version(root: Path) -> str:
    manifest = root / PACKAGE_DIR / "package.json"
    data = json.loads(manifest.read_text(encoding="utf-8"))
    version = data.get("version")
    if not isinstance(version, str):
        raise ReleaseError(f"{manifest} has no version string")
    return version


def candidate_tag(version: str) -> str:
    """The tag package.json names, checked to be plain X.Y.Z. Raises otherwise."""
    if not SEMVER.fullmatch(version):
        raise ReleaseError(f"version {version!r} is not plain X.Y.Z; publish-hetzner-host.yml would not match its tag")
    return f"{TAG_PREFIX}{version}"


def pending_changesets(root: Path) -> list[Path]:
    return sorted(p for p in (root / PACKAGE_DIR / ".changeset").glob("*.md") if p.name != "README.md")


def decide(pulls: list[dict[str, object]], sha: str, version: str, tag_exists: bool, pending: int) -> Decision:
    """Cut nothing, or cut the package's tag on sha. Raises when a cut would be unsafe."""
    if not is_release_merge(pulls, sha):
        return Decision(cut=False)
    if pending:
        raise ReleaseError(f"{pending} changeset(s) pending at the release merge; no tag is cut")
    tag = candidate_tag(version)
    if tag_exists:
        raise ReleaseError(f"{tag} already exists; a tag is never moved or cut twice")
    return Decision(cut=True, tag=tag)


def app_tagger(tagger: object) -> bool:
    if not isinstance(tagger, dict):
        return False
    return tagger.get("name") == APP_TAGGER_NAME and str(tagger.get("email", "")).endswith(APP_TAGGER_EMAIL_SUFFIX)


def gh_api(method: str, endpoint: str, fields: dict[str, str]) -> object:
    command = ["gh", "api", "--method", method, endpoint]
    for key, value in fields.items():
        command += ["-f", f"{key}={value}"]
    result = subprocess.run(command, check=False, capture_output=True, text=True)
    if result.returncode != 0:
        raise ReleaseError(f"gh api {method} {endpoint} failed: {result.stderr.strip()}")
    return json.loads(result.stdout)


def tag_exists(repo: str, tag: str) -> bool:
    """Whether refs/tags/TAG exists. Only a 404 says no; any other failure stops the run."""
    result = subprocess.run(["gh", "api", f"repos/{repo}/git/ref/tags/{tag}"], check=False, capture_output=True, text=True)
    if result.returncode == 0:
        return True
    if "HTTP 404" in result.stderr:
        return False
    raise ReleaseError(f"could not read tag {tag}: {result.stderr.strip()}")


def pulls_for(repo: str, sha: str) -> list[dict[str, object]]:
    loaded = gh_api("GET", f"repos/{repo}/commits/{sha}/pulls", {})
    if not isinstance(loaded, list):
        raise ReleaseError("commits/pulls did not return a list")
    return [pull for pull in loaded if isinstance(pull, dict)]


def checkout_head(root: Path) -> str:
    result = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], check=True, capture_output=True, text=True)
    return result.stdout.strip()


def plan(repo: str, sha: str, root: Path) -> Decision:
    """Read the merge, the manifest and the tag, then decide. Writes nothing."""
    pulls = pulls_for(repo, sha)
    exists = False
    version = ""
    if is_release_merge(pulls, sha):
        version = package_version(root)
        exists = tag_exists(repo, candidate_tag(version))
    return decide(pulls, sha, version, exists, len(pending_changesets(root)))


def cut(repo: str, sha: str, tag: str, root: Path) -> Decision:
    if checkout_head(root) != sha:
        raise ReleaseError(f"checkout HEAD is not {sha}; the manifest read would not be the tagged commit")
    decision = plan(repo, sha, root)
    if not decision.cut:
        raise ReleaseError(f"{sha} is not the merge commit of a merged release pull request into main")
    if tag != decision.tag:
        raise ReleaseError(f"requested tag {tag} is not the tag package.json names ({decision.tag}); nothing was cut")
    tag_object = gh_api("POST", f"repos/{repo}/git/tags", {
        "tag": decision.tag,
        "message": f"hetzner-host {decision.tag}",
        "object": sha,
        "type": "commit",
    })
    if not isinstance(tag_object, dict) or not isinstance(tag_object.get("sha"), str):
        raise ReleaseError("the tag object came back without a sha")
    stamped = gh_api("GET", f"repos/{repo}/git/tags/{tag_object['sha']}", {})
    if not isinstance(stamped, dict) or not app_tagger(stamped.get("tagger")):
        raise ReleaseError(f"the tag object's tagger is not {APP_TAGGER_NAME}; no ref was created, so {decision.tag} is still free")
    gh_api("POST", f"repos/{repo}/git/refs", {"ref": f"refs/tags/{decision.tag}", "sha": str(tag_object["sha"])})
    return decision


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Detect or cut the hetzner-host release tag.")
    parser.add_argument("command", choices=("detect", "cut"))
    parser.add_argument("--repo", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--tag", default="", help="cut only: the tag the workflow detected")
    parser.add_argument("--root", default=".", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "detect":
            decision = plan(args.repo, args.sha, args.root)
            print(f"cut={'true' if decision.cut else 'false'}")
            if decision.cut:
                print(f"tag={decision.tag}")
            return 0
        if not args.tag:
            raise ReleaseError("cut needs --tag")
        decision = cut(args.repo, args.sha, args.tag, args.root)
        print(f"cut {decision.tag} on {args.sha}")
        return 0
    except ReleaseError as error:
        print(f"::error::{error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
