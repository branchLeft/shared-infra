#!/usr/bin/python3 -I
"""Collect the demo gate carry's six files, then push them as one API commit and open a pull request.

Two subcommands, run by `.github/workflows/demo-gate-carry.yml`:

    collect --out DIR   copy the six files the carry may change into DIR, with a manifest.
                        Refuses unless the files differ from HEAD and nothing else changed.
    push --from DIR --repo OWNER/NAME --base-sha SHA --branch BRANCH --title TITLE --body-file FILE
                        create the blobs, one tree on the base tree, one commit with no author and
                        no committer (GitHub signs it), the branch, and the pull request.

The commit is made through the REST API with the release App's token, so GitHub signs it. The
token is read from GH_TOKEN and is never printed. The script never merges and never applies.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Final, NoReturn

ANSIBLE_DIR: Final = Path(__file__).resolve().parents[1]
REPO_ROOT: Final = ANSIBLE_DIR.parent
# The only paths the carry may change, relative to the repository root.
ALLOWED_PATHS: Final = (
    "ansible/owner_vars/demo1.yml",
    "ansible/images/carried_images.json",
    "ansible/roles/demo1_gate/vars/main.yml",
    "ansible/roles/demo1_gate/files/ghost-platform/demo-host/provision/demo_gate.py",
    "ansible/roles/demo1_gate/files/ghost-platform/demo-host/provision/branchleft-demo-gate.service",
    "ansible/roles/demo1_gate/files/ghost-platform/demo-host/provision/branchleft-demo-gate.tmpfiles",
)
MANIFEST: Final = "manifest.json"
GIT: Final = "/usr/bin/git"
# The attested source checkout the workflow makes at the repository root; never carried.
SOURCE_CHECKOUT: Final = "ghost-platform"


class Refused(Exception):
    """A refusal; the message holds no input text."""


def run(args: list[str], stdin: str | None = None) -> str:
    """Run a command and return its stdout; raise Refused with the command's name only."""
    done = subprocess.run(
        args, input=stdin, capture_output=True, text=True, check=False, cwd=REPO_ROOT
    )
    if done.returncode != 0:
        raise Refused(f"{Path(args[0]).name} failed with status {done.returncode}")
    return done.stdout


def changed_paths() -> list[str]:
    """Return the allowed paths that differ from HEAD; refuse if any other path changed."""
    # The ghost-platform checkout the workflow makes beside the repository is not the carry's.
    out = run(
        [
            GIT, "status", "--porcelain", "--untracked-files=all", "--",
            ".", f":(exclude){SOURCE_CHECKOUT}",
        ]
    )
    changed = sorted({line[3:] for line in out.splitlines() if line.strip()})
    outside = [p for p in changed if p not in ALLOWED_PATHS]
    if outside:
        raise Refused("carry changed a path outside the allowed six")
    return [p for p in ALLOWED_PATHS if p in changed]


def collect(out_dir: Path) -> int:
    paths = changed_paths()
    if not paths:
        print("collect=unchanged")
        return 0
    entries: list[dict[str, str]] = []
    for rel in paths:
        data = (REPO_ROOT / rel).read_bytes()
        target = out_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        entries.append({"path": rel, "sha256": hashlib.sha256(data).hexdigest()})
    (out_dir / MANIFEST).write_text(json.dumps({"files": entries}, indent=2) + "\n")
    print(f"collect=ok files={len(entries)}")
    return 0


def gh_api(repo: str, method: str, endpoint: str, body: dict[str, Any] | None = None) -> Any:
    args = ["gh", "api", "-X", method, f"repos/{repo}/{endpoint}"]
    if body is None:
        return json.loads(run(args))
    return json.loads(run(args + ["--input", "-"], stdin=json.dumps(body)))


def push(
    from_dir: Path, repo: str, base_sha: str, branch: str, title: str, body_file: Path
) -> int:
    if not os.environ.get("GH_TOKEN"):
        raise Refused("no token in the environment")
    manifest = json.loads((from_dir / MANIFEST).read_text())
    files: list[dict[str, str]] = manifest["files"]
    if any(f["path"] not in ALLOWED_PATHS for f in files):
        raise Refused("manifest names a path outside the allowed six")
    tree_entries: list[dict[str, str]] = []
    for entry in files:
        rel = entry["path"]
        data = (from_dir / rel).read_bytes()
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise Refused("a collected file does not match its manifest digest")
        blob = gh_api(
            repo,
            "POST",
            "git/blobs",
            {"content": base64.b64encode(data).decode("ascii"), "encoding": "base64"},
        )
        tree_entries.append({"path": rel, "mode": "100644", "type": "blob", "sha": blob["sha"]})
    base_commit = gh_api(repo, "GET", f"git/commits/{base_sha}")
    tree = gh_api(
        repo,
        "POST",
        "git/trees",
        {"base_tree": base_commit["tree"]["sha"], "tree": tree_entries},
    )
    # No author or committer field: GitHub makes and signs the commit for the App.
    commit = gh_api(
        repo,
        "POST",
        "git/commits",
        {"message": title, "tree": tree["sha"], "parents": [base_sha]},
    )
    if not commit.get("verification", {}).get("verified"):
        raise Refused("GitHub did not report the commit as verified; nothing was pushed")
    gh_api(repo, "POST", "git/refs", {"ref": f"refs/heads/{branch}", "sha": commit["sha"]})
    pull = gh_api(
        repo,
        "POST",
        "pulls",
        {
            "title": title,
            "head": branch,
            "base": "main",
            "body": body_file.read_text(),
        },
    )
    print(f"pr={pull['html_url']} commit={commit['sha']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--out", required=True, type=Path)
    p = sub.add_parser("push")
    p.add_argument("--from", dest="from_dir", required=True, type=Path)
    p.add_argument("--repo", required=True)
    p.add_argument("--base-sha", required=True)
    p.add_argument("--branch", required=True)
    p.add_argument("--title", required=True)
    p.add_argument("--body-file", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if args.cmd == "collect":
            return collect(args.out)
        return push(args.from_dir, args.repo, args.base_sha, args.branch, args.title, args.body_file)
    except Refused as refusal:
        print(f"refused: {refusal}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
