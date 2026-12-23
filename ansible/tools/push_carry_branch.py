#!/usr/bin/python3 -I
"""Carry a broker_deploy release to its own branch as one signed commit. Opens no pull request.

Two subcommands, run by .github/workflows/broker-carry.yml in two jobs:

- collect (the read-only job, after the carry has written the release files into the checkout):
  reads the working tree and refuses unless every change is an added, untracked or modified
  regular file under ansible/roles/broker_deploy/. It copies those files to a directory at their
  repository paths, writes manifest.json (path to sha256), and prints the manifest's own sha256.
  It touches no GitHub endpoint.

- push (the write job, on main, with the manifest digest passed as a job output): refuses unless
  the manifest matches its digest, the directory holds exactly the manifest's files plus the
  manifest, every file matches its digest, and every path is a safe relative path under
  ansible/roles/broker_deploy/. Only then does it set branch broker-carry-VERSION to the base
  commit and add one commit with createCommitOnBranch, which GitHub signs.

A refusal prints one reason code and exits 1. The tool never prints file contents or environment
values. Standard library only; GitHub is reached through the gh CLI with argument lists, no shell.
The one other command is a read-only git status in collect.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, NoReturn

REPO: Final = "branchLeft/shared-infra"
ROLE_DIR: Final = "ansible/roles/broker_deploy/"
MANIFEST: Final = "manifest.json"
VERSION_PATTERN: Final = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+\Z")
SHA_PATTERN: Final = re.compile(r"[0-9a-f]{40}\Z")
DIGEST_PATTERN: Final = re.compile(r"[0-9a-f]{64}\Z")
MAX_FILE: Final = 16 << 20
ALLOWED_STATUS: Final = frozenset({"??", " M", "M ", "MM", "A ", "AM"})
HEADLINE: Final = "broker_deploy: carry broker {version} (Refs branchLeft/workspace#5159)"
MUTATION: Final = (
    "mutation($input: CreateCommitOnBranchInput!) {"
    " createCommitOnBranch(input: $input) { commit { oid } } }"
)


class RefusedError(Exception):
    """A refusal with a reason code that holds no text from any input."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Outcome:
    """What a command printed, and whether it exited with status 0."""

    ok: bool
    stdout: bytes


Runner = Callable[[Sequence[str], bytes | None, Path], Outcome]


class Parser(argparse.ArgumentParser):
    """An argument parser that never prints an argument it was given."""

    def error(self, message: str) -> NoReturn:
        """Refuse with a usage reason, without showing the message, which may quote a value.

        Raises:
            SystemExit: always, with status 2.
        """
        print("carry=REFUSED reason=usage_error")
        raise SystemExit(2)


def run_command(args: Sequence[str], stdin: bytes | None, cwd: Path) -> Outcome:
    """Run one command from an argument list, with no shell, and capture what it printed.

    Its stderr is captured and dropped, so nothing a command says can reach the log.
    """
    completed = subprocess.run(  # noqa: S603 - a fixed argument list, never a shell
        list(args), input=stdin, capture_output=True, cwd=cwd, check=False
    )
    return Outcome(ok=completed.returncode == 0, stdout=completed.stdout)


def read_regular_file(path: Path) -> bytes:
    """Return a regular file's bytes, refusing a link, a non-file or one over the size limit.

    Raises:
        RefusedError: with a reason code when the file cannot be read as a plain file.
    """
    try:
        info = path.lstat()
    except OSError as error:
        raise RefusedError("file_unreadable") from error
    if stat.S_ISLNK(info.st_mode):
        raise RefusedError("symlink_refused")
    if not stat.S_ISREG(info.st_mode):
        raise RefusedError("not_regular_file")
    if info.st_size > MAX_FILE:
        raise RefusedError("file_too_large")
    try:
        return path.read_bytes()
    except OSError as error:
        raise RefusedError("file_unreadable") from error


def safe_role_path(path: str) -> None:
    """Refuse a path that is not a plain relative path under the broker_deploy role.

    Raises:
        RefusedError: with a reason code for an absolute path, a '..' part, or a path elsewhere.
    """
    if path.startswith("/") or "\\" in path:
        raise RefusedError("path_unsafe")
    if any(part in ("", ".", "..") for part in path.split("/")):
        raise RefusedError("path_unsafe")
    if not path.startswith(ROLE_DIR):
        raise RefusedError("path_outside_role")


def collect(root: Path, out: Path, runner: Runner) -> str:
    """Copy the carry's accepted files to out, write manifest.json, and return its sha256.

    Every check runs before anything is copied.

    Raises:
        RefusedError: with the reason code of the first change that is not allowed.
    """
    status = runner(["git", "status", "--porcelain=v1", "-z", "--untracked-files=all"], None, root)
    if not status.ok:
        raise RefusedError("status_unreadable")
    found: list[tuple[str, bytes]] = []
    for entry in status.stdout.split(b"\0"):
        if not entry:
            continue
        code = entry[:2].decode("ascii", errors="replace")
        if "D" in code:
            raise RefusedError("deletion_refused")
        if "R" in code or "C" in code:
            raise RefusedError("rename_refused")
        if code not in ALLOWED_STATUS:
            raise RefusedError("status_refused")
        try:
            path = entry[3:].decode("utf-8")
        except UnicodeDecodeError as error:
            raise RefusedError("path_unreadable") from error
        if not path.startswith(ROLE_DIR):
            raise RefusedError("path_outside_role")
        found.append((path, read_regular_file(root / path)))
    if not found:
        raise RefusedError("no_change")

    manifest = {path: hashlib.sha256(data).hexdigest() for path, data in found}
    manifest_bytes = json.dumps(manifest, sort_keys=True, indent=2).encode("utf-8") + b"\n"
    shutil.rmtree(out, ignore_errors=True)
    for path, data in found:
        target = out / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    (out / MANIFEST).write_bytes(manifest_bytes)
    return hashlib.sha256(manifest_bytes).hexdigest()


def read_manifest(source: Path, manifest_sha256: str) -> dict[str, str]:
    """Return the manifest's path-to-digest map, once its bytes match the given digest.

    Raises:
        RefusedError: if the manifest is missing, differs from its digest, or is malformed.
    """
    raw = read_regular_file(source / MANIFEST)
    if hashlib.sha256(raw).hexdigest() != manifest_sha256:
        raise RefusedError("manifest_digest_differs")
    try:
        parsed: object = json.loads(raw)
    except ValueError as error:
        raise RefusedError("manifest_malformed") from error
    if not isinstance(parsed, dict) or not parsed:
        raise RefusedError("manifest_malformed")
    manifest: dict[str, str] = {}
    for path, digest in parsed.items():
        if not isinstance(path, str) or not isinstance(digest, str):
            raise RefusedError("manifest_malformed")
        if DIGEST_PATTERN.match(digest) is None:
            raise RefusedError("manifest_malformed")
        safe_role_path(path)
        manifest[path] = digest
    return manifest


def check_directory(source: Path, manifest: dict[str, str]) -> None:
    """Refuse unless the directory holds exactly the manifest's files plus the manifest.

    Raises:
        RefusedError: on a symlink or a non-file entry, or on a file the manifest does not name
            or a manifest file that is missing.
    """
    held: set[str] = set()
    for item in source.rglob("*"):
        relative = item.relative_to(source).as_posix()
        mode = item.lstat().st_mode
        if stat.S_ISLNK(mode):
            raise RefusedError("symlink_refused")
        if stat.S_ISDIR(mode):
            continue
        if not stat.S_ISREG(mode):
            raise RefusedError("not_regular_file")
        held.add(relative)
    if held != set(manifest) | {MANIFEST}:
        raise RefusedError("file_set_differs")


def commit_oid(raw: bytes) -> str:
    """Return the commit id in the GraphQL reply, or refuse a reply of any other shape.

    Raises:
        RefusedError: if the reply does not hold one 40-character commit id.
    """
    try:
        reply: object = json.loads(raw)
    except ValueError as error:
        raise RefusedError("commit_reply_malformed") from error
    data = reply.get("data") if isinstance(reply, dict) else None
    created = data.get("createCommitOnBranch") if isinstance(data, dict) else None
    commit = created.get("commit") if isinstance(created, dict) else None
    oid = commit.get("oid") if isinstance(commit, dict) else None
    if not isinstance(oid, str) or SHA_PATTERN.match(oid) is None:
        raise RefusedError("commit_reply_malformed")
    return oid


def push(
    version: str,
    repo: str,
    base_sha: str,
    manifest_sha256: str,
    source: Path,
    runner: Runner,
) -> tuple[str, str]:
    """Write the carried files to their branch as one commit; return the branch and commit id.

    Every check runs before the first GitHub write. The branch is created at the base commit, or
    reset to it when it already exists.

    Raises:
        RefusedError: with the reason code of the first check that fails.
    """
    if VERSION_PATTERN.match(version) is None:
        raise RefusedError("version_not_major_minor_patch")
    if SHA_PATTERN.match(base_sha) is None:
        raise RefusedError("base_sha_malformed")
    if DIGEST_PATTERN.match(manifest_sha256) is None:
        raise RefusedError("manifest_digest_malformed")
    if repo != REPO:
        raise RefusedError("repo_differs")
    manifest = read_manifest(source, manifest_sha256)
    check_directory(source, manifest)
    changes: list[dict[str, str]] = []
    for path, digest in sorted(manifest.items()):
        data = read_regular_file(source / path)
        if hashlib.sha256(data).hexdigest() != digest:
            raise RefusedError("file_digest_differs")
        changes.append({"path": path, "contents": base64.b64encode(data).decode("ascii")})

    branch = f"broker-carry-{version}"
    refs = f"repos/{repo}/git/refs"
    created = runner(
        [
            "gh",
            "api",
            "--method",
            "POST",
            refs,
            "-f",
            f"ref=refs/heads/{branch}",
            "-f",
            f"sha={base_sha}",
        ],
        None,
        source,
    )
    if not created.ok:
        reset = runner(
            [
                "gh",
                "api",
                "--method",
                "PATCH",
                f"{refs}/heads/{branch}",
                "-f",
                f"sha={base_sha}",
                "-F",
                "force=true",
            ],
            None,
            source,
        )
        if not reset.ok:
            raise RefusedError("branch_write_failed")

    payload = {
        "query": MUTATION,
        "variables": {
            "input": {
                "branch": {"repositoryNameWithOwner": repo, "branchName": branch},
                "message": {"headline": HEADLINE.format(version=version)},
                "expectedHeadOid": base_sha,
                "fileChanges": {"additions": changes},
            },
        },
    }
    reply = runner(
        ["gh", "api", "graphql", "--input", "-"],
        json.dumps(payload).encode("utf-8"),
        source,
    )
    if not reply.ok:
        raise RefusedError("commit_failed")
    return branch, commit_oid(reply.stdout)


def write_outputs(pairs: dict[str, str]) -> None:
    """Print each key=value line, and append them to $GITHUB_OUTPUT when that is set."""
    lines = [f"{key}={value}" for key, value in pairs.items()]
    for line in lines:
        print(line)
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            handle.write("".join(f"{line}\n" for line in lines))


def main(argv: Sequence[str] | None = None) -> int:
    """Run one subcommand. Returns 0 on success and 1 on a refusal."""
    parser = Parser(description="Carry a broker release to its own branch.")
    commands = parser.add_subparsers(dest="command", required=True)
    collect_parser = commands.add_parser("collect")
    collect_parser.add_argument("--out", required=True, type=Path)
    push_parser = commands.add_parser("push")
    push_parser.add_argument("--from", dest="source", required=True, type=Path)
    push_parser.add_argument("--manifest-sha256", required=True)
    push_parser.add_argument("--version", required=True)
    push_parser.add_argument("--repo", required=True)
    push_parser.add_argument("--base-sha", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "collect":
            digest = collect(Path.cwd(), args.out, run_command)
            write_outputs({"manifest_sha256": digest})
        else:
            branch, commit = push(
                args.version,
                args.repo,
                args.base_sha,
                args.manifest_sha256,
                args.source,
                run_command,
            )
            write_outputs({"branch": branch, "commit": commit})
    except RefusedError as refusal:
        print(f"carry=REFUSED reason={refusal.reason}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
