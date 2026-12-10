"""Gather the changesets added in a commit range into a plain-English release record.

Each pull request on the range's first-parent chain is one entry, and each changeset
file it adds is that entry's summary. Given a host-to-paths mapping, entries are grouped
by host; a commit's changed paths decide which hosts it belongs to.

Usage: release_record.py gather OLDER NEWER [--repo DIR] [--hosts FILE|-]
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

CHANGESET_DIR = ".changeset/"
README = ".changeset/README.md"
UNTIED = "Not tied to a host"
FENCE = "---"
# A squash subject ends "title (#N)"; a merge commit subject starts "Merge pull request #N".
SQUASH_SUFFIX = re.compile(r"\s*\(#(\d+)\)\s*$")
MERGE_SUBJECT = re.compile(r"^Merge pull request #(\d+)\b")


class ReleaseRecordError(ValueError):
    """A changeset or host mapping the gatherer cannot read."""


@dataclass(frozen=True)
class Changeset:
    bumps: tuple[tuple[str, str], ...]
    summary: str


@dataclass(frozen=True)
class Entry:
    pr: int | None
    title: str
    changeset: Changeset
    touched: frozenset[str]


def parse_changeset(text: str) -> Changeset:
    """Read a changeset's front matter (package: bump lines) and its plain-English body.

    Raises:
        ReleaseRecordError: the front matter is missing, unclosed or malformed.
    """
    lines = text.splitlines()
    if not lines or lines[0].strip() != FENCE:
        raise ReleaseRecordError("changeset has no front matter")  # noqa: TRY003 - names the input
    try:
        end = lines.index(FENCE, 1)
    except ValueError as exc:
        raise ReleaseRecordError("changeset front matter is not closed") from exc  # noqa: TRY003 - names the input
    bumps: list[tuple[str, str]] = []
    for line in lines[1:end]:
        if not line.strip():
            continue
        name, sep, bump = line.rpartition(":")
        if not sep:
            raise ReleaseRecordError(f"front matter line is not 'package: bump': {line!r}")  # noqa: TRY003 - names the input
        bumps.append((name.strip().strip('"'), bump.strip()))
    summary = "\n".join(lines[end + 1 :]).strip()
    return Changeset(tuple(bumps), summary)


def parse_subject(subject: str) -> tuple[int | None, str]:
    """Return the pull request number and title from a merge commit subject."""
    squash = SQUASH_SUFFIX.search(subject)
    if squash:
        return int(squash.group(1)), subject[: squash.start()].strip()
    merge = MERGE_SUBJECT.match(subject)
    if merge:
        return int(merge.group(1)), subject
    return None, subject


def parse_hosts(text: str) -> dict[str, tuple[str, ...]]:
    """Read a JSON object mapping each host to its paths.

    A path is an exact file, or a directory ending in '/'.

    Raises:
        ReleaseRecordError: the mapping is not an object of lists of strings.
    """
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ReleaseRecordError("host mapping must be a JSON object")  # noqa: TRY003 - names the input
    hosts: dict[str, tuple[str, ...]] = {}
    for host, paths in data.items():
        if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
            raise ReleaseRecordError(f"host {host!r} must map to a list of paths")  # noqa: TRY003 - names the input
        hosts[str(host)] = tuple(paths)
    return hosts


def path_matches(path: str, pattern: str) -> bool:
    """A directory pattern matches what is under it; any other pattern matches that exact path."""
    if pattern.endswith("/"):
        return path.startswith(pattern)
    return path == pattern


def hosts_for(entry: Entry, hosts: Mapping[str, Sequence[str]]) -> list[str]:
    matched = {
        host
        for host, patterns in hosts.items()
        for path in entry.touched
        if any(path_matches(path, pattern) for pattern in patterns)
    }
    return sorted(matched)


def is_changeset(path: str) -> bool:
    if not path.startswith(CHANGESET_DIR) or not path.endswith(".md") or path == README:
        return False
    return "/" not in path[len(CHANGESET_DIR) :]


def _render_entries(entries: Sequence[Entry]) -> list[str]:
    lines: list[str] = []
    for entry in entries:
        numbered = entry.pr is not None and f"#{entry.pr}" not in entry.title
        ref = f" (#{entry.pr})" if numbered else ""
        lines.append(f"- {entry.title}{ref}")
        summary = entry.changeset.summary or "(no summary given)"
        lines.extend(f"  {line}".rstrip() for line in summary.splitlines())
    return lines


def render(
    entries: Sequence[Entry],
    range_label: str,
    hosts: Mapping[str, Sequence[str]] | None = None,
) -> str:
    out = [f"# Release record: {range_label}", ""]
    if not entries:
        out.append("No changesets in this range.")
    elif hosts is None:
        out.extend(_render_entries(entries))
    else:
        groups: dict[str, list[Entry]] = {host: [] for host in sorted(hosts)}
        groups[UNTIED] = []
        for entry in entries:
            for host in hosts_for(entry, hosts) or [UNTIED]:
                groups[host].append(entry)
        for host, members in groups.items():
            if members:
                out.extend([f"## {host}", ""])
                out.extend(_render_entries(members))
                out.append("")
    return "\n".join(out).rstrip() + "\n"


def _git(repo: Path, *args: str) -> str:
    done = subprocess.run(  # noqa: S603 - argv is fixed, no shell
        ["git", "-c", "core.quotePath=false", "-C", str(repo), *args],  # noqa: S607 - fixed git argv
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout


def _first_parent_commits(repo: Path, older: str, newer: str) -> list[tuple[str, str]]:
    log = _git(repo, "log", "--first-parent", "--reverse", "--format=%H%x1f%s", f"{older}..{newer}")
    rows: list[tuple[str, str]] = []
    for line in log.splitlines():
        sha, _, subject = line.partition("\x1f")
        rows.append((sha, subject))
    return rows


def _commit_changes(repo: Path, sha: str) -> list[tuple[str, str]]:
    """Return (status, path) for each file the commit changed against its first parent."""
    out = _git(repo, "diff", "--name-status", "--no-renames", f"{sha}^1", sha)
    changes: list[tuple[str, str]] = []
    for line in out.splitlines():
        status, _, path = line.partition("\t")
        changes.append((status, path))
    return changes


def gather(repo: Path, older: str, newer: str) -> list[Entry]:
    """Return one entry per changeset added on the first-parent chain from older to newer."""
    entries: list[Entry] = []
    for sha, subject in _first_parent_commits(repo, older, newer):
        changes = _commit_changes(repo, sha)
        added = [path for status, path in changes if status == "A" and is_changeset(path)]
        if not added:
            continue
        touched = frozenset(path for _, path in changes if not path.startswith(CHANGESET_DIR))
        pr, title = parse_subject(subject)
        for path in added:
            changeset = parse_changeset(_git(repo, "show", f"{sha}:{path}"))
            entries.append(Entry(pr, title, changeset, touched))
    return entries


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    gather_cmd = commands.add_parser("gather", help="render the release record for a range")
    gather_cmd.add_argument("older")
    gather_cmd.add_argument("newer")
    gather_cmd.add_argument("--repo", type=Path, default=Path("."))
    gather_cmd.add_argument("--hosts", help="host mapping JSON file, or '-' for stdin")
    args = parser.parse_args(argv)

    hosts: dict[str, tuple[str, ...]] | None = None
    if args.hosts is not None:
        text = (
            sys.stdin.read() if args.hosts == "-" else Path(args.hosts).read_text(encoding="utf-8")
        )
        hosts = parse_hosts(text)
    entries = gather(args.repo, args.older, args.newer)
    sys.stdout.write(render(entries, f"{args.older}..{args.newer}", hosts))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
