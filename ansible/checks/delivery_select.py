"""Choose the Molecule shards a delivery run executes, from the commits it delivers.

See delivery_select.comments.md, block 1.
"""

from __future__ import annotations

import re
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import ci_select

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_PATH = ".github/workflows/release.yml"
BRANCH = "main"
# What the delivery tests when it tests everything: the globs release.yml passes to the gated
# apply. check_delivery.ROLE_DIRECTORIES is the other home of the same two lines, and
# test_delivery_select.py holds them equal.
FULL_DIRECTORIES = ("roles/*", "patterns/*")
# The shard directories the reusable workflow tests. The fresh-role skeleton is also a shard of
# the pull request gate, but the delivery's globs never matched it, so it is not tested here.
ROLE_PARENTS = ("ansible/roles/", "ansible/patterns/")
# A change to one of these runs every shard, on top of the rules of ci_select.py: the delivery
# caller and these programs decide what the delivery tests, so an edit to either is tested in full.
EVERY_SHARD = (
    RELEASE_PATH,
    "ansible/checks/delivery_select.py",
)
# The two lint settings every shard reads (ci_select.EVERY_SHARD names them). A change to one that
# only adds, removes or edits full-line comments and blank lines changes no result of any shard,
# so the delivery does not count it (``without_comment_only_edits``). Any other change to them
# still runs every shard.
LINT_SETTINGS = (".ansible-lint", ".yamllint")
# A line that ends a YAML block scalar header (``|``, ``>``, with a chomping or indent mark): the
# lines below it are text where a ``#`` line is content, not a comment.
BLOCK_SCALAR = re.compile(r"[|>][+-]?[0-9]?[+-]?\s*(?:#.*)?$")
# How many first-parent commits back from the previous tip are searched for a tested base.
MAX_WALK = 40
SHA_LENGTH = 40
HEX = frozenset("0123456789abcdef")
# A role directory as it is passed on: the shape the reusable workflow accepts, and no more.
DIRECTORY = re.compile(r"(?:roles|patterns)/[A-Za-z0-9._-]+", re.ASCII)
# The job names of the reusable workflow, after the caller's job id and " / ".
# The discover job's step that fails the job unless the merge queue passed the commit. It runs
# only when the caller skips the lint and the shards, so on that path it is the proof.

# Asks GitHub for one document: a path below ``repos/OWNER/REPO/`` and its query fields.


class SelectionError(Exception):
    """Something the selection needs could not be read, so the caller runs everything."""


@dataclass(frozen=True)
class Selection:
    """What the delivery runs: whether any shard runs, which directories, and why."""

    run_shards: bool
    directories: tuple[str, ...]
    reason: str


def full(reason: str) -> Selection:
    """Return the selection that tests everything the delivery ever tested."""
    return Selection(run_shards=True, directories=FULL_DIRECTORIES, reason=reason)


def as_mapping(value: object) -> dict[str, object] | None:
    """Return ``value`` with string keys when it is a mapping, else None."""
    if not isinstance(value, dict):
        return None
    return {str(key): item for key, item in value.items()}


def is_commit(value: str) -> bool:
    """Return whether ``value`` is 40 lowercase hex digits and not the all-zero null commit."""
    return len(value) == SHA_LENGTH and set(value) <= HEX and set(value) != {"0"}


def role_directory(shard_path: str) -> str | None:
    """Return the role directory of a shard path, relative to ansible/, or None for no role."""
    if not shard_path.startswith(ROLE_PARENTS):
        return None
    relative = shard_path.removeprefix("ansible/")
    return relative if DIRECTORY.fullmatch(relative) else None


def choose(changed: Sequence[str], shards: list[dict[str, str]], root: Path) -> Selection:
    """Return the selection for the files changed since the tested base.

    The pull request rules of ci_select.py decide, so a delivery and the gate read one rulebook.
    """
    if any(ci_select.inside(path, EVERY_SHARD) for path in changed):
        return full("the delivery caller or its selection changed")
    chosen = ci_select.select(ci_select.PULL_REQUEST, changed, shards, root)
    listed = {role_directory(shard["path"]) for shard in shards} - {None}
    wanted = {role_directory(shard["path"]) for shard in chosen} - {None}
    if wanted == listed:
        return full("every role and pattern is called for")
    if not wanted:
        return Selection(
            run_shards=False,
            directories=FULL_DIRECTORIES,
            reason=f"{len(changed)} changed file(s), and no role or pattern reads any of them",
        )
    directories = tuple(sorted(name for name in wanted if name is not None))
    return Selection(
        run_shards=True,
        directories=directories,
        reason=f"{len(directories)} of {len(listed)} role and pattern directories are called for",
    )


def git(root: Path, *args: str) -> bytes:
    """Return the standard output of one git command in ``root``.

    See delivery_select.comments.md, block 7.

    Raises:
        SelectionError: git exits with an error.
    """
    done = subprocess.run(  # noqa: S603
        ["git", "-C", str(root), *args],  # noqa: S607
        capture_output=True,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    if done.returncode != 0:
        message = f"git {args[0]} failed"
        raise SelectionError(message)
    return done.stdout


def history_of(root: Path, before: str) -> list[str]:
    """Return ``before`` and its first-parent ancestors, newest first, up to the walk limit.

    See delivery_select.comments.md, block 8.

    Raises:
        SelectionError: ``before`` is not a commit this checkout holds.
    """
    if not is_commit(before):
        message = "the previous tip is not a commit id"
        raise SelectionError(message)
    listed = git(root, "rev-list", "--first-parent", "-n", str(MAX_WALK), before)
    return listed.decode("ascii").split()


def changed_since(root: Path, base: str, sha: str) -> list[str]:
    """Return the files that differ between two commits, renames shown as a delete and an add.

    See delivery_select.comments.md, block 9.

    Raises:
        SelectionError: git cannot diff the two commits.
    """
    raw = git(root, "diff", "--name-only", "-z", "--no-renames", base, sha)
    return [name for name in raw.decode("utf-8").split("\0") if name]


def read_blob(root: Path, revision: str, path: str) -> str:
    """Return the text of ``path`` at ``revision``.

    Raises:
        SelectionError: git cannot read it (the file is absent at that commit, say).
    """
    return git(root, "show", f"{revision}:{path}").decode("utf-8")


def indent(line: str) -> int:
    """Return the number of leading whitespace characters of ``line``."""
    return len(line) - len(line.lstrip())


def settings_lines(text: str) -> list[str] | None:
    """Return the lines of a YAML settings file that are not blank and not full-line comments.

    See delivery_select.comments.md, block 11.
    """
    kept: list[str] = []
    skipped = False  # a blank or comment line lies between the last kept line and this one
    for line in text.split("\n"):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            skipped = True
            continue
        if (
            BLOCK_SCALAR.search(stripped)
            or stripped.count('"') % 2
            or stripped.count("'") % 2
            or ("\\" in stripped and '"' in stripped)
        ):
            return None
        # A line indented deeper than a line that opens no block, with a blank line between, is a
        # plain scalar's continuation, where the blank line is a newline in the value.
        if skipped and kept and indent(line) > indent(kept[-1]) and not kept[-1].endswith(":"):
            return None
        skipped = False
        kept.append(line.rstrip())
    return kept


def is_comment_only_edit(root: Path, base: str, sha: str, path: str) -> bool:
    """Return whether ``path`` differs between the commits in nothing but comments and blank lines.

    Anything that cannot be read or shown is False: the file then still counts as changed.
    """
    try:
        before = settings_lines(read_blob(root, base, path))
        after = settings_lines(read_blob(root, sha, path))
    except (SelectionError, UnicodeDecodeError):
        return False
    return before is not None and before == after


def without_comment_only_edits(root: Path, base: str, sha: str, changed: list[str]) -> list[str]:
    """Return ``changed`` without the lint settings that only had comments or blank lines edited."""
    return [
        path
        for path in changed
        if path not in LINT_SETTINGS or not is_comment_only_edit(root, base, sha, path)
    ]


def listed_shards(root: Path) -> list[dict[str, str]]:
    """Return the shards of the tree, listed by the program the workflows run.

    See delivery_select.comments.md, block 10.

    Raises:
        SelectionError: the list is empty or malformed.
    """
    done = subprocess.run(  # noqa: S603
        [sys.executable, str(root / "ansible" / "harness" / "list_shards.py")],
        capture_output=True,
        check=False,
        stdin=subprocess.DEVNULL,
        text=True,
    )
    shards = ci_select.parse_matrix(done.stdout) if done.returncode == 0 else None
    if shards is None:
        message = "the shard list is empty or malformed"
        raise SelectionError(message)
    return shards
