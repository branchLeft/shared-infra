"""Git helpers that release_cut.py, release_gate.py and release_select.py share.

See delivery_select.comments.md, block 1.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

SHA_LENGTH = 40
HEX = frozenset("0123456789abcdef")


class SelectionError(Exception):
    """Something git must answer for a release check could not be read, so the check refuses."""


def is_commit(value: str) -> bool:
    """Return whether ``value`` is 40 lowercase hex digits and not the all-zero null commit."""
    return len(value) == SHA_LENGTH and set(value) <= HEX and set(value) != {"0"}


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


def changed_since(root: Path, base: str, sha: str) -> list[str]:
    """Return the files that differ between two commits, renames shown as a delete and an add.

    See delivery_select.comments.md, block 9.

    Raises:
        SelectionError: git cannot diff the two commits.
    """
    raw = git(root, "diff", "--name-only", "-z", "--no-renames", base, sha)
    return [name for name in raw.decode("utf-8").split("\0") if name]
