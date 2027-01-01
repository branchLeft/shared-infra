"""Choose the lint legs a CI run must execute.

See lint_select.md.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from ci_select import PULL_REQUEST, inside

# The legs of the lint job, in the matrix's order.
PARTS = ("static", "checks", "rest", "slow", "units", "heavy")
# The legs that run every role's unit tests: the only ones a pull request may leave out.
ROLE_UNIT_PARTS = ("units", "heavy")

# What no role or pattern unit test reads. Any path not named here runs every leg.
UNREAD = (".github/", ".release/", "docs/", "scripts/")
# Under an UNREAD entry, but deciding what the legs run.
STILL_COVERED = (".github/workflows/ansible.yml", ".github/workflows/release.yml")


def read_by_no_role_test(path: str) -> bool:
    """Return whether a change to ``path`` cannot change a role or pattern unit test's result."""
    if inside(path, STILL_COVERED):
        return False
    root_page = "/" not in path and path.endswith(".md")
    return root_page or inside(path, UNREAD)


def lint_parts(event: str, changed: Sequence[str] | None, by_path: bool) -> list[str]:
    """Return the legs to run: every leg unless this pull request cannot affect the role tests."""
    everything = list(PARTS)
    if not by_path or event != PULL_REQUEST or not changed:
        return everything
    if not all(read_by_no_role_test(path) for path in changed):
        return everything
    return [part for part in PARTS if part not in ROLE_UNIT_PARTS]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Print parts=<JSON list> for the lint matrix.")
    parser.add_argument("--event", required=True)
    parser.add_argument("--changed-file", default="", help="NUL-separated paths; empty for none")
    parser.add_argument("--by-path", required=True, choices=("true", "false"))
    options = parser.parse_args(argv)
    changed = None
    if options.changed_file:
        raw = Path(options.changed_file).read_bytes().decode("utf-8", errors="surrogateescape")
        changed = [path for path in raw.split("\0") if path]
    parts = lint_parts(options.event, changed, options.by_path == "true")
    print(f"parts={json.dumps(parts)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
