#!/usr/bin/env python3
"""Fail a pull request that changes a released surface without a release fragment.

Released surfaces in this repository that have no npm package use the `.release/`
fragment shape (the variant in github-workflows' `.release/README.md`). A fragment is
`.release/<slug>.md`: front matter with one key, `bump: major|minor|patch|none`, then a
required one-line summary. `bump: none` is the explicit opt-out.

SURFACES names every released surface and the exact paths that make it up. The
edge Caddy image is built from `hetzner/edge/Dockerfile` alone (its other inputs are
remote `ADD` URLs and the builder stage), so that file is the surface. A new released
surface is one more entry here, with its own test.

hetzner-host is not in this table: it has its own gate, `hetzner_host_changeset_gate.py`.

Rules:
- A malformed fragment added by the pull request fails it, whatever else changed.
- A change to a surface path fails unless the pull request adds a valid fragment.
- Only a fragment the pull request adds counts; editing one already on the base does not.

Usage: release_changeset_gate.py [--base REF]   (REF defaults to origin/main)
       release_changeset_gate.py --self-test     (proves the matcher still matches)
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path, PurePosixPath

FRAGMENT_DIR = ".release"
BUMPS = frozenset({"major", "minor", "patch", "none"})
SURFACES: dict[str, frozenset[str]] = {
    "edge-caddy": frozenset({"hetzner/edge/Dockerfile"}),
}


def is_fragment(path: str) -> bool:
    parts = PurePosixPath(path).parts
    return (
        len(parts) == 2
        and parts[0] == FRAGMENT_DIR
        and parts[1].endswith(".md")
        and parts[1] != "README.md"
    )


def changed_surfaces(changed: list[str]) -> list[str]:
    """Names of the released surfaces that a changed path belongs to, sorted."""
    return sorted(
        name
        for name, paths in SURFACES.items()
        if any(path in paths for path in changed)
    )


def fragment_problem(text: str) -> str | None:
    """Return why a fragment is malformed, or None when it is valid."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return "it must open with a '---' front matter line"
    try:
        close = lines.index("---", 1)
    except ValueError:
        return "its front matter is not closed by a '---' line"
    keys: dict[str, str] = {}
    for line in lines[1:close]:
        if not line.strip():
            continue
        key, sep, value = line.partition(":")
        if not sep:
            return f"front matter line {line!r} is not 'key: value'"
        keys[key.strip()] = value.strip()
    if set(keys) != {"bump"}:
        return "its front matter must hold exactly one key, 'bump'"
    if keys["bump"] not in BUMPS:
        return f"bump must be one of major, minor, patch, none; got {keys['bump']!r}"
    if not "\n".join(lines[close + 1 :]).strip():
        return "it needs a one-line summary after the front matter"
    return None


def missing_fragment_message(
    changed: list[str], added_valid: list[str]
) -> str | None:
    """Return the failure message for a surface change without a valid fragment."""
    surfaces = changed_surfaces(changed)
    if not surfaces or added_valid:
        return None
    return (
        f"Released surface(s) {', '.join(surfaces)} changed with no release fragment "
        f"added. Add .release/<slug>.md (see .release/README.md), with bump: none if "
        "a caller cannot see the change, and commit it in this PR."
    )


def self_test() -> int:
    """Prove the matcher still fails a bare surface change and passes the opt-outs."""
    surface = "hetzner/edge/Dockerfile"
    failures: list[str] = []
    if missing_fragment_message([surface], []) is None:
        failures.append("surface change with no fragment passed")
    if missing_fragment_message([surface, ".release/a.md"], [".release/a.md"]) is not None:
        failures.append("surface change with a valid added fragment failed")
    if missing_fragment_message(["docs/x.md"], []) is not None:
        failures.append("non-surface change failed")
    if missing_fragment_message(["hetzner/edge/render.ts"], []) is not None:
        failures.append("a sibling of the Dockerfile matched the surface")
    if fragment_problem("---\nbump: none\n---\nA summary.\n") is not None:
        failures.append("valid fragment with bump none was refused")
    if fragment_problem("---\nbump: minor\n---\n\n") is None:
        failures.append("fragment with no summary passed")
    if fragment_problem("---\nbump: huge\n---\nText.\n") is None:
        failures.append("fragment with an unknown bump passed")
    for name, failure in enumerate(failures, 1):
        print(f"self-test {name} failed: {failure}", file=sys.stderr)
    if failures:
        return 1
    print("release changeset gate self-test: ok")
    return 0


def _git_text(args: list[str], root: Path) -> list[str]:
    out = subprocess.run(
        ["git", *args], cwd=root, check=True, capture_output=True, text=True
    ).stdout
    return [line for line in out.splitlines() if line]


def _added_valid_fragments(added: list[str], root: Path) -> tuple[list[str], list[str]]:
    """Return (valid fragments, problem messages) for the fragments a PR adds."""
    valid: list[str] = []
    problems: list[str] = []
    for path in added:
        if not is_fragment(path):
            continue
        text = subprocess.run(
            ["git", "show", f"HEAD:{path}"],
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        problem = fragment_problem(text)
        if problem is None:
            valid.append(path)
        else:
            problems.append(f"{path}: {problem}")
    return valid, problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", default="origin/main")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    root = Path(__file__).resolve().parent.parent
    diff = f"{args.base}...HEAD"
    changed = _git_text(["diff", "--name-only", diff], root)
    added = _git_text(["diff", "--name-only", "--diff-filter=A", diff], root)
    valid, problems = _added_valid_fragments(added, root)
    if problems:
        for problem in problems:
            print(f"::error::malformed release fragment {problem}", file=sys.stderr)
        return 1
    message = missing_fragment_message(changed, valid)
    if message is None:
        print("release changeset gate: ok")
        return 0
    print(f"::error::{message}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
