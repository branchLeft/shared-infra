#!/usr/bin/env python3
"""Decide, from the changed paths, whether one ci.yml job's steps need to run.

See ci_skip.comments.md, block 1.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

# The jobs that may skip, each with every repo path it reads ("/" suffix means a
# directory). A job reads these and nothing else; test_ci_skip.py and
# trace_reads.py check the map against its steps and Python, so it cannot drift.
UNITS: dict[str, tuple[str, ...]] = {
    "mail-typecheck": ("mail/", "scripts/pulumi-typescript5.pnpmfile.ts"),
    "pulumi-real-preview": (
        "scripts/pulumi_drift_verdict.py",
        "scripts/pulumi_plan_error.py",
        "scripts/pulumi_real_preview_cases.py",
        "scripts/pulumi_real_preview/",
        ".github/workflows/pulumi-drift-check.yml",
        "hetzner/.nvmrc",
    ),
    "mail-provision-checks": (
        "mail/",
        "hetzner/dns/zone.json",
        "hetzner/dns/publicpress.co.uk.json",
    ),
    "edge-config-validate": ("hetzner/edge/", "hetzner/edge-t/"),
    "monitoring-config-validate": (
        "hetzner/monitoring/",
        "hetzner/RUNBOOK-monitoring.md",
        "hetzner/dns/zone.json",
        "hetzner/dns/publicpress.co.uk.json",
        "hetzner/dns/trypublicpress.co.uk.json",
        "hetzner/status/stack/config.yaml",
        ".github/workflows/ci-config-validate.yml",
    ),
    "nextcloud1-config-validate": ("hetzner/nextcloud1/",),
    "shim-image-starts": ("mail/provision/",),
    "ovh-copy2-checks": ("ovh/copy2/",),
    "control-plane-config-validate": (
        "hetzner/control-plane/",
        "hetzner/provision/stack_keys_check.py",
        "hetzner/provision/fixtures/",
    ),
}

# The jobs that never skip, because they read the whole tree or most of it
# scripts-tests and pulumi-inventory-audit were
# ruled by the owner; the other four were found by tracing what their tests
# open. Changing this set is a reviewed edit to test_ci_skip.py as well.
ALWAYS_RUN: frozenset[str] = frozenset(
    {
        "scripts-tests",
        "pulumi-inventory-audit",
        "typecheck",
        "hetzner-typecheck",
        "hetzner-host-typecheck",
        "hetzner-provision-checks",
        "edge-widget-pins",
        "changeset-gate",
    }
)

# A changed path outside every zone is a file or directory this map has never
# heard of, so every job runs.
ZONES: tuple[str, ...] = (
    "ansible/",
    "hetzner/",
    "hetzner-host/",
    "mail/",
    "ovh/",
    "scripts/",
    "docs/",
    ".github/",
    ".claude/",
)

# A change here alters how every skippable job behaves, so every one runs.
UNIVERSAL: tuple[str, ...] = (
    ".github/workflows/ci.yml",
    ".github/workflows/ci-config-validate.yml",
    ".github/actions/ci-skip/",
    "scripts/ci_skip.py",
    "scripts/trace_reads.py",
)

EVENTS = ("pull_request", "merge_group")
SHA = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
GIT_TIMEOUT_SECONDS = 120


def under(path: str, prefix: str) -> bool:
    """True when `path` is the file `prefix` names, or inside the directory it names."""
    if prefix.endswith("/"):
        return path.startswith(prefix)
    return path == prefix


def in_any(path: str, prefixes: tuple[str, ...]) -> bool:
    return any(under(path, prefix) for prefix in prefixes)


def reads_of(unit: str) -> tuple[str, ...]:
    return UNITS[unit]


def decide(unit: str, event: str, changed: list[str] | None) -> tuple[bool, str]:
    """(run, reason). Every doubt is `run`: only a clean, fully mapped diff skips."""
    if event not in EVENTS:
        return True, "event is not a pull request or merge queue entry, so every job runs"
    if unit in ALWAYS_RUN:
        return True, "this job reads the whole tree and never skips"
    if unit not in UNITS:
        return True, "this job is not in the path map"
    if changed is None:
        return True, "the changed paths could not be read"
    if not changed:
        return True, "the diff is empty"
    for path in changed:
        if not isinstance(path, str) or not path or not in_any(path, ZONES):
            return True, "a changed path is outside every mapped zone"
    for path in changed:
        if in_any(path, UNIVERSAL):
            return True, "the CI skip machinery itself changed"
        if in_any(path, reads_of(unit)):
            return True, "a changed path is one this job reads"
    return False, "no changed path is one this job reads"


def git(args: list[str], runner=subprocess.run, cwd: str | None = None) -> subprocess.CompletedProcess:
    return runner(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        timeout=GIT_TIMEOUT_SECONDS,
        check=False,
    )


def has_commit(sha: str, runner=subprocess.run, cwd: str | None = None) -> bool:
    return git(["cat-file", "-e", f"{sha}^{{commit}}"], runner, cwd).returncode == 0


def changed_files(
    base: str | None, head: str | None, runner=subprocess.run, cwd: str | None = None
) -> list[str] | None:
    """The paths that differ between two commits, or None when they cannot be read.

    A depth-1 checkout usually lacks the base, so it is fetched anonymously by sha.
    """
    try:
        if not base or not head or not SHA.match(base) or not SHA.match(head):
            return None
        if not has_commit(head, runner, cwd):
            return None
        if not has_commit(base, runner, cwd):
            fetched = git(["fetch", "--no-tags", "--depth=1", "--quiet", "origin", base], runner, cwd)
            if fetched.returncode != 0 or not has_commit(base, runner, cwd):
                return None
        diff = git(["diff", "--name-only", "-z", "--no-renames", base, head], runner, cwd)
        if diff.returncode != 0:
            return None
        return [p for p in diff.stdout.decode("utf-8", "surrogateescape").split("\0") if p]
    except Exception:  # noqa: BLE001 - every failure is "could not read", which runs the job
        return None


def merge_first_parent(
    head: str | None, pr_head: str | None, runner=subprocess.run, cwd: str | None = None
) -> str | None:
    """The base branch tip a pull request's test-merge commit was made on, or None.

    See ci_skip.comments.md, block 2.
    """
    try:
        if not head or not pr_head or not SHA.match(head) or not SHA.match(pr_head):
            return None
        shown = git(["cat-file", "commit", head], runner, cwd)
        if shown.returncode != 0:
            return None
        header = shown.stdout.decode("utf-8", "replace").split("\n\n", 1)[0]
        parents = [line[len("parent ") :] for line in header.split("\n") if line.startswith("parent ")]
        if len(parents) != 2 or parents[1] != pr_head or not SHA.match(parents[0]):
            return None
        return parents[0]
    except Exception:  # noqa: BLE001 - every failure is "not a test merge", which keeps the event base
        return None


def changed_for(
    event: str,
    base: str | None,
    head: str | None,
    pr_head: str | None,
    runner=subprocess.run,
    cwd: str | None = None,
) -> list[str] | None:
    """The changed paths for this event; a pull request is compared with the commit it merges into.

    Falls back to the event's own base when the first parent cannot be used or fetched.
    """
    if event == "pull_request":
        first = merge_first_parent(head, pr_head, runner, cwd)
        if first is not None:
            changed = changed_files(first, head, runner, cwd)
            if changed is not None:
                return changed
    return changed_files(base, head, runner, cwd)


def one_line(text: str) -> str:
    """A reason is printed into $GITHUB_OUTPUT: it must stay one plain line."""
    return re.sub(r"[^A-Za-z0-9 ,.;:()/_-]", "?", text)[:200]


def main(argv: list[str] | None = None, environ=None, runner=subprocess.run) -> int:
    environ = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--unit", required=True, help="the ci.yml job key")
    args = parser.parse_args(argv)
    try:
        event = environ.get("EVENT_NAME", "")
        changed = None
        if event in EVENTS and args.unit in UNITS:
            changed = changed_for(
                event,
                environ.get("BASE_SHA"),
                environ.get("HEAD_SHA"),
                environ.get("PR_HEAD_SHA"),
                runner,
            )
        run, reason = decide(args.unit, event, changed)
    except Exception as error:  # noqa: BLE001 - a crash must widen the run, never skip it
        run, reason = True, f"the decision failed: {type(error).__name__}"
    print(f"run={'true' if run else 'false'}")
    print(f"reason={one_line(reason)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
