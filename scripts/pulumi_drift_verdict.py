#!/usr/bin/env python3
"""Turn one stack's drift preview into a verdict: CLEAN, DRIFT or UNREADABLE.

Run by .github/workflows/pulumi-drift-check.yml. See pulumi_drift_verdict.md.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

CLEAN = "CLEAN"
DRIFT = "DRIFT"
UNREADABLE = "UNREADABLE"
VERDICTS = frozenset({CLEAN, DRIFT, UNREADABLE})

# Operations a preview lists that change nothing. `read` is how a StackReference
# appears, and `refresh` is what a refresh step is called; whether a refreshed
# resource that did change also lists an update is settled by plan-has-changes,
# which decides CLEAN, so these two only keep a clean stack from being counted
# as changed.
UNCHANGING_OPS = frozenset({"same", "read", "refresh"})

# The one hash of nothing (sha256 of empty input): a state export that printed
# nothing, so it is no fingerprint.
EMPTY_INPUT_HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")
OP_PATTERN = re.compile(r"^[a-z][a-z-]{0,31}$")
STACK_PATTERN = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
COUNTS_PATTERN = re.compile(r"^(none|[a-z][a-z-]*=[0-9]+( [a-z][a-z-]*=[0-9]+)*)$")
JOB_RESULTS = frozenset({"success", "failure", "cancelled", "skipped"})
OTHER_OP = "other"

# Reasons are fixed text. Nothing read from the preview, the state or the
# environment is ever copied into one.
REASON_PREVIEW_FAILED = "the preview did not succeed"
REASON_PREVIEW_UNREADABLE = "the preview output is missing or not a preview"
REASON_NO_FINGERPRINT = "the state could not be fingerprinted before and after the preview"
REASON_STATE_CHANGED = "the state changed while the check ran, so its answer is not trusted"
REASON_NO_VERDICT = "plan-has-changes gave no verdict"
REASON_CLEAN = "the refreshed preview changes nothing"
REASON_STEPS = "the refreshed preview lists changes"
REASON_NO_STEPS = (
    "plan-has-changes says changes, but no resource step changes: "
    "outputs differ or the plan shape was not understood"
)
REASON_CONTRADICTION = "plan-has-changes says clean, but the preview lists changes"
REASON_JOB = "the drift job gave no verdict"


@dataclass(frozen=True)
class Verdict:
    verdict: str
    reason: str
    counts: dict[str, int]


def count_ops(preview: object) -> dict[str, int] | None:
    """Count the preview's steps by operation, leaving `same` out; None if it is no preview.

    An operation name that is not plain lowercase letters and dashes is counted
    as `other`, so no text from the preview reaches a summary.
    """
    if not isinstance(preview, dict):
        return None
    steps = preview.get("steps")
    if not isinstance(steps, list):
        return None
    counts: dict[str, int] = {}
    for step in steps:
        if not isinstance(step, dict):
            return None
        op = step.get("op")
        if not isinstance(op, str):
            return None
        if op == "same":
            continue
        name = op if OP_PATTERN.match(op) else OTHER_OP
        counts[name] = counts.get(name, 0) + 1
    return counts


def changing(counts: dict[str, int]) -> int:
    return sum(n for op, n in counts.items() if op not in UNCHANGING_OPS)


def format_counts(counts: dict[str, int]) -> str:
    if not counts:
        return "none"
    return " ".join(f"{op}={counts[op]}" for op in sorted(counts))


def valid_fingerprint(value: str) -> bool:
    return bool(HASH_PATTERN.match(value)) and value != EMPTY_INPUT_HASH


def decide(
    preview_outcome: str,
    preview_text: str | None,
    has_changes: str,
    state_before: str,
    state_after: str,
) -> Verdict:
    """The verdict. Only a preview that succeeded, parsed, left the state as it found it,
    and that plan-has-changes calls wholly unchanged is CLEAN; every other path is red."""
    if preview_outcome != "success":
        return Verdict(UNREADABLE, REASON_PREVIEW_FAILED, {})
    counts: dict[str, int] | None = None
    if preview_text:
        try:
            counts = count_ops(json.loads(preview_text))
        except (ValueError, RecursionError):
            counts = None
    if counts is None:
        return Verdict(UNREADABLE, REASON_PREVIEW_UNREADABLE, {})
    if not (valid_fingerprint(state_before) and valid_fingerprint(state_after)):
        return Verdict(UNREADABLE, REASON_NO_FINGERPRINT, counts)
    if state_before != state_after:
        return Verdict(UNREADABLE, REASON_STATE_CHANGED, counts)
    if has_changes == "false":
        if changing(counts) == 0:
            return Verdict(CLEAN, REASON_CLEAN, counts)
        return Verdict(DRIFT, REASON_CONTRADICTION, counts)
    if has_changes == "true":
        if changing(counts) > 0:
            return Verdict(DRIFT, REASON_STEPS, counts)
        return Verdict(DRIFT, REASON_NO_STEPS, counts)
    return Verdict(UNREADABLE, REASON_NO_VERDICT, counts)


def read_preview(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def append(path: Path, text: str) -> None:
    with path.open("a", encoding="utf-8") as handle:
        handle.write(text)


def check(stack: str, preview: Path, github_output: Path, github_summary: Path) -> int:
    verdict = decide(
        os.environ.get("PREVIEW_OUTCOME", ""),
        read_preview(preview),
        os.environ.get("HAS_CHANGES", ""),
        os.environ.get("STATE_BEFORE", ""),
        os.environ.get("STATE_AFTER", ""),
    )
    counts = format_counts(verdict.counts)
    append(
        github_summary,
        "## Pulumi drift: " + stack + "\n\n"
        "| Stack | Verdict | Changes by operation | Why |\n"
        "| --- | --- | --- | --- |\n"
        f"| {stack} | {verdict.verdict} | {counts} | {verdict.reason} |\n",
    )
    # Written last and in one write: a failure before this leaves the outputs
    # unset, which the overview reads as UNREADABLE.
    append(github_output, f"verdict={verdict.verdict}\ncounts={counts}\nreason={verdict.reason}\n")
    print(f"{stack}: {verdict.verdict}: {counts}: {verdict.reason}")
    return 0 if verdict.verdict == CLEAN else 1


def overview_row(verdict: str, counts: str, result: str) -> tuple[str, str, str]:
    """(verdict, counts, why) for one stack's job; anything but a known verdict is UNREADABLE.

    The three values come from job outputs, so each is checked against its fixed form
    before it is printed.
    """
    safe_result = result if result in JOB_RESULTS else "unknown"
    if verdict not in VERDICTS:
        return UNREADABLE, "unknown", f"{REASON_JOB} (job {safe_result})"
    safe_counts = counts if COUNTS_PATTERN.match(counts) else "unknown"
    why = REASON_CLEAN if verdict == CLEAN else "read the stack's own job summary"
    return verdict, safe_counts, why


def overview(stacks: list[str], github_summary: Path) -> int:
    rows = []
    red = False
    for stack in stacks:
        key = stack.upper().replace("-", "_")
        verdict, counts, why = overview_row(
            os.environ.get(f"{key}_VERDICT", ""),
            os.environ.get(f"{key}_COUNTS", ""),
            os.environ.get(f"{key}_RESULT", ""),
        )
        red = red or verdict != CLEAN
        rows.append(f"| {stack} | {verdict} | {counts} | {why} |")
    text = (
        "## Pulumi drift check\n\n"
        "| Stack | Verdict | Changes by operation | Why |\n"
        "| --- | --- | --- | --- |\n" + "\n".join(rows) + "\n"
    )
    append(github_summary, text)
    print(text)
    return 1 if red else 0


def stack_name(value: str) -> str:
    if not STACK_PATTERN.match(value):
        raise argparse.ArgumentTypeError("a stack name is lowercase letters, digits and dashes")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("check", help="judge one stack's preview")
    one.add_argument("--stack", required=True, type=stack_name)
    one.add_argument("--preview", required=True, type=Path)
    one.add_argument("--github-output", required=True, type=Path)
    one.add_argument("--github-summary", required=True, type=Path)
    every = commands.add_parser("overview", help="one table over every stack's job")
    every.add_argument("--stack", required=True, action="append", type=stack_name)
    every.add_argument("--github-summary", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.command == "check":
        return check(args.stack, args.preview, args.github_output, args.github_summary)
    return overview(args.stack, args.github_summary)


if __name__ == "__main__":
    sys.exit(main())
