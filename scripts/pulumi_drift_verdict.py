#!/usr/bin/env python3
"""Judge the nightly Pulumi drift check: the guard, one stack's verdict, the overview.

Run by .github/workflows/pulumi-drift-check.yml. See pulumi_drift_verdict.md.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

CLEAN = "CLEAN"
DRIFT = "DRIFT"
UNREADABLE = "UNREADABLE"
SKIPPED = "SKIPPED"
VERDICTS = frozenset({CLEAN, DRIFT, UNREADABLE, SKIPPED})
# What does not make the run red: a stack that is clean, or one deferred to an apply in flight.
NOT_RED = frozenset({CLEAN, SKIPPED})

# Operations a preview lists that change nothing. `read` is how a StackReference
# appears. A `refresh` step lists a resource whether or not it differs, so it is not
# a change by itself: a live difference shows as an update, replace, create or
# delete step (pulumi_drift_verdict.md says why).
UNCHANGING_OPS = frozenset({"same", "read", "refresh"})

# The one hash of nothing (sha256 of empty input): a state export that printed
# nothing, so it is no fingerprint.
EMPTY_INPUT_HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")
OP_PATTERN = re.compile(r"^[a-z][a-z-]{0,31}$")
STACK_PATTERN = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
COUNTS_PATTERN = re.compile(r"^(none|[a-z][a-z-]*=[0-9]+( [a-z][a-z-]*=[0-9]+)*)$")
REPO_PATTERN = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
DEFERRED_PATTERN = re.compile(r"^([a-z-]+\.yml):([0-9]{1,15})$")
JOB_RESULTS = frozenset({"success", "failure", "cancelled", "skipped"})
OTHER_OP = "other"
ANSI_PATTERN = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
SUMMARY_LIMIT = 120
# The failed read's status and message, as the overview's Why column shows them.
GUARD_REASON_LIMIT = 100

# Reasons are fixed text, except the one error diagnostic's first line below,
# which is cleaned (see summary_line). Nothing else read from the preview, the
# state or the environment is ever copied into a reason.
REASON_PREVIEW_FAILED = "the preview did not succeed"
REASON_PREVIEW_UNREADABLE = "the preview output is missing or not a preview"
REASON_PREVIEW_ERROR = "the preview reported an error diagnostic"
REASON_NO_FINGERPRINT = "the state could not be fingerprinted before and after the preview"
REASON_STATE_CHANGED = "the state changed while the check ran, so its answer is not trusted"
REASON_NO_VERDICT = "plan-has-changes gave no verdict"
REASON_CLEAN = "the refreshed preview changes nothing"
REASON_STEPS = "the refreshed preview lists changes"
REASON_REFRESH_ONLY = "every step is a refresh, read or same: no update, replace, create or delete step"
REASON_FILTER_UNREADABLE = "the preview without its refresh steps could not be built or read"
REASON_NO_STEPS = (
    "plan-has-changes says changes, but no resource step changes: "
    "outputs differ or the plan shape was not understood"
)
REASON_CONTRADICTION = "plan-has-changes says clean, but the preview lists changes"
REASON_JOB = "the drift job gave no verdict"
REASON_GUARD_UNREADABLE = "the Actions API could not be read, so an apply in flight could not be ruled out"
REASON_GUARD_MISSING = "the guard gave no answer"

# What the guard reads. The apply job of each stack, by the `name:` ci.yml gives it
# (scripts/test_pulumi_drift_check_workflow.py pins these to ci.yml), and the job of the
# tenants state re-key, which changes that stack's state outside an apply.
APPLY_JOB_NAMES = {
    "mail": "Apply (mail, pulumi up)",
    "network": "Apply (hetzner network, pulumi up)",
    "estate": "Apply (hetzner estate, pulumi up)",
    "dns": "Apply (hetzner dns, pulumi up)",
    "tenants": "Apply (hetzner tenants, pulumi up)",
}
REWRAP_JOB_NAME = "Re-key the tenants state (production)"
# The event a workflow's runs are read for: ci.yml applies only on a push.
WORKFLOW_EVENTS: dict[str, str | None] = {
    "ci.yml": "push",
    "tenants-preview.yml": None,
    "tenants-state-rewrap.yml": None,
}
ACTIVE_STATUSES = ("queued", "in_progress", "waiting")
PROCEED = "proceed"
DEFER = "skipped"
UNREAD = "unreadable"


@dataclass(frozen=True)
class Verdict:
    verdict: str
    reason: str
    counts: dict[str, int]


def summary_line(message: object) -> str:
    """The first line of a diagnostic's message, cleaned to plain printable text.

    Only the first line (the summary) is kept, escape codes are dropped, anything but
    printable ASCII and anything that could break a table or a link becomes `?`, and it
    is cut at 120 characters.
    """
    if not isinstance(message, str):
        return "no message"
    for line in ANSI_PATTERN.sub("", message).splitlines():
        line = line.strip()
        if line:
            cleaned = "".join(c if " " <= c <= "~" and c not in "|`<>[]\\$&" else "?" for c in line)
            return cleaned[:SUMMARY_LIMIT]
    return "no message"


def error_summary(preview: object) -> str | None:
    """The cleaned first line of the first `error` diagnostic of a preview, if it has one."""
    if not isinstance(preview, dict):
        return None
    diagnostics = preview.get("diagnostics")
    if not isinstance(diagnostics, list):
        return None
    for diagnostic in diagnostics:
        if isinstance(diagnostic, dict) and diagnostic.get("severity") == "error":
            return summary_line(diagnostic.get("message"))
    return None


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


def without_refresh(text: str) -> str | None:
    """The preview with its `refresh` steps, and their count in changeSummary, taken out.

    None if the text is not a preview this can read. plan-has-changes returns at the first
    step that is not `same` or a clean read, so a refresh step would hide its other checks;
    it is given this copy instead.
    """
    try:
        parsed = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict) or not isinstance(parsed.get("steps"), list):
        return None
    steps = parsed["steps"]
    if not all(isinstance(step, dict) for step in steps):
        return None
    parsed["steps"] = [step for step in steps if step.get("op") != "refresh"]
    summary = parsed.get("changeSummary")
    if isinstance(summary, dict):
        summary.pop("refresh", None)
    return json.dumps(parsed)


def filtered_matches(text: str, filtered: str | None) -> bool:
    """Whether `filtered` is the refresh-free copy of the preview `text`, exactly as built above."""
    expected = without_refresh(text)
    return expected is not None and filtered == expected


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
    filtered: str | None = None,
) -> Verdict:
    """The verdict. Only a preview that succeeded, parsed, reported no error, left the state
    as it found it, and that plan-has-changes calls wholly unchanged is CLEAN; every other
    path is red.

    plan-has-changes is given the preview without its refresh steps (`filtered`, see
    without_refresh). Where the preview has refresh steps, that copy must be the one built
    from it, or the verdict is UNREADABLE."""
    if preview_outcome != "success":
        return Verdict(UNREADABLE, REASON_PREVIEW_FAILED, {})
    parsed: object = None
    if preview_text:
        try:
            parsed = json.loads(preview_text)
        except (ValueError, RecursionError):
            parsed = None
    counts = count_ops(parsed)
    if counts is None:
        return Verdict(UNREADABLE, REASON_PREVIEW_UNREADABLE, {})
    error = error_summary(parsed)
    if error is not None:
        return Verdict(UNREADABLE, f"{REASON_PREVIEW_ERROR}: {error}", counts)
    if not (valid_fingerprint(state_before) and valid_fingerprint(state_after)):
        return Verdict(UNREADABLE, REASON_NO_FINGERPRINT, counts)
    if state_before != state_after:
        return Verdict(UNREADABLE, REASON_STATE_CHANGED, counts)
    refreshes = counts.get("refresh", 0)
    if refreshes and not filtered_matches(preview_text or "", filtered):
        return Verdict(UNREADABLE, REASON_FILTER_UNREADABLE, counts)
    if has_changes == "false":
        if changing(counts) == 0:
            return Verdict(CLEAN, REASON_REFRESH_ONLY if refreshes else REASON_CLEAN, counts)
        return Verdict(DRIFT, REASON_CONTRADICTION, counts)
    if has_changes == "true":
        if changing(counts) > 0:
            return Verdict(DRIFT, REASON_STEPS, counts)
        # No step changes, yet plan-has-changes finds a difference (a same step, an output, the
        # plan): on the refresh-free copy, so a refresh step does not hide it.
        return Verdict(DRIFT, REASON_NO_STEPS, counts)
    return Verdict(UNREADABLE, REASON_NO_VERDICT, counts)


# The guard: is an apply, or a change to a stack's state, queued, waiting or running?


@dataclass(frozen=True)
class Watch:
    workflow: str
    jobs: frozenset[str]


@dataclass(frozen=True)
class ActiveRun:
    """A run of a workflow that is queued, waiting or in progress, with each job's status."""

    workflow: str
    run_id: int
    jobs: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Guard:
    state: str
    workflow: str = ""
    run_id: int = 0
    # The failed read's status and message, for the log only; not part of the answer.
    reason: str = field(default="", compare=False)


def watches(stack: str) -> tuple[Watch, ...]:
    """The workflows whose jobs can apply or change this stack's state, and those jobs' names."""
    apply_job = frozenset({APPLY_JOB_NAMES[stack]})
    found = [Watch("ci.yml", apply_job)]
    if stack == "tenants":
        found.append(Watch("tenants-preview.yml", apply_job))
        found.append(Watch("tenants-state-rewrap.yml", frozenset({REWRAP_JOB_NAME})))
    return tuple(found)


def guard_decision(stack: str, runs: list[ActiveRun] | None, reason: str = "") -> Guard:
    """PROCEED, DEFER to a run, or UNREAD. `runs` is None when an API read failed, and
    `reason` then says what the failed read answered.

    Only an apply (or state change) that is in progress defers the stack. A run queued, or
    waiting for an approval, has changed nothing yet and does not defer it: a change made
    while the check runs is caught by the state fingerprint.
    """
    if runs is None:
        return Guard(UNREAD, reason=reason)
    for watch in watches(stack):
        for run in sorted(runs, key=lambda r: r.run_id):
            if run.workflow != watch.workflow:
                continue
            if any(status == "in_progress" for name, status in run.jobs if name in watch.jobs):
                return Guard(DEFER, run.workflow, run.run_id)
    return Guard(PROCEED)


class ApiError(Exception):
    """An Actions API read failed or answered something this script does not understand.

    `status` is the HTTP status gh reported ("" when it reported none), and `message` is the
    cleaned first line of what it said. Both are safe to print: see summary_line.
    """

    def __init__(self, message: str, status: str = "") -> None:
        super().__init__(message)
        self.message = message
        self.status = status

    def describe(self) -> str:
        return f"HTTP {self.status}: {self.message}" if self.status else self.message


HTTP_STATUS_PATTERN = re.compile(r"\(HTTP (\d{3})\)")


def api_failure(stderr: str, stdout: str) -> ApiError:
    """The error for a gh api call that exited non-zero: its HTTP status and its message.

    gh writes `gh: <message> (HTTP <status>)` to stderr; the response body on stdout may carry
    the API's own `message`. Only the status and the cleaned summary line are kept.
    """
    status_match = HTTP_STATUS_PATTERN.search(stderr)
    status = status_match.group(1) if status_match else ""
    if stderr.strip():
        message = summary_line(HTTP_STATUS_PATTERN.sub("", stderr))
    else:
        message = "no message"
    if message == "no message":
        try:
            body: object = json.loads(stdout)
        except ValueError:
            body = None
        if isinstance(body, dict):
            message = summary_line(body.get("message"))
    return ApiError(message, status)


GetJson = Callable[[str], object]


def gh_json(path: str) -> object:
    """One read of the Actions API through the gh CLI, with the job's own token.

    A failed read raises ApiError with the status and message gh gave, so the log names the
    cause instead of a bare "did not answer".
    """
    try:
        result = subprocess.run(
            ["gh", "api", path], capture_output=True, text=True, check=False, timeout=60
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise ApiError("gh could not run") from error
    if result.returncode != 0:
        raise api_failure(result.stderr, result.stdout)
    try:
        return json.loads(result.stdout)
    except ValueError as error:
        raise ApiError("the Actions API answer is not JSON") from error


def listing(page: object, key: str) -> list[dict[str, object]]:
    """The items of one API page, refusing a page that is not whole.

    A page that holds fewer items than its total_count is refused: a run or a job on the
    next page could be the apply, and it would be read as no apply.
    """
    if not isinstance(page, dict):
        raise ApiError("the Actions API answer is not an object")
    items = page.get(key)
    total = page.get("total_count")
    if not isinstance(items, list) or not isinstance(total, int) or isinstance(total, bool):
        raise ApiError("the Actions API answer has no list and total")
    if total > len(items) or not all(isinstance(item, dict) for item in items):
        raise ApiError("the Actions API answer is not a whole page")
    return [item for item in items if isinstance(item, dict)]


def fetch_active_runs(repo: str, workflow: str, get: GetJson) -> list[ActiveRun]:
    """Every queued, waiting or in-progress run of one workflow, with its jobs' statuses."""
    event = WORKFLOW_EVENTS[workflow]
    seen: dict[int, ActiveRun] = {}
    for status in ACTIVE_STATUSES:
        query = f"status={status}&per_page=100" + (f"&event={event}" if event else "")
        page = get(f"repos/{repo}/actions/workflows/{workflow}/runs?{query}")
        for run in listing(page, "workflow_runs"):
            run_id = run.get("id")
            if not isinstance(run_id, int) or isinstance(run_id, bool):
                raise ApiError("a run has no id")
            if run_id in seen:
                continue
            jobs_page = get(f"repos/{repo}/actions/runs/{run_id}/jobs?per_page=100")
            jobs: list[tuple[str, str]] = []
            for job in listing(jobs_page, "jobs"):
                name, state = job.get("name"), job.get("status")
                if not isinstance(name, str) or not isinstance(state, str):
                    raise ApiError("a job has no name or status")
                jobs.append((name, state))
            seen[run_id] = ActiveRun(workflow, run_id, tuple(jobs))
    return list(seen.values())


def guard_all(repo: str, stacks: list[str], get: GetJson) -> dict[str, Guard]:
    """The guard's answer for each stack. A workflow that could not be read makes every stack
    that watches it UNREAD, even when another workflow shows a run: a failed read is never SKIPPED."""
    runs_by_workflow: dict[str, list[ActiveRun] | None] = {}
    failures: dict[str, str] = {}
    answers: dict[str, Guard] = {}
    for stack in stacks:
        collected: list[ActiveRun] = []
        reasons: list[str] = []
        for watch in watches(stack):
            if watch.workflow not in runs_by_workflow:
                try:
                    runs_by_workflow[watch.workflow] = fetch_active_runs(repo, watch.workflow, get)
                except ApiError as error:
                    runs_by_workflow[watch.workflow] = None
                    failures[watch.workflow] = f"reading {watch.workflow} runs failed: {error.describe()}"
            fetched = runs_by_workflow[watch.workflow]
            if fetched is None:
                reasons.append(failures[watch.workflow])
            else:
                collected.extend(fetched)
        if reasons:
            answers[stack] = guard_decision(stack, None, "; ".join(reasons))
        else:
            answers[stack] = guard_decision(stack, collected)
    return answers


def append(path: Path, text: str) -> None:
    with path.open("a", encoding="utf-8") as handle:
        handle.write(text)


def guard(repo: str, stacks: list[str], github_output: Path) -> int:
    answers = guard_all(repo, stacks, gh_json)
    lines = []
    for stack in stacks:
        answer = answers[stack]
        deferred = f"{answer.workflow}:{answer.run_id}" if answer.state == DEFER else ""
        reason = summary_line(answer.reason) if answer.state == UNREAD and answer.reason.strip() else ""
        lines.append(f"{stack}={answer.state}\n{stack}_run={deferred}\n{stack}_reason={reason}\n")
        print(f"{stack}: {answer.state} {deferred}".rstrip())
        if answer.state == UNREAD and answer.reason:
            print(f"  {stack}: {answer.reason}")
    append(github_output, "".join(lines))
    return 0


def read_preview(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def filter_refresh(preview: Path, out: Path) -> int:
    """Write the preview without its refresh steps, for plan-has-changes. Writes nothing if the
    preview cannot be read; the judge then answers UNREADABLE for a preview with refresh steps."""
    out.unlink(missing_ok=True)
    copy = without_refresh(read_preview(preview) or "")
    if copy is None:
        print("filter: the preview is not one this can read")
        return 1
    out.write_text(copy, encoding="utf-8")
    print("filter: refresh steps taken out")
    return 0


def check(
    stack: str, preview: Path, github_output: Path, github_summary: Path, filtered: Path | None = None
) -> int:
    verdict = decide(
        os.environ.get("PREVIEW_OUTCOME", ""),
        read_preview(preview),
        os.environ.get("HAS_CHANGES", ""),
        os.environ.get("STATE_BEFORE", ""),
        os.environ.get("STATE_AFTER", ""),
        read_preview(filtered) if filtered is not None else None,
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


def deferred_text(deferred: str, repo: str) -> str:
    """'deferred to ci.yml run 123' with a link when the repository name is a plain one."""
    match = DEFERRED_PATTERN.match(deferred)
    if match is None:
        return "deferred to a run in flight"
    workflow, run_id = match.group(1), match.group(2)
    if workflow not in WORKFLOW_EVENTS:
        return "deferred to a run in flight"
    label = f"{workflow} run {run_id}"
    if REPO_PATTERN.match(repo):
        label = f"[{label}](https://github.com/{repo}/actions/runs/{run_id})"
    return f"deferred to {label}, which has an apply or a state change for this stack queued, waiting or running"


def guard_detail(guard_reason: str) -> str:
    """The failed read's status and message for the Why column, cleaned and cut; "" if none."""
    if not guard_reason.strip():
        return ""
    return summary_line(guard_reason)[:GUARD_REASON_LIMIT]


def overview_row(
    guard_state: str, deferred: str, verdict: str, counts: str, result: str, repo: str = "", guard_reason: str = ""
) -> tuple[str, str, str]:
    """(verdict, counts, why) for one stack; anything not known is UNREADABLE.

    The values come from job outputs, so each is checked against its fixed form before it
    is printed. The guard is read first: a stack it deferred is SKIPPED, not red, and a
    stack it could not judge is never SKIPPED. An unreadable guard's Why names what the
    failed read answered, when the guard passed that on.
    """
    if guard_state == DEFER:
        return SKIPPED, "none", deferred_text(deferred, repo)
    if guard_state == UNREAD:
        detail = guard_detail(guard_reason)
        return UNREADABLE, "unknown", f"{REASON_GUARD_UNREADABLE}: {detail}" if detail else REASON_GUARD_UNREADABLE
    if guard_state != PROCEED:
        return UNREADABLE, "unknown", REASON_GUARD_MISSING
    safe_result = result if result in JOB_RESULTS else "unknown"
    if verdict not in {CLEAN, DRIFT, UNREADABLE}:
        return UNREADABLE, "unknown", f"{REASON_JOB} (job {safe_result})"
    safe_counts = counts if COUNTS_PATTERN.match(counts) else "unknown"
    why = REASON_CLEAN if verdict == CLEAN else "read the stack's own job summary"
    return verdict, safe_counts, why


def overview(stacks: list[str], github_summary: Path) -> int:
    rows = []
    red = False
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    for stack in stacks:
        key = stack.upper().replace("-", "_")
        verdict, counts, why = overview_row(
            os.environ.get(f"{key}_GUARD", ""),
            os.environ.get(f"{key}_DEFERRED", ""),
            os.environ.get(f"{key}_VERDICT", ""),
            os.environ.get(f"{key}_COUNTS", ""),
            os.environ.get(f"{key}_RESULT", ""),
            repo,
            os.environ.get(f"{key}_GUARD_REASON", ""),
        )
        red = red or verdict not in NOT_RED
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


def repo_name(value: str) -> str:
    if not REPO_PATTERN.match(value):
        raise argparse.ArgumentTypeError("a repository is owner/name")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    commands = parser.add_subparsers(dest="command", required=True)
    ahead = commands.add_parser("guard", help="defer a stack that has an apply in flight")
    ahead.add_argument("--repo", required=True, type=repo_name)
    ahead.add_argument("--stack", required=True, action="append", type=stack_name, choices=sorted(APPLY_JOB_NAMES))
    ahead.add_argument("--github-output", required=True, type=Path)
    one = commands.add_parser("check", help="judge one stack's preview")
    one.add_argument("--stack", required=True, type=stack_name)
    one.add_argument("--preview", required=True, type=Path)
    one.add_argument("--github-output", required=True, type=Path)
    one.add_argument("--github-summary", required=True, type=Path)
    one.add_argument("--filtered", type=Path, default=None, help="the preview without its refresh steps")
    cut = commands.add_parser("filter", help="write the preview without its refresh steps")
    cut.add_argument("--preview", required=True, type=Path)
    cut.add_argument("--out", required=True, type=Path)
    every = commands.add_parser("overview", help="one table over every stack's job")
    every.add_argument("--stack", required=True, action="append", type=stack_name)
    every.add_argument("--github-summary", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.command == "guard":
        return guard(args.repo, args.stack, args.github_output)
    if args.command == "check":
        return check(args.stack, args.preview, args.github_output, args.github_summary, args.filtered)
    if args.command == "filter":
        return filter_refresh(args.preview, args.out)
    return overview(args.stack, args.github_summary)


if __name__ == "__main__":
    sys.exit(main())
