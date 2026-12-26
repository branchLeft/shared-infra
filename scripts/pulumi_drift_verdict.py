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
# Operations that create, change or remove a resource, or bring one under management. An apply runs each
# of them. The engine's names are in pkg/resource/deploy/step.go at the Pulumi version CI pins (v3.278.0):
# `import` and `import-replacement` are its import steps, and an apply runs them.
CHANGING_OPS = frozenset(
    {"create", "update", "delete", "replace", "create-replacement", "delete-replaced", "import", "import-replacement"}
)
# Every operation this check knows. A step of any other kind cannot be judged, so it is UNREADABLE.
KNOWN_OPS = UNCHANGING_OPS | CHANGING_OPS
# The outputs of each stack that another stack reads through a StackReference, by name. The preview does
# not say which output differs, so the saved update plan does: a changed output of this map is drift, and
# any other changed output is not. The map is joined from two sets kept apart on purpose:
# CONSUMED_HERE is what this repository's sources read, and test_pulumi_drift_verdict.py pins it to them.
# CONSUMED_BY_GHOST_PLATFORM is what ghost-platform's infra stacks read, which no check in this repository
# can see: a new reader there must be added to that set by hand.
CONSUMED_HERE: dict[str, frozenset[str]] = {
    "network": frozenset({"networkId"}),
    "estate": frozenset({"edge1PublicIpv4"}),
}
CONSUMED_BY_GHOST_PLATFORM: dict[str, frozenset[str]] = {
    "network": frozenset({"networkId"}),
    "estate": frozenset({"edge1PublicIpv4", "estateLocation"}),
}
CONSUMED_OUTPUTS: dict[str, frozenset[str]] = {
    stack: CONSUMED_HERE.get(stack, frozenset()) | CONSUMED_BY_GHOST_PLATFORM.get(stack, frozenset())
    for stack in CONSUMED_HERE.keys() | CONSUMED_BY_GHOST_PLATFORM.keys()
}
STACK_TYPE = "pulumi:pulumi:Stack"
# Only these characters are printed from a resource's type or name, or a property's name, so none
# of them can break a table or a link. Anything else is `?`.
NAME_UNSAFE = re.compile(r"[^A-Za-z0-9._:/-]")
# A run of letters and digits, 20 or more long, with a digit in it, reads as a token: never printed.
TOKEN_RUN = re.compile(r"(?=[A-Za-z0-9]*[0-9])[A-Za-z0-9]{20,}")
# The operations changeSummary counts: the engine counts a step only when it is logical. Create, delete and
# import are not logical while they replace a resource, so a replace is counted once, as `replace`
# (ImportStep.Logical and CreateStep.Logical in pkg/resource/deploy/step.go at v3.278.0).
LOGICAL_OPS = frozenset({"create", "update", "delete", "replace", "import"})
# What an error line never prints: a URL, a host name, an IPv4 or IPv6 address, a mail address as a whole,
# and a run of 20 or more characters that a secret is made of (letters, digits and the `/`, `+`, `=`, `_`,
# `-` a secret carries). Applied to the whole message before its first line is taken.
IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
IPV6 = re.compile(r"\b(?:[0-9A-Fa-f]{0,4}:){3,}[0-9A-Fa-f]{0,4}\b")
# A compressed address (`fe80::1`): hex groups around `::`, with a digit in it, so that a name such as
# `a::b` (letters only) is not one.
IPV6_COMPRESSED = re.compile(r"\b(?=[0-9A-Fa-f:]*\d)[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4})*::(?:[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4})*)?")
MAIL_ADDRESS = re.compile(r"\S+@\S+")
# A URL (its scheme and everything after it) and a host name (labels, then a letters-only top-level name, so a
# version such as `3.278.0` is not one). Masked in an error line, as an address is.
URL = re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]*://\S+")
HOST_NAME = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}\b")
SECRET_RUN = re.compile(r"[A-Za-z0-9+/=_-]{20,}")
NAME_LIMIT = 80
MAX_LISTED_STEPS = 10
MAX_LISTED_PROPERTIES = 8
DETAIL_LIMIT = 500
WHY_LIMIT = 200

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
SUMMARY_LIMIT = 240
# The failed read's status and message, as the overview's Why column shows them.
GUARD_REASON_LIMIT = 100

# Reasons are fixed text, except the one error diagnostic's first line below,
# which is cleaned (see summary_line), and the names of changed outputs that
# another stack reads, which are cleaned by name_text. Nothing else read from the
# preview, the plan, the state or the environment is ever copied into a reason.
REASON_PREVIEW_FAILED = "the preview did not succeed"
REASON_PREVIEW_UNREADABLE = "the preview output is missing or not a preview"
REASON_PREVIEW_ERROR = "the preview reported an error diagnostic"
REASON_NO_FINGERPRINT = "the state could not be fingerprinted before and after the preview"
REASON_STATE_CHANGED = "the state changed while the check ran, so its answer is not trusted"
REASON_NO_VERDICT = "plan-has-changes gave no verdict"
REASON_PLAN_NOT_UNDERSTOOD = (
    "plan-has-changes could not read the saved plan, so its answer cannot show that nothing changes"
)
# plan-has-changes' headline when it could not read the plan (HEADLINE_NOT_UNDERSTOOD in
# branchLeft/github-workflows .github/actions/plan-has-changes, at the revision this workflow pins).
NOT_UNDERSTOOD_HEADLINE = "Plan not understood, treated as changes: approval required"
REASON_CLEAN = "the refreshed preview changes nothing"
REASON_STEPS = "the refreshed preview lists changes"
REASON_REFRESH_ONLY = "every step is a refresh, read or same: no update, replace, create or delete step"
REASON_FILTER_UNREADABLE = "the preview without its refresh steps could not be built or read"
REASON_NO_STEP_CHANGES = "no step changes a resource"
# The outputs rule (consumed_outputs_verdict). The changed output names it prints are cleaned by name_text.
REASON_CONSUMED_CHANGED = "a changed output is one that another stack reads"
REASON_PLAN_MISSING = "the saved update plan is missing or unreadable, so the changed outputs cannot be named"
REASON_PLAN_SHAPE = "the saved update plan has a shape this check does not know, so the changed outputs cannot be named"
REASON_PLAN_NO_OUTPUTS = "plan-has-changes says a change, but the saved plan lists no changed output"
REASON_UNKNOWN_STEP = "a step of a kind this check does not know, so the steps cannot be judged"
REASON_COUNT_MISMATCH = "the change summary does not count the steps it lists"
REASON_SUMMARY_UNKNOWN = "the change summary counts an operation this check does not know"
REASON_NO_ROOT = "the preview does not list exactly one root stack step (not counting its refresh)"
REASON_NO_REFRESH = "the preview did not look at the real resources: it has no refresh step of the root stack"
REASON_CORRUPT = "the preview says it may be corrupt (maybeCorrupt)"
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
    "media": "Apply (hetzner media, pulumi up)",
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
    # What the reason is about, in printable table-safe text: the resources and their properties,
    # the outputs by name, or plan-has-changes' note. Never a value from the preview or the state.
    detail: str = ""


@dataclass(frozen=True)
class PlanOutputs:
    """The root stack's top-level outputs the saved update plan lists as changed, by name only.
    `problem` is set, and `names` empty, when the plan cannot be read or has a shape this check does not know.
    The default is the fail-closed answer: no plan was read."""

    names: frozenset[str] = frozenset()
    problem: str = REASON_PLAN_MISSING


def summary_line(message: object) -> str:
    """The first line of a diagnostic's message, cleaned to plain printable text.

    Only the first line (the summary) is kept, escape codes are dropped, anything but
    printable ASCII and anything that could break a table or a link becomes `?`, and it
    is cut at SUMMARY_LIMIT characters.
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
            return TOKEN_RUN.sub("?", summary_line(redact(diagnostic.get("message"))))
    return None


def redact(message: object) -> object:
    """The message with every URL, host name, IP address, mail address and secret-shaped run replaced by `?`,
    before its first line is taken (so a secret cut at the line's end is still whole when it is replaced).
    A URL goes first, so the host inside it is not left behind."""
    if not isinstance(message, str):
        return message
    for pattern in (URL, MAIL_ADDRESS, HOST_NAME, IPV4, IPV6, IPV6_COMPRESSED, SECRET_RUN):
        message = pattern.sub("?", message)
    return message


def name_text(value: str, limit: int = NAME_LIMIT) -> str:
    """A resource's type or name, or a property's name, as printed: plain characters only, no token."""
    return TOKEN_RUN.sub("?", NAME_UNSAFE.sub("?", value))[:limit]


def table_text(value: str, limit: int) -> str:
    """Text for one table cell or one job output: one line, printable ASCII, no table or link
    character, no token, cut at `limit`. Only fixed reasons and names from name_text reach it."""
    flat = " ".join(value.split())
    cleaned = "".join(c if " " <= c <= "~" and c not in "|`<>[]\\$&" else "?" for c in flat)
    return TOKEN_RUN.sub("?", cleaned)[:limit]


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


def parse_preview(text: str | None) -> object:
    if not text:
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def preview_steps(parsed: object) -> list[dict[str, object]]:
    """The steps of a preview that count_ops has accepted (every one a dict with an op)."""
    if not isinstance(parsed, dict) or not isinstance(parsed.get("steps"), list):
        return []
    return [step for step in parsed["steps"] if isinstance(step, dict)]


def summary_problem(parsed: object, counts: dict[str, int]) -> str | None:
    """Why changeSummary cannot be trusted to count the steps, or None if it can.

    It must be present; every operation it names must be one this check knows; and each logical
    operation (LOGICAL_OPS) must count exactly the steps that list it. A count is an integer, and a
    bool is not one. A preview with no changeSummary cannot be checked, so it fails."""
    summary = parsed.get("changeSummary") if isinstance(parsed, dict) else None
    if not isinstance(summary, dict):
        return REASON_COUNT_MISMATCH
    if any(op not in KNOWN_OPS for op in summary):
        return REASON_SUMMARY_UNKNOWN
    for op in LOGICAL_OPS:
        value = summary.get(op, 0)
        if not isinstance(value, int) or isinstance(value, bool) or value != counts.get(op, 0):
            return REASON_COUNT_MISMATCH
    return None


def state_section(state: object, section: str) -> dict[str, object]:
    if not isinstance(state, dict):
        return {}
    found = state.get(section)
    return found if isinstance(found, dict) else {}


def urn_type_and_name(urn: object) -> tuple[str, str]:
    """The type and the name of a URN, as printed: `urn:pulumi:<stack>::<project>::<type>::<name>`."""
    if not isinstance(urn, str):
        return "?", "?"
    parts = urn.split("::")
    if len(parts) < 4:
        return "?", "?"
    return name_text(parts[2]), name_text(parts[-1])


def differing_properties(step: dict[str, object]) -> list[str]:
    """The names (never the values) of the inputs and outputs that differ between the step's
    old and new state, sorted and at most MAX_LISTED_PROPERTIES of them."""
    old, new = step.get("oldState"), step.get("newState")
    names: set[str] = set()
    for section in ("inputs", "outputs"):
        # The engine's new state carries a section only when it has one (plan-has-changes says the same):
        # a section the new state lacks is not a change, or every old key would read as changed.
        if not isinstance(state_section_or_none(new, section), dict):
            continue
        before, after = state_section(old, section), state_section(new, section)
        for key in set(before) | set(after):
            if before.get(key) != after.get(key):
                names.add(name_text(key))
    return sorted(names)[:MAX_LISTED_PROPERTIES]


def describe_steps(steps: list[dict[str, object]]) -> str:
    """One item per changing step: its operation, its type and name, and the names of the
    properties that differ. Operations are known words; no value of the preview is printed."""
    items = []
    for step in steps[:MAX_LISTED_STEPS]:
        op = str(step.get("op"))
        type_name, name = urn_type_and_name(step.get("urn"))
        item = f"{op} {type_name} {name}"
        props = differing_properties(step)
        if props:
            item += " (properties: " + ", ".join(props) + ")"
        items.append(item)
    if len(steps) > MAX_LISTED_STEPS:
        items.append(f"and {len(steps) - MAX_LISTED_STEPS} more")
    return "; ".join(items)


def state_section_or_none(state: object, section: str) -> object:
    """The section of a state, or None when the state does not carry it."""
    if not isinstance(state, dict):
        return None
    return state.get(section)


def is_root_stack(step: dict[str, object]) -> bool:
    return urn_type_and_name(step.get("urn"))[0] == STACK_TYPE


def root_steps(steps: list[dict[str, object]]) -> list[dict[str, object]]:
    """The root stack's steps that are not refreshes. A preview has exactly one. With `--refresh` the
    engine lists the root stack twice: once as `refresh`, and once with its real operation (`same`
    when nothing changed). The verdict reads no value of this step; the outputs are plan-has-changes'."""
    return [step for step in steps if is_root_stack(step) and step.get("op") != "refresh"]


def root_refreshes(steps: list[dict[str, object]]) -> list[dict[str, object]]:
    """The root stack's refresh steps. A preview has at most one, beside its real root step."""
    return [step for step in steps if is_root_stack(step) and step.get("op") == "refresh"]


def plan_note(path: str) -> str:
    """plan-has-changes' own reason, from the file its action wrote: the last line of its summary,
    cleaned. A note for the overview only; it never decides a verdict on its own."""
    if not path:
        return ""
    try:
        lines = [line for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
    except (OSError, UnicodeDecodeError):
        return ""
    return table_text(summary_line(lines[-1]), DETAIL_LIMIT) if lines else ""


def plan_not_understood(path: str) -> bool:
    """True when plan-has-changes wrote its not-understood headline: it could not read the saved
    plan (an unknown goal key, a shape it does not know) and answered true for that reason alone.
    The headline is plan-has-changes' HEADLINE_NOT_UNDERSTOOD in branchLeft/github-workflows, at the
    revision this workflow pins. A missing or unreadable summary is not that headline: False."""
    if not path:
        return False
    try:
        lines = [line for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
    except (OSError, UnicodeDecodeError):
        return False
    return bool(lines) and lines[0] == NOT_UNDERSTOOD_HEADLINE


def plan_outputs(path: Path | None) -> PlanOutputs:
    """The names of the root stack's outputs the saved plan lists as added, updated or deleted. Only the
    keys are read: never a value. Any file that cannot be read, or whose root entry has a shape not
    known here, gives a problem, so the caller stays red."""
    if path is None:
        return PlanOutputs(problem=REASON_PLAN_MISSING)
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return PlanOutputs(problem=REASON_PLAN_MISSING)
    plans = doc.get("resourcePlans") if isinstance(doc, dict) else None
    if not isinstance(plans, dict):
        return PlanOutputs(problem=REASON_PLAN_SHAPE)
    roots = [entry for urn, entry in plans.items() if isinstance(urn, str) and urn.split("::")[2:3] == [STACK_TYPE]]
    if len(roots) != 1 or not isinstance(roots[0], dict):
        return PlanOutputs(problem=REASON_PLAN_SHAPE)
    goal = roots[0].get("goal", {})
    diff = goal.get("outputDiff", {}) if isinstance(goal, dict) else None
    if not isinstance(diff, dict):
        return PlanOutputs(problem=REASON_PLAN_SHAPE)
    adds, updates, deletes = diff.get("adds", {}), diff.get("updates", {}), diff.get("deletes", [])
    if not (isinstance(adds, dict) and isinstance(updates, dict) and isinstance(deletes, list)):
        return PlanOutputs(problem=REASON_PLAN_SHAPE)
    if not all(isinstance(name, str) for name in deletes):
        return PlanOutputs(problem=REASON_PLAN_SHAPE)
    names = set(adds) | set(updates) | set(deletes)
    return PlanOutputs(frozenset(names), "")


def consumed_outputs_verdict(stack: str, counts: dict[str, int], said: str, plan: PlanOutputs) -> Verdict:
    """The verdict for a stack that other stacks read, whose plan-has-changes says true with no changing
    step. DRIFT if the plan names a changed output that one of its readers reads, and the reason names it.
    CLEAN otherwise, and the detail still prints every changed output's name. Fails closed: a plan that
    cannot be read, or that lists no changed output, is DRIFT."""
    if plan.problem or not plan.names:
        return Verdict(DRIFT, plan.problem or REASON_PLAN_NO_OUTPUTS, counts, said)
    everything = ", ".join(name_text(name) for name in sorted(plan.names))
    listed = "; ".join(part for part in (said, f"changed outputs: {everything}") if part)
    read = sorted(plan.names & CONSUMED_OUTPUTS[stack])
    if read:
        named = ", ".join(name_text(name) for name in read)
        return Verdict(DRIFT, f"{REASON_CONSUMED_CHANGED}: {named}", counts, listed)
    return Verdict(CLEAN, REASON_NO_STEP_CHANGES, counts, f"{listed}; no other stack reads them")


def decide(
    preview_outcome: str,
    preview_text: str | None,
    has_changes: str,
    state_before: str,
    state_after: str,
    filtered: str | None = None,
    stack: str = "",
    note: str = "",
    plan_unread: bool = False,
    plan: PlanOutputs = PlanOutputs(),
) -> Verdict:
    """The verdict, read from the steps the engine lists. A preview that succeeded, parsed, reported
    no error, left the state as it found it, and lists no step that creates, updates, replaces or
    deletes a resource is CLEAN, whatever plan-has-changes says: its answer is a note (`note`),
    unless plan-has-changes could not read the plan at all (`plan_unread`): then its `true` says
    nothing about what would change, and the stack is UNREADABLE, never CLEAN.
    A stack another stack reads (CONSUMED_OUTPUTS) whose plan-has-changes says true with no changing
    step is judged by the changed outputs the saved plan (`plan`) names: see consumed_outputs_verdict.
    Every other path keeps its verdict.

    plan-has-changes is given the preview without its refresh steps (`filtered`, see
    without_refresh). Where the preview has refresh steps, that copy must be the one built
    from it, or the verdict is UNREADABLE."""
    parsed = parse_preview(preview_text)
    if preview_outcome != "success":
        error = error_summary(parsed)
        reason = f"{REASON_PREVIEW_FAILED}: {error}" if error else REASON_PREVIEW_FAILED
        return Verdict(UNREADABLE, reason, {})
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
    if any(op not in KNOWN_OPS for op in counts):
        return Verdict(UNREADABLE, REASON_UNKNOWN_STEP, counts)
    steps = preview_steps(parsed)
    if len(root_steps(steps)) != 1 or len(root_refreshes(steps)) > 1:
        return Verdict(UNREADABLE, REASON_NO_ROOT, counts)
    # This check exists to look at the real resources. A preview with no refresh of the root did not look.
    if not root_refreshes(steps):
        return Verdict(UNREADABLE, REASON_NO_REFRESH, counts)
    if isinstance(parsed, dict) and parsed.get("maybeCorrupt", False) is not False:
        return Verdict(UNREADABLE, REASON_CORRUPT, counts)
    problem = summary_problem(parsed, counts)
    if problem is not None:
        return Verdict(UNREADABLE, problem, counts)
    refreshes = counts.get("refresh", 0)
    if refreshes and not filtered_matches(preview_text or "", filtered):
        return Verdict(UNREADABLE, REASON_FILTER_UNREADABLE, counts)
    if has_changes not in ("true", "false"):
        return Verdict(UNREADABLE, REASON_NO_VERDICT, counts)
    changed = [step for step in steps if step.get("op") in CHANGING_OPS]
    if changed:
        reason = REASON_CONTRADICTION if has_changes == "false" else REASON_STEPS
        return Verdict(DRIFT, reason, counts, describe_steps(changed))
    # No step changes a resource. plan-has-changes' answer is the only word on outputs: it is said,
    # never read, except for a stack other stacks read, where the saved plan names the changed outputs.
    said = f"plan-has-changes: {note}" if has_changes == "true" and note else ""
    if has_changes == "true" and plan_unread:
        return Verdict(UNREADABLE, REASON_PLAN_NOT_UNDERSTOOD, counts, said)
    if has_changes == "true" and stack in CONSUMED_OUTPUTS:
        return consumed_outputs_verdict(stack, counts, said, plan)
    if has_changes == "true":
        return Verdict(CLEAN, REASON_NO_STEP_CHANGES, counts, said)
    return Verdict(CLEAN, REASON_REFRESH_ONLY if refreshes else REASON_CLEAN, counts)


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
    stack: str,
    preview: Path,
    github_output: Path,
    github_summary: Path,
    filtered: Path | None = None,
    plan: Path | None = None,
) -> int:
    verdict = decide(
        os.environ.get("PREVIEW_OUTCOME", ""),
        read_preview(preview),
        os.environ.get("HAS_CHANGES", ""),
        os.environ.get("STATE_BEFORE", ""),
        os.environ.get("STATE_AFTER", ""),
        read_preview(filtered) if filtered is not None else None,
        stack,
        plan_note(os.environ.get("PLAN_SUMMARY", "")),
        plan_unread=plan_not_understood(os.environ.get("PLAN_SUMMARY", "")),
        plan=plan_outputs(plan),
    )
    counts = format_counts(verdict.counts)
    reason = table_text(verdict.reason, WHY_LIMIT)
    detail = table_text(verdict.detail, DETAIL_LIMIT)
    append(
        github_summary,
        "## Pulumi drift: " + stack + "\n\n"
        "| Stack | Verdict | Changes by operation | Why |\n"
        "| --- | --- | --- | --- |\n"
        f"| {stack} | {verdict.verdict} | {counts} | {why_text(reason, detail)} |\n",
    )
    # Written last and in one write: a failure before this leaves the outputs
    # unset, which the overview reads as UNREADABLE.
    append(
        github_output,
        f"verdict={verdict.verdict}\ncounts={counts}\nreason={reason}\ndetail={detail}\n",
    )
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


def why_text(reason: str, detail: str) -> str:
    """A stack's reason and what it is about, as one table cell. Both are table-safe already."""
    return f"{reason}: {detail}" if detail else reason


def overview_row(
    guard_state: str,
    deferred: str,
    verdict: str,
    counts: str,
    result: str,
    repo: str = "",
    guard_reason: str = "",
    reason: str = "",
    detail: str = "",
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
    if reason:
        return verdict, safe_counts, why_text(table_text(reason, WHY_LIMIT), table_text(detail, DETAIL_LIMIT))
    return verdict, safe_counts, "read the stack's own job summary"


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
            os.environ.get(f"{key}_REASON", ""),
            os.environ.get(f"{key}_DETAIL", ""),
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
    one.add_argument("--plan", type=Path, default=None, help="the saved update plan (--save-plan), read for output names")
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
        return check(args.stack, args.preview, args.github_output, args.github_summary, args.filtered, args.plan)
    if args.command == "filter":
        return filter_refresh(args.preview, args.out)
    return overview(args.stack, args.github_summary)


if __name__ == "__main__":
    sys.exit(main())
