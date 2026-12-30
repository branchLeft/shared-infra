"""The steps of the release workflow that read, wait-check and tag: decide, recheck, cut, switch.

``release.yml`` runs these as plain commands and passes them everything through the environment, so
no expression is ever expanded inside a script. Each step fails closed: a value it cannot read is a
refusal, and the host lists it hands on are never empty (the word ``none`` stands for no host,
because an empty ``only-hosts`` means every host downstream). The rules are in release_steps.md.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Generator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import go_live

REPO_ROOT = Path(__file__).resolve().parents[2]
CHECKS = REPO_ROOT / "ansible" / "checks"
SCHEDULE_EVENT = "schedule"
DISPATCH_EVENT = "workflow_dispatch"
PUSH_EVENT = "push"
# The actor GitHub names when its own token starts a run: the follow-on jobs start the next release
# this way. Such a start is a follow-on, so it may only ever deliver by day.
BOT_ACTOR = "github-actions[bot]"

# The one switch. While it is True a day run of the release workflow delivers: it applies the
# routine hosts, asks the owner about the held ones, and tags what it settled. While it is False
# every run only reads and prints what it would do: no job after ``decide`` starts, so no host is
# asked and no tag is cut. The push delivery is gone (ansible-delivery.yml is removed), so turning
# the switch off stops releases and nothing else delivers.
DELIVERY_ENABLED = True

# Before go-live a night push, a night scheduled start and a night follow-on deliver like a day one.
# The night rule of night_problem existed so that a failed night release did not page the owner at
# night. A manual run by a person keeps its own rule at night. Derived from go_live.GO_LIVE (the one
# switch): once live, every automatic start at night delivers nothing.
NIGHT_DELIVERY = not go_live.GO_LIVE

# The attended night expedite ends here: from 1 March 2027 00:00 UTC, the MVP go-live date, a manual
# run is judged as it was before the expedite existed. Until then a manual run by a person, with its
# expedite reason, may apply ops1 and edge1 at night, each only through the owner's approval (the
# gate holds them; see release_gate.EXPEDITE_NIGHT_HOSTS). One name, tested either side of it.
NIGHT_EXPEDITE_UNTIL = datetime.datetime(2027, 3, 1, tzinfo=datetime.UTC)
# The only held hosts one night expedite's approval click covers. Must equal
# release_gate.EXPEDITE_NIGHT_HOSTS; the tests pin the two together. Other held hosts stay held.
EXPEDITE_APPROVAL_HOSTS = frozenset({"ops1", "edge1"})

# The window of every run is read from the clock when it starts: the day window is from
# DAY_FROM_HOUR up to, not including, DAY_UNTIL_HOUR (UTC), the night window the rest. While
# NIGHT_DELIVERY is False, a push, a scheduled start or a follow-on that starts outside the day
# window delivers nothing (see night_problem); a manual one at night carries only what a night
# release may.
DAY_FROM_HOUR = 8
DAY_UNTIL_HOUR = 20
DAY = "day"
NIGHT = "night"
WINDOWS = (DAY, NIGHT)
# The backstop: four schedules a day, evenly spaced from 00:30 UTC. GitHub starts a scheduled run
# late, each one by its own lateness, so a merge that the day's pushes could not carry is carried by
# a scheduled start in the day window. This is a likely bound, not a promise (release_steps.md, "The
# backstop"): BACKSTOP_LATE_LOW_HOURS to BACKSTOP_LATE_HOURS is the band of lateness it is measured
# under, and BACKSTOP_LIKELY_WAIT_HOURS the longest wait that test_release_steps.py holds it to over
# seeded random weeks. check_delivery.py holds release.yml's crons equal to this tuple.
SCHEDULE_CRONS = ("30 0 * * *", "30 6 * * *", "30 12 * * *", "30 18 * * *")
BACKSTOP_LATE_LOW_HOURS = 8
BACKSTOP_LATE_HOURS = 19
BACKSTOP_LIKELY_WAIT_HOURS = 36

# The nightly sweep a manual night release waits for: the workflow that runs lint and every
# container shard on a schedule (and on request). A manual night release is made only when the
# newest such run of this same commit finished green.
SWEEP_WORKFLOW = "ansible.yml"
SWEEP_EVENTS = frozenset({SCHEDULE_EVENT, DISPATCH_EVENT})

# The name each job of release.yml gives itself (check_delivery.py holds the workflow's `name:` of
# each equal to these). decide reads the jobs of an older run of this workflow by these names: a
# call of the gated apply lists its inner jobs as "<name> / <inner job>".
RELEASE_WORKFLOW = "release.yml"
JOB_NAMES = {
    "decide": "Decide what this release does",
    "deliver": "Plan every host, apply the routine hosts",
    "approve": "Wait for the owner, then re-check the held hosts",
    "deliver-held": "Plan again, apply the held hosts the owner approved",
    "cut": "Tag the routine hosts that settled",
    "cut-held": "Tag the held hosts the owner approved",
    "follow-on": "Start the next release when main moved on",
    "follow-on-held": "Start the next release when main moved on after the approval",
}
# The jobs that put a commit on a host or a tag on it. While an older run has one of these not
# finished, a newer release delivers nothing: the older one may apply after the newer one planned.
BLOCKING_JOBS = ("deliver", "deliver-held", "cut", "cut-held")
# The conclusions that say a delivering job did not settle its hosts. A host it did not settle has
# no tag, so the next run would read its tag as older and send it the same commits again. A
# follow-on whose own run has one of these does not start. A push or a manual start still carries
# the merge; once live, a scheduled start does not while the newest run that delivered failed
# (scheduled_hold).
FAILED_CONCLUSIONS = frozenset(
    {"failure", "cancelled", "timed_out", "startup_failure", "action_required"}
)
# What holds a scheduled start: the failures without a cancel, so a cancelled delivery holds no
# schedule. The newest run that delivered decides, so a later delivery that ended well releases
# the hold.
HELD_CONCLUSIONS = FAILED_CONCLUSIONS - {"cancelled"}
DELIVERING_JOBS = ("deliver", "deliver-held")
# The jobs that only start a later release when main has moved on. They change no host, so an older
# run with only these unfinished never stops a newer one: that later release is what carries them.
FOLLOW_ON_JOBS = ("follow-on", "follow-on-held")
# An older run that may still deliver but has no job running yet is read again, for this long, every
# this many seconds, before it refuses (see overlap_problem).
BETWEEN_JOBS_SECONDS = 120
BETWEEN_JOBS_STEP_SECONDS = 10
# A read of the other runs that cannot be read is tried again, this many times in all, every
# READ_RETRY_SECONDS. If the last try cannot be read either, decide ends red: nothing is delivered.
READ_ATTEMPTS = 3
READ_RETRY_SECONDS = 10
# The runs of this workflow on main are read a page at a time, this many to a page, and no more
# than this many pages: a list that is not read whole is refused.
RUNS_PER_PAGE = 100
MAX_RUN_PAGES = 10
FINISHED = "completed"
WAITING = "waiting"
# The push workflow this repository removed. A run of it that is still unfinished on main could
# still reach a host beside a release, so decide reads its unfinished runs and waits for them. Each
# status GitHub reports for an unfinished run is asked for in turn, one run a page.
PUSH_WORKFLOW = "ansible-delivery.yml"
UNFINISHED_STATUSES = ("queued", "in_progress", "waiting", "pending", "requested")
# A job GitHub has not started: it has read nothing, so a newer run whose decide is in one of these
# states does not count against a held approval (see past_decide).
UNSTARTED_STATUSES = ("queued", "waiting", "pending", "requested")

NONE = "none"
MAIN_REF = "refs/heads/main"
EVENTS = (PUSH_EVENT, SCHEDULE_EVENT, DISPATCH_EVENT)
# Every host at its target: decide hands on ``changes=no`` and no job after it reaches a host. The
# routine reason detail that says a host is already there is the gate's own (release_gate.py).
AT_TARGET_DETAIL = "already at the target, nothing to read"
UNCHANGED = "no"
CHANGED = "yes"
DISPATCH = DISPATCH_EVENT
COMMIT = re.compile(r"[0-9a-f]{40}", re.ASCII)
HOST_NAME = re.compile(r"[a-z0-9]+", re.ASCII)
# What a held host's newest tag may look like inside the held_tags value that split printed and
# recheck reads back: a host, an equals sign, then ``none`` or ``name@commit``.
HELD_TAGS = re.compile(r"[A-Za-z0-9=@,./_+-]+", re.ASCII)
# Hosts that can never be named in any list, a second lock beside the gate's own. Its own copy,
# not the gate's: the two locks do not share an import, so one edit cannot quietly undo both.
NEVER_HOSTS: frozenset[str] = frozenset()
# Hosts that may be held and never routine or later, a second copy of the gate's list. Only the
# owner's approval releases one; the routine cut refuses to tag one.
ALWAYS_HELD_HOSTS = frozenset({"mx1"})
# The end of an always-held host's reason, as the gate prints it. unchanged reads it back.
OWNER_WAIT_DETAIL = "every change to this host waits for the owner"
EXPEDITE_MAX = 300
RUN_TIMEOUT_SECONDS = 900
# One tag of a host, as `git tag --points-at` prints it: the whole form release_cut.py reads.
TAG_AT_TARGET = re.compile(r"(?P<host>[a-z0-9]+)/\d{4}\.\d{2}\.\d{2}\.[1-9][0-9]*", re.ASCII)

# The environment that holds the wait for the owner. It holds no secret. The environment is judged
# the same way by decide (once delivery is on) and by the daily probe.
APPROVAL_ENVIRONMENT = "release-approval"
# The tag App (branchleft-host-tagger). Its id is public, so it is a reviewed constant here and
# not a secret; its key is the one secret of the release-cut environment, RELEASE_APP_PRIVATE_KEY.
# check_delivery.py holds release.yml's app-id equal to this.
TAG_APP_ID = "6125341"
KEY_SECRET = "RELEASE_APP_PRIVATE_KEY"  # noqa: S105 - the name of a secret, not its value
APPROVAL_REVIEWERS = frozenset({("Team", "branchleft-admin")})
APPROVAL_BRANCH = "main"

Runner = Callable[[Sequence[str], Mapping[str, str]], "subprocess.CompletedProcess[str]"]


class StepRefused(Exception):  # noqa: N818 - a refusal, named for what the workflow reads
    """A step that cannot continue: the run is red and nothing is delivered."""


class StuckRun(StepRefused):
    """An older release run has held a blocking job too long: this run is red and names it."""


class BetweenJobsError(Exception):
    """An older run that may still deliver has no job running yet: it is read again, not refused."""


class ReadFailed(Exception):  # noqa: N818 - a read that failed, tried again before it is a refusal
    """The other runs could not be read this time.

    Decide tries again, and refuses after the last try.
    """


# How long an older run may hold a blocking job before every later release is red, naming it.
STUCK_AFTER = datetime.timedelta(hours=12)


def parse_time(text: object) -> datetime.datetime | None:
    """Return the moment GitHub printed (an ISO 8601 text), or None when it is not one."""
    if not isinstance(text, str):
        return None
    try:
        moment = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=datetime.UTC)


@dataclass(frozen=True)
class SplitAnswer:
    """What ``release_gate.py split`` printed, read whole and checked."""

    routine: tuple[str, ...]
    later: tuple[str, ...]
    held: tuple[str, ...]
    held_hosts: str
    held_tags: str
    reasons: dict[str, str]


def run_command(argv: Sequence[str], env: Mapping[str, str]) -> subprocess.CompletedProcess[str]:
    """Run ``argv`` with ``env``, capturing both streams; a timeout is a failed run."""
    try:
        return subprocess.run(  # noqa: S603 - argv is built here, never from a shell string
            list(argv),
            capture_output=True,
            text=True,
            check=False,
            timeout=RUN_TIMEOUT_SECONDS,
            env=dict(env),
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(list(argv), 124, "", "timed out")


def required(env: Mapping[str, str], name: str) -> str:
    """Return the non-empty environment value ``name``.

    Raises:
        StepRefused: it is missing or empty.
    """
    value = env.get(name, "")
    if not value:
        message = f"the environment value {name} is missing or empty"
        raise StepRefused(message)
    return value


def one_line(text: str) -> str:
    """Return ``text`` as one printable line with the characters Markdown reads removed."""
    return re.sub(r"[^\x20-\x7e]+|[<>&`|]", " ", text).strip()


def parse_list(value: str, what: str) -> tuple[str, ...]:
    """Read one list of host names as the gate prints it: names joined by commas, or ``none``.

    Raises:
        StepRefused: it is empty, repeats a name, or holds anything but host names.
    """
    if value == NONE:
        return ()
    names = value.split(",")
    if any(HOST_NAME.fullmatch(name) is None for name in names) or len(set(names)) != len(names):
        message = f"the gate's {what} {value!r} is not a list of host names or none"
        raise StepRefused(message)
    return tuple(sorted(names))


def parse_split(text: str) -> SplitAnswer:
    """Read the gate's answer whole: each list once, a reason for every host, no host twice.

    Raises:
        StepRefused: a line is not ``key=value``, a key is missing or repeated or unknown, a list
            is unreadable, a host is in two lists, a host has no reason, a never-host appears, or
            an always-held host is routine or later.
    """
    values: dict[str, str] = {}
    reasons: dict[str, str] = {}
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if separator != "=" or not key:
            message = "the gate printed a line that is not key=value"
            raise StepRefused(message)
        if key.startswith("reason_"):
            host = key[len("reason_") :]
            if HOST_NAME.fullmatch(host) is None or host in reasons:
                message = f"the gate's reason line {key!r} is not one reason for one host"
                raise StepRefused(message)
            reasons[host] = value
        elif key in {"routine_hosts", "later_hosts", "held_hosts", "held_tags"}:
            if key in values:
                message = f"the gate printed {key} twice"
                raise StepRefused(message)
            values[key] = value
        else:
            message = f"the gate printed a key it was not asked for: {key!r}"
            raise StepRefused(message)
    for key in ("routine_hosts", "later_hosts", "held_hosts", "held_tags"):
        if key not in values:
            message = f"the gate printed no {key}"
            raise StepRefused(message)
    routine = parse_list(values["routine_hosts"], "routine_hosts")
    later = parse_list(values["later_hosts"], "later_hosts")
    held = parse_list(values["held_hosts"], "held_hosts")
    tags = values["held_tags"]
    if tags != NONE and HELD_TAGS.fullmatch(tags) is None:
        message = f"the gate's held_tags {tags!r} is not read whole"
        raise StepRefused(message)
    placed = [*routine, *later, *held]
    if len(set(placed)) != len(placed):
        message = "a host is in more than one of the gate's lists"
        raise StepRefused(message)
    if set(placed) != set(reasons):
        message = "the gate's lists and its reasons do not name the same hosts"
        raise StepRefused(message)
    if NEVER_HOSTS & set(placed):
        message = "the gate named a host that no release may name"
        raise StepRefused(message)
    if ALWAYS_HELD_HOSTS & {*routine, *later}:
        message = "the gate put an always-held host in a release list: only the owner releases it"
        raise StepRefused(message)
    return SplitAnswer(routine, later, held, values["held_hosts"], tags, reasons)


def at_target_reason(reason: str) -> bool:
    """Return whether ``reason`` is the gate's whole sentence for a host already at its target.

    The gate writes ``routine: <AT_TARGET_DETAIL>; class <class>``. Only that text, exactly, counts:
    a reason that merely begins with the detail, or carries more after it, is not the sentence.
    """
    detail, separator, cls = reason.partition("; class ")
    return (
        detail == f"routine: {AT_TARGET_DETAIL}"
        and separator == "; class "
        and cls != ""
        and ";" not in cls
    )


def held_at_target_reason(reason: str) -> bool:
    """Return whether ``reason`` is the gate's whole sentence for an always-held host at its target.

    The gate writes ``held: <AT_TARGET_DETAIL>; class <class>; <OWNER_WAIT_DETAIL>``. The class is
    one word, and nothing may follow the owner's sentence: a reason with more is not the sentence.
    """
    head = f"held: {AT_TARGET_DETAIL}; class "
    tail = f"; {OWNER_WAIT_DETAIL}"
    if not reason.startswith(head) or not reason.endswith(tail):
        return False
    if len(reason) < len(head) + len(tail) + 1:
        return False
    cls = reason[len(head) : -len(tail)]
    return cls != "" and ";" not in cls


def unchanged(answer: SplitAnswer) -> bool:
    """Return whether every host is already at its target, so that nothing is delivered.

    The gate gives every host it finds at its target the routine list, and the detail
    ``AT_TARGET_DETAIL`` in its reason; a host with commits since its tag never carries it. An
    always-held host at its target is held, with the same detail and the owner's sentence; it does
    not make a change. So the answer is unchanged only when every host is routine at its target,
    no host is later, and every held host is always-held at its target. No host at all is a change.
    """
    return (
        bool(answer.routine)
        and not answer.later
        and all(at_target_reason(answer.reasons.get(host, "")) for host in answer.routine)
        and all(
            host in ALWAYS_HELD_HOSTS and held_at_target_reason(answer.reasons.get(host, ""))
            for host in answer.held
        )
    )


def only_hosts_value(names: Sequence[str]) -> str:
    """Return the ``only-hosts`` value for ``names``: one line, spaces between, ``none`` for none.

    An empty value there means every host, so this never returns an empty string.
    """
    return " ".join(names) if names else NONE


def choose_window(event: str, now: datetime.datetime) -> str:
    """Return ``day`` or ``night`` for a run: the window of the clock, read in UTC when it starts.

    Raises:
        StepRefused: the event is neither a push nor a manual run.
    """
    if event in EVENTS:
        hour = now.astimezone(datetime.UTC).hour
        return DAY if DAY_FROM_HOUR <= hour < DAY_UNTIL_HOUR else NIGHT
    message = f"the event {event!r} may not start a release"
    raise StepRefused(message)


def expedites_at_night(event: str, triggering_actor: str, now: datetime.datetime) -> bool:
    """Return whether this night run is an attended expedite: a person's manual run, before expiry.

    A follow-on is a manual dispatch started by the bot, not by a person, so it is never attended.
    """
    attended = event == DISPATCH_EVENT and triggering_actor != BOT_ACTOR
    return attended and now.astimezone(datetime.UTC) < NIGHT_EXPEDITE_UNTIL


def approval_hosts(held: Sequence[str], expedite: bool) -> tuple[str, ...]:
    """Return the held hosts the owner's approval click covers for this run.

    A day run's click covers every held host. A night expedite's click covers only the held hosts
    in EXPEDITE_APPROVAL_HOSTS; any other held host stays held for the day window.
    """
    if not expedite:
        return tuple(held)
    return tuple(host for host in held if host in EXPEDITE_APPROVAL_HOSTS)


def check_expedite(event: str, text: str) -> str:
    """Return the justification of a manual release, or an empty string for a scheduled one.

    Raises:
        StepRefused: a manual release has none, or one that is too long or has a line break.
    """
    if event != DISPATCH:
        return ""
    justification = text.strip()
    if not justification:
        message = "a manual release needs a justification in the expedite input"
        raise StepRefused(message)
    if len(justification) > EXPEDITE_MAX or not justification.isprintable():
        message = f"the expedite justification is over {EXPEDITE_MAX} characters or not one line"
        raise StepRefused(message)
    return justification


def approval_findings(environment: object, policies: object) -> list[str]:
    """Judge the two read-only answers about the ``release-approval`` environment.

    The environment must exist (a missing one answers with no name, and the first run that names it
    would create it unprotected), have a required-reviewers rule with at least one reviewer, every
    reviewer the owner's team, and deploy from the branch main alone.
    """
    described = environment if isinstance(environment, dict) else None
    if described is None or described.get("name") != APPROVAL_ENVIRONMENT:
        return [
            f"environment {APPROVAL_ENVIRONMENT} was not returned (a missing one answers 404), and "
            "the first run that names a missing environment creates it with no protection"
        ]
    findings: list[str] = []
    rules = described.get("protection_rules")
    reviewer_rules = [
        rule
        for rule in (rules if isinstance(rules, list) else [])
        if isinstance(rule, dict) and rule.get("type") == "required_reviewers"
    ]
    reviewers: list[object] = []
    for rule in reviewer_rules:
        listed = rule.get("reviewers")
        reviewers.extend(listed if isinstance(listed, list) else [])
    if not reviewers:
        findings.append(
            f"environment {APPROVAL_ENVIRONMENT} has no reviewer: nobody would be asked"
        )
    for entry in reviewers:
        who = _reviewer(entry)
        if who not in APPROVAL_REVIEWERS:
            findings.append(
                f"environment {APPROVAL_ENVIRONMENT} lets {who[0]} {who[1]} approve: only the "
                "branchleft-admin team may"
            )
    policy = described.get("deployment_branch_policy")
    if not isinstance(policy, dict) or policy.get("custom_branch_policies") is not True:
        findings.append(f"environment {APPROVAL_ENVIRONMENT} has no custom branch policy")
    entries = policies.get("branch_policies") if isinstance(policies, dict) else None
    pairs = (
        [(item.get("name"), item.get("type")) for item in entries if isinstance(item, dict)]
        if isinstance(entries, list)
        else None
    )
    if pairs != [(APPROVAL_BRANCH, "branch")]:
        findings.append(
            f"environment {APPROVAL_ENVIRONMENT} must deploy from the branch {APPROVAL_BRANCH} "
            f"alone, got {pairs!r}"
        )
    return findings


def _reviewer(entry: object) -> tuple[str, str]:
    """Return (type, login or slug) of one reviewer entry, or ('unreadable', '')."""
    if not isinstance(entry, dict):
        return ("unreadable", "")
    person = entry.get("reviewer")
    kind = entry.get("type")
    if not isinstance(person, dict) or not isinstance(kind, str):
        return ("unreadable", "")
    label = person.get("login") if kind == "User" else person.get("slug")
    return (kind, label) if isinstance(label, str) else ("unreadable", "")


def read_json(run: Runner, env: Mapping[str, str], path: str) -> object:
    """Return the JSON ``gh api path`` prints.

    Raises:
        StepRefused: the call fails or prints something that is not JSON.
    """
    done = run(["gh", "api", path], env)
    if done.returncode != 0:
        message = f"gh api {path} failed"
        raise StepRefused(message)
    try:
        return json.loads(done.stdout)
    except ValueError as error:
        message = f"gh api {path} did not print JSON"
        raise StepRefused(message) from error


def check_approval_environment(run: Runner, env: Mapping[str, str], repository: str) -> None:
    """Refuse unless the ``release-approval`` environment exists with a reviewer.

    Raises:
        StepRefused: a read fails or the environment is not as ruled.
    """
    base = f"repos/{repository}/environments/{APPROVAL_ENVIRONMENT}"
    findings = approval_findings(
        read_json(run, env, base), read_json(run, env, f"{base}/deployment-branch-policies")
    )
    if findings:
        message = "; ".join(findings)
        raise StepRefused(message)


def gate_command(root: Path, repository: str, subcommand: Sequence[str]) -> list[str]:
    """Return the command line of ``release_gate.py``, the only way this module calls it."""
    return [
        sys.executable,
        str(CHECKS / "release_gate.py"),
        "--root",
        str(root),
        "--repo",
        repository,
        *subcommand,
    ]


def write_outputs(path: str | None, values: Mapping[str, str]) -> None:
    """Append ``key=value`` lines to the step output file; a value with a line break is refused.

    Raises:
        StepRefused: a value holds a line break.
    """
    if any("\n" in value or "\r" in value for value in values.values()):
        message = "an output value holds a line break"
        raise StepRefused(message)
    if path:
        with Path(path).open("a", encoding="utf-8") as handle:
            handle.writelines(f"{key}={value}\n" for key, value in values.items())


def write_summary(path: str | None, lines: Sequence[str]) -> None:
    """Append lines to the run's summary page, and print them."""
    text = "\n".join(lines) + "\n"
    sys.stdout.write(text)
    if path:
        with Path(path).open("a", encoding="utf-8") as handle:
            handle.write(text)


@dataclass(frozen=True)
class Pause:
    """How decide waits between two reads of the other runs: a sleep and a clock, set by tests."""

    sleep: Callable[[float], None] = time.sleep
    elapsed: Callable[[], float] = time.monotonic


def decide(
    env: Mapping[str, str],
    run: Runner = run_command,
    now: datetime.datetime | None = None,
    root: Path = REPO_ROOT,
    pause: Pause | None = None,
) -> int:
    """Read the run, ask the gate, print what would be done, and hand on the lists.

    Returns 0 on an answer.

    Raises:
        StepRefused: a value cannot be read, the environment is not as ruled, or the gate refuses.
    """
    check_attempt(env)
    wait = pause or Pause()
    event = required(env, "EVENT_NAME")
    if event not in EVENTS:
        message = f"the event {event!r} may not start a release"
        raise StepRefused(message)
    if required(env, "REF") != MAIN_REF:
        message = f"a release runs only on {MAIN_REF}"
        raise StepRefused(message)
    target = required(env, "TARGET")
    if COMMIT.fullmatch(target) is None:
        message = "the target is not a full commit id"
        raise StepRefused(message)
    repository = required(env, "REPOSITORY")
    clock = now or datetime.datetime.now(datetime.UTC)
    window = choose_window(event, clock)
    justification = check_expedite(event, env.get("EXPEDITE", ""))
    expedite = window == NIGHT and expedites_at_night(event, env.get("TRIGGERING_ACTOR", ""), clock)
    if DELIVERY_ENABLED:
        check_approval_environment(run, env, repository)
    command = gate_command(
        root,
        repository,
        [
            "split",
            "--target",
            target,
            "--ref",
            MAIN_REF,
            "--window",
            window,
            *(["--expedite"] if expedite else []),
        ],
    )
    done = run(command, env)
    if done.returncode != 0:
        message = (
            f"the gate refused, so nothing is delivered: {one_line(done.stderr or done.stdout)}"
        )
        raise StepRefused(message)
    answer = parse_split(done.stdout)
    approved = approval_hosts(answer.held, expedite)
    waiting = None
    if DELIVERY_ENABLED:
        waiting = (
            (night_problem(run, env, event, repository, target) if window == NIGHT else None)
            or (
                scheduled_hold(run, env, repository, env.get("GITHUB_RUN_ID", "").strip())
                if event == SCHEDULE_EVENT
                else None
            )
            or overlap_problem(run, env, repository, clock, wait)
        )
    switch = "on" if DELIVERY_ENABLED and waiting is None else "off"
    changes = UNCHANGED if unchanged(answer) else CHANGED
    summary = [
        f"## Release of {target[:12]}",
        f"- window: {window}",
        f"- delivery switch: {switch}",
        f"- routine hosts, applied now: {only_hosts_value(answer.routine)}",
        f"- later hosts, left for the day run: {only_hosts_value(answer.later)}",
        "- held hosts, each waiting for the owner's approval before anything is applied to it "
        f"(a host already at its target has nothing to apply): {only_hosts_value(answer.held)}",
    ]
    if answer.held:
        summary.append(
            "Approve only the newest run's request; if a newer run has delivered without asking, "
            "start a day run by hand."
        )
    if expedite:
        summary.append(
            f"- night expedite: the owner's approval covers only {only_hosts_value(approved)}; "
            "every other held host stays held for the day window"
        )
    if justification:
        summary.append(
            f"- expedited by {one_line(env.get('ACTOR', ''))}"
            f" (started by {one_line(env.get('TRIGGERING_ACTOR', ''))}): {one_line(justification)}"
        )
    summary.extend(
        f"- {host}: {one_line(reason)}" for host, reason in sorted(answer.reasons.items())
    )
    if not DELIVERY_ENABLED:
        summary.append("Delivery is switched off: this run read and printed, and reached no host.")
    elif waiting is not None:
        summary.append(
            f"Nothing is delivered by this run: {waiting}. This run read and printed, and reached "
            "no host."
        )
    elif changes == UNCHANGED:
        summary.append(
            "Every host is already at this commit: nothing is delivered, and no host is reached."
        )
    write_summary(env.get("GITHUB_STEP_SUMMARY"), summary)
    write_outputs(
        env.get("GITHUB_OUTPUT"),
        {
            "switch": switch,
            "changes": changes,
            "window": window,
            "approvable": "yes" if window == DAY or (expedite and approved) else "no",
            "expedite": "yes" if expedite else "no",
            "routine_only": only_hosts_value(answer.routine),
            "held_only": only_hosts_value(approved),
            "held_hosts": answer.held_hosts,
            "held_tags": answer.held_tags,
        },
    )
    return 0


def recheck(
    env: Mapping[str, str],
    run: Runner = run_command,
    root: Path = REPO_ROOT,
    now: datetime.datetime | None = None,
) -> int:
    """Run the gate's recheck on the hosts that waited for the owner.

    An attended night expedite's approval expires at NIGHT_EXPEDITE_UNTIL, so a run decided before
    then is refused once the clock has passed it, however long the owner waited.

    Raises:
        StepRefused: there is no held host, the expedite has expired, or the gate does not answer
            ``recheck=ok``.
    """
    target = required(env, "TARGET")
    if COMMIT.fullmatch(target) is None:
        message = "the target is not a full commit id"
        raise StepRefused(message)
    clock = now or datetime.datetime.now(datetime.UTC)
    if env.get("NIGHT_EXPEDITE", "") == "yes" and clock >= NIGHT_EXPEDITE_UNTIL:
        message = (
            "this night expedite's approval expired at 1 March 2027 00:00 UTC, so nothing is "
            "applied: start a new run of the Release workflow"
        )
        raise StepRefused(message)
    held_hosts = required(env, "HELD_HOSTS")
    if not parse_list(held_hosts, "held_hosts"):
        message = "no host is held, so there is nothing to approve"
        raise StepRefused(message)
    newer = newer_problem(run, env, required(env, "REPOSITORY"))
    if newer is not None:
        raise StepRefused(newer)
    command = gate_command(
        root,
        required(env, "REPOSITORY"),
        [
            "recheck",
            "--target",
            target,
            "--ref",
            MAIN_REF,
            "--held-tags",
            required(env, "HELD_TAGS"),
            "--held-hosts",
            held_hosts,
        ],
    )
    done = run(command, env)
    if done.returncode != 0 or "recheck=ok" not in done.stdout.splitlines():
        message = "the gate's recheck did not pass, so the held hosts are not applied"
        raise StepRefused(message)
    write_summary(
        env.get("GITHUB_STEP_SUMMARY"), ["The held hosts were re-checked and are as they were."]
    )
    return 0


def check_attempt(env: Mapping[str, str]) -> int:
    """Refuse a run that was started again: only the first attempt of a run may release.

    A re-run of failed jobs keeps the outputs and the approvals of the attempt before it, so a
    second attempt could apply what an earlier attempt's owner approved, or tag from old lists.

    Raises:
        StepRefused: the attempt is not exactly 1, or the workflow did not say.
    """
    attempt = env.get("RUN_ATTEMPT", "")
    if attempt != "1":
        message = (
            f"this is attempt {one_line(attempt) or 'unknown'} of the run, and only the first "
            "attempt may release: a re-run would reuse the earlier approvals and lists, so "
            "start a new run of the Release workflow instead"
        )
        raise StepRefused(message)
    return 0


def night_problem(
    run: Runner, env: Mapping[str, str], event: str, repository: str, target: str
) -> str | None:
    """Return why a night run delivers nothing, or None when it may go ahead.

    While NIGHT_DELIVERY is False, a push, a scheduled start and a follow-on (a start the bot's
    token made) that arrives outside the day window deliver nothing. A manual run by a person goes
    ahead only when the nightly sweep of this commit finished green, whatever NIGHT_DELIVERY says.
    """
    if NIGHT_DELIVERY and (
        event in (PUSH_EVENT, SCHEDULE_EVENT) or env.get("TRIGGERING_ACTOR") == BOT_ACTOR
    ):
        return None
    if event in (PUSH_EVENT, SCHEDULE_EVENT):
        reason: str | None = (
            f"this {event} arrived outside the day window ({DAY_FROM_HOUR:02d}:00 to "
            f"{DAY_UNTIL_HOUR:02d}:00 UTC), and until the hosts return by themselves nothing is "
            "delivered at night; the next push carries it, and so does a scheduled day start "
            "unless the newest run that delivered failed"
        )
    elif env.get("TRIGGERING_ACTOR") == BOT_ACTOR:
        reason = (
            f"this start was made by {BOT_ACTOR}, so it is a follow-on, and a follow-on delivers "
            f"by day only ({DAY_FROM_HOUR:02d}:00 to {DAY_UNTIL_HOUR:02d}:00 UTC); the next push "
            "carries it, and so does a scheduled day start unless the newest run that delivered "
            "failed"
        )
    else:
        reason = sweep_problem(run, env, repository, target)
    if reason is None:
        return None
    return (
        f"there is no night release of this commit: {reason}. A night release is made by hand "
        "only, and only when the nightly sweep of this same commit has finished green (a day "
        "release does not wait for the sweep)"
    )


def job_family(name: str) -> str | None:
    """Return the key of the release job a listed job name belongs to, or None."""
    for key, base in JOB_NAMES.items():
        if name == base or name.startswith(f"{base} / "):
            return key
    return None


def overlap_problem(
    run: Runner,
    env: Mapping[str, str],
    repository: str,
    now: datetime.datetime,
    pause: Pause,
) -> str | None:
    """Return why the other runs stop this one, or None when none does; see ``other_reads``.

    Raises:
        StuckRun: an older run has held its blocking job for more than ``STUCK_AFTER``.
        StepRefused: the other runs cannot be read on the last of ``READ_ATTEMPTS`` tries.
    """
    reads = other_reads(run, env, repository, now)
    while True:
        try:
            seconds = next(reads)
        except StopIteration as done:
            reason: str | None = done.value
            return reason
        pause.sleep(seconds)


def other_reads(
    run: Runner, env: Mapping[str, str], repository: str, now: datetime.datetime
) -> Generator[float, None, str | None]:
    """Read the other runs as steps: each ``yield`` is a wait, the return value is the answer.

    An older run that blocks this one (a job of ``BLOCKING_JOBS`` not finished) is a reason; so is
    an unfinished run of the push workflow. An older run that may still deliver but has no job
    running yet is read again every ``BETWEEN_JOBS_STEP_SECONDS``, for up to
    ``BETWEEN_JOBS_SECONDS``, and then stops this run. A read that cannot be read is tried again,
    every ``READ_RETRY_SECONDS``, ``READ_ATTEMPTS`` times in all; the last one that fails is a
    refusal, so the run ends red and nothing is delivered.

    Raises:
        StuckRun: an older run has held its blocking job for more than ``STUCK_AFTER``.
        StepRefused: the reads cannot be read on the last try.
    """
    waited = 0
    failures = 0
    while True:
        try:
            return others_once(run, env, repository, now)
        except BetweenJobsError as waiting:
            if waited >= BETWEEN_JOBS_SECONDS:
                return str(waiting)
            waited += BETWEEN_JOBS_STEP_SECONDS
            yield float(BETWEEN_JOBS_STEP_SECONDS)
        except ReadFailed as failure:
            failures += 1
            if failures >= READ_ATTEMPTS:
                message = (
                    f"{failure}, on each of {READ_ATTEMPTS} tries, so nothing is delivered by this "
                    "run; the next push carries the merge, and so does a scheduled day start "
                    "unless the newest run that delivered failed"
                )
                raise StepRefused(message) from failure
            yield float(READ_RETRY_SECONDS)


def others_once(
    run: Runner, env: Mapping[str, str], repository: str, now: datetime.datetime
) -> str | None:
    """Read the other runs once: the push workflow's unfinished runs (red), then an older run.

    Raises:
        BetweenJobsError: an older run may still deliver, and none blocks for certain.
        ReadFailed: a read did not answer.
        StepRefused: an unfinished run of the push workflow is on main (red).
        StuckRun: an older run has held its blocking job for more than ``STUCK_AFTER``.
    """
    push_delivery_problem(run, env, repository)
    return overlap_once(run, env, repository, now)


def overlap_once(
    run: Runner, env: Mapping[str, str], repository: str, now: datetime.datetime
) -> str | None:
    """Read the older runs once: a blocking problem at once, else a between-jobs wait, else None.

    Raises:
        BetweenJobsError: no older run blocks this one for certain, but one may still deliver.
        ReadFailed: the runs of this workflow could not be read.
        StuckRun: an older run has held its blocking job for more than ``STUCK_AFTER``.
    """
    unreadable = "the other runs of this workflow could not be read"
    current = env.get("GITHUB_RUN_ID", "")
    if not current.isdecimal():
        raise ReadFailed(unreadable)
    waiting: str | None = None
    try:
        for item in run_list(run, env, repository):
            number, status = item.get("id"), item.get("status")
            if not isinstance(number, int) or not isinstance(status, str):
                raise ReadFailed(unreadable)
            if status == FINISHED or number >= int(current):
                continue
            try:
                problem = older_run_problem(
                    run, env, repository, number, now, item.get("created_at")
                )
            except BetweenJobsError as between:
                waiting = waiting or str(between)
                continue
            if problem is not None:
                return problem
    except StuckRun:
        raise
    except StepRefused as error:
        raise ReadFailed(unreadable) from error
    if waiting is not None:
        raise BetweenJobsError(waiting)
    return None


def push_delivery_problem(run: Runner, env: Mapping[str, str], repository: str) -> None:
    """Refuse this release while an unfinished run of the removed push workflow is on main.

    GitHub answering that the workflow does not exist (404) means there is no such run. Anything
    else that cannot be read, a failed call or an answer without a count, is a ``ReadFailed``. An
    unfinished run is named by its id and status: the run is red, not a quiet wait, because a
    release that went ahead would leave the owner nothing to act on.

    Raises:
        ReadFailed: the push workflow's runs could not be read.
        StepRefused: an unfinished run of the push workflow is on main, or its list is not whole.
    """
    unreadable = f"the runs of {PUSH_WORKFLOW} could not be read"
    unfinished: list[str] = []
    for status in UNFINISHED_STATUSES:
        path = (
            f"repos/{repository}/actions/workflows/{PUSH_WORKFLOW}/runs"
            f"?branch=main&status={status}&per_page={RUNS_PER_PAGE}"
        )
        done = run(["gh", "api", path], env)
        if done.returncode != 0:
            if "HTTP 404" in done.stderr:
                return
            raise ReadFailed(unreadable)
        try:
            answer = json.loads(done.stdout)
        except ValueError as error:
            raise ReadFailed(unreadable) from error
        total = answer.get("total_count") if isinstance(answer, dict) else None
        listed = answer.get("workflow_runs") if isinstance(answer, dict) else None
        if not isinstance(total, int) or not isinstance(listed, list):
            raise ReadFailed(unreadable)
        ids = [item.get("id") if isinstance(item, dict) else None for item in listed]
        if any(not isinstance(number, int) for number in ids):
            raise ReadFailed(unreadable)
        if total > len(listed):
            message = f"the unfinished runs of {PUSH_WORKFLOW} on main are not read whole"
            raise StepRefused(message)
        unfinished += [f"run {number} ({status})" for number in ids]
    if unfinished:
        message = (
            f"an unfinished run of the removed push workflow {PUSH_WORKFLOW} is on main, and it "
            f"could still put an older commit on a host beside this release: "
            f"{', '.join(unfinished)}. Let each run finish, or reject or cancel it (a waiting run "
            "is awaiting approval: reject it, do not approve it), then start a release. Nothing "
            "is delivered by this run"
        )
        raise StepRefused(message)


def run_list(run: Runner, env: Mapping[str, str], repository: str) -> list[dict[str, object]]:
    """Return every run of the release workflow on main, read a page at a time.

    Raises:
        StepRefused: a page is not shaped as expected, or the list is not read whole within
            ``MAX_RUN_PAGES`` pages (its total is the count GitHub states for the whole list).
    """
    runs: list[dict[str, object]] = []
    for page in range(1, MAX_RUN_PAGES + 1):
        answer = read_json(
            run,
            env,
            f"repos/{repository}/actions/workflows/{RELEASE_WORKFLOW}/runs?branch=main"
            f"&per_page={RUNS_PER_PAGE}&page={page}",
        )
        listed = answer.get("workflow_runs") if isinstance(answer, dict) else None
        total = answer.get("total_count") if isinstance(answer, dict) else None
        if not isinstance(listed, list) or not isinstance(total, int):
            message = "the runs of this workflow on main are not shaped as expected"
            raise StepRefused(message)
        if not all(isinstance(item, dict) for item in listed):
            message = "a run of this workflow on main is not read"
            raise StepRefused(message)
        runs.extend(item for item in listed if isinstance(item, dict))
        if len(runs) >= total:
            return runs
        if not listed:
            break
    message = "the runs of this workflow on main are not read whole"
    raise StepRefused(message)


def newer_problem(run: Runner, env: Mapping[str, str], repository: str) -> str | None:
    """Return why a newer release has got past ``decide``, or None when none has.

    A held host is tagged or applied only by the run that holds it. If a newer run of this workflow
    on main has got past ``decide`` (it is delivering, cutting, or has delivered), the hold is no
    longer safe: this run's held commit could be applied over the newer run's tag. Anything that
    cannot be read is a reason too.
    """
    unreadable = (
        "the other runs of this workflow could not be read, so the held hosts are not applied; "
        "start a new release"
    )
    current = env.get("GITHUB_RUN_ID", "")
    if not current.isdecimal():
        return unreadable
    try:
        listed = run_list(run, env, repository)
        for item in listed:
            number = item.get("id")
            if not isinstance(number, int):
                return unreadable
            if number <= int(current):
                continue
            if past_decide(run, env, repository, number):
                return (
                    f"a newer release run {number} has got past its decision and is delivering, "
                    "cutting or has delivered, so the held hosts are not applied; start a new "
                    "release"
                )
    except StepRefused:
        return unreadable
    return None


def past_decide(run: Runner, env: Mapping[str, str], repository: str, number: int) -> bool:
    """Return whether run ``number`` is past its decision, or still may deliver or cut.

    A run whose decide is under way counts (it may already have read this run). A run whose decide
    is only queued does not count: it has read nothing, and when its decide starts it reads this run
    (overlap_problem then sees this run's held jobs, or waits for them). A run whose decide
    succeeded counts unless each of its delivering jobs is skipped. A run whose decide failed or was
    cancelled does not count: nothing of it runs.

    Raises:
        StepRefused: its jobs are not read whole or are not shaped as expected.
    """
    answer = read_json(run, env, f"repos/{repository}/actions/runs/{number}/jobs?per_page=100")
    rows = answer.get("jobs") if isinstance(answer, dict) else None
    total = answer.get("total_count") if isinstance(answer, dict) else None
    if not isinstance(rows, list) or not isinstance(total, int) or total > len(rows):
        message = f"the jobs of run {number} are not read whole"
        raise StepRefused(message)
    seen = family_rows(rows, number)
    decide = seen.get("decide")
    if decide is not None and any(status in UNSTARTED_STATUSES for status, _ in decide):
        # Queued to decide and not started: it has read nothing yet, so it does not count here.
        return False
    if decide is None or any(status != FINISHED for status, _ in decide):
        # Under way (or not listed yet): it may already have read this run, so it counts.
        return True
    if any(conclusion != "success" for _, conclusion in decide):
        # Its decide failed, or was cancelled: nothing of it runs after that.
        return False
    # Decided: it is past its decision unless every delivering job is skipped. A job with no row
    # is not yet decided to be skipped, so it counts as a job that may run. A family with several
    # rows (one per inner job of a called workflow) is skipped only when every one of them is.
    return any(not family_skipped(seen, family) for family in BLOCKING_JOBS)


def family_rows(rows: Sequence[object], number: int) -> dict[str, list[tuple[str, object]]]:
    """Return every (status, conclusion) of each job family in ``rows``, not only the last one.

    A called workflow lists one row per inner job under the same family name, so a family can have
    several rows; a reader must judge all of them, never just the last one listed.

    Raises:
        StepRefused: a job row is not shaped as expected.
    """
    seen: dict[str, list[tuple[str, object]]] = {}
    for row in rows:
        if not isinstance(row, dict):
            message = f"a job of run {number} is not read"
            raise StepRefused(message)
        name, status = row.get("name"), row.get("status")
        if not isinstance(name, str) or not isinstance(status, str):
            message = f"a job of run {number} is not read"
            raise StepRefused(message)
        family = job_family(name)
        if family is not None:
            seen.setdefault(family, []).append((status, row.get("conclusion")))
    return seen


def family_skipped(seen: Mapping[str, list[tuple[str, object]]], family: str) -> bool:
    """Return whether every row of ``family`` is finished and skipped.

    A family with no row is not skipped: it is not yet decided to be.
    """
    entries = seen.get(family)
    return bool(entries) and all(entry == (FINISHED, "skipped") for entry in entries or [])


def older_run_problem(  # noqa: PLR0913 - the older run, the clock and what GitHub says of its start
    run: Runner,
    env: Mapping[str, str],
    repository: str,
    number: int,
    now: datetime.datetime,
    created: object,
) -> str | None:
    """Return why the older, unfinished run ``number`` stops this one, or None when it does not.

    A blocking job is timed from its start, or from the run's creation while it is still queued.
    Held for longer than ``STUCK_AFTER`` it is ``StuckRun``, not a quiet wait.

    A run whose only unfinished jobs are follow-ons, or an approval waiting for the owner, does not
    block: nothing it still does reaches a host. A run with no unfinished job, or with a decide or
    an approval that is not yet waiting, may still deliver, so it is a between-jobs wait.

    Raises:
        StepRefused: its jobs cannot be read.
        StuckRun: the blocking job has been held for more than ``STUCK_AFTER``.
        BetweenJobsError: it may still deliver, and no job of it is running yet.
    """
    answer = read_json(run, env, f"repos/{repository}/actions/runs/{number}/jobs?per_page=100")
    rows = answer.get("jobs") if isinstance(answer, dict) else None
    total = answer.get("total_count") if isinstance(answer, dict) else None
    if not isinstance(rows, list) or not isinstance(total, int) or total > len(rows):
        message = f"the jobs of run {number} are not read whole"
        raise StepRefused(message)
    may_still_deliver = False
    unfinished = False
    seen: dict[str, tuple[str, object]] = {}
    for row in rows:
        if not isinstance(row, dict):
            message = f"a job of run {number} is not read"
            raise StepRefused(message)
        name, status = row.get("name"), row.get("status")
        if not isinstance(name, str) or not isinstance(status, str):
            message = f"a job of run {number} is not read"
            raise StepRefused(message)
        family = job_family(name)
        if family is not None:
            seen[family] = (status, row.get("conclusion"))
        if status == FINISHED:
            continue
        unfinished = True
        if family in BLOCKING_JOBS:
            held_since = parse_time(row.get("started_at")) or parse_time(created)
            if held_since is not None and now - held_since > STUCK_AFTER:
                message = (
                    f"the older release run {number} has held its {JOB_NAMES[family]!r} job "
                    f"({one_line(status)}) since {held_since:%Y-%m-%d %H:%M} UTC, for more than "
                    "twelve hours, and it blocks every later release: this release ends red. "
                    f"Cancel or fix run {number}, then start a new release"
                )
                raise StuckRun(message)
            return (
                f"an older release run {number} is still delivering: its {JOB_NAMES[family]!r} "
                f"job is {one_line(status)}; the next start carries what is left"
            )
        if family in FOLLOW_ON_JOBS or (family == "approve" and status == WAITING):
            continue
        may_still_deliver = True
    # A run whose decide succeeded has a job, due to run, that GitHub may not have listed yet: a
    # delivering job with no row is still to run. The held jobs with no row wait on the owner's
    # approval, which is waiting, so they do not count while it is.
    if seen.get("decide") == (FINISHED, "success"):
        owner_waiting = seen.get("approve", ("", None))[0] == WAITING
        for family in BLOCKING_JOBS:
            if family in seen or (owner_waiting and family in ("deliver-held", "cut-held")):
                continue
            may_still_deliver = True
    if may_still_deliver or not unfinished:
        message = (
            f"an older release run {number} has not finished and is not waiting for the owner, so "
            "it may be about to deliver; the next start carries what is left"
        )
        raise BetweenJobsError(message)
    return None


def sweep_problem(run: Runner, env: Mapping[str, str], repository: str, target: str) -> str | None:
    """Return why the nightly sweep of ``target`` is not green, or None when it finished green.

    The sweep is the newest run of the sweep workflow on main at this same commit that was started
    by its schedule or by hand. A run that is missing, queued, running, red, or cannot be read is a
    reason, and each says so plainly; nothing here raises, because a night with no green sweep is
    a night with no release, not a red run.
    """
    path = (
        f"repos/{repository}/actions/workflows/{SWEEP_WORKFLOW}/runs"
        f"?head_sha={target}&branch=main&per_page=100"
    )
    try:
        answer = read_json(run, env, path)
    except StepRefused:
        return f"the runs of {SWEEP_WORKFLOW} could not be read"
    listed = answer.get("workflow_runs") if isinstance(answer, dict) else None
    if not isinstance(listed, list):
        return f"the runs of {SWEEP_WORKFLOW} could not be read (an answer of another shape)"
    mine: list[tuple[str, dict[str, object]]] = []
    for item in listed:
        if (
            isinstance(item, dict)
            and item.get("head_sha") == target
            and item.get("head_branch") == "main"
            and item.get("event") in SWEEP_EVENTS
        ):
            started = item.get("created_at")
            if not isinstance(started, str):
                return f"a run of {SWEEP_WORKFLOW} could not be read (no start time)"
            mine.append((started, item))
        elif not isinstance(item, dict):
            return f"the runs of {SWEEP_WORKFLOW} could not be read (a run that is not an object)"
    if not mine:
        return f"no nightly sweep ({SWEEP_WORKFLOW}) has run on this commit"
    newest = max(mine, key=lambda pair: pair[0])[1]
    if newest.get("status") != "completed":
        return f"the nightly sweep of this commit has not finished ({newest.get('status')})"
    if newest.get("conclusion") != "success":
        return f"the nightly sweep of this commit ended {one_line(str(newest.get('conclusion')))}"
    return None


def settled_names(value: str) -> tuple[str, ...]:
    """Read the space-separated host names a gated apply reports as settled.

    Raises:
        StepRefused: one is not a host name.
    """
    names = value.split()
    if any(HOST_NAME.fullmatch(name) is None or name in NEVER_HOSTS for name in names):
        message = "a settled host name is not a name a release may tag"
        raise StepRefused(message)
    return tuple(sorted(set(names)))


def check_key(env: Mapping[str, str]) -> int:
    """Refuse, in plain words and before any tag is touched, when the App key is not set.

    The workflow passes only whether the secret is set (``true`` or ``false``), never its value.

    Raises:
        StepRefused: the key is not set, or the workflow did not say.
    """
    if env.get("KEY_SET") != "true":
        message = (
            f"the secret {KEY_SECRET} is not set in the release-cut environment, so no tag can be "
            "written: the owner sets it there"
        )
        raise StepRefused(message)
    return 0


TAG_KINDS = ("routine", "held")


def tag_message(host: str, target: str, kind: str) -> str:
    """Return the message of a host's tag: the host, the commit, and the cut that made it.

    ``kind`` is ``routine`` for a tag the routine cut makes and ``held`` for one the owner's
    approval releases; the daily numbers read these two endings, so nothing else builds the message.

    Raises:
        ValueError: ``kind`` is neither ``routine`` nor ``held``.
    """
    if kind not in TAG_KINDS:
        message = f"a tag is routine or held, not {kind!r}"
        raise ValueError(message)
    return f"release of {host} at {target} ({kind})"


def cut(env: Mapping[str, str], run: Runner = run_command, root: Path = REPO_ROOT) -> int:
    """Cut the tag of each routine host the plan settled, except the hosts held for the owner.

    A held host whose plan came back clean is among the settled ones, and is not tagged here: its
    tag follows the owner's approval in this run, which is ``cut_held``. An always-held host that
    is settled but not held means the gate was bypassed, so the run is refused before any read.

    Returns 0 when every such host was tagged (or was already) or none was settled, and 1 when any
    was refused or failed; the others are still tagged.

    Raises:
        StepRefused: a name or a value cannot be read, the rulesets cannot be listed, or an
            always-held host is settled and not held: the gate was bypassed.
    """
    held = set(parse_list(required(env, "HELD_HOSTS"), "held hosts"))
    routine = set(settled_names(env.get("SETTLED_ROUTINE", ""))) - held
    if ALWAYS_HELD_HOSTS & routine:
        message = "an always-held host was settled but not held: the gate was bypassed"
        raise StepRefused(message)
    return cut_hosts(tuple(sorted(routine)), env, run, root, "routine")


def cut_held(env: Mapping[str, str], run: Runner = run_command, root: Path = REPO_ROOT) -> int:
    """Cut the tag of each held host that settled, after the owner approved it in this run.

    The workflow runs this only when the approval job passed in the same run. The list is the
    second call's alone (``SETTLED_HELD``): it plans every held host again, so a host that is clean
    in the first call but whose apply then failed is not in it, and is not tagged.

    Raises:
        StepRefused: no host is held, a value cannot be read, or the rulesets cannot be listed.
    """
    # HELD_HOSTS is the click's list as only_hosts_value writes it: space-separated, or ``none``.
    approved = required(env, "HELD_HOSTS")
    held = set() if approved == NONE else set(settled_names(approved))
    if not held:
        message = "no host is held, so there is no held host to tag"
        raise StepRefused(message)
    settled = set(settled_names(env.get("SETTLED_HELD", "")))
    return cut_hosts(tuple(sorted(settled & held)), env, run, root, "held")


def cut_hosts(
    names: Sequence[str], env: Mapping[str, str], run: Runner, root: Path, kind: str
) -> int:
    """Cut the tag of each host in ``names`` through ``release_cut.py``; see ``cut``.

    ``kind`` is the cut that asks: ``routine`` or ``held``, written into each tag's message.

    Raises:
        StepRefused: a value cannot be read, there is no token, or the rulesets cannot be listed.
    """
    target = required(env, "TARGET")
    repository = required(env, "REPOSITORY")
    if not names:
        write_summary(env.get("GITHUB_STEP_SUMMARY"), ["No host to tag, so no tag is cut."])
        return 0
    if not env.get("TAG_TOKEN"):
        message = f"no token to write a tag was minted: is {KEY_SECRET} set in release-cut?"
        raise StepRefused(message)
    tag_token = env["TAG_TOKEN"]
    cut_program = str(CHECKS / "release_cut.py")
    failures: list[str] = []
    notes: list[str] = []
    with tempfile.TemporaryDirectory() as directory:
        rulesets = Path(directory) / "rulesets.json"
        listed = run(["gh", "api", f"repos/{repository}/rulesets"], env)
        if listed.returncode != 0:
            message = "the list of rulesets was not read"
            raise StepRefused(message)
        rulesets.write_text(listed.stdout, encoding="utf-8")
        for host in names:
            try:
                existing = tags_at_target(host, target, run, env, root)
            except StepRefused as error:
                failures.append(f"{host}: {error}")
                continue
            if existing:
                notes.append(f"{host}: already tagged {existing[-1]} at this commit, nothing to do")
                continue
            problem = cut_one(
                host, target, repository, rulesets, tag_token, env, run, root, cut_program, kind
            )
            if problem is not None:
                failures.append(f"{host}: {problem}")
    lines = [f"- {line}" for line in [*failures, *notes]] or ["Every host was tagged."]
    write_summary(env.get("GITHUB_STEP_SUMMARY"), ["## Tags", *lines])
    return 1 if failures else 0


def tags_at_target(
    host: str, target: str, run: Runner, env: Mapping[str, str], root: Path
) -> tuple[str, ...]:
    """Return the tags of ``host`` that already point at ``target``, from the local checkout.

    ``git tag --points-at`` reads through an annotated tag to the commit it names. A name that is
    not the whole form of one of this host's tags is not counted.

    Raises:
        StepRefused: the tags cannot be listed.
    """
    listed = run(["git", "-C", str(root), "tag", "--points-at", target, "--list", f"{host}/*"], env)
    if listed.returncode != 0:
        message = "the tags at this commit could not be listed"
        raise StepRefused(message)
    found = []
    for name in listed.stdout.split():
        parsed = TAG_AT_TARGET.fullmatch(name)
        if parsed is not None and parsed["host"] == host:
            found.append(name)
    return tuple(sorted(found))


def cut_one(  # noqa: PLR0913 - one tag needs the host, the commit, the token and the tools
    host: str,
    target: str,
    repository: str,
    rulesets: Path,
    tag_token: str,
    env: Mapping[str, str],
    run: Runner,
    root: Path,
    cut_program: str,
    kind: str,
) -> str | None:
    """Cut one host's tag. Return why it was not, or None when it was."""
    base = [sys.executable, cut_program, "--root", str(root)]
    named = run([*base, "next-tag", "--host", host], env)
    tag = named.stdout.strip()
    if named.returncode != 0 or not tag:
        return "no next tag name"
    checked = run(
        [
            *base,
            "check",
            "--host",
            host,
            "--tag",
            tag,
            "--commit",
            target,
            "--ref",
            MAIN_REF,
            "--rulesets",
            str(rulesets),
        ],
        env,
    )
    if checked.returncode != 0:
        return f"{tag} refused: {one_line(checked.stderr or checked.stdout)}"
    writing = {**env, "GH_TOKEN": tag_token}
    made = run(
        [
            "gh",
            "api",
            "-X",
            "POST",
            f"repos/{repository}/git/tags",
            "-f",
            f"tag={tag}",
            "-f",
            f"message={tag_message(host, target, kind)}",
            "-f",
            f"object={target}",
            "-f",
            "type=commit",
            "--jq",
            ".sha",
        ],
        writing,
    )
    tag_object = made.stdout.strip()
    if made.returncode != 0 or COMMIT.fullmatch(tag_object) is None:
        return f"{tag} was not created as a tag object"
    placed = run(
        [
            "gh",
            "api",
            "-X",
            "POST",
            f"repos/{repository}/git/refs",
            "-f",
            f"ref=refs/tags/{tag}",
            "-f",
            f"sha={tag_object}",
        ],
        writing,
    )
    if placed.returncode != 0:
        return f"{tag} was not placed"
    return None


def main_tip(run: Runner, env: Mapping[str, str], repository: str) -> str:
    """Return the commit main points at now, read from GitHub.

    Raises:
        StepRefused: the read fails or the answer holds no full commit id.
    """
    answer = read_json(run, env, f"repos/{repository}/branches/main")
    commit = answer.get("commit") if isinstance(answer, dict) else None
    sha = commit.get("sha") if isinstance(commit, dict) else None
    if not isinstance(sha, str) or COMMIT.fullmatch(sha) is None:
        message = "main's tip could not be read as a commit id"
        raise StepRefused(message)
    return sha


def run_jobs(
    run: Runner, env: Mapping[str, str], repository: str, run_id: str
) -> list[dict[str, object]]:
    """Return every job of run ``run_id``, read whole, each with its name and conclusion.

    Raises:
        StepRefused: the jobs are not read whole, or one is not shaped as expected.
    """
    answer = read_json(run, env, f"repos/{repository}/actions/runs/{run_id}/jobs?per_page=100")
    rows = answer.get("jobs") if isinstance(answer, dict) else None
    total = answer.get("total_count") if isinstance(answer, dict) else None
    if not isinstance(rows, list) or not isinstance(total, int) or total > len(rows):
        message = f"the jobs of run {run_id} are not read whole"
        raise StepRefused(message)
    if not all(isinstance(row, dict) and isinstance(row.get("name"), str) for row in rows):
        message = f"a job of run {run_id} is not read"
        raise StepRefused(message)
    return [row for row in rows if isinstance(row, dict)]


def failed_in(rows: Sequence[Mapping[str, object]], conclusions: frozenset[str]) -> str | None:
    """Return the first delivering job of ``rows`` with a conclusion in ``conclusions``, or None."""
    for row in rows:
        family = job_family(str(row.get("name")))
        conclusion = row.get("conclusion")
        if family in BLOCKING_JOBS and isinstance(conclusion, str) and conclusion in conclusions:
            return f"job {JOB_NAMES[family]!r} ended {conclusion}"
    return None


def failed_delivery(
    run: Runner,
    env: Mapping[str, str],
    repository: str,
    run_id: str,
    conclusions: frozenset[str] | None = None,
) -> str | None:
    """Return the delivering job of run ``run_id`` that did not settle its hosts, or None.

    ``conclusions`` defaults to FAILED_CONCLUSIONS, read when called. A job with no conclusion yet
    (waiting for the owner, say) is not a failure here.

    Raises:
        StepRefused: the jobs of the run are not read whole.
    """
    wanted = FAILED_CONCLUSIONS if conclusions is None else conclusions
    return failed_in(run_jobs(run, env, repository, run_id), wanted)


def scheduled_hold(
    run: Runner, env: Mapping[str, str], repository: str, current: str
) -> str | None:
    """Return why a scheduled start delivers nothing, or None when it may deliver.

    The newest earlier run of this workflow that delivered decides: a run whose deliver or
    deliver-held job ran (not skipped). If that run's delivering job ended in HELD_CONCLUSIONS, a
    host it did not settle has no tag, and a schedule would send it the same commits again. Runs
    that delivered nothing do not hide it, and a later delivery that ended well releases it. While
    go_live.GO_LIVE is False that failure only warns and None is returned. A run that cannot be
    read whole holds the schedule either way: nothing is delivered.
    """
    unreadable = (
        "the earlier runs of this workflow could not be read whole, so a scheduled start delivers "
        "nothing"
    )
    if not current.isdecimal():
        return unreadable
    try:
        listed = run_list(run, env, repository)
        numbers: list[int] = []
        for item in listed:
            number = item.get("id")
            if not isinstance(number, int):
                return unreadable
            if number < int(current):
                numbers.append(number)
        for number in sorted(numbers, reverse=True):
            rows = run_jobs(run, env, repository, str(number))
            delivered = any(
                job_family(str(row.get("name"))) in DELIVERING_JOBS
                and row.get("conclusion") not in (None, "skipped")
                for row in rows
            )
            if not delivered:
                continue
            failed = failed_in(rows, HELD_CONCLUSIONS)
            if failed is None:
                return None
            reason = (
                f"the newest run that delivered is run {number}, and its {failed}: a host that run "
                "did not settle has no tag, so a scheduled start delivers nothing. A new merge "
                "or a manual start is needed"
            )
            if go_live.GO_LIVE:
                return reason
            sys.stdout.write(
                "::warning::Not blocked before go-live. Once live this would block: "
                f"{one_line(reason)}\n"
            )
            return None
    except StepRefused:
        return unreadable
    return None


def follow_plan(
    env: Mapping[str, str],
    run: Runner = run_command,
    now: datetime.datetime | None = None,
) -> str | None:
    """Return the commit a follow-on must start, or None when it starts nothing; it says which.

    A follow-on starts one run whenever main's tip is not the commit this run was started on, and
    the time is in the day window. A second run at the same tip is harmless: it is refused while the
    first delivers, or finds every host at its target (``unchanged``). So nothing
    else is judged here.

    Raises:
        StepRefused: a value cannot be read.
    """
    target = required(env, "TARGET")
    if COMMIT.fullmatch(target) is None:
        message = "the target is not a full commit id"
        raise StepRefused(message)
    repository = required(env, "REPOSITORY")
    run_id = required(env, "GITHUB_RUN_ID")
    if not run_id.isdecimal():
        message = "the run id is not a number"
        raise StepRefused(message)
    summary = env.get("GITHUB_STEP_SUMMARY")
    tip = main_tip(run, env, repository)
    if tip == target:
        write_summary(summary, ["## Follow-on", "Nothing has merged since this release began."])
        return None
    failed = failed_delivery(run, env, repository, run_id)
    if failed is not None:
        write_summary(
            summary,
            [
                "## Follow-on",
                f"main moved on to {tip[:12]}, but this run's {failed}, so the follow-on is not "
                "started: a host that this release did not settle would get the same commits "
                "again. A new push, or a manual start, carries the merge; once live, a scheduled "
                "start delivers nothing while the newest run that delivered has failed.",
            ],
        )
        return None
    clock = now or datetime.datetime.now(datetime.UTC)
    if choose_window(DISPATCH_EVENT, clock) != DAY:
        write_summary(
            summary,
            [
                "## Follow-on",
                f"main moved on to {tip[:12]}, but the time is outside the day window "
                f"({DAY_FROM_HOUR:02d}:00 to {DAY_UNTIL_HOUR:02d}:00 UTC), so nothing is started; "
                "the next push carries it, and so does a scheduled day start unless the newest run "
                "that delivered failed.",
            ],
        )
        return None
    return tip


def follow_start(env: Mapping[str, str], tip: str, run: Runner = run_command) -> None:
    """Start one release of ``tip``, the commit main moved on to, and say so in the summary.

    Raises:
        StepRefused: GitHub refuses the start.
    """
    target = required(env, "TARGET")
    repository = required(env, "REPOSITORY")
    run_id = required(env, "GITHUB_RUN_ID")
    expedite = one_line(
        f"follow-on of run {run_id}: main moved on to {tip[:12]} after this release read "
        f"{target[:12]}"
    )
    with tempfile.TemporaryDirectory() as directory:
        body = Path(directory) / "start.json"
        body.write_text(
            json.dumps(
                {"ref": MAIN_REF.removeprefix("refs/heads/"), "inputs": {"expedite": expedite}}
            ),
            encoding="utf-8",
        )
        started = run(
            [
                "gh",
                "api",
                "-X",
                "POST",
                f"repos/{repository}/actions/workflows/{RELEASE_WORKFLOW}/dispatches",
                "--input",
                str(body),
            ],
            env,
        )
    if started.returncode != 0:
        message = "GitHub refused the start of the next release"
        raise StepRefused(message)
    write_summary(
        env.get("GITHUB_STEP_SUMMARY"),
        [
            "## Follow-on",
            f"Started a release of {tip[:12]}, since main moved on from {target[:12]}.",
        ],
    )


def follow_on(
    env: Mapping[str, str],
    run: Runner = run_command,
    now: datetime.datetime | None = None,
) -> int:
    """Start the next release when main has moved on since this one read it, by day only.

    Returns 0 on every answer that is not a refusal.

    Raises:
        StepRefused: a value cannot be read, or GitHub refuses the start.
    """
    tip = follow_plan(env, run, now)
    if tip is not None:
        follow_start(env, tip, run)
    return 0


def main(argv: Sequence[str]) -> int:
    """Run one step. Exit 0 on success, 1 on a refusal."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", maxsplit=1)[0])
    parser.add_argument(
        "command",
        choices=(
            "switch",
            "attempt",
            "check-key",
            "decide",
            "recheck",
            "cut",
            "cut-held",
            "follow-on",
        ),
    )
    args = parser.parse_args(argv)
    if args.command == "switch":
        sys.stdout.write(f"switch={'on' if DELIVERY_ENABLED else 'off'}\n")
        return 0
    try:
        if args.command == "attempt":
            return check_attempt(os.environ)
        if args.command == "check-key":
            return check_key(os.environ)
        if args.command == "decide":
            return decide(os.environ)
        if args.command == "recheck":
            return recheck(os.environ)
        if args.command == "cut-held":
            return cut_held(os.environ)
        if args.command == "follow-on":
            return follow_on(os.environ)
        return cut(os.environ)
    except StepRefused as error:
        print(f"release_steps: refused: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
