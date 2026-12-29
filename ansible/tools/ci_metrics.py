"""Compute the CI and delivery numbers for one repository, one day per run.

usage: ci_metrics.py <org/repo> --out-dir DIR [--history-dir DIR ...] [--day YYYY-MM-DD]
       [--backfill-days N] [--budget CALLS] [--rate-floor CALLS]

Reads GH_TOKEN from the environment only. Writes one ci-metrics-day-<date>.json per day and a
ci-metrics-<date>.json and .md summary. A day's runs that were still open when it was read are
re-read on the next runs for a few days. The definitions, the budget and the cost of that
re-read are in ci_metrics.comments.md beside this file.
"""

from __future__ import annotations

import argparse
import http.client
import json
import math
import os
import re
import statistics
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime, time, timedelta
from pathlib import Path
from typing import Protocol

CHECKS_DIR = Path(__file__).resolve().parents[1] / "checks"
if str(CHECKS_DIR) not in sys.path:
    sys.path.append(str(CHECKS_DIR))
import release_select  # noqa: E402 - the reach rule, read from the checkout that runs this

API_ROOT = "https://api.github.com/"
REPO_PATTERN = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
GATE_JOB = "Lint and test the Ansible roles"
PR_WORKFLOW = "ansible.yml"
DELIVERY_WORKFLOW = "ansible-delivery.yml"
RELEASE_WORKFLOW = "release.yml"
RELEASE_EVENTS = ("push", "schedule", "workflow_dispatch")
# The apply jobs of release.yml's two callers, as GitHub lists them: caller job / called job.
# A rename of either name in release.yml, or in the reusable workflow, is caught by a test.
ROUTINE_APPLY_JOB = (
    "Plan every host, apply the routine hosts / Apply the planned commit (after approval)"
)
HELD_APPLY_JOB = (
    "Plan again, apply the held hosts the owner approved / "
    "Apply the planned commit (after approval)"
)
RELEASE_APPLY_JOBS = (ROUTINE_APPLY_JOB, HELD_APPLY_JOB)
# The step that applies the hosts, and the final check that a later version of the reusable apply
# job runs after it. That check can fail when a host was skipped while the others were applied.
APPLY_STEP = "Apply on each host, then run it again to prove nothing is left to change"
REQUIRE_STEP = "Require every job to have ended as expected"
CHECKOUT = Path(__file__).resolve().parents[2]
DRILL_FILE = Path(__file__).resolve().parent / "return_drills.json"
CANDIDATE_RUNS = 10
EXTRA_CALLS = 80
EXTRA_FLOOR = 20
DYNAMIC_EVENT = "dynamic"
DRILL_WORKFLOWS = ("return-drill.yml", "restore-drill.yml")
DEFAULT_BUDGET = 600
DEFAULT_RATE_FLOOR = 50
SHORT_WINDOW = 7
LONG_WINDOW = 14
DRILL_LOOKBACK_DAYS = 30
TREND_DAYS = 3
TREND_POINTS = 4
# The merged-to-host number reads the delivery runs and their jobs, after the day's sample.
# Its calls are kept back from the sample: a workflow list, two run lists, a job list per candidate.
MERGED_RESERVE_CALLS = 2 * CANDIDATE_RUNS
# Commits that are not yet on a host are counted from main's tip, never from the checked-out head.
MAIN_REF = "origin/main"
# The only branch whose runs deliver. A run's head branch is read from GitHub's run record.
MAIN_BRANCH = "main"
REFRESH_DAYS = 3
REFRESH_CALLS = 60
REFRESH_RUN_CALLS = 4
RUNS_QUERY_CAP = 1000
SCHEMA = 1
PAGE_SIZE = 100
SERVER_ERROR_ATTEMPTS = 2
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_STOPPED = 3


class ApiError(Exception):
    """GitHub refused a request, or a reply had a shape this program does not read."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class RunStopError(Exception):
    """The run must stop here, and what it has is a partial result."""


@dataclass(frozen=True)
class Reply:
    body: object
    remaining: int | None


class Source(Protocol):
    def get(self, path: str) -> Reply: ...


class Budget:
    """Counts every request sent. Refuses one past the limit, or one below the rate floor."""

    def __init__(self, limit: int, floor: int) -> None:
        self.limit = limit
        self.floor = floor
        self.used = 0
        self.remaining: int | None = None

    def spend(self) -> None:
        if self.used >= self.limit:
            message = f"the call budget of {self.limit} is used up"
            raise RunStopError(message)
        if self.remaining is not None and self.remaining < self.floor:
            message = f"GitHub reports {self.remaining} calls left, under the floor of {self.floor}"
            raise RunStopError(message)
        self.used += 1

    def observe(self, remaining: int | None) -> None:
        if remaining is not None:
            self.remaining = remaining

    def left(self) -> int:
        return self.limit - self.used


class Metered:
    """Every request goes through here, so every request is counted once."""

    def __init__(self, source: Source, budget: Budget) -> None:
        self._source = source
        self._budget = budget

    def get(self, path: str) -> Reply:
        """Retry a server error, counting each attempt.

        Raises:
            ApiError: when no attempt is left, or the error is not a server error.
        """
        for attempt in range(1, SERVER_ERROR_ATTEMPTS + 1):
            self._budget.spend()
            try:
                reply = self._source.get(path)
            except ApiError as error:
                if (
                    error.status is not None
                    and error.status >= 500
                    and attempt < SERVER_ERROR_ATTEMPTS
                ):
                    continue
                raise
            self._budget.observe(reply.remaining)
            return reply
        message = f"no answer for {path} after {SERVER_ERROR_ATTEMPTS} attempts"
        raise ApiError(message)

    def graphql(self, send: Callable[[str], Reply], query: str) -> Reply:
        """One GraphQL query, counted as one call. A GraphQL answer is never retried."""
        self._budget.spend()
        reply = send(query)
        self._budget.observe(reply.remaining)
        return reply


class GitHub:
    """The one network client. It makes one request per call; Metered owns the one retry."""

    def __init__(self, token: str) -> None:
        self._token = token

    def get(self, path: str) -> Reply:
        return self._send(self._request(API_ROOT + path), path)

    def graphql(self, query: str) -> Reply:
        """One GraphQL query, sent as one POST to the API's graphql endpoint."""
        body = json.dumps({"query": query}).encode()
        return self._send(self._request(API_ROOT + "graphql", body), "graphql")

    def _request(self, url: str, body: bytes | None = None) -> urllib.request.Request:
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "ci-metrics",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        method = "GET" if body is None else "POST"
        return urllib.request.Request(  # noqa: S310 - the base is the fixed https API host
            url, data=body, headers=headers, method=method
        )

    def _send(self, request: urllib.request.Request, path: str) -> Reply:
        try:
            with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310
                payload: object = json.loads(response.read())
                remaining = response.headers.get("X-RateLimit-Remaining")
                return Reply(payload, int(remaining) if remaining and remaining.isdigit() else None)
        except urllib.error.HTTPError as error:
            if error.code == 401:
                message = "GitHub refused the token (401). It expires after an hour: run again."
                raise ApiError(message) from error
            if error.code in (403, 429):
                message = f"GitHub answered {error.code} for {path}, a rate limit or a refusal"
                raise RunStopError(message) from error
            message = f"GitHub answered {error.code} for {path}"
            raise ApiError(message, status=error.code) from error
        except (OSError, http.client.HTTPException, ValueError) as error:
            # A reply cut short (IncompleteRead) is an HTTPException, not an OSError: it is the
            # failure that stopped the run of 11 December, and it must end as an ApiError. A body
            # cut short inside its JSON raises ValueError from json.loads: the same failure.
            message = f"could not read GitHub's reply for {path}"
            raise ApiError(message) from error


HOST_NAME = re.compile(r"[a-z0-9]+\Z", re.ASCII)
# A tag's name as GraphQL answers it: relative to refs/tags/<host>/, so YYYY.MM.DD.N.
TAG_NAME = re.compile(r"(\d{4})\.(\d{2})\.(\d{2})\.(\d+)\Z", re.ASCII)
# The message release.yml gives each host's tag. The word at the end is the routine or held apply.
TAG_MESSAGE = re.compile(r"release of ([a-z0-9]+) at ([0-9a-f]{40}) \((routine|held)\)\Z", re.ASCII)
COMMIT_ID = re.compile(r"[0-9a-f]{40}\Z", re.ASCII)
TAG_WINDOW = 100


class TagsUnreadError(Exception):
    """A host's release tags cannot be read whole, so its answer is unknown. Says why."""


@dataclass(frozen=True)
class HostTag:
    """One release tag of a host: the commit it names, its name, when it was cut, held or not."""

    host: str
    name: str
    commit: str
    held: bool
    at: datetime


@dataclass(frozen=True)
class HostTags:
    """A host's newest tags, newest first. complete is False when GitHub has more than were read."""

    tags: tuple[HostTag, ...]
    complete: bool


def tags_query(repo: str, hosts: Sequence[str]) -> str:
    """One GraphQL query for all hosts: alias h<i> lists host i's newest tags.

    refPrefix must end in a slash, and each name comes back relative to it, so the host is the
    alias, never the name.

    Raises:
        TagsUnreadError: a host is not a tag prefix.
    """
    owner, _, name = repo.partition("/")
    for host in hosts:
        if HOST_NAME.match(host) is None:
            message = f"{host!r} is not a tag prefix"
            raise TagsUnreadError(message)
    fields = " ".join(
        f'h{index}: refs(refPrefix: "refs/tags/{host}/", first: {TAG_WINDOW}, '
        "orderBy: {field: TAG_COMMIT_DATE, direction: DESC}) { nodes { name target { __typename "
        "oid ... on Tag { message tagger { date } target { __typename oid } } } } "
        "pageInfo { hasNextPage } }"
        for index, host in enumerate(hosts)
    )
    return f'query {{ repository(owner: "{owner}", name: "{name}") {{ {fields} }} }}'


def read_host_tags(response: object, hosts: Sequence[str]) -> dict[str, HostTags]:
    """Each host's tags from one tags_query answer.

    Raises:
        TagsUnreadError: any GraphQL error (even beside data), a missing alias, a malformed
            page, or a tag that is not an annotated release tag of its host and commit.
    """
    if not isinstance(response, dict):
        message = "the tags read is not an object"
        raise TagsUnreadError(message)
    if response.get("errors"):
        message = "GitHub answered the tags read with a GraphQL error"
        raise TagsUnreadError(message)
    data = response.get("data")
    repository = data.get("repository") if isinstance(data, dict) else None
    if not isinstance(repository, dict):
        message = "the tags read holds no repository"
        raise TagsUnreadError(message)
    found: dict[str, HostTags] = {}
    for index, host in enumerate(hosts):
        node = repository.get(f"h{index}")
        if not isinstance(node, dict):
            message = f"the tags of {host} are missing from the read"
            raise TagsUnreadError(message)
        nodes = node.get("nodes")
        page = node.get("pageInfo")
        if (
            not isinstance(nodes, list)
            or not isinstance(page, dict)
            or not isinstance(page.get("hasNextPage"), bool)
        ):
            message = f"the tags of {host} are malformed"
            raise TagsUnreadError(message)
        tags = tuple(_host_tag(item, host) for item in nodes)
        found[host] = HostTags(tags, complete=not page["hasNextPage"])
    return found


def _host_tag(item: object, host: str) -> HostTag:
    if not isinstance(item, dict) or not isinstance(item.get("name"), str):
        message = f"a tag of {host} has no name"
        raise TagsUnreadError(message)
    name = item["name"]
    named = TAG_NAME.match(name)
    if named is None:
        message = f"a ref under {host}/ is named {name!r}, not YYYY.MM.DD.N"
        raise TagsUnreadError(message)
    try:
        date(int(named.group(1)), int(named.group(2)), int(named.group(3)))
    except ValueError as error:
        message = f"tag {host}/{name} names no such day"
        raise TagsUnreadError(message) from error
    target = item.get("target")
    if not isinstance(target, dict) or target.get("__typename") != "Tag":
        message = f"tag {host}/{name} is not annotated"
        raise TagsUnreadError(message)
    tagged = target.get("target")
    if (
        not isinstance(tagged, dict)
        or tagged.get("__typename") != "Commit"
        or not isinstance(tagged.get("oid"), str)
        or COMMIT_ID.match(tagged["oid"]) is None
    ):
        message = f"tag {host}/{name} does not point at a commit"
        raise TagsUnreadError(message)
    commit = tagged["oid"]
    text = target.get("message")
    worded = TAG_MESSAGE.match(text.strip()) if isinstance(text, str) else None
    if worded is None or worded.group(1) != host or worded.group(2) != commit:
        message = f"tag {host}/{name} has no release message for its host and commit"
        raise TagsUnreadError(message)
    tagger = target.get("tagger")
    when = _instant(tagger.get("date") if isinstance(tagger, dict) else None)
    if when is None:
        message = f"tag {host}/{name} has no tagger date"
        raise TagsUnreadError(message)
    return HostTag(host, name, commit, held=worded.group(3) == "held", at=when)


def _instant(text: object) -> datetime | None:
    """A timestamp with its offset, as UTC; None when it is not one (GitHub answers `+01:00`)."""
    if not isinstance(text, str):
        return None
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        return None
    if when.tzinfo is None:
        return None
    return when.astimezone(UTC)


def fetch_host_tags(
    send: Callable[[str], Reply], budget: Metered, repo: str, hosts: Sequence[str]
) -> dict[str, HostTags]:
    """Read every host's tags in one budgeted GraphQL call."""
    reply = budget.graphql(send, tags_query(repo, hosts))
    return read_host_tags(reply.body, hosts)


@dataclass(frozen=True)
class Run:
    run_id: int
    workflow: str
    name: str
    event: str
    status: str
    conclusion: str | None
    created: datetime
    # The branch the run ran on. None when GitHub's answer names none.
    head_branch: str | None = None


@dataclass(frozen=True)
class JobStep:
    """One step of a job: what a routine apply needs of it is its name, result and finish time."""

    name: str
    conclusion: str | None
    completed: datetime | None


@dataclass(frozen=True)
class Job:
    run_id: int
    name: str
    attempt: int
    conclusion: str | None
    created: datetime | None
    started: datetime | None
    completed: datetime | None
    steps: tuple[JobStep, ...] = ()


@dataclass(frozen=True)
class OpenRun:
    """A run the program needs that had not finished when its day was read."""

    run_id: int
    workflow: str
    event: str
    created: datetime


@dataclass(frozen=True)
class Contribution:
    """What a set of runs adds to a day: each job is counted once, from its latest attempt."""

    gate: tuple[float, ...] = ()
    release: tuple[float, ...] = ()
    release_failed: tuple[float, ...] = ()
    queued: float = 0.0
    worked: float = 0.0
    jobs: int = 0


@dataclass(frozen=True)
class DayRecord:
    """What one day's run measured. Every window figure is derived from these, nothing else."""

    day: date
    complete: bool
    stopped_reason: str | None
    calls_used: int
    call_budget: int
    gate: tuple[float, ...]
    release: tuple[float, ...]
    queued: float
    worked: float
    jobs: int
    sampled_runs: int
    sample_every: int | None
    sample_state: str
    night_present: bool
    night_red: bool
    drills: tuple[str, ...]
    unreadable_runs: tuple[int, ...] = ()
    release_failed: tuple[float, ...] = ()
    open_runs: tuple[OpenRun, ...] = ()
    refreshed_runs: int = 0
    other_runs: int = 0
    capped_workflows: tuple[str, ...] = ()
    # Distinct commits that a release tag was cut for on the day. None when the tags were not read.
    release_by_tag: int | None = None
    # Finished release.yml delivery runs of this read with an apply job under the expected names.
    # Read in the run that measures the day; not stored.
    release_recognised: int = 0
    # Why the day's delivery time is not given, when it is not. Stored.
    release_note: str | None = None
    # Minutes from each merge to the end of the first apply that contains it, for the commits
    # that apply delivered on this day. None when the day could not be measured; note says why.
    merged_minutes: tuple[float, ...] | None = None
    merged_note: str | None = None
    # The same for the commits that waited for the owner: their first delivery was a held tag.
    merged_held_minutes: tuple[float, ...] | None = None


@dataclass(frozen=True)
class Summary:
    n: int
    median: float | None
    p90: float | None


@dataclass(frozen=True)
class Ratio:
    jobs: int
    value: float | None
    sampled_runs: int
    other_runs: int


@dataclass(frozen=True)
class Nights:
    nights: int
    red: int


@dataclass(frozen=True)
class Figures:
    days: int
    gate: Summary
    release: Summary
    release_failed: Summary
    waited: Ratio
    nights: Nights
    release_by_tag: int | None = None
    merged: Summary = Summary(0, None, None)
    merged_waited: Summary = Summary(0, None, None)


@dataclass(frozen=True)
class Trend:
    headline: float | None
    flagged: bool
    series: tuple[float | None, ...]
    note: str
    complete_days: int = TREND_POINTS


def _as_dict(value: object, what: str) -> dict[str, object]:
    if not isinstance(value, dict):
        message = f"expected an object for {what}"
        raise ApiError(message)
    return {str(key): item for key, item in value.items()}


def _dicts(value: object, what: str) -> list[dict[str, object]]:
    if not isinstance(value, list):
        message = f"expected a list for {what}"
        raise ApiError(message)
    return [_as_dict(item, what) for item in value]


def _text(raw: dict[str, object], key: str) -> str:
    value = raw.get(key)
    return value if isinstance(value, str) else ""


def _optional_text(raw: dict[str, object], key: str) -> str | None:
    value = raw.get(key)
    return value if isinstance(value, str) else None


def _number(raw: dict[str, object], key: str) -> int:
    value = raw.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        message = f"expected a number for {key}"
        raise ApiError(message)
    return value


def _optional_count(raw: dict[str, object], key: str) -> int | None:
    """A count that was read (0 or more), or None when the day never read it."""
    value = raw.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def parse_time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def parse_run(raw: dict[str, object], workflow: str) -> Run:
    created = parse_time(raw.get("created_at"))
    if created is None:
        message = "a run has no created_at"
        raise ApiError(message)
    return Run(
        run_id=_number(raw, "id"),
        workflow=workflow,
        name=_text(raw, "name"),
        event=_text(raw, "event"),
        status=_text(raw, "status"),
        conclusion=_optional_text(raw, "conclusion"),
        created=created,
        head_branch=_optional_text(raw, "head_branch"),
    )


def parse_steps(raw: dict[str, object]) -> tuple[JobStep, ...]:
    """A job's steps as GitHub lists them; a reply without a steps list gives none."""
    value = raw.get("steps")
    if not isinstance(value, list):
        return ()
    return tuple(
        JobStep(
            name=_text(step, "name"),
            conclusion=_optional_text(step, "conclusion"),
            completed=parse_time(step.get("completed_at")),
        )
        for step in value
        if isinstance(step, dict)
    )


def parse_job(raw: dict[str, object], run_id: int) -> Job:
    return Job(
        run_id=run_id,
        name=_text(raw, "name"),
        attempt=_number(raw, "run_attempt"),
        conclusion=_optional_text(raw, "conclusion"),
        created=parse_time(raw.get("created_at")),
        started=parse_time(raw.get("started_at")),
        completed=parse_time(raw.get("completed_at")),
        steps=parse_steps(raw),
    )


@dataclass(frozen=True)
class Page:
    items: list[dict[str, object]]
    total: int | None


def _paged(source: Source, path: str, key: str) -> Page:
    items: list[dict[str, object]] = []
    total: int | None = None
    page = 1
    separator = "&" if "?" in path else "?"
    while True:
        reply = source.get(f"{path}{separator}per_page={PAGE_SIZE}&page={page}")
        body = _as_dict(reply.body, key)
        batch = _dicts(body.get(key, []), key)
        count = body.get("total_count")
        if isinstance(count, int) and not isinstance(count, bool):
            total = count
        items.extend(batch)
        if len(batch) < PAGE_SIZE:
            return Page(items, total)
        page += 1


def list_workflows(source: Source, repo: str) -> list[tuple[int, str]]:
    items = _paged(source, f"repos/{repo}/actions/workflows", "workflows").items
    return [(_number(item, "id"), _text(item, "path").rsplit("/", 1)[-1]) for item in items]


def list_day_runs(
    source: Source, repo: str, workflow_id: int, workflow: str, day: date
) -> tuple[list[Run], bool]:
    """The runs created on a day for one workflow, and whether GitHub's query cap cut them.

    GitHub answers at most 1,000 runs for one query. Its own count is read when it gives one,
    and a full thousand is treated as cut either way.
    """
    path = f"repos/{repo}/actions/workflows/{workflow_id}/runs?created={day.isoformat()}"
    page = _paged(source, path, "workflow_runs")
    capped = len(page.items) >= RUNS_QUERY_CAP or (page.total or 0) > RUNS_QUERY_CAP
    return [parse_run(raw, workflow) for raw in page.items], capped


def list_jobs(source: Source, repo: str, run_id: int) -> list[Job]:
    path = f"repos/{repo}/actions/runs/{run_id}/jobs?filter=all"
    return [parse_job(raw, run_id) for raw in _paged(source, path, "jobs").items]


def minutes_between(start: datetime | None, end: datetime | None) -> float | None:
    if start is None or end is None:
        return None
    return (end - start).total_seconds() / 60


def latest_attempt(jobs: list[Job]) -> list[Job]:
    """Each job once: for every job name, the entries of its highest attempt.

    A listing with filter=all repeats a job carried over to a re-run, with its original times,
    and a listing may also leave a carried-over job out of the newest attempt. Taking the highest
    attempt per name counts a carried-over job once either way.
    """
    newest: dict[str, int] = {}
    for job in jobs:
        newest[job.name] = max(newest.get(job.name, job.attempt), job.attempt)
    return [job for job in jobs if job.attempt == newest[job.name]]


def is_apply_job(name: str) -> bool:
    return name.rsplit(" / ", 1)[-1].lower().startswith("apply")


def is_delivery(run: Run) -> bool:
    """A delivery: a push of ansible-delivery.yml, or a scheduled or manual run of release.yml,
    and only on main. A run on another branch, or whose answer names no branch, is not one.

    A run of either that decided and delivered nothing is still a run; whether it applied is
    what its apply jobs say, and the day figures count only those.
    """
    if run.head_branch != MAIN_BRANCH:
        return False
    if run.workflow == DELIVERY_WORKFLOW:
        return run.event == "push"
    if run.workflow == RELEASE_WORKFLOW:
        return run.event in RELEASE_EVENTS
    return False


def is_needed(run: Run) -> bool:
    """The runs whose jobs a number needs: gate, release, nights and the waited ratio."""
    if run.workflow == PR_WORKFLOW:
        return run.event in ("pull_request", "schedule")
    return is_delivery(run)


def counts_as_apply(run: Run, job: Job) -> bool:
    """An apply job of a delivery, or of a release by tag (its deliver and deliver-held jobs)."""
    if not is_apply_job(job.name):
        return False
    if run.workflow == RELEASE_WORKFLOW:
        return job.name in RELEASE_APPLY_JOBS
    return True


def is_routine_apply(run: Run, job: Job) -> bool:
    """A routine apply job: the one delivery time measures. A held apply job waits for the owner."""
    return counts_as_apply(run, job) and job.name != HELD_APPLY_JOB


def apply_step(job: Job) -> JobStep | None:
    return next((step for step in job.steps if step.name == APPLY_STEP), None)


def apply_landed(job: Job) -> bool:
    """Whether a routine apply job applied the hosts, whatever its last check says.

    The job succeeded, or it failed at its final check only: its apply step succeeded and the
    one step that failed is the check. Data with no steps (saved before they were kept) is
    judged by the job's conclusion alone.
    """
    if not job.steps:
        return job.conclusion == "success"
    if job.conclusion == "success":
        return True
    step = apply_step(job)
    if job.conclusion != "failure" or step is None or step.conclusion != "success":
        return False
    failed = [item.name for item in job.steps if item.conclusion == "failure"]
    return bool(failed) and all(name == REQUIRE_STEP for name in failed)


def applied_at(job: Job) -> datetime | None:
    """When a routine apply job's hosts were applied. A job that failed only at its final check
    ends at that check, so its time is the apply step's; every other job keeps its own time."""
    step = apply_step(job)
    if job.conclusion == "failure" and apply_landed(job) and step is not None:
        return step.completed
    return job.completed


def recognised_release_runs(runs: list[Run], jobs: dict[int, list[Job]]) -> int:
    """Finished release.yml delivery runs, read in full, with an apply job under the expected names.

    A quiet release has no apply job that ran (its caller job is skipped), so it is not counted.
    No figure is ever left out for its job names: this count only decides the day's note.
    """
    return sum(
        1
        for run in runs
        if run.workflow == RELEASE_WORKFLOW
        and run.status == "completed"
        and is_delivery(run)
        and run.run_id in jobs
        and any(counts_as_apply(run, job) for job in latest_attempt(jobs[run.run_id]))
    )


def day_gate(runs: list[Run], jobs: dict[int, list[Job]]) -> list[float]:
    values: list[float] = []
    for run in runs:
        if run.workflow != PR_WORKFLOW or run.event != "pull_request":
            continue
        for job in latest_attempt(jobs.get(run.run_id, [])):
            if job.name == GATE_JOB and job.conclusion == "success":
                value = minutes_between(run.created, job.completed)
                if value is not None:
                    values.append(value)
    return values


def day_release(
    runs: list[Run], jobs: dict[int, list[Job]], outcome: str = "success"
) -> list[float]:
    """Run created to routine apply job finished, for the routine apply jobs with that outcome.

    Only a delivery is counted (see is_delivery). A held apply job is left out: it waits for the
    owner. A cancelled apply job is neither a success nor a failure and is counted in neither list.
    A job whose hosts were applied (see apply_landed) is a success even when its final check failed.
    """
    values: list[float] = []
    for run in runs:
        if not is_delivery(run):
            continue
        for job in latest_attempt(jobs.get(run.run_id, [])):
            if not is_routine_apply(run, job):
                continue
            result = "success" if apply_landed(job) else job.conclusion
            if result == outcome:
                value = minutes_between(run.created, applied_at(job))
                if value is not None:
                    values.append(value)
    return values


def waited_totals(jobs: dict[int, list[Job]]) -> tuple[float, float, int]:
    """Queue minutes, work minutes and the jobs behind them.

    Each job counts once, from its latest attempt. Only jobs that succeeded or failed count:
    a cancelled or skipped job did not run to a result, so its wait is not counted.
    """
    queued = 0.0
    worked = 0.0
    counted = 0
    for found in jobs.values():
        for job in latest_attempt(found):
            if job.conclusion not in ("success", "failure"):
                continue
            waited = minutes_between(job.created, job.started)
            ran = minutes_between(job.started, job.completed)
            if waited is None or ran is None:
                continue
            queued += max(waited, 0.0)
            worked += ran
            counted += 1
    return queued, worked, counted


def contribution(runs: list[Run], jobs: dict[int, list[Job]]) -> Contribution:
    queued, worked, counted = waited_totals(jobs)
    return Contribution(
        gate=tuple(day_gate(runs, jobs)),
        release=tuple(day_release(runs, jobs, "success")),
        release_failed=tuple(day_release(runs, jobs, "failure")),
        queued=queued,
        worked=worked,
        jobs=counted,
    )


def read_run_jobs(source: Source, repo: str, run_id: int) -> list[Job] | None:
    """The jobs of one run, or None when GitHub cannot list them even after a retry.

    Raises:
        ApiError: when the listing fails for a reason other than a server error.
    """
    try:
        return list_jobs(source, repo, run_id)
    except ApiError as error:
        if error.status is not None and error.status >= 500:
            return None
        raise


def collect_day(
    source: Source, repo: str, day: date, budget: Budget, reserve: int = MERGED_RESERVE_CALLS
) -> DayRecord:
    """Read one day. A stop or an API error leaves a partial record that says why.

    A needed run that is not finished yet is recorded as open, so a later read can add it.
    A workflow whose run list hit GitHub's per-query cap makes the day partial, with its name.
    The sample leaves `reserve` calls unspent, for the numbers that are measured after the day.
    """
    used_at_start = budget.used
    runs: list[Run] = []
    jobs: dict[int, list[Job]] = {}
    unreadable: list[int] = []
    capped: list[str] = []
    reason: str | None = None
    sample_every: int | None = None
    sampled = 0
    other_count = 0
    sample_state = "none"
    try:
        for workflow_id, workflow in list_workflows(source, repo):
            listed, cut = list_day_runs(source, repo, workflow_id, workflow, day)
            runs.extend(listed)
            if cut:
                capped.append(workflow)
        if capped:
            reason = (
                f"{', '.join(capped)}: GitHub lists at most {RUNS_QUERY_CAP} runs for one "
                "query and this day reached it, so runs are missing"
            )
        else:
            completed = sorted(
                (run for run in runs if run.status == "completed"), key=lambda run: run.run_id
            )
            for run in completed:
                if is_needed(run):
                    found = read_run_jobs(source, repo, run.run_id)
                    if found is None:
                        unreadable.append(run.run_id)
                    else:
                        jobs[run.run_id] = found
            others = [run for run in completed if not is_needed(run) and run.event != DYNAMIC_EVENT]
            other_count = len(others)
            if others:
                sample_state = "no budget left"
                spare = budget.left() - reserve
                if spare > 0:
                    sample_every = max(1, math.ceil(len(others) / spare))
                    sample_state = "taken"
                    # The sample may spend only the spare calls: a run can cost more than one call,
                    # so the cap is on the budget itself, and the reserve is never spent here.
                    full_limit = budget.limit
                    budget.limit = budget.used + spare
                    try:
                        for index, run in enumerate(others):
                            if index % sample_every:
                                continue
                            found = read_run_jobs(source, repo, run.run_id)
                            if found is None:
                                unreadable.append(run.run_id)
                            else:
                                jobs[run.run_id] = found
                                sampled += 1
                    except RunStopError:
                        sample_state = "cut short"
                    finally:
                        budget.limit = full_limit
    except (RunStopError, ApiError) as stop:
        reason = str(stop)
    part = contribution(runs, jobs)
    pr_nights = [run for run in runs if run.workflow == PR_WORKFLOW and run.event == "schedule"]
    open_runs = tuple(
        OpenRun(run.run_id, run.workflow, run.event, run.created)
        for run in sorted(runs, key=lambda run: run.run_id)
        if is_needed(run) and run.status != "completed"
    )
    return DayRecord(
        day=day,
        complete=reason is None,
        stopped_reason=reason,
        calls_used=budget.used - used_at_start,
        call_budget=budget.limit,
        gate=part.gate,
        release=part.release,
        release_failed=part.release_failed,
        release_recognised=recognised_release_runs(runs, jobs),
        queued=round(part.queued, 4),
        worked=round(part.worked, 4),
        jobs=part.jobs,
        sampled_runs=sampled,
        sample_every=sample_every,
        sample_state=sample_state,
        other_runs=other_count,
        unreadable_runs=tuple(unreadable),
        open_runs=open_runs,
        capped_workflows=tuple(capped),
        night_present=bool(pr_nights),
        night_red=any(run.conclusion == "failure" for run in pr_nights),
        drills=tuple(
            sorted(
                run.created.isoformat()
                for run in runs
                if run.conclusion == "success" and run.workflow in DRILL_WORKFLOWS
            )
        ),
    )


def add_late_run(record: DayRecord, run: Run, found: list[Job]) -> DayRecord:
    """Add a run that was open when its day was read and has finished since."""
    part = contribution([run], {run.run_id: found})
    red = run.workflow == PR_WORKFLOW and run.event == "schedule" and run.conclusion == "failure"
    return replace(
        record,
        gate=record.gate + part.gate,
        release=record.release + part.release,
        release_failed=record.release_failed + part.release_failed,
        release_recognised=record.release_recognised
        + recognised_release_runs([run], {run.run_id: found}),
        queued=round(record.queued + part.queued, 4),
        worked=round(record.worked + part.worked, 4),
        jobs=record.jobs + part.jobs,
        night_red=record.night_red or red,
        refreshed_runs=record.refreshed_runs + 1,
        open_runs=tuple(entry for entry in record.open_runs if entry.run_id != run.run_id),
    )


def refresh_open_runs(
    source: Source, repo: str, days: dict[date, DayRecord], target: date, budget: Budget
) -> str | None:
    """Re-read the runs that were still open when a recent day was stored.

    Only days from REFRESH_DAYS before the target up to the target are looked at, and the whole
    refresh spends at most REFRESH_CALLS requests: one for each run still open, and one or more
    for the jobs of each run that has finished since. The oldest day goes first, because it is
    the nearest to being given up. A run that is still open stays on its day. A run GitHub no
    longer has is dropped. The return value is the reason a stop ended the refresh early, if one
    did, and the result so far stays in `days`.
    """
    start = budget.used
    stopped: str | None = None
    first = target - timedelta(days=REFRESH_DAYS)
    for day in sorted(days):
        record = days[day]
        if not first <= day <= target or not record.complete or not record.open_runs:
            continue
        for entry in record.open_runs:
            if stopped is not None or budget.used - start + REFRESH_RUN_CALLS > REFRESH_CALLS:
                break
            before = budget.used
            try:
                reply = source.get(f"repos/{repo}/actions/runs/{entry.run_id}")
                run = parse_run(_as_dict(reply.body, "run"), entry.workflow)
                if run.status != "completed":
                    continue
                found = read_run_jobs(source, repo, run.run_id)
            except RunStopError as stop:
                stopped = str(stop)
                break
            except ApiError as error:
                if error.status == 404:
                    record = replace(
                        record,
                        open_runs=tuple(
                            item for item in record.open_runs if item.run_id != entry.run_id
                        ),
                    )
                continue
            finally:
                if budget.used > before:
                    record = replace(record, calls_used=record.calls_used + budget.used - before)
            if found is not None:
                record = add_late_run(record, run, found)
        days[day] = record
    return stopped


def day_to_json(record: DayRecord) -> dict[str, object]:
    return {
        "schema": SCHEMA,
        "day": record.day.isoformat(),
        "complete": record.complete,
        "stopped_reason": record.stopped_reason,
        "calls_used": record.calls_used,
        "call_budget": record.call_budget,
        "gate_minutes": list(record.gate),
        "release_minutes": list(record.release),
        "release_failed_minutes": list(record.release_failed),
        "release_by_tag": record.release_by_tag,
        "release_note": record.release_note,
        "waited": {
            "queued_minutes": record.queued,
            "worked_minutes": record.worked,
            "jobs": record.jobs,
            "sampled_runs": record.sampled_runs,
            "sample_every": record.sample_every,
            "sample_state": record.sample_state,
            "other_runs": record.other_runs,
        },
        "night": {"present": record.night_present, "red": record.night_red},
        "drills": list(record.drills),
        "unreadable_runs": list(record.unreadable_runs),
        "capped_workflows": list(record.capped_workflows),
        "merged_to_host": {
            "minutes": None if record.merged_minutes is None else list(record.merged_minutes),
            "note": record.merged_note,
        },
        "merged_waited": {
            "minutes": None
            if record.merged_held_minutes is None
            else list(record.merged_held_minutes),
        },
        "refreshed_runs": record.refreshed_runs,
        "open_runs": [
            {
                "run_id": entry.run_id,
                "workflow": entry.workflow,
                "event": entry.event,
                "created": entry.created.isoformat(),
            }
            for entry in record.open_runs
        ],
    }


def _open_runs(value: object) -> tuple[OpenRun, ...]:
    entries: list[OpenRun] = []
    for item in _dicts(value, "open_runs"):
        created = parse_time(item.get("created"))
        if created is None:
            message = "an open run has no created time"
            raise ApiError(message)
        entries.append(
            OpenRun(_number(item, "run_id"), _text(item, "workflow"), _text(item, "event"), created)
        )
    return tuple(entries)


def _float_list(value: object, what: str) -> tuple[float, ...]:
    if not isinstance(value, list):
        message = f"expected a list for {what}"
        raise ApiError(message)
    numbers: list[float] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int | float):
            message = f"expected numbers in {what}"
            raise ApiError(message)
        numbers.append(float(item))
    return tuple(numbers)


def day_from_json(document: dict[str, object]) -> DayRecord:
    if document.get("schema") != SCHEMA:
        message = f"a day file is not schema {SCHEMA}"
        raise ApiError(message)
    waited = _as_dict(document.get("waited"), "waited")
    night = _as_dict(document.get("night"), "night")
    queued = waited.get("queued_minutes")
    worked = waited.get("worked_minutes")
    sample_every = waited.get("sample_every")
    reason = document.get("stopped_reason")
    other = waited.get("other_runs")
    refreshed = document.get("refreshed_runs")
    if not isinstance(queued, int | float) or not isinstance(worked, int | float):
        message = "a day file has no waited minutes"
        raise ApiError(message)
    return DayRecord(
        day=date.fromisoformat(_text(document, "day")),
        complete=document.get("complete") is True,
        stopped_reason=reason if isinstance(reason, str) else None,
        calls_used=_number(document, "calls_used"),
        call_budget=_number(document, "call_budget"),
        gate=_float_list(document.get("gate_minutes"), "gate_minutes"),
        release=_float_list(document.get("release_minutes"), "release_minutes"),
        queued=float(queued),
        worked=float(worked),
        jobs=_number(waited, "jobs"),
        sampled_runs=_number(waited, "sampled_runs"),
        sample_every=sample_every if isinstance(sample_every, int) else None,
        sample_state=_text(waited, "sample_state"),
        night_present=night.get("present") is True,
        night_red=night.get("red") is True,
        drills=_strings(document.get("drills"), "drills"),
        unreadable_runs=_ints(document.get("unreadable_runs", []), "unreadable_runs"),
        release_failed=_float_list(document.get("release_failed_minutes", []), "release_failed"),
        open_runs=_open_runs(document.get("open_runs", [])),
        refreshed_runs=refreshed if isinstance(refreshed, int) else 0,
        other_runs=other if isinstance(other, int) else 0,
        capped_workflows=_strings(document.get("capped_workflows", []), "capped_workflows"),
        release_by_tag=_optional_count(document, "release_by_tag"),
        release_note=_optional_text(document, "release_note"),
        merged_minutes=_merged_minutes(document.get("merged_to_host")),
        merged_note=_note(document.get("merged_to_host")),
        merged_held_minutes=_merged_minutes(document.get("merged_waited")),
    )


def _merged_minutes(value: object) -> tuple[float, ...] | None:
    if not isinstance(value, dict) or value.get("minutes") is None:
        return None
    return _float_list(value.get("minutes"), "merged_to_host minutes")


def _note(value: object) -> str | None:
    if not isinstance(value, dict) or not isinstance(value.get("note"), str):
        return None
    return str(value["note"])


def _ints(value: object, what: str) -> tuple[int, ...]:
    if not isinstance(value, list):
        message = f"expected a list for {what}"
        raise ApiError(message)
    return tuple(item for item in value if isinstance(item, int) and not isinstance(item, bool))


def _strings(value: object, what: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        message = f"expected a list for {what}"
        raise ApiError(message)
    return tuple(item for item in value if isinstance(item, str))


def load_history(directories: list[Path]) -> dict[date, DayRecord]:
    """Every stored day. When a day is stored twice, a complete copy wins.

    Between two complete copies, the one with fewer open runs wins: it was read later.
    """
    found: dict[date, DayRecord] = {}
    for directory in directories:
        for path in sorted(directory.rglob("ci-metrics-day-*.json")):
            loaded = json.loads(path.read_text(encoding="utf-8"))
            record = day_from_json(_as_dict(loaded, str(path)))
            existing = found.get(record.day)
            if existing is None or _fresher(record, existing):
                found[record.day] = record
    return found


def _fresher(record: DayRecord, existing: DayRecord) -> bool:
    if record.complete != existing.complete:
        return record.complete
    return len(record.open_runs) <= len(existing.open_runs)


def tag_count(members: Sequence[DayRecord]) -> int | None:
    """Releases by tag over the days: None (no figure) when there are no days or one was unread."""
    counts = [record.release_by_tag for record in members]
    if not counts or any(count is None for count in counts):
        return None
    return sum(count for count in counts if count is not None)


def window_figures(days: dict[date, DayRecord], as_of: date, length: int) -> Figures:
    members = [
        days[as_of - timedelta(days=offset)]
        for offset in range(length)
        if as_of - timedelta(days=offset) in days and days[as_of - timedelta(days=offset)].complete
    ]
    gate = [value for record in members for value in record.gate]
    release = [value for record in members for value in record.release]
    failed = [value for record in members for value in record.release_failed]
    queued = sum(record.queued for record in members)
    worked = sum(record.worked for record in members)
    jobs = sum(record.jobs for record in members)
    sampled = sum(record.sampled_runs for record in members)
    other = sum(record.other_runs for record in members)
    return Figures(
        days=len(members),
        gate=summarise(gate),
        release=summarise(release),
        release_failed=summarise(failed),
        waited=Ratio(jobs, round(queued / worked, 2) if worked > 0 else None, sampled, other),
        nights=Nights(
            nights=sum(1 for record in members if record.night_present),
            red=sum(1 for record in members if record.night_red),
        ),
        release_by_tag=tag_count(members),
        merged=summarise(
            [
                value
                for record in members
                if record.merged_minutes is not None
                for value in record.merged_minutes
            ]
        ),
        merged_waited=summarise(
            [
                value
                for record in members
                if record.merged_held_minutes is not None
                for value in record.merged_held_minutes
            ]
        ),
    )


def summarise(values: list[float]) -> Summary:
    """Median, and p90 by nearest rank: the smallest value with 90% of the values at or below it."""
    if not values:
        return Summary(0, None, None)
    ordered = sorted(values)
    p90 = ordered[(len(ordered) * 9 + 9) // 10 - 1]
    return Summary(len(ordered), round(statistics.median(ordered), 1), round(p90, 1))


def last_drill(days: dict[date, DayRecord], as_of: date) -> str | None:
    found = [
        drill
        for day, record in days.items()
        if record.complete and as_of - timedelta(days=DRILL_LOOKBACK_DAYS) <= day <= as_of
        for drill in record.drills
    ]
    return max(found) if found else None


@dataclass(frozen=True)
class Drill:
    """One return drill, as recorded in return_drills.json."""

    host: str
    day: date
    run: int


def read_drills(path: Path) -> tuple[Drill, ...]:
    """The drills in the committed file. A malformed entry is refused, not skipped.

    Raises:
        TypeError: the file is not a list of objects, each with a text host and date and a run.
        ValueError: a date is not an ISO date.
    """
    loaded: object = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(loaded, list):
        message = "return_drills.json must hold a list"
        raise TypeError(message)
    drills: list[Drill] = []
    for item in loaded:
        if not isinstance(item, dict):
            message = "a return drill must be an object"
            raise TypeError(message)
        host = item.get("host")
        day = item.get("date")
        run_id = item.get("run")
        if not isinstance(host, str) or not isinstance(day, str):
            message = "a return drill needs its host and its date as text"
            raise TypeError(message)
        if isinstance(run_id, bool) or not isinstance(run_id, int):
            message = "a return drill needs its run as a number"
            raise TypeError(message)
        drills.append(Drill(host, date.fromisoformat(day), run_id))
    return tuple(drills)


def latest_drill(drills: Sequence[Drill]) -> Drill | None:
    return max(drills, key=lambda drill: drill.day, default=None)


Commit = tuple[str, tuple[str, ...]]
Reaches = Callable[[tuple[str, ...]], bool]


def count_not_on_host(commits: Sequence[Commit], reaches: Reaches) -> int:
    """How many of the commits change something a host applies."""
    return sum(1 for _sha, paths in commits if reaches(paths))


def applied_end(workflow: str, jobs: list[Job]) -> datetime | None:
    """When a delivery reached every host: its last apply job to finish, if every apply succeeded.

    A release by tag counts its deliver and deliver-held apply jobs and no others. A delivery
    with one failed apply job has not reached every host, so it has no end.
    """
    applies: list[datetime] = []
    for job in latest_attempt(jobs):
        if not is_apply_job(job.name):
            continue
        if workflow == RELEASE_WORKFLOW and job.name not in RELEASE_APPLY_JOBS:
            continue
        end = applied_at(job)
        if not apply_landed(job) or end is None:
            return None
        applies.append(end)
    return max(applies, default=None)


def newest_applied_head(candidates: Sequence[tuple[str, str, list[Job]]]) -> str | None:
    """The head commit of the newest delivery, newest first, that reached every host."""
    for head, workflow, jobs in candidates:
        if applied_end(workflow, jobs) is not None:
            return head
    return None


@dataclass(frozen=True)
class Outcome:
    """One number that is not a window figure. Where the value is None, the note is shown."""

    value: float | int | str | None
    n: int | None
    note: str


@dataclass(frozen=True)
class Extras:
    merged: Outcome
    drill: Outcome

    @staticmethod
    def unmeasured() -> Extras:
        note = "Not computed: this run did not measure it."
        blank = Outcome(None, None, note)
        return Extras(blank, blank)


class NotComputedError(Exception):
    """A number cannot be computed from this checkout or from GitHub, and the message says why."""


def _git(root: Path, *args: str) -> str:
    completed = subprocess.run(  # noqa: S603 - a fixed git argument list, never a shell
        ["git", "-C", str(root), *args],  # noqa: S607 - git is found on PATH, as in the workflow
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        message = f"git {args[0]} failed: {completed.stderr.strip()}"
        raise NotComputedError(message)
    return completed.stdout


def _git_says_yes(root: Path, *args: str) -> bool:
    completed = subprocess.run(  # noqa: S603 - a fixed git argument list, never a shell
        ["git", "-C", str(root), *args],  # noqa: S607 - git is found on PATH, as in the workflow
        capture_output=True,
        check=False,
    )
    return completed.returncode == 0


def _require_history(root: Path) -> None:
    if _git(root, "rev-parse", "--is-shallow-repository").strip() != "false":
        message = "this checkout is shallow (fetch-depth 1), so the history of main is missing"
        raise NotComputedError(message)


def _commit_paths(root: Path, sha: str) -> tuple[str, ...]:
    names = _git(root, "diff-tree", "-r", "--name-only", f"{sha}^1", sha)
    return tuple(line for line in names.splitlines() if line)


def _host_reach(root: Path) -> Callable[[tuple[str, ...]], tuple[str, ...]]:
    """Return the hosts a change reaches, by release_select's rule and this checkout's graph."""
    graph = release_select.build_graph(root)

    def hosts(paths: tuple[str, ...]) -> tuple[str, ...]:
        decided = release_select.decide(paths, graph)
        return tuple(host for host, changed in sorted(decided.items()) if changed)

    return hosts


def workflow_ids(source: Source, repo: str) -> dict[str, int]:
    """The ids of the delivery workflow files that GitHub still lists: each one that exists.

    Raises:
        NotComputedError: neither delivery workflow file is listed.
    """
    listed = {name: workflow_id for workflow_id, name in list_workflows(source, repo)}
    found = {name: listed[name] for name in (DELIVERY_WORKFLOW, RELEASE_WORKFLOW) if name in listed}
    if not found:
        message = f"neither {DELIVERY_WORKFLOW} nor {RELEASE_WORKFLOW} is a workflow of {repo}"
        raise NotComputedError(message)
    return found


def delivery_candidates(
    source: Source, repo: str, ids: Mapping[str, int]
) -> list[tuple[str, str, list[Job]]]:
    """The head commit, workflow and jobs of the newest deliveries on main, newest first.

    A delivery is a run is_delivery accepts. The jobs are read only for the newest ones.
    """
    rows: list[tuple[datetime, str, str, int]] = []
    for filename, workflow_id in ids.items():
        reply = source.get(
            f"repos/{repo}/actions/workflows/{workflow_id}/runs"
            f"?status=success&branch=main&per_page={CANDIDATE_RUNS}"
        )
        for raw in _dicts(_as_dict(reply.body, "runs").get("workflow_runs", []), "workflow_runs"):
            found = parse_run(raw, filename)
            head = _text(raw, "head_sha")
            if head and is_delivery(found):
                rows.append((found.created, head, filename, found.run_id))
    rows.sort(reverse=True)
    return [
        (head, filename, list_jobs(source, repo, run_id))
        for _created, head, filename, run_id in rows[:CANDIDATE_RUNS]
    ]


def unmerged_commits(root: Path, head: str) -> list[str]:
    """The first-parent commits of main that are not yet on the applied head, newest first.

    Counted from main's tip, so a run on a branch does not count the commits it is building.
    """
    return _git(root, "rev-list", "--first-parent", f"{head}..{MAIN_REF}").split()


def measure_merged(root: Path, source: Source, repo: str) -> Outcome:
    """Commits on main since the newest delivery whose apply succeeded, that reach a host.

    Raises:
        NotComputedError: the history, the delivery run or its commit is not available here.
    """
    _require_history(root)
    head = newest_applied_head(delivery_candidates(source, repo, workflow_ids(source, repo)))
    if head is None:
        message = f"none of the last {CANDIDATE_RUNS} delivery runs has a successful apply job"
        raise NotComputedError(message)
    if not _git_says_yes(root, "cat-file", "-e", f"{head}^{{commit}}"):
        message = "the commit of the newest applied delivery is not in this checkout"
        raise NotComputedError(message)
    if not _git_says_yes(root, "merge-base", "--is-ancestor", head, MAIN_REF):
        message = "the commit of the newest applied delivery is not on the history of main"
        raise NotComputedError(message)
    hosts = _host_reach(root)
    commits: list[Commit] = [
        (sha, _commit_paths(root, sha)) for sha in unmerged_commits(root, head)
    ]
    count = count_not_on_host(commits, lambda paths: bool(hosts(paths)))
    return Outcome(count, len(commits), f"Since delivered commit {head[:12]}.")


MEASURE_ERRORS = (
    NotComputedError,
    ApiError,
    RunStopError,
    OSError,
    TypeError,
    ValueError,
    release_select.SelectionError,
)


def running_minutes(
    applied: Sequence[tuple[str, datetime]],
    day: date,
    delivered: Callable[[str, str], Sequence[tuple[str, datetime]]],
) -> list[float]:
    """Minutes from each commit's merge to the end of the first apply that contains it.

    applied is every successful apply in the window, oldest first, as (head, apply ended).
    delivered(previous, head) is the commits that head adds to previous, as (sha, merged).
    Only the applies that ended on the day count. Each commit counts once, from the first apply
    that contains it, so an apply's new commits are those after the apply before it.

    Raises:
        NotComputedError: the day is older than the window, or its first apply has no earlier
            apply in the window to start from.
    """
    if not applied or day < applied[0][1].date():
        message = "the day is older than the newest deliveries this run can see"
        raise NotComputedError(message)
    values: list[float] = []
    previous: str | None = None
    for head, ended in applied:
        if ended.date() == day:
            if previous is None:
                message = "no earlier apply in the window to start from"
                raise NotComputedError(message)
            values.extend(
                round((ended - merged).total_seconds() / 60, 1)
                for _sha, merged in delivered(previous, head)
            )
        previous = head
    return values


def applied_on_main(root: Path, source: Source, repo: str) -> list[tuple[str, datetime]]:
    """Each newest delivery whose apply succeeded: its head and when the apply ended, oldest first.

    Raises:
        NotComputedError: the history is shallow, or an applied commit is not in the checkout.
    """
    _require_history(root)
    found: list[tuple[str, datetime]] = []
    for head, workflow, jobs in delivery_candidates(source, repo, workflow_ids(source, repo)):
        end = applied_end(workflow, jobs)
        if end is None:
            continue
        if not _git_says_yes(root, "cat-file", "-e", f"{head}^{{commit}}"):
            message = "the commit of an applied delivery is not in this checkout"
            raise NotComputedError(message)
        found.append((head, end))
    found.sort(key=lambda item: item[1])
    return found


def delivered_between(
    root: Path, reaches: Reaches
) -> Callable[[str, str], list[tuple[str, datetime]]]:
    """The first-parent commits that reach a host between two heads, with their merge times."""

    def between(previous: str, head: str) -> list[tuple[str, datetime]]:
        found: list[tuple[str, datetime]] = []
        listed = _git(root, "log", "--first-parent", "--format=%H %cI", f"{previous}..{head}")
        for line in listed.splitlines():
            sha, _, stamp = line.partition(" ")
            if reaches(_commit_paths(root, sha)):
                found.append((sha, datetime.fromisoformat(stamp)))
        return found

    return between


def measure_merged_days(
    root: Path, source: Source, repo: str, days: Sequence[date]
) -> dict[date, tuple[tuple[float, ...] | None, str | None]]:
    """Each day's merged-to-host minutes, or the reason it has none. The days are independent."""
    try:
        applied = applied_on_main(root, source, repo)
        hosts = _host_reach(root)
        between = delivered_between(root, lambda paths: bool(hosts(paths)))
    except MEASURE_ERRORS as error:
        return {day: (None, f"Not computed: {error}") for day in days}
    found: dict[date, tuple[tuple[float, ...] | None, str | None]] = {}
    for day in days:
        try:
            found[day] = (tuple(running_minutes(applied, day, between)), None)
        except MEASURE_ERRORS as error:
            found[day] = (None, f"Not computed: {error}")
    return found


TAG_LOOKBACK_DAYS = 7
Holds = Callable[[str, str], bool]  # holds(delivered, commit): commit is delivered or its ancestor


@dataclass(frozen=True)
class Delivery:
    """A delivery that holds commits: one host's release tag, or a successful apply (hosts None)."""

    commit: str
    at: datetime
    held: bool
    hosts: frozenset[str] | None


@dataclass(frozen=True)
class Merge:
    """A commit of main's first-parent history: when it merged, and the hosts it reaches."""

    commit: str
    merged: datetime
    reached: tuple[str, ...]


def landing(
    merge: Merge, deliveries: Sequence[Delivery], holds: Holds
) -> tuple[datetime, bool] | None:
    """When a commit was on every host it reaches, and whether it waited for the owner.

    Each reached host's first delivery that holds the commit counts; the commit is live at the
    latest of those. None when some reached host has no such delivery yet. It waited when any of
    those first deliveries is a held tag. A commit that reaches no host has no landing.
    """
    if not merge.reached:
        return None
    live: datetime | None = None
    waited = False
    for host in merge.reached:
        first: Delivery | None = None
        for delivery in deliveries:
            if delivery.hosts is not None and host not in delivery.hosts:
                continue
            if not holds(delivery.commit, merge.commit):
                continue
            if first is None or (delivery.at, delivery.held) < (first.at, first.held):
                first = delivery
        if first is None:
            return None
        waited = waited or first.held
        live = first.at if live is None else max(live, first.at)
    if live is None:
        return None
    return live, waited


def newest_commits(hosts: Sequence[str], deliveries: Sequence[Delivery]) -> dict[str, str]:
    """The newest commit delivered to each host, from its own tags and from every apply."""
    newest: dict[str, Delivery] = {}
    for delivery in deliveries:
        for host in hosts if delivery.hosts is None else sorted(delivery.hosts):
            if host not in newest or delivery.at > newest[host].at:
                newest[host] = delivery
    return {host: delivery.commit for host, delivery in newest.items()}


def count_not_landed(merges: Sequence[Merge], newest: Mapping[str, str], holds: Holds) -> int:
    """How many commits reach a host whose newest delivery does not hold them (or has none)."""
    return sum(
        1
        for merge in merges
        if any(
            host not in newest or not holds(newest[host], merge.commit) for host in merge.reached
        )
    )


@dataclass(frozen=True)
class LandedRead:
    """Every commit's landing, for the day figures, and the count not yet on a host."""

    rows: tuple[tuple[date, float, bool], ...]  # (the day it went live, minutes, waited)
    not_landed: int
    commits: int
    note: str
    tagged: tuple[tuple[date, str], ...] = ()  # (the day a release tag was cut, its commit)
    # (host, the oldest tag read) for each host whose tags were not all read.
    incomplete: tuple[tuple[str, datetime], ...] = ()


DELIVERED_FILE = Path("ansible") / "checks" / "delivered_hosts.json"


def delivered_hosts(root: Path) -> list[str]:
    """The hosts a release delivers to, from the list releases read (sorted).

    Raises:
        NotComputedError: the list cannot be read.
    """
    import release_cut  # the list is read the way a release reads it, from the checks directory

    try:
        delivered = release_cut.read_delivered(root / DELIVERED_FILE)
    except release_cut.DeliveredError as error:
        message = f"the delivered hosts cannot be read: {error}"
        raise NotComputedError(message) from error
    return sorted(delivered.routes)


def _window_start(day: date) -> datetime:
    """Where the tags a day's landings need begin: TAG_LOOKBACK_DAYS before the day starts."""
    return datetime.combine(day, time(0), tzinfo=UTC) - timedelta(days=TAG_LOOKBACK_DAYS)


def landed_day(read: LandedRead, day: date) -> tuple[tuple[float, ...], tuple[float, ...]]:
    """The routine minutes and the waited minutes of the commits that went live on the day."""
    routine = tuple(minutes for live, minutes, waited in read.rows if live == day and not waited)
    waited = tuple(minutes for live, minutes, held in read.rows if live == day and held)
    return routine, waited


def read_landed(
    root: Path, source: Metered, repo: str, send: Callable[[str], Reply]
) -> LandedRead | None:
    """Read the release tags, then compute each commit's landing. None when no host has a tag.

    Raises:
        NotComputedError: the history is shallow, or the tags are unread (the reason is named).
    """
    _require_history(root)
    hosts = delivered_hosts(root)
    try:
        tags = fetch_host_tags(send, source, repo, hosts)
    except TagsUnreadError as error:
        message = f"the release tags are unread: {error}"
        raise NotComputedError(message) from error
    if not any(found.tags for found in tags.values()):
        return None
    # An incomplete host has older tags than were read: its oldest read tag is where it stops.
    incomplete = tuple(
        (host, min((tag.at for tag in found.tags), default=datetime.max.replace(tzinfo=UTC)))
        for host, found in sorted(tags.items())
        if not found.complete
    )
    deliveries = [
        Delivery(tag.commit, tag.at, tag.held, frozenset({tag.host}))
        for found in tags.values()
        for tag in found.tags
    ]
    ids = workflow_ids(source, repo)
    if DELIVERY_WORKFLOW in ids:
        candidates = delivery_candidates(source, repo, {DELIVERY_WORKFLOW: ids[DELIVERY_WORKFLOW]})
        for head, workflow, jobs in candidates:
            end = applied_end(workflow, jobs)
            if end is not None and _git_says_yes(root, "cat-file", "-e", f"{head}^{{commit}}"):
                deliveries.append(Delivery(head, end, False, None))
    oldest = min(delivery.at for delivery in deliveries)
    since = (oldest - timedelta(days=TAG_LOOKBACK_DAYS)).isoformat()
    listed = _git(root, "log", "--first-parent", "--format=%H %cI", f"--since={since}", MAIN_REF)
    order = _git(root, "rev-list", "--first-parent", MAIN_REF).split()
    position = {sha: index for index, sha in enumerate(order)}

    def holds(delivered: str, commit: str) -> bool:
        # On main's first-parent line the newer commit has the smaller index, so one lookup says it.
        if delivered in position and commit in position:
            return position[commit] >= position[delivered]
        return _git_says_yes(root, "merge-base", "--is-ancestor", commit, delivered)

    reach = _host_reach(root)
    delivered = frozenset(hosts)
    merges: list[Merge] = []
    undelivered = 0
    for line in listed.splitlines():
        sha, _, stamp = line.partition(" ")
        raw = reach(_commit_paths(root, sha))
        reached = tuple(host for host in raw if host in delivered)
        if not reached:
            # A commit that reaches only hosts no release delivers to is in no figure.
            undelivered += 1 if raw else 0
            continue
        merges.append(Merge(sha, datetime.fromisoformat(stamp), reached))
    rows: list[tuple[date, float, bool]] = []
    for merge in merges:
        found = landing(merge, deliveries, holds)
        if found is None:
            continue
        live, waited = found
        minutes = round((live - merge.merged).total_seconds() / 60, 1)
        rows.append((live.date(), minutes, waited))
    newest = newest_commits(hosts, deliveries)
    tagged = tuple(
        sorted({(tag.at.date(), tag.commit) for found in tags.values() for tag in found.tags})
    )
    note = f"Commits merged since {oldest.date().isoformat()}, minus {TAG_LOOKBACK_DAYS} days."
    if undelivered:
        note += f" {undelivered} more change only hosts that no release delivers to."
    return LandedRead(
        tuple(rows),
        count_not_landed(merges, newest, holds),
        len(merges),
        note,
        tagged,
        incomplete,
    )


def measure_drill(path: Path) -> Outcome:
    drills = read_drills(path)
    latest = latest_drill(drills)
    if latest is None:
        return Outcome(None, 0, "none yet")
    value = f"{latest.day.isoformat()} on {latest.host} (run {latest.run})"
    note = "The latest return drill in ansible/tools/return_drills.json."
    return Outcome(value, len(drills), note)


def _measured(action: Callable[[], Outcome]) -> Outcome:
    try:
        return action()
    except (
        NotComputedError,
        ApiError,
        RunStopError,
        OSError,
        TypeError,
        ValueError,
        release_select.SelectionError,
    ) as error:
        return Outcome(None, None, f"Not computed: {error}")


def measure_merged_outcome(
    root: Path, source: Metered, repo: str, send: Callable[[str], Reply] | None
) -> Outcome:
    """Commits not yet on a host: from the tags when any host has one, else the old apply read."""
    if send is not None:
        read = read_landed(root, source, repo, send)
        if read is not None:
            return Outcome(read.not_landed, read.commits, read.note)
    return measure_merged(root, source, repo)


def measure_extras(
    root: Path, repo: str, token: str, send: Callable[[str], Reply] | None = None
) -> Extras:
    """The numbers that are not window figures. Each one is computed or says why it is not."""
    budget = Budget(EXTRA_CALLS, EXTRA_FLOOR)
    source = Metered(GitHub(token), budget)
    return Extras(
        merged=_measured(lambda: measure_merged_outcome(root, source, repo, send)),
        drill=_measured(lambda: measure_drill(DRILL_FILE)),
    )


KEYS = (
    "pr_gate_green_minutes",
    "release_apply_finished_minutes",
    "waited_per_run_minute",
    "nights_sweep_red",
)


def headline_for(key: str, day: date, days: dict[date, DayRecord]) -> float | None:
    if day not in days or not days[day].complete:
        return None
    if key == "nights_sweep_red":
        return float(window_figures(days, day, LONG_WINDOW).nights.red)
    short = window_figures(days, day, SHORT_WINDOW)
    if key == "pr_gate_green_minutes":
        return short.gate.median
    if key == "release_apply_finished_minutes":
        return short.release.median
    return short.waited.value


def trend_for(key: str, as_of: date, days: dict[date, DayRecord]) -> Trend:
    """Flagged when the number moved the wrong way on each of the last three days.

    Lower is better for every number here. A missing day, or a missing value, is never
    flagged.
    """
    series = tuple(
        headline_for(key, as_of - timedelta(days=offset), days) for offset in (3, 2, 1, 0)
    )
    headline = series[-1]
    present = sum(
        1
        for offset in (3, 2, 1, 0)
        if (day := as_of - timedelta(days=offset)) in days and days[day].complete
    )
    values = [value for value in series if value is not None]
    if present < TREND_POINTS:
        note = f"Not enough days: {present} of {TREND_POINTS} needed are complete."
        return Trend(headline, False, series, note, present)
    if len(values) < len(series):
        note = "A day had nothing to measure, so there is no trend."
        return Trend(headline, False, series, note, present)
    flagged = all(later > before for before, later in zip(values[:-1], values[1:], strict=True))
    note = "Moved the wrong way three days running." if flagged else "Not moving the wrong way."
    return Trend(headline, flagged, series, note, present)


@dataclass(frozen=True)
class Quality:
    """How much of the last LONG_WINDOW days the figures actually rest on."""

    days_stored: int
    partial: tuple[tuple[str, str], ...]
    unreadable_runs: int
    unreadable_days: tuple[str, ...]
    open_rereading: int
    open_given_up: int
    late_runs_added: int
    sampled_runs: int
    other_runs: int
    sample_every: tuple[int, ...]
    cut_short_days: tuple[str, ...]
    no_budget_days: tuple[str, ...]
    capped: tuple[tuple[str, tuple[str, ...]], ...]
    notes: tuple[tuple[str, str], ...] = ()

    def to_json(self) -> dict[str, object]:
        return {
            "numbers_not_computed": [{"day": day, "reason": reason} for day, reason in self.notes],
            "window_days": LONG_WINDOW,
            "days_stored": self.days_stored,
            "partial_days": [{"day": day, "reason": reason} for day, reason in self.partial],
            "unreadable_runs": self.unreadable_runs,
            "unreadable_days": list(self.unreadable_days),
            "open_runs_being_reread": self.open_rereading,
            "open_runs_given_up": self.open_given_up,
            "late_runs_added": self.late_runs_added,
            "sampled_runs": self.sampled_runs,
            "other_completed_runs": self.other_runs,
            "sample_every": list(self.sample_every),
            "sample_cut_short_days": list(self.cut_short_days),
            "sample_skipped_days": list(self.no_budget_days),
            "runs_query_cap_hit": [
                {"day": day, "workflows": list(workflows)} for day, workflows in self.capped
            ],
        }

    def to_lines(self) -> list[str]:
        lines = [
            f"- Days stored in the last {LONG_WINDOW}: {self.days_stored}."
            + (
                " Partial, so left out of every figure: "
                + "; ".join(f"{day} ({reason})" for day, reason in self.partial)
                + "."
                if self.partial
                else " None is partial."
            )
        ]
        if self.capped:
            lines.append(
                f"- GitHub lists at most {RUNS_QUERY_CAP} runs for one query, and this was "
                "reached on "
                + "; ".join(f"{day} ({', '.join(workflows)})" for day, workflows in self.capped)
                + ". Those days are partial."
            )
        else:
            lines.append(f"- No day reached GitHub's {RUNS_QUERY_CAP}-runs-per-query cap.")
        if self.unreadable_runs:
            lines.append(
                f"- {self.unreadable_runs} run(s) could not be read (GitHub could not list their "
                f"jobs after a retry), on {', '.join(self.unreadable_days)}. Their jobs are "
                "missing from every figure above; a pull request whose run was unreadable is not "
                "in the gate time."
            )
        else:
            lines.append("- Every run that was tried could be read.")
        lines.append(
            f"- Runs still open when their day was read: {self.open_rereading} are being "
            f"re-read for {REFRESH_DAYS} days and are not in the figures until they finish; "
            f"{self.open_given_up} stayed open past that and are left out for good. "
            f"{self.late_runs_added} late runs have been added by a re-read."
        )
        rate = ", ".join(f"1 in {every}" for every in self.sample_every) or "none taken"
        if self.other_runs >= self.sampled_runs and self.other_runs > 0:
            lines.append(
                f"- Waited ratio sample: {self.sampled_runs} of {self.other_runs} other "
                f"completed runs were read ({rate}); the rest of the day's jobs are not in the "
                "ratio."
            )
        elif self.sampled_runs > 0:
            lines.append(
                f"- Waited ratio sample: {self.sampled_runs} other completed runs were read "
                f"({rate}). How many other runs there were was not recorded for the older days."
            )
        else:
            lines.append("- Waited ratio sample: there were no other completed runs to sample.")
        if self.cut_short_days:
            lines.append(
                "- The sample was cut short (budget or rate limit) on "
                f"{', '.join(self.cut_short_days)}: those days' ratios rest on fewer runs than "
                "the rate says."
            )
        if self.no_budget_days:
            lines.append(
                "- No budget was left to sample on "
                f"{', '.join(self.no_budget_days)}: those days have only the needed runs in the "
                "ratio."
            )
        for day, reason in self.notes:
            lines.append(f"- {day}: {reason}. The other numbers for that day are still published.")
        return lines


def quality_for(days: dict[date, DayRecord], as_of: date) -> Quality:
    first = as_of - timedelta(days=LONG_WINDOW - 1)
    inside = {day: record for day, record in sorted(days.items()) if first <= day <= as_of}
    kept = [record for record in inside.values() if record.complete]
    edge = as_of - timedelta(days=REFRESH_DAYS)
    open_runs = [(record.day, len(record.open_runs)) for record in kept]
    return Quality(
        days_stored=len(inside),
        partial=tuple(
            (day.isoformat(), record.stopped_reason or "stopped")
            for day, record in inside.items()
            if not record.complete
        ),
        unreadable_runs=sum(len(record.unreadable_runs) for record in kept),
        unreadable_days=tuple(record.day.isoformat() for record in kept if record.unreadable_runs),
        open_rereading=sum(count for day, count in open_runs if day >= edge),
        open_given_up=sum(count for day, count in open_runs if day < edge),
        late_runs_added=sum(record.refreshed_runs for record in kept),
        sampled_runs=sum(record.sampled_runs for record in kept),
        other_runs=sum(record.other_runs for record in kept),
        sample_every=tuple(
            sorted({record.sample_every for record in kept if record.sample_every is not None})
        ),
        cut_short_days=tuple(
            record.day.isoformat() for record in kept if record.sample_state == "cut short"
        ),
        no_budget_days=tuple(
            record.day.isoformat() for record in kept if record.sample_state == "no budget left"
        ),
        capped=tuple(
            (day.isoformat(), record.capped_workflows)
            for day, record in inside.items()
            if record.capped_workflows
        ),
        notes=tuple(
            (day.isoformat(), reason)
            for day, record in inside.items()
            for reason in (record.merged_note, record.release_note)
            if reason is not None
        ),
    )


GATE_LABEL = (
    f"Median time to green for the Ansible gate (job '{GATE_JOB}') on pull request runs whose "
    "gate went green: minutes from the run being created to the gate job finishing, latest "
    "attempt. A run whose gate failed or never finished is not counted. n is runs."
)
RELEASE_LABEL = (
    "Delivery time (run created to apply finished): median minutes from a delivery run being "
    "created to its routine apply job finishing, successful routine apply jobs only. A held "
    "apply job is left out: it waits for the owner's approval, and that wait is in the "
    "merged-to-running waited figure. It is not merge-to-host time: the clock starts when the "
    "run is created, after the merge, and stops when the apply job ends, not when a host last "
    "changed. n is routine apply jobs."
)
RELEASE_NO_APPLY_NOTE = (
    "Servers were marked as released that day but no apply job was seen: either every server "
    "was already up to date, or the job names have changed."
)
MERGED_HOST_LABEL = (
    "Merged to running: median minutes from a commit's merge to the moment it was on every host "
    "it reaches, for the commits whose first delivery to each host was not a held release. "
    "Counted on the day it went live. A commit not yet on all its hosts is in neither this nor "
    "the waited figure. Until a host has a release tag, deliveries are read from the applies of "
    "ansible-delivery.yml. n is commits."
)
MERGED_WAITED_LABEL = (
    "Merged to running, changes that waited for the owner: the same measure, for the commits "
    "whose first delivery to some host was a held release, which the owner approved before it "
    "ran. Counted on the day it went live. n is commits."
)
RELEASE_FAILED_LABEL = (
    "Median minutes from a delivery run being created to its routine apply job failing, failed "
    "routine apply jobs only (a held apply job is left out). Cancelled apply jobs are in neither "
    "delivery number. n is routine apply jobs."
)
WAITED_LABEL = (
    "Queue minutes per minute of work, over jobs that succeeded or failed (latest attempt; "
    "cancelled and skipped jobs are not counted), from every pull request, delivery and "
    "scheduled run read in full plus a 1-in-N sample of the other completed runs. It is a "
    "trend, not a measure of the whole pool. n is jobs."
)
NIGHTS_LABEL = (
    "Nights the scheduled run of ansible.yml was red, out of the nights that had a scheduled "
    "run. n is nights."
)


@dataclass(frozen=True)
class Report:
    repo: str
    as_of: date
    generated: datetime
    days_stored: int
    short: Figures
    long: Figures
    drill: str | None
    trends: dict[str, Trend]
    quality: Quality
    extras: Extras

    def flagged_labels(self) -> list[str]:
        return [key for key in KEYS if self.trends[key].flagged]

    def to_json(self) -> dict[str, object]:
        numbers: dict[str, object] = {
            "pr_gate_green_minutes": _timed_json(
                GATE_LABEL,
                self.short.gate,
                self.long.gate,
                self.short.days,
                self.long.days,
                self.trends["pr_gate_green_minutes"],
            ),
            "release_apply_finished_minutes": _timed_json(
                RELEASE_LABEL,
                self.short.release,
                self.long.release,
                self.short.days,
                self.long.days,
                self.trends["release_apply_finished_minutes"],
                tagged=(self.short.release_by_tag, self.long.release_by_tag),
            ),
            "release_apply_failed_minutes": _timed_json(
                RELEASE_FAILED_LABEL,
                self.short.release_failed,
                self.long.release_failed,
                self.short.days,
                self.long.days,
                None,
            ),
            "waited_per_run_minute": {
                "label": WAITED_LABEL,
                "unit": "ratio",
                "better": "lower",
                "7d": _waited_json(self.short),
                "14d": _waited_json(self.long),
                "headline_basis": "7-day value",
                "trend": _trend_json(self.trends["waited_per_run_minute"]),
            },
            "nights_sweep_red": {
                "label": NIGHTS_LABEL,
                "unit": "nights",
                "better": "lower",
                "7d": {
                    "days": self.short.days,
                    "nights": self.short.nights.nights,
                    "value": self.short.nights.red,
                },
                "14d": {
                    "days": self.long.days,
                    "nights": self.long.nights.nights,
                    "value": self.long.nights.red,
                },
                "headline_basis": "14-day count",
                "trend": _trend_json(self.trends["nights_sweep_red"]),
            },
            "merged_to_host_minutes": _timed_json(
                MERGED_HOST_LABEL,
                self.short.merged,
                self.long.merged,
                self.short.days,
                self.long.days,
                None,
            ),
            "merged_to_running_waited_minutes": _timed_json(
                MERGED_WAITED_LABEL,
                self.short.merged_waited,
                self.long.merged_waited,
                self.short.days,
                self.long.days,
                None,
            ),
            "merged_not_on_host": _outcome_json(MERGED_LABEL, self.extras.merged),
            "last_return_drill_recorded": _outcome_json(DRILL_LABEL, self.extras.drill),
            "apply_seconds_per_host": {
                "label": "Apply seconds for each host",
                "value": None,
                "note": "Not measured. One apply job applies every host, and the job data "
                "does not split it by host.",
            },
            "last_return_drill": {
                "label": "Last restore drill",
                "value": self.drill,
                "note": f"The latest successful run of a drill workflow file "
                f"({', '.join(DRILL_WORKFLOWS)}) in the stored days, within "
                f"{DRILL_LOOKBACK_DAYS} days. Null means none is stored.",
            },
        }
        return {
            "schema": SCHEMA,
            "repo": self.repo,
            "as_of_date": self.as_of.isoformat(),
            "generated_at": self.generated.isoformat(),
            "windows_days": [SHORT_WINDOW, LONG_WINDOW],
            "days_stored": self.days_stored,
            "numbers": numbers,
            "data_quality": self.quality.to_json(),
            "flags": self.flagged_labels(),
        }

    def to_markdown(self) -> str:
        s, lo = self.short, self.long
        gate_what = "pull requests whose gate went green, run created to gate finished"
        release_what = (
            "successful apply jobs only, delivery run created to apply finished; not merge-to-host"
        )
        failed_what = "failed apply jobs only, delivery run created to apply failed"
        rows = [
            _row(
                f"Ansible gate time to green, median ({gate_what})",
                _mins(s.gate.median, s.gate.n, "runs"),
                _mins(lo.gate.median, lo.gate.n, "runs"),
                self.trends["pr_gate_green_minutes"],
            ),
            _row(
                f"Ansible gate time to green, p90 ({gate_what})",
                _mins(s.gate.p90, s.gate.n, "runs"),
                _mins(lo.gate.p90, lo.gate.n, "runs"),
                None,
            ),
            _row(
                f"Delivery time (run created to apply finished), median ({release_what})",
                _mins(s.release.median, s.release.n, "apply jobs"),
                _mins(lo.release.median, lo.release.n, "apply jobs"),
                self.trends["release_apply_finished_minutes"],
            ),
            _row(
                f"Delivery time (run created to apply finished), p90 ({release_what})",
                _mins(s.release.p90, s.release.n, "apply jobs"),
                _mins(lo.release.p90, lo.release.n, "apply jobs"),
                None,
            ),
            _row(
                "Merged to running, median (not held for the owner; counted on the day live)",
                _mins(s.merged.median, s.merged.n, "commits"),
                _mins(lo.merged.median, lo.merged.n, "commits"),
                None,
            ),
            _row(
                "Merged to running, p90 (not held for the owner)",
                _mins(s.merged.p90, s.merged.n, "commits"),
                _mins(lo.merged.p90, lo.merged.n, "commits"),
                None,
            ),
            _row(
                "Merged to running, changes that waited for the owner, median",
                _mins(s.merged_waited.median, s.merged_waited.n, "commits"),
                _mins(lo.merged_waited.median, lo.merged_waited.n, "commits"),
                None,
            ),
            _row(
                "Merged to running, changes that waited for the owner, p90",
                _mins(s.merged_waited.p90, s.merged_waited.n, "commits"),
                _mins(lo.merged_waited.p90, lo.merged_waited.n, "commits"),
                None,
            ),
            _row(
                f"Delivery time to apply failed, median ({failed_what})",
                _mins(s.release_failed.median, s.release_failed.n, "apply jobs"),
                _mins(lo.release_failed.median, lo.release_failed.n, "apply jobs"),
                None,
            ),
            _row(
                f"Delivery time to apply failed, p90 ({failed_what})",
                _mins(s.release_failed.p90, s.release_failed.n, "apply jobs"),
                _mins(lo.release_failed.p90, lo.release_failed.n, "apply jobs"),
                None,
            ),
            _row(
                "Queue minutes per work minute (jobs that succeeded or failed, latest attempt; "
                "every needed run plus a sample of other runs)",
                _ratio(s.waited),
                _ratio(lo.waited),
                self.trends["waited_per_run_minute"],
            ),
            _row(
                "Nights the scheduled run of ansible.yml was red (of nights with a scheduled run)",
                f"{s.nights.red} of {s.nights.nights} nights",
                f"{lo.nights.red} of {lo.nights.nights} nights",
                self.trends["nights_sweep_red"],
            ),
            _row(MERGED_LABEL, _outcome_text(self.extras.merged, "commits"), "-", None),
            _row(DRILL_LABEL, _outcome_text(self.extras.drill, "drills"), "-", None),
            _row(
                "Releases by tag: distinct commits that a release tagged on the day",
                _tag_text(s.release_by_tag),
                _tag_text(lo.release_by_tag),
                None,
            ),
        ]
        lines = [
            f"# CI and delivery numbers: {self.repo}",
            "",
            f"Measured up to {self.as_of.isoformat()} (UTC) from GitHub's run records, "
            "one day at a time.",
            f"Days with data so far: {s.days} of {SHORT_WINDOW} for the 7-day figures, "
            f"{lo.days} of {LONG_WINDOW} for the 14-day figures. The windows fill as days accrue.",
            "",
            "| Number (and what it is counted over) | Last 7 days | Last 14 days "
            "| Moving the wrong way three days running? |",
            "|---|---|---|---|",
            *rows,
            "",
            "## What the numbers mean",
            "",
            f"- Ansible gate time to green: for a pull request run of ansible.yml whose job "
            f"`{GATE_JOB}` succeeded, minutes from the run being created to that job finishing "
            "(latest attempt). Pull requests whose gate failed, or never finished, are not in it. "
            "Lower is better.",
            "- Delivery time to apply finished or failed: for a delivery run (a push of "
            "ansible-delivery.yml, or a scheduled or manual run of release.yml), minutes from the "
            "run being created to its routine apply job ending, split by how that job ended. A "
            "held apply job, which waits for the owner, is left out. It is not merge-to-host "
            "time: the clock starts at the run, after the merge, and stops when the apply job "
            "ends, not when a host last changed. Cancelled apply jobs are in neither row. Lower "
            "is better.",
            "- Queue minutes per work minute: how long jobs wait for a runner for each minute "
            "they run. Each job counts once, from its latest attempt, and only if it succeeded "
            "or failed. It uses every pull request, delivery and scheduled run in full, plus a "
            "fixed sample of the other completed runs (every Nth, stated below). The mix moves "
            "with N, so read it as a trend.",
            "- Nights red: how many nights the scheduled run of ansible.yml failed, out of the "
            "nights that had a scheduled run.",
            "- Merged changes not yet on a host: a commit of main that reaches a host (its change "
            "touches files that host is applied from) whose newest delivery does not contain it. "
            "A delivery is a release tag (an annotated git tag that release.yml cuts for a host "
            "when it applies to it) or an apply of ansible-delivery.yml. Only the hosts that a "
            "release delivers to count; a commit that reaches only other hosts is left out and "
            "the note says how many. A host with no delivery yet counts as not on it. Needs the "
            "full history of main in the checkout; a shallow checkout gives the reason instead of "
            "a number. Lower is better.",
            "- Merged to running: for each commit of main that reaches a host, the minutes from "
            "its merge to the moment the last of its hosts received it: each host's first delivery "
            "that contains the commit (a host tag, or an apply that reached every host). A commit "
            "whose first delivery to some host was a held release waited for the owner, and is in "
            "the separate waited figure, not this one. Each commit counts on the day it went live. "
            "A commit not yet on all its hosts is in neither. This is the wait a change spends "
            "before it runs everywhere; it is not delivery time, which starts when a delivery run "
            "is created. Lower is better.",
            "- Last return drill: the latest entry in ansible/tools/return_drills.json, a list of "
            "host, date and run. `none yet` until a drill is recorded there.",
            "- Releases by tag: the distinct commits that a release.yml run tagged on the day, "
            "read from each host's annotated release tags. Zero when the tags were read and none "
            "exist; no figure, with the reason, when they could not be read.",
            "- Trend column: the number rose on each of the last three days. It needs a complete "
            f"day for each of the last {TREND_POINTS} days, and says `not enough days` until "
            "then.",
            "",
            "## Data quality",
            "",
            *self.quality.to_lines(),
            "",
            "## Moving the wrong way",
            "",
        ]
        flagged = self.flagged_labels()
        if flagged:
            lines += [
                f"- {LABELS[key]} has moved the wrong way three days running." for key in flagged
            ]
        else:
            lines.append("Nothing has moved the wrong way three days running.")
        drill = self.drill or f"none stored in the last {DRILL_LOOKBACK_DAYS} days"
        lines += [
            "",
            "## Not measured",
            "",
            "- Apply seconds for each host. One apply job applies every host and the job data "
            "does not split it by host.",
            f"- Last restore drill: {drill}.",
            "",
        ]
        return "\n".join(lines)


MERGED_LABEL = "Merged changes not yet on a host"
DRILL_LABEL = "Last return drill (ansible/tools/return_drills.json)"

LABELS = {
    "pr_gate_green_minutes": "Ansible gate time to green",
    "release_apply_finished_minutes": "Delivery time to apply finished",
    "waited_per_run_minute": "Queue minutes per work minute",
    "nights_sweep_red": "Nights the scheduled run was red",
}


def _timed_json(
    label: str,
    short: Summary,
    long: Summary,
    short_days: int,
    long_days: int,
    trend: Trend | None,
    tagged: tuple[int | None, int | None] | None = None,
) -> dict[str, object]:
    document: dict[str, object] = {
        "label": label,
        "unit": "minutes",
        "better": "lower",
        "7d": {"days": short_days, "n": short.n, "median": short.median, "p90": short.p90},
        "14d": {"days": long_days, "n": long.n, "median": long.median, "p90": long.p90},
    }
    if tagged is not None:
        document["releases_by_tag"] = {"7d": tagged[0], "14d": tagged[1]}
    if trend is not None:
        document["headline_basis"] = "7-day median"
        document["trend"] = _trend_json(trend)
    return document


def _outcome_json(label: str, outcome: Outcome) -> dict[str, object]:
    return {"label": label, "value": outcome.value, "n": outcome.n, "note": outcome.note}


def _tag_text(value: int | None) -> str:
    return "no figure: the release tags were not read" if value is None else f"{value} commits"


def _outcome_text(outcome: Outcome, unit: str) -> str:
    if outcome.value is None:
        return outcome.note
    if isinstance(outcome.value, float):
        shown = f"{outcome.value:.0%}"
    else:
        shown = str(outcome.value)
    return f"{shown} (n={outcome.n} {unit})"


def _waited_json(figures: Figures) -> dict[str, object]:
    return {
        "days": figures.days,
        "jobs": figures.waited.jobs,
        "sampled_runs": figures.waited.sampled_runs,
        "other_completed_runs": figures.waited.other_runs,
        "value": figures.waited.value,
    }


def _trend_json(trend: Trend) -> dict[str, object]:
    return {
        "headline": trend.headline,
        "flagged": trend.flagged,
        "series": list(trend.series),
        "complete_days": trend.complete_days,
        "enough_days": trend.complete_days >= TREND_POINTS,
        "note": trend.note,
    }


def _mins(value: float | None, n: int, unit: str) -> str:
    return "no data" if value is None else f"{value:.1f} min (n={n} {unit})"


def _ratio(ratio: Ratio) -> str:
    return "no data" if ratio.value is None else f"{ratio.value:.2f} (n={ratio.jobs} jobs)"


def _flag(trend: Trend | None) -> str:
    if trend is None:
        return "-"
    if trend.flagged:
        return "Yes"
    if trend.complete_days < TREND_POINTS:
        return "not enough days"
    if any(value is None for value in trend.series):
        return "no value on a day"
    return "No"


def _row(label: str, seven: str, fourteen: str, trend: Trend | None) -> str:
    return f"| {label} | {seven} | {fourteen} | {_flag(trend)} |"


def build_report(
    repo: str,
    as_of: date,
    now: datetime,
    days: dict[date, DayRecord],
    extras: Extras | None = None,
) -> Report:
    return Report(
        repo=repo,
        as_of=as_of,
        generated=now,
        days_stored=sum(1 for record in days.values() if record.complete),
        short=window_figures(days, as_of, SHORT_WINDOW),
        long=window_figures(days, as_of, LONG_WINDOW),
        drill=last_drill(days, as_of),
        trends={key: trend_for(key, as_of, days) for key in KEYS},
        quality=quality_for(days, as_of),
        extras=extras if extras is not None else Extras.unmeasured(),
    )


def measure_collected(
    repo: str,
    source: Metered,
    days: dict[date, DayRecord],
    collected: Sequence[date],
    send: Callable[[str], Reply] | None = None,
) -> None:
    """Add the per-day numbers to the days read in this run. Each is computed or says why.

    With a send function, the release tags are read: once any host has one, the landing figures
    come from the tags and the first applies; with none, the figures are the old apply read.
    """
    fresh = [day for day in collected if days[day].complete]
    if not fresh:
        return
    read: LandedRead | None = None
    if send is not None:
        try:
            read = read_landed(CHECKOUT, source, repo, send)
        except MEASURE_ERRORS as error:
            for day in fresh:
                days[day] = replace(
                    days[day],
                    merged_minutes=None,
                    merged_note=f"Not computed: {error}",
                    merged_held_minutes=None,
                    release_by_tag=None,
                )
            return
    if read is None:
        # No host has a tag (or the tags were not read at all): the old apply read, and a count
        # of zero only when the tags were read and empty.
        merged = measure_merged_days(CHECKOUT, source, repo, fresh)
        for day in fresh:
            minutes, merged_note = merged[day]
            days[day] = replace(
                days[day],
                merged_minutes=minutes,
                merged_note=merged_note,
                merged_held_minutes=None,
                release_by_tag=0 if send is not None else None,
            )
        return
    for day in fresh:
        blocked = [host for host, oldest in read.incomplete if oldest > _window_start(day)]
        if blocked:
            days[day] = replace(
                days[day],
                merged_minutes=None,
                merged_note=(
                    f"Not computed: the release tags of {', '.join(blocked)} are not all read, "
                    "and this day needs older ones."
                ),
                merged_held_minutes=None,
                release_by_tag=None,
            )
            continue
        routine, waited = landed_day(read, day)
        # Releases by tag: the distinct commits a release tagged that day, held or not.
        tagged = len({commit for when, commit in read.tagged if when == day})
        release, failed = days[day].release, days[day].release_failed
        # A host tag was made but no release.yml run had an apply job under the expected names:
        # the figures stay as computed, and the note says why the apply was not seen.
        release_note: str | None = None
        if tagged and not days[day].release_recognised:
            release_note = RELEASE_NO_APPLY_NOTE
        days[day] = replace(
            days[day],
            merged_minutes=routine,
            merged_note=None,
            merged_held_minutes=waited,
            release_by_tag=tagged,
            release=release,
            release_failed=failed,
            release_note=release_note,
        )


def write_day(directory: Path, record: DayRecord) -> None:
    path = directory / f"ci-metrics-day-{record.day.isoformat()}.json"
    path.write_text(json.dumps(day_to_json(record), indent=2) + "\n", encoding="utf-8")


def measure_and_store(
    directory: Path,
    repo: str,
    source: Metered,
    days: dict[date, DayRecord],
    collected: Sequence[date],
    send: Callable[[str], Reply] | None = None,
) -> None:
    """Store every day, add the numbers measured from git and GitHub, then store them again.

    The first store keeps each day's own figures if a measurement fails with an error that is
    not in MEASURE_ERRORS: the day is on disk, and the failure is raised to the run.
    """
    for record in days.values():
        write_day(directory, record)
    measure_collected(repo, source, days, collected, send)
    for record in days.values():
        write_day(directory, record)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("repo", help="org/repo, for example branchLeft/shared-infra")
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--history-dir", action="append", default=[], type=Path)
    parser.add_argument("--day", help="the day to read, YYYY-MM-DD; default is yesterday (UTC)")
    parser.add_argument("--backfill-days", type=int, default=1)
    parser.add_argument("--budget", type=int, default=DEFAULT_BUDGET)
    parser.add_argument("--rate-floor", type=int, default=DEFAULT_RATE_FLOOR)
    args = parser.parse_args(argv)
    if REPO_PATTERN.fullmatch(args.repo) is None:
        print("repo must look like org/repo", file=sys.stderr)
        return EXIT_USAGE
    if args.backfill_days < 1 or args.budget < 1 or args.rate_floor < 0:
        print(
            "--backfill-days and --budget must be at least 1; --rate-floor at least 0",
            file=sys.stderr,
        )
        return EXIT_USAGE
    token = os.environ.get("GH_TOKEN", "")
    if not token:
        print("GH_TOKEN is not set. Put a GitHub token in that variable only.", file=sys.stderr)
        return EXIT_USAGE
    now = datetime.now(UTC)
    target = date.fromisoformat(args.day) if args.day else now.date() - timedelta(days=1)
    days = load_history(args.history_dir)
    budget = Budget(args.budget, args.rate_floor)
    github = GitHub(token)
    source = Metered(github, budget)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    stopped: str | None = None
    collected: list[date] = []
    refresh_stop = refresh_open_runs(source, args.repo, days, target, budget)
    if refresh_stop is not None:
        stopped = f"re-reading open runs: {refresh_stop}"
    for offset in range(args.backfill_days):
        if stopped is not None:
            break
        day = target - timedelta(days=offset)
        existing = days.get(day)
        if existing is not None and (existing.complete or existing.capped_workflows):
            continue
        record = collect_day(source, args.repo, day, budget)
        days[day] = record
        collected.append(day)
        if not record.complete and not record.capped_workflows:
            stopped = f"{day.isoformat()}: {record.stopped_reason}"
            break
    measure_and_store(args.out_dir, args.repo, source, days, collected, github.graphql)
    if stopped is not None:
        print(f"ci_metrics stopped with a partial result: {stopped}", file=sys.stderr)
        print(f"calls used {budget.used} of {budget.limit}", file=sys.stderr)
        return EXIT_STOPPED
    extras = measure_extras(CHECKOUT, args.repo, token, github.graphql)
    report = build_report(args.repo, target, now, days, extras)
    stem = f"ci-metrics-{target.isoformat()}"
    json_path = args.out_dir / f"{stem}.json"
    markdown_path = args.out_dir / f"{stem}.md"
    markdown = report.to_markdown()
    json_path.write_text(json.dumps(report.to_json(), indent=2) + "\n", encoding="utf-8")
    markdown_path.write_text(markdown, encoding="utf-8")
    summary = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if summary:
        with Path(summary).open("a", encoding="utf-8") as sink:
            sink.write(markdown)
    print(json_path)
    print(markdown_path)
    print(f"calls used {budget.used} of {budget.limit}")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
