"""Compute the CI and delivery numbers for one repository, one day per run.

usage: ci_metrics.py <org/repo> --out-dir DIR [--history-dir DIR ...] [--day YYYY-MM-DD]
       [--backfill-days N] [--budget CALLS] [--rate-floor CALLS]

Reads GH_TOKEN from the environment only. Writes one ci-metrics-day-<date>.json per day and a
ci-metrics-<date>.json and .md summary. The definitions and the budget are in
ci_metrics.comments.md beside this file.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import statistics
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Protocol

API_ROOT = "https://api.github.com/"
REPO_PATTERN = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
GATE_JOB = "Lint and test the Ansible roles"
PR_WORKFLOW = "ansible.yml"
DELIVERY_WORKFLOW = "ansible-delivery.yml"
DYNAMIC_EVENT = "dynamic"
DEFAULT_BUDGET = 600
DEFAULT_RATE_FLOOR = 50
SHORT_WINDOW = 7
LONG_WINDOW = 14
DRILL_LOOKBACK_DAYS = 30
TREND_DAYS = 3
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


class GitHub:
    """The one network client. It makes one request per call and never retries."""

    def __init__(self, token: str) -> None:
        self._token = token

    def get(self, path: str) -> Reply:
        request = urllib.request.Request(  # noqa: S310 - the base is the fixed https API host
            API_ROOT + path,
            headers={
                "Authorization": f"Bearer {self._token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "ci-metrics",
            },
        )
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
        except (urllib.error.URLError, TimeoutError) as error:
            message = f"could not reach GitHub for {path}"
            raise ApiError(message) from error


@dataclass(frozen=True)
class Run:
    run_id: int
    workflow: str
    name: str
    event: str
    status: str
    conclusion: str | None
    created: datetime


@dataclass(frozen=True)
class Job:
    run_id: int
    name: str
    attempt: int
    conclusion: str | None
    created: datetime | None
    started: datetime | None
    completed: datetime | None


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


@dataclass(frozen=True)
class Nights:
    nights: int
    red: int


@dataclass(frozen=True)
class Figures:
    days: int
    gate: Summary
    release: Summary
    waited: Ratio
    nights: Nights


@dataclass(frozen=True)
class Trend:
    headline: float | None
    flagged: bool
    series: tuple[float | None, ...]
    note: str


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
    )


def _paged(source: Source, path: str, key: str) -> list[dict[str, object]]:
    items: list[dict[str, object]] = []
    page = 1
    separator = "&" if "?" in path else "?"
    while True:
        reply = source.get(f"{path}{separator}per_page={PAGE_SIZE}&page={page}")
        body = _as_dict(reply.body, key)
        batch = _dicts(body.get(key, []), key)
        items.extend(batch)
        if len(batch) < PAGE_SIZE:
            return items
        page += 1


def list_workflows(source: Source, repo: str) -> list[tuple[int, str]]:
    items = _paged(source, f"repos/{repo}/actions/workflows", "workflows")
    return [(_number(item, "id"), _text(item, "path").rsplit("/", 1)[-1]) for item in items]


def list_day_runs(
    source: Source, repo: str, workflow_id: int, workflow: str, day: date
) -> list[Run]:
    path = f"repos/{repo}/actions/workflows/{workflow_id}/runs?created={day.isoformat()}"
    return [parse_run(raw, workflow) for raw in _paged(source, path, "workflow_runs")]


def list_jobs(source: Source, repo: str, run_id: int) -> list[Job]:
    path = f"repos/{repo}/actions/runs/{run_id}/jobs?filter=all"
    return [parse_job(raw, run_id) for raw in _paged(source, path, "jobs")]


def minutes_between(start: datetime | None, end: datetime | None) -> float | None:
    if start is None or end is None:
        return None
    return (end - start).total_seconds() / 60


def latest_attempt(jobs: list[Job]) -> list[Job]:
    if not jobs:
        return []
    newest = max(job.attempt for job in jobs)
    return [job for job in jobs if job.attempt == newest]


def is_apply_job(name: str) -> bool:
    return name.rsplit(" / ", 1)[-1].lower().startswith("apply")


def is_needed(run: Run) -> bool:
    """The runs whose jobs a number needs: gate, release, nights and the waited ratio."""
    if run.workflow == PR_WORKFLOW:
        return run.event in ("pull_request", "schedule")
    return run.workflow == DELIVERY_WORKFLOW and run.event == "push"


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


def day_release(runs: list[Run], jobs: dict[int, list[Job]]) -> list[float]:
    values: list[float] = []
    for run in runs:
        if run.workflow != DELIVERY_WORKFLOW:
            continue
        for job in latest_attempt(jobs.get(run.run_id, [])):
            if is_apply_job(job.name) and job.conclusion == "success":
                value = minutes_between(run.created, job.completed)
                if value is not None:
                    values.append(value)
    return values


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


def collect_day(source: Source, repo: str, day: date, budget: Budget) -> DayRecord:
    """Read one day. A stop or an API error leaves a partial record that says why."""
    used_at_start = budget.used
    runs: list[Run] = []
    jobs: dict[int, list[Job]] = {}
    unreadable: list[int] = []
    reason: str | None = None
    sample_every: int | None = None
    sampled = 0
    sample_state = "none"
    try:
        for workflow_id, workflow in list_workflows(source, repo):
            runs.extend(list_day_runs(source, repo, workflow_id, workflow, day))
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
        if others:
            sample_state = "no budget left"
            if budget.left() > 0:
                sample_every = max(1, math.ceil(len(others) / budget.left()))
                sample_state = "taken"
                for index, run in enumerate(others):
                    if index % sample_every:
                        continue
                    try:
                        jobs[run.run_id] = list_jobs(source, repo, run.run_id)
                    except RunStopError:
                        sample_state = "cut short"
                        break
                    sampled += 1
    except (RunStopError, ApiError) as stop:
        reason = str(stop)
    finished = [job for found in jobs.values() for job in found]
    queued = 0.0
    worked = 0.0
    counted = 0
    for job in finished:
        if job.conclusion not in ("success", "failure"):
            continue
        waited = minutes_between(job.created, job.started)
        ran = minutes_between(job.started, job.completed)
        if waited is None or ran is None:
            continue
        queued += max(waited, 0.0)
        worked += ran
        counted += 1
    pr_nights = [run for run in runs if run.workflow == PR_WORKFLOW and run.event == "schedule"]
    return DayRecord(
        day=day,
        complete=reason is None,
        stopped_reason=reason,
        calls_used=budget.used - used_at_start,
        call_budget=budget.limit,
        gate=tuple(day_gate(runs, jobs)),
        release=tuple(day_release(runs, jobs)),
        queued=round(queued, 4),
        worked=round(worked, 4),
        jobs=counted,
        sampled_runs=sampled,
        sample_every=sample_every,
        sample_state=sample_state,
        unreadable_runs=tuple(unreadable),
        night_present=bool(pr_nights),
        night_red=any(run.conclusion == "failure" for run in pr_nights),
        drills=tuple(
            sorted(
                run.created.isoformat()
                for run in runs
                if run.conclusion == "success" and "drill" in f"{run.name} {run.workflow}".lower()
            )
        ),
    )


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
        "waited": {
            "queued_minutes": record.queued,
            "worked_minutes": record.worked,
            "jobs": record.jobs,
            "sampled_runs": record.sampled_runs,
            "sample_every": record.sample_every,
            "sample_state": record.sample_state,
        },
        "night": {"present": record.night_present, "red": record.night_red},
        "drills": list(record.drills),
        "unreadable_runs": list(record.unreadable_runs),
    }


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
    )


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
    """Every stored day. When a day is stored twice, a complete copy wins."""
    found: dict[date, DayRecord] = {}
    for directory in directories:
        for path in sorted(directory.rglob("ci-metrics-day-*.json")):
            loaded = json.loads(path.read_text(encoding="utf-8"))
            record = day_from_json(_as_dict(loaded, str(path)))
            existing = found.get(record.day)
            if existing is None or record.complete or not existing.complete:
                found[record.day] = record
    return found


def window_figures(days: dict[date, DayRecord], as_of: date, length: int) -> Figures:
    members = [
        days[as_of - timedelta(days=offset)]
        for offset in range(length)
        if as_of - timedelta(days=offset) in days and days[as_of - timedelta(days=offset)].complete
    ]
    gate = [value for record in members for value in record.gate]
    release = [value for record in members for value in record.release]
    queued = sum(record.queued for record in members)
    worked = sum(record.worked for record in members)
    jobs = sum(record.jobs for record in members)
    sampled = sum(record.sampled_runs for record in members)
    return Figures(
        days=len(members),
        gate=summarise(gate),
        release=summarise(release),
        waited=Ratio(jobs, round(queued / worked, 2) if worked > 0 else None, sampled),
        nights=Nights(
            nights=sum(1 for record in members if record.night_present),
            red=sum(1 for record in members if record.night_red),
        ),
    )


def summarise(values: list[float]) -> Summary:
    if not values:
        return Summary(0, None, None)
    ordered = sorted(values)
    p90 = ordered[min(len(ordered) - 1, int(len(ordered) * 0.9))]
    return Summary(len(ordered), round(statistics.median(ordered), 1), round(p90, 1))


def last_drill(days: dict[date, DayRecord], as_of: date) -> str | None:
    found = [
        drill
        for day, record in days.items()
        if record.complete and as_of - timedelta(days=DRILL_LOOKBACK_DAYS) <= day <= as_of
        for drill in record.drills
    ]
    return max(found) if found else None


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
    values = [value for value in series if value is not None]
    if len(values) < len(series):
        return Trend(
            headline, False, series, "Needs a complete day for each of the last four days."
        )
    flagged = all(later > before for before, later in zip(values[:-1], values[1:], strict=True))
    note = "Moved the wrong way three days running." if flagged else "Not moving the wrong way."
    return Trend(headline, flagged, series, note)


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

    def flagged_labels(self) -> list[str]:
        return [key for key in KEYS if self.trends[key].flagged]

    def to_json(self) -> dict[str, object]:
        numbers: dict[str, object] = {
            "pr_gate_green_minutes": _timed_json(
                "Pull request checks green, minutes from the run starting",
                self.short.gate,
                self.long.gate,
                self.short.days,
                self.long.days,
                self.trends["pr_gate_green_minutes"],
            ),
            "release_apply_finished_minutes": _timed_json(
                "Release, minutes from start to apply finished",
                self.short.release,
                self.long.release,
                self.short.days,
                self.long.days,
                self.trends["release_apply_finished_minutes"],
            ),
            "waited_per_run_minute": {
                "label": "Minutes waited per minute of work, over sampled jobs",
                "unit": "ratio",
                "better": "lower",
                "7d": _waited_json(self.short),
                "14d": _waited_json(self.long),
                "headline_basis": "7-day value",
                "trend": _trend_json(self.trends["waited_per_run_minute"]),
            },
            "nights_sweep_red": {
                "label": "Nights the scheduled run of ansible.yml was red",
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
            "merged_not_on_host": {
                "label": "Merged changes not yet on a host",
                "value": None,
                "note": "Not computed. It needs the workspace's state.py, which this run lacks.",
            },
            "last_return_drill": {
                "label": "Last restore drill",
                "value": self.drill,
                "note": f"The latest successful drill in the stored days, within "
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
            "flags": self.flagged_labels(),
        }

    def to_markdown(self) -> str:
        s, lo = self.short, self.long
        rows = [
            _row(
                "Pull request checks green, median",
                _mins(s.gate.median, s.gate.n),
                _mins(lo.gate.median, lo.gate.n),
                self.trends["pr_gate_green_minutes"],
            ),
            _row(
                "Pull request checks green, slowest tenth (p90)",
                _mins(s.gate.p90, s.gate.n),
                _mins(lo.gate.p90, lo.gate.n),
                None,
            ),
            _row(
                "Release, start to apply finished, median",
                _mins(s.release.median, s.release.n),
                _mins(lo.release.median, lo.release.n),
                self.trends["release_apply_finished_minutes"],
            ),
            _row(
                "Release, start to apply finished, p90",
                _mins(s.release.p90, s.release.n),
                _mins(lo.release.p90, lo.release.n),
                None,
            ),
            _row(
                "Minutes waited per minute of work",
                _ratio(s.waited),
                _ratio(lo.waited),
                self.trends["waited_per_run_minute"],
            ),
            _row(
                "Nights the scheduled run was red",
                f"{s.nights.red} of {s.nights.nights}",
                f"{lo.nights.red} of {lo.nights.nights}",
                self.trends["nights_sweep_red"],
            ),
            _row("Merged changes not yet on a host", "not computed", "not computed", None),
        ]
        lines = [
            f"# CI and delivery numbers: {self.repo}",
            "",
            f"Measured up to {self.as_of.isoformat()} (UTC) from GitHub's run records, "
            "one day at a time.",
            f"Days with data so far: {s.days} of {SHORT_WINDOW} for the 7-day figures, "
            f"{lo.days} of {LONG_WINDOW} for the 14-day figures. The windows fill as days accrue.",
            "",
            "| Number | Last 7 days | Last 14 days | Moving the wrong way three days running? |",
            "|---|---|---|---|",
            *rows,
            "",
            "## What the numbers mean",
            "",
            "- Pull request checks green: how long a pull request's Ansible check takes to pass. "
            "The clock starts when the run starts. Lower is better.",
            "- Release, start to apply finished: how long a release takes from its start to the "
            "apply step finishing. Lower is better.",
            "- Minutes waited per minute of work: how long jobs sit in a queue for each minute "
            "they run. It uses the jobs of the pull request, release and scheduled runs, plus a "
            "fixed sample of the other runs: every Nth run, stated in each day's file.",
            "- Nights red: how many nights the scheduled run of the Ansible workflow failed.",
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
            "- Merged changes not yet on a host. This needs the workspace's state.py.",
            f"- Last restore drill: {drill}.",
            "",
        ]
        return "\n".join(lines)


LABELS = {
    "pr_gate_green_minutes": "Pull request checks green",
    "release_apply_finished_minutes": "Release, start to apply finished",
    "waited_per_run_minute": "Minutes waited per minute of work",
    "nights_sweep_red": "Nights the scheduled run was red",
}


def _timed_json(
    label: str,
    short: Summary,
    long: Summary,
    short_days: int,
    long_days: int,
    trend: Trend,
) -> dict[str, object]:
    return {
        "label": label,
        "unit": "minutes",
        "better": "lower",
        "7d": {"days": short_days, "n": short.n, "median": short.median, "p90": short.p90},
        "14d": {"days": long_days, "n": long.n, "median": long.median, "p90": long.p90},
        "headline_basis": "7-day median",
        "trend": _trend_json(trend),
    }


def _waited_json(figures: Figures) -> dict[str, object]:
    return {
        "days": figures.days,
        "jobs": figures.waited.jobs,
        "sampled_runs": figures.waited.sampled_runs,
        "value": figures.waited.value,
    }


def _trend_json(trend: Trend) -> dict[str, object]:
    return {
        "headline": trend.headline,
        "flagged": trend.flagged,
        "series": list(trend.series),
        "note": trend.note,
    }


def _mins(value: float | None, n: int) -> str:
    return "no data" if value is None else f"{value:.1f} min ({n} runs)"


def _ratio(ratio: Ratio) -> str:
    return "no data" if ratio.value is None else f"{ratio.value:.2f} ({ratio.jobs} jobs)"


def _row(label: str, seven: str, fourteen: str, trend: Trend | None) -> str:
    flag = "-" if trend is None else ("Yes" if trend.flagged else "No")
    return f"| {label} | {seven} | {fourteen} | {flag} |"


def build_report(repo: str, as_of: date, now: datetime, days: dict[date, DayRecord]) -> Report:
    return Report(
        repo=repo,
        as_of=as_of,
        generated=now,
        days_stored=sum(1 for record in days.values() if record.complete),
        short=window_figures(days, as_of, SHORT_WINDOW),
        long=window_figures(days, as_of, LONG_WINDOW),
        drill=last_drill(days, as_of),
        trends={key: trend_for(key, as_of, days) for key in KEYS},
    )


def write_day(directory: Path, record: DayRecord) -> None:
    path = directory / f"ci-metrics-day-{record.day.isoformat()}.json"
    path.write_text(json.dumps(day_to_json(record), indent=2) + "\n", encoding="utf-8")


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
    source = Metered(GitHub(token), budget)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    stopped: str | None = None
    for offset in range(args.backfill_days):
        day = target - timedelta(days=offset)
        existing = days.get(day)
        if existing is not None and existing.complete:
            continue
        record = collect_day(source, args.repo, day, budget)
        days[day] = record
        if not record.complete:
            stopped = f"{day.isoformat()}: {record.stopped_reason}"
            break
    for record in days.values():
        write_day(args.out_dir, record)
    if stopped is not None:
        print(f"ci_metrics stopped with a partial result: {stopped}", file=sys.stderr)
        print(f"calls used {budget.used} of {budget.limit}", file=sys.stderr)
        return EXIT_STOPPED
    report = build_report(args.repo, target, now, days)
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
