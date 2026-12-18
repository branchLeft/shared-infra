#!/usr/bin/env python3
"""Page the owner once when a delivering, tagging or deciding job of the Release workflow fails.

Run by .github/workflows/release-failure-page.yml when a run of the Release workflow completes
with a failure. It reads the jobs of that run's attempt with the run's own read-only token. When
a job named in WATCHED_JOBS failed, it sends one ntfy page through the sender of
secret_alert_pager.py, with the run, its link and the failed job names. A page never names a host.
A run that started outside the day window (08:00 to 20:00 UTC) sends the page at low priority, which
the phone shows without a sound, so a night failure is read in the morning; a day failure, or a run
whose start time cannot be read, pages at full priority.

ntfy is served behind edge1, so a release that breaks edge1 can also stop the page from arriving.
The page says so. A page that cannot be sent, or a job list that cannot be read, ends the step red;
a job list that cannot be read still pages, so the owner hears of the failure. A run whose only
failed job is not watched (the approval, the follow-on) sends nothing.
"""

from __future__ import annotations

import dataclasses
import datetime
import json
import os
import re
import sys
from collections.abc import Mapping, Sequence
from urllib.parse import urlsplit

import secret_alert_pager as pager

GITHUB_API = "https://api.github.com"
# The names of the jobs of release.yml that decide, deliver or tag. A reusable call is one job of
# that name; each of its inner jobs is listed as "<name> / <inner job>".
WATCHED_JOBS: tuple[str, ...] = (
    "Decide what this release does",
    "Plan every host, apply the routine hosts",
    "Plan again, apply the held hosts the owner approved",
    "Tag the routine hosts that settled",
    "Tag the held hosts the owner approved",
)
INNER_JOB_SEPARATOR = " / "
# A job that ran out of its time limit concludes `timed_out`, not `failure`: both page.
FAILED_CONCLUSIONS = ("failure", "timed_out")
JOB_LIST_LIMIT = 100
# The day window of release_steps.py: DAY_FROM_HOUR up to, not including, DAY_UNTIL_HOUR, in UTC.
# This script is run as a file by its workflow, so it cannot import release_steps; the test
# test_release_failure_page.py pins both values to release_steps' own.
DAY_FROM_HOUR = 8
DAY_UNTIL_HOUR = 20
# ntfy's priority 2 ("low"): delivered without a sound or a wake-up. The page is sent as JSON, which
# carries the priority in its `priority` field, the same way as the pager's page.
LOW_PRIORITY = 2
PAGE_TITLE = "Release failed"
EDGE_LIMIT = (
    "Limit: ntfy is served behind edge1, so a release that breaks edge1 can also stop this page "
    "arriving. Open the run link."
)
REPOSITORY_PATTERN = re.compile(r"[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}")
DIGITS_PATTERN = re.compile(r"[0-9]{1,20}")
RUN_URL_PATTERN = re.compile(
    r"https://github\.com/[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}/actions/runs/[0-9]{1,20}"
)


class SettingsError(pager.PagerError):
    """A required value is missing or not usable; the message names it and never shows it."""


@dataclasses.dataclass(frozen=True)
class RunSettings:
    read_token: str = dataclasses.field(repr=False)
    publish_token: str = dataclasses.field(repr=False)
    repository: str
    run_id: str
    attempt: str
    run_url: str
    ntfy_base_url: str
    run_started_at: str = dataclasses.field(default="", repr=False)


def _required(env: Mapping[str, str], name: str) -> str:
    value = env.get(name, "")
    if not value.strip():
        raise SettingsError(f"required environment variable {name} is missing or empty")
    return value


def load_settings(env: Mapping[str, str]) -> RunSettings:
    """Read and check the environment once, before any request is made.

    Raises:
        SettingsError: a value is missing, empty or not in the form it must take.
    """
    # Checked first and by name: until the owner sets this Actions secret, a failed release is
    # visible only as this red step, and nothing is paged.
    if not env.get("NTFY_PAGER_PUBLISH_TOKEN", "").strip():
        raise SettingsError(
            "NTFY_PAGER_PUBLISH_TOKEN is not set, so no release failure page can be sent: "
            "the owner sets this Actions secret; until then a failed release shows only as this red step"
        )
    repository = _required(env, "REPOSITORY")
    if REPOSITORY_PATTERN.fullmatch(repository) is None:
        raise SettingsError("REPOSITORY is not an owner/name pair")
    run_id = _required(env, "RUN_ID")
    if DIGITS_PATTERN.fullmatch(run_id) is None:
        raise SettingsError("RUN_ID is not a run number")
    attempt = _required(env, "RUN_ATTEMPT")
    if DIGITS_PATTERN.fullmatch(attempt) is None:
        raise SettingsError("RUN_ATTEMPT is not an attempt number")
    run_url = _required(env, "RUN_URL")
    if RUN_URL_PATTERN.fullmatch(run_url) is None or not run_url.endswith(f"/runs/{run_id}"):
        raise SettingsError("RUN_URL is not the link of this run")
    base_url = _required(env, "NTFY_BASE_URL")
    parts = urlsplit(base_url)
    if parts.scheme != "https" or not parts.hostname or parts.username is not None:
        raise SettingsError("NTFY_BASE_URL must be an https URL with a host and no credentials")
    return RunSettings(
        read_token=_required(env, "GH_TOKEN"),
        publish_token=_required(env, "NTFY_PAGER_PUBLISH_TOKEN"),
        repository=repository,
        run_id=run_id,
        attempt=attempt,
        run_url=run_url,
        ntfy_base_url=base_url.rstrip("/"),
        run_started_at=env.get("RUN_STARTED_AT", ""),
    )


def is_day_start(run_started_at: str) -> bool:
    """Return whether a run started inside the day window. An unreadable start is a day start.

    Only a start that is known to be at night gets the quiet page: a start that cannot be read
    pages at full priority, so the owner is not spared a failure by a missing value.
    """
    try:
        started = datetime.datetime.fromisoformat(run_started_at.strip())
    except ValueError:
        return True
    if started.tzinfo is None:
        return True
    hour = started.astimezone(datetime.UTC).hour
    return DAY_FROM_HOUR <= hour < DAY_UNTIL_HOUR


def parse_jobs(body: bytes) -> list[tuple[str, str]] | None:
    """Return the (name, conclusion) of each job of the attempt, or None when the list is not whole.

    A list is whole when its count equals the jobs it holds and fits one page of the API.
    """
    try:
        document: object = json.loads(body)
    except ValueError:
        return None
    if not isinstance(document, dict):
        return None
    total = document.get("total_count")
    entries = document.get("jobs")
    if not isinstance(total, int) or isinstance(total, bool) or not isinstance(entries, list):
        return None
    if total != len(entries) or total > JOB_LIST_LIMIT:
        return None
    listed: list[tuple[str, str]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            return None
        name = entry.get("name")
        conclusion = entry.get("conclusion")
        if not isinstance(name, str):
            return None
        if conclusion is not None and not isinstance(conclusion, str):
            return None
        listed.append((name, conclusion or ""))
    return listed


def failed_watched_jobs(listed: Sequence[tuple[str, str]]) -> list[str]:
    """Return the names in WATCHED_JOBS of the jobs that failed, in the order of WATCHED_JOBS."""
    failed: set[str] = set()
    for name, conclusion in listed:
        if conclusion not in FAILED_CONCLUSIONS:
            continue
        head = name.split(INNER_JOB_SEPARATOR, 1)[0]
        if head in WATCHED_JOBS:
            failed.add(head)
    return [name for name in WATCHED_JOBS if name in failed]


def watched_names_missing(workflow: Mapping[str, object]) -> list[str]:
    """Return the watched names that are not the `name:` of any job of the workflow.

    A reusable call renders each inner job as "<name> / <inner job>", so the job's own `name:` is
    the head of every name it renders. A watched name with no such job would never match a failure.
    """
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict):
        return list(WATCHED_JOBS)
    declared: set[str] = set()
    for job in jobs.values():
        if isinstance(job, dict) and isinstance(job.get("name"), str):
            declared.add(str(job["name"]))
    return [name for name in WATCHED_JOBS if name not in declared]


def read_jobs(transport: pager.HttpTransport, settings: RunSettings) -> list[tuple[str, str]] | None:
    """Read the jobs of this attempt; None when they cannot be read whole."""
    url = (
        f"{GITHUB_API}/repos/{settings.repository}/actions/runs/{settings.run_id}"
        f"/attempts/{settings.attempt}/jobs?per_page={JOB_LIST_LIMIT}"
    )
    headers = {
        "Authorization": f"Bearer {settings.read_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": pager.GITHUB_API_VERSION,
        "User-Agent": pager.USER_AGENT,
    }
    try:
        response = transport.send(pager.HttpRequest(url, "GET", headers, None))
    except pager.HttpTransportError:
        return None
    if response.status != 200:
        return None
    return parse_jobs(response.body)


def build_page(settings: RunSettings, failed: Sequence[str] | None) -> pager.NtfyPage:
    """Build the page from the run and the job names only: it carries no host and no secret."""
    if failed is None:
        jobs_line = "failed job(s): the job list could not be read, so open the run"
    else:
        jobs_line = "failed job(s): " + ", ".join(failed)
    message = "\n".join(
        (
            "A release of the hosts failed.",
            jobs_line,
            f"run: {settings.run_url}",
            EDGE_LIMIT,
        )
    )
    return pager.NtfyPage(
        topic=pager.NTFY_TOPIC,
        title=PAGE_TITLE,
        message=message,
        priority=pager.PAGE_PRIORITY if is_day_start(settings.run_started_at) else LOW_PRIORITY,
        tags=pager.PAGE_TAGS,
        click=settings.run_url,
    )


def send_page(transport: pager.HttpTransport, settings: RunSettings, page: pager.NtfyPage) -> None:
    """Send the page with the pager's publish token, the same request the pager makes.

    Raises:
        pager.PageDeliveryError: no answer came, or ntfy answered non-2xx. The message carries
            the status and the run, never a token or the response body.
    """
    pager.ensure_page_free_of_secret(page, settings.publish_token)
    pager.ensure_page_free_of_secret(page, settings.read_token)
    headers = {
        "Authorization": f"Bearer {settings.publish_token}",
        "Content-Type": "application/json",
        "User-Agent": pager.USER_AGENT,
    }
    request = pager.HttpRequest(
        settings.ntfy_base_url + "/", "POST", headers, page.to_json_bytes()
    )
    try:
        response = transport.send(request)
    except pager.HttpTransportError as failure:
        raise pager.PageDeliveryError(f"the release page was not sent: {failure}") from failure
    if not 200 <= response.status < 300:
        raise pager.PageDeliveryError(
            f"ntfy refused the release page for run {settings.run_id} with status {response.status}"
        )


def run(environment: Mapping[str, str], transport: pager.HttpTransport) -> int:
    """Read the run, page once if a watched job failed, and return the step's exit status."""
    try:
        settings = load_settings(environment)
    except pager.PagerError as problem:
        print(f"::error::{problem}", file=sys.stderr)
        return 1
    listed = read_jobs(transport, settings)
    failed = None if listed is None else failed_watched_jobs(listed)
    if failed is not None and not failed:
        print(f"release-failure-page: no watched job failed in run {settings.run_id}; no page")
        return 0
    try:
        send_page(transport, settings, build_page(settings, failed))
    except pager.PagerError as problem:
        print(f"::error::{problem}", file=sys.stderr)
        return 1
    print(f"release-failure-page: paged once for run {settings.run_id}")
    return 0 if failed is not None else 1


def main() -> int:
    return run(os.environ, pager.UrllibTransport())


if __name__ == "__main__":
    sys.exit(main())
