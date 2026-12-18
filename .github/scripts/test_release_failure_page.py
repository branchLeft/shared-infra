#!/usr/bin/env python3
"""Tests for release_failure_page and the workflow that runs it.

Every case uses a fake transport, so nothing reaches the network. The page is sent through the
pager's own sender, so these cases also hold the pager's request shape: the publish token in the
Authorization header and never in the page.
"""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys
import unittest
from collections.abc import Mapping, Sequence
from typing import ClassVar

import yaml

import release_failure_page as page
import secret_alert_pager as pager

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "release-failure-page.yml"
CHECKS = ROOT / "ansible" / "checks"

REPOSITORY = "example-org/scratch-repo"
RUN_ID = "4242"
RUN_ATTEMPT = "1"
RUN_URL = "https://github.com/example-org/scratch-repo/actions/runs/4242"
GITHUB_TOKEN = "SYNTHETIC-GITHUB-TOKEN-0001"  # noqa: S105 - a fake value for a fake transport
PUBLISH_TOKEN = "SYNTHETIC-PUBLISH-TOKEN-0001"  # noqa: S105 - a fake value for a fake transport
NTFY_BASE_URL = "https://ntfy.branchleft.co.uk"


def environment() -> dict[str, str]:
    return {
        "GH_TOKEN": GITHUB_TOKEN,
        "REPOSITORY": REPOSITORY,
        "RUN_ID": RUN_ID,
        "RUN_ATTEMPT": RUN_ATTEMPT,
        "RUN_URL": RUN_URL,
        "NTFY_PAGER_PUBLISH_TOKEN": PUBLISH_TOKEN,
        "NTFY_BASE_URL": NTFY_BASE_URL,
    }


def jobs_document(jobs: Sequence[tuple[str, str]], total: int | None = None) -> bytes:
    """The jobs list of one attempt, as the API answers it: name and conclusion per job."""
    listed = [{"name": name, "conclusion": conclusion} for name, conclusion in jobs]
    return json.dumps({"total_count": len(listed) if total is None else total, "jobs": listed}).encode()


class FakeGitHub:
    """Answers the one jobs read; any other request is a test error."""

    def __init__(self, body: bytes, status: int = 200) -> None:
        self.body = body
        self.status = status
        self.requests: list[pager.HttpRequest] = []

    def send(self, request: pager.HttpRequest) -> pager.HttpResponse:
        self.requests.append(request)
        return pager.HttpResponse(self.status, {}, self.body)


class FakeNtfy:
    """Answers the one page; records what was sent."""

    def __init__(self, status: int = 200, fail: bool = False) -> None:
        self.status = status
        self.fail = fail
        self.requests: list[pager.HttpRequest] = []

    def send(self, request: pager.HttpRequest) -> pager.HttpResponse:
        self.requests.append(request)
        if self.fail:
            raise pager.HttpTransportError("connection refused")
        return pager.HttpResponse(self.status, {}, b"{}")


class FakeTransports:
    """Routes a request to the fake GitHub or the fake ntfy by its host."""

    def __init__(self, github: FakeGitHub, ntfy: FakeNtfy) -> None:
        self.github = github
        self.ntfy = ntfy

    def send(self, request: pager.HttpRequest) -> pager.HttpResponse:
        if request.url.startswith("https://api.github.com/"):
            return self.github.send(request)
        return self.ntfy.send(request)


def run_with(
    jobs: Sequence[tuple[str, str]] | None,
    env: Mapping[str, str] | None = None,
    ntfy: FakeNtfy | None = None,
    listing_status: int = 200,
) -> tuple[int, FakeGitHub, FakeNtfy]:
    body = b"not json" if jobs is None else jobs_document(jobs)
    github = FakeGitHub(body, listing_status)
    sink = ntfy if ntfy is not None else FakeNtfy()
    code = page.run(dict(environment() if env is None else env), FakeTransports(github, sink))
    return code, github, sink


def sent_message(ntfy: FakeNtfy) -> str:
    body = json.loads(ntfy.requests[0].body or b"{}")
    return str(body["message"])


FAILED_CUT_HELD = (
    ("Decide what this release does", "success"),
    ("Plan every host, apply the routine hosts", "success"),
    ("Plan every host, apply the routine hosts / plan", "success"),
    ("Plan every host, apply the routine hosts / apply", "success"),
    ("Tag the routine hosts that settled", "success"),
    ("Tag the held hosts the owner approved", "failure"),
)


class PageTests(unittest.TestCase):
    def test_a_failed_tagging_job_pages_once_with_the_run_and_its_link(self) -> None:
        code, github, ntfy = run_with(FAILED_CUT_HELD)
        self.assertEqual(0, code)
        self.assertEqual(1, len(ntfy.requests), "one page per run")
        self.assertEqual(1, len(github.requests))
        message = sent_message(ntfy)
        self.assertIn(RUN_URL, message)
        self.assertIn("Tag the held hosts the owner approved", message)
        self.assertNotIn("Tag the routine hosts that settled", message)

    def test_a_failed_delivering_job_pages(self) -> None:
        jobs = (("Plan again, apply the held hosts the owner approved / apply", "failure"),)
        code, _, ntfy = run_with(jobs)
        self.assertEqual(0, code)
        self.assertEqual(1, len(ntfy.requests))
        self.assertIn("Plan again, apply the held hosts the owner approved", sent_message(ntfy))

    def test_a_failed_decide_pages(self) -> None:
        code, _, ntfy = run_with((("Decide what this release does", "failure"),))
        self.assertEqual(0, code)
        self.assertIn("Decide what this release does", sent_message(ntfy))

    def test_several_failed_jobs_are_one_page_naming_each(self) -> None:
        jobs = (
            ("Plan every host, apply the routine hosts / apply", "failure"),
            ("Tag the routine hosts that settled", "failure"),
        )
        code, _, ntfy = run_with(jobs)
        self.assertEqual(0, code)
        self.assertEqual(1, len(ntfy.requests))
        message = sent_message(ntfy)
        self.assertIn("Plan every host, apply the routine hosts", message)
        self.assertIn("Tag the routine hosts that settled", message)

    def test_a_run_with_no_watched_job_failed_sends_nothing(self) -> None:
        jobs = (
            ("Decide what this release does", "success"),
            ("Start the next release when main moved on", "failure"),
            ("Wait for the owner, then re-check the held hosts", "failure"),
        )
        code, _, ntfy = run_with(jobs)
        self.assertEqual(0, code)
        self.assertEqual([], ntfy.requests)

    def test_the_page_names_no_host_address(self) -> None:
        code, _, ntfy = run_with(FAILED_CUT_HELD)
        self.assertEqual(0, code)
        message = sent_message(ntfy)
        self.assertNotIn("10.", message)
        self.assertNotIn("@", message)
        self.assertNotIn("ssh", message.lower())

    def test_the_page_says_ntfy_is_behind_edge1(self) -> None:
        _, _, ntfy = run_with(FAILED_CUT_HELD)
        self.assertIn("edge1", sent_message(ntfy))

    def test_the_publish_token_is_sent_in_the_header_and_never_in_the_page(self) -> None:
        _, _, ntfy = run_with(FAILED_CUT_HELD)
        request = ntfy.requests[0]
        self.assertEqual(f"Bearer {PUBLISH_TOKEN}", request.headers["Authorization"])
        self.assertNotIn(PUBLISH_TOKEN, request.body.decode())
        self.assertNotIn(GITHUB_TOKEN, request.body.decode())

    def test_the_page_goes_to_the_pager_topic_at_the_pager_host(self) -> None:
        _, _, ntfy = run_with(FAILED_CUT_HELD)
        request = ntfy.requests[0]
        self.assertEqual(NTFY_BASE_URL + "/", request.url)
        self.assertEqual(pager.NTFY_TOPIC, json.loads(request.body or b"{}")["topic"])

    def test_the_jobs_are_read_for_this_attempt_of_this_run(self) -> None:
        _, github, _ = run_with(FAILED_CUT_HELD)
        url = github.requests[0].url
        self.assertEqual(
            f"https://api.github.com/repos/{REPOSITORY}/actions/runs/{RUN_ID}/attempts/{RUN_ATTEMPT}/jobs?per_page=100",
            url,
        )
        self.assertEqual(f"Bearer {GITHUB_TOKEN}", github.requests[0].headers["Authorization"])

    def test_a_failed_send_ends_red(self) -> None:
        code, _, _ = run_with(FAILED_CUT_HELD, ntfy=FakeNtfy(status=500))
        self.assertEqual(1, code)

    def test_a_send_that_gets_no_answer_ends_red(self) -> None:
        code, _, _ = run_with(FAILED_CUT_HELD, ntfy=FakeNtfy(fail=True))
        self.assertEqual(1, code)

    def test_a_job_list_that_cannot_be_read_still_pages_and_ends_red(self) -> None:
        code, _, ntfy = run_with(None)
        self.assertEqual(1, code)
        self.assertEqual(1, len(ntfy.requests))
        self.assertIn("could not be read", sent_message(ntfy))

    def test_a_job_list_that_is_not_whole_ends_red_and_pages(self) -> None:
        body_jobs = [("Tag the routine hosts that settled", "success")] * 1
        github = FakeGitHub(jobs_document(body_jobs, total=101))
        ntfy = FakeNtfy()
        code = page.run(dict(environment()), FakeTransports(github, ntfy))
        self.assertEqual(1, code)
        self.assertEqual(1, len(ntfy.requests))

    def test_a_bad_run_id_is_refused_before_any_request(self) -> None:
        env = environment()
        env["RUN_ID"] = "4242; rm -rf"
        code, github, ntfy = run_with(FAILED_CUT_HELD, env=env)
        self.assertEqual(1, code)
        self.assertEqual([], github.requests)
        self.assertEqual([], ntfy.requests)

    def test_a_missing_publish_token_is_refused_and_named(self) -> None:
        env = environment()
        del env["NTFY_PAGER_PUBLISH_TOKEN"]
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code, github, ntfy = run_with(FAILED_CUT_HELD, env=env)
        self.assertEqual(1, code, "a missing secret must end the step red, never green")
        self.assertEqual([], github.requests)
        self.assertEqual([], ntfy.requests)
        self.assertIn("NTFY_PAGER_PUBLISH_TOKEN is not set", stderr.getvalue())
        self.assertIn("no release failure page can be sent", stderr.getvalue())

    def test_a_timed_out_watched_job_pages(self) -> None:
        jobs = (("Plan every host, apply the routine hosts / apply", "timed_out"),)
        code, _, ntfy = run_with(jobs)
        self.assertEqual(0, code)
        self.assertEqual(1, len(ntfy.requests))
        self.assertIn("Plan every host, apply the routine hosts", sent_message(ntfy))

    def test_a_timed_out_job_that_is_not_watched_sends_nothing(self) -> None:
        code, _, ntfy = run_with((("Start the next release when main moved on", "timed_out"),))
        self.assertEqual(0, code)
        self.assertEqual([], ntfy.requests)

    def test_a_plain_http_ntfy_address_is_refused(self) -> None:
        env = environment()
        env["NTFY_BASE_URL"] = "http://ntfy.branchleft.co.uk"
        code, _, ntfy = run_with(FAILED_CUT_HELD, env=env)
        self.assertEqual(1, code)
        self.assertEqual([], ntfy.requests)


RELEASE = ROOT / ".github" / "workflows" / "release.yml"
DELIVERING_OR_TAGGING_JOBS = ("decide", "deliver", "deliver-held", "cut", "cut-held")


def release_document() -> dict[str, object]:
    loaded = yaml.safe_load(RELEASE.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


class WatchedNamesTests(unittest.TestCase):
    """The watched names are the names release.yml renders, so a renamed job is seen here."""

    def test_every_watched_name_is_the_name_of_a_job_of_the_release_workflow(self) -> None:
        self.assertEqual([], page.watched_names_missing(release_document()))

    def test_every_deciding_delivering_or_tagging_job_is_watched(self) -> None:
        jobs = release_document()["jobs"]
        assert isinstance(jobs, dict)
        names = {str(jobs[key]["name"]) for key in DELIVERING_OR_TAGGING_JOBS}
        self.assertEqual(names, set(page.WATCHED_JOBS))

    def test_a_renamed_job_is_reported_as_missing_from_the_release_workflow(self) -> None:
        document = release_document()
        jobs = document["jobs"]
        assert isinstance(jobs, dict)
        cut = jobs["cut"]
        assert isinstance(cut, dict)
        cut["name"] = "Tag the routine hosts"
        self.assertEqual(["Tag the routine hosts that settled"], page.watched_names_missing(document))

    def test_the_rendered_inner_job_form_maps_back_to_the_watched_name(self) -> None:
        for name in ("Plan every host, apply the routine hosts", "Plan again, apply the held hosts the owner approved"):
            self.assertEqual(
                [name],
                page.failed_watched_jobs(((f"{name} / apply", "failure"),)),
            )


class WorkflowTests(unittest.TestCase):
    """The workflow that runs the page: its trigger, its token and its secret."""

    workflow: ClassVar[dict[str, object]]

    @classmethod
    def setUpClass(cls) -> None:
        loaded = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        cls.workflow = loaded

    def job(self) -> dict[str, object]:
        jobs = self.workflow["jobs"]
        assert isinstance(jobs, dict)
        job = jobs["page-owner"]
        assert isinstance(job, dict)
        return job

    def test_it_runs_after_a_completed_release_run_only(self) -> None:
        # PyYAML reads the key `on` as the boolean True.
        on = self.workflow.get(True, self.workflow.get("on"))
        assert isinstance(on, dict)
        self.assertEqual(
            {"workflows": ["Release"], "types": ["completed"], "branches": ["main"]},
            on["workflow_run"],
        )
        self.assertEqual(["workflow_run"], list(on))

    def test_it_pages_only_when_the_release_run_failed(self) -> None:
        self.assertEqual("github.event.workflow_run.conclusion == 'failure'", self.job()["if"])

    def test_its_token_reads_actions_and_writes_nothing(self) -> None:
        self.assertEqual({"contents": "read", "actions": "read"}, self.job()["permissions"])

    def test_its_only_secret_is_the_pager_publish_token(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertEqual(1, text.count("secrets."))
        self.assertIn("NTFY_PAGER_PUBLISH_TOKEN: ${{ secrets.NTFY_PAGER_PUBLISH_TOKEN }}", text)

    def test_it_names_no_environment(self) -> None:
        self.assertNotIn("environment", self.job())

    def test_its_actions_are_pinned_to_a_commit(self) -> None:
        steps = self.job()["steps"]
        assert isinstance(steps, list)
        for step in steps:
            assert isinstance(step, dict)
            if "uses" in step:
                self.assertRegex(str(step["uses"]), r"@[0-9a-f]{40}$")

    def test_the_run_step_passes_values_through_env_and_no_expression(self) -> None:
        steps = self.job()["steps"]
        assert isinstance(steps, list)
        run_step = steps[-1]
        assert isinstance(run_step, dict)
        self.assertEqual("python3 .github/scripts/release_failure_page.py", run_step["run"])
        self.assertNotIn("${{", str(run_step["run"]))


class NightPriorityTests(unittest.TestCase):
    """A run that started outside the day window pages quietly; a day run pages at full priority."""

    def priority_for(self, started: str | None) -> int:
        env = dict(environment())
        if started is not None:
            env["RUN_STARTED_AT"] = started
        jobs = (("Decide what this release does", "failure"),)
        code, _, ntfy = run_with(jobs, env=env)
        self.assertEqual(0, code)
        body = json.loads(ntfy.requests[0].body or b"{}")
        return int(body["priority"])

    def test_a_night_start_pages_at_low_priority_and_still_pages(self) -> None:
        self.assertEqual(page.LOW_PRIORITY, self.priority_for("2026-12-18T23:10:00Z"))
        self.assertEqual(2, page.LOW_PRIORITY)

    def test_a_day_start_pages_at_full_priority(self) -> None:
        self.assertEqual(pager.PAGE_PRIORITY, self.priority_for("2026-12-18T10:00:00Z"))

    def test_the_window_edges_are_read_as_the_release_steps_read_them(self) -> None:
        cases = (
            ("2026-12-18T07:59:59Z", False),
            ("2026-12-18T08:00:00Z", True),
            ("2026-12-18T19:59:59Z", True),
            ("2026-12-18T20:00:00Z", False),
        )
        for started, day in cases:
            with self.subTest(started=started):
                expected = pager.PAGE_PRIORITY if day else page.LOW_PRIORITY
                self.assertEqual(expected, self.priority_for(started))

    def test_a_start_time_that_cannot_be_read_pages_at_full_priority(self) -> None:
        for started in ("", "   ", "tuesday", "2026-12-18T23:10:00"):
            with self.subTest(started=started):
                self.assertEqual(pager.PAGE_PRIORITY, self.priority_for(started))

    def test_a_missing_start_time_pages_at_full_priority(self) -> None:
        self.assertEqual(pager.PAGE_PRIORITY, self.priority_for(None))

    def test_the_hours_are_the_hours_of_the_release_steps(self) -> None:
        # The helper cannot import release_steps (it runs as a file), so the two are pinned here.
        sys.path.insert(0, str(CHECKS))
        try:
            import release_steps
        finally:
            sys.path.remove(str(CHECKS))
        self.assertEqual(release_steps.DAY_FROM_HOUR, page.DAY_FROM_HOUR)
        self.assertEqual(release_steps.DAY_UNTIL_HOUR, page.DAY_UNTIL_HOUR)

    def test_the_workflow_passes_the_start_time_through_env(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(
            "RUN_STARTED_AT: ${{ github.event.workflow_run.run_started_at }}", text
        )


if __name__ == "__main__":
    unittest.main()
