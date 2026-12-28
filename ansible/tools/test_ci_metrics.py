"""Tests for ci_metrics.py. They read recorded API replies from fixtures/ci_metrics and never
touch the network."""

from __future__ import annotations

import http.client
import json
import os
import tempfile
import unittest
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import ci_metrics

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "ci_metrics"
NOW = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
DAY = date(2026, 12, 7)
REPO = "branchLeft/shared-infra"


def as_dict(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        message = f"expected an object, got {type(value).__name__}"
        raise TypeError(message)
    return {str(key): item for key, item in value.items()}


def as_rows_by_key(value: object) -> dict[str, list[dict[str, object]]]:
    rows: dict[str, list[dict[str, object]]] = {}
    for key, items in as_dict(value).items():
        if not isinstance(items, list):
            message = f"expected a list under {key}"
            raise TypeError(message)
        rows[key] = [as_dict(item) for item in items]
    return rows


class Api:
    """The recorded day as plain lists a test can add to before a source serves it."""

    def __init__(self) -> None:
        document = json.loads((FIXTURES / "recorded_api.json").read_text(encoding="utf-8"))
        document = as_dict(document)
        self.workflows = [as_dict(item) for item in _list(document["workflows"])]
        self.runs = as_rows_by_key(document["runs_by_workflow"])
        self.jobs = as_rows_by_key(document["jobs_by_run"])
        self.total_counts: dict[str, int] = {}
        # The recorded replies predate the branch field: every recorded run ran on main.
        for rows in self.runs.values():
            for row in rows:
                row.setdefault("head_branch", "main")

    def add_run(self, workflow_id: str, run: dict[str, object]) -> None:
        self.runs.setdefault(workflow_id, []).append(run)

    def find_run(self, run_id: str) -> dict[str, object] | None:
        for rows in self.runs.values():
            for run in rows:
                if str(run["id"]) == run_id:
                    return run
        return None


class RecordedSource:
    """Serves the recorded day. Each call answers with the given remaining count."""

    def __init__(self, remaining: int | None = 4000, api: Api | None = None) -> None:
        self._api = api if api is not None else Api()
        self._remaining = remaining
        self.paths: list[str] = []

    def get(self, path: str) -> ci_metrics.Reply:
        self.paths.append(path)
        base, _, query = path.partition("?")
        params = dict(urllib.parse.parse_qsl(query))
        page = int(params.get("page", "1"))
        size = int(params.get("per_page", "100"))
        start = (page - 1) * size
        api = self._api
        body: dict[str, object]
        if base.endswith("/jobs"):
            items = api.jobs.get(base.split("/")[-2], [])
            body = {"jobs": items[start : start + size]}
        elif "/actions/workflows/" in base:
            workflow_id = base.split("/")[-2]
            items = api.runs.get(workflow_id, [])
            body = {"workflow_runs": items[start : start + size]}
            if workflow_id in api.total_counts:
                body["total_count"] = api.total_counts[workflow_id]
        elif "/actions/runs/" in base:
            found = api.find_run(base.split("/")[-1])
            if found is None:
                message = "GitHub answered 404"
                raise ci_metrics.ApiError(message, status=404)
            body = found
        else:
            body = {"workflows": api.workflows[start : start + size]}
        return ci_metrics.Reply(body, self._remaining)


def _list(value: object) -> list[object]:
    if not isinstance(value, list):
        message = "expected a list"
        raise TypeError(message)
    return list(value)


def collect(
    budget_limit: int, floor: int = 50, remaining: int | None = 4000, reserve: int = 0
) -> ci_metrics.DayRecord:
    budget = ci_metrics.Budget(budget_limit, floor)
    source = ci_metrics.Metered(RecordedSource(remaining), budget)
    return ci_metrics.collect_day(source, REPO, DAY, budget, reserve=reserve)


def make_day(
    day: date, gate: float, complete: bool = True, red: bool = False
) -> ci_metrics.DayRecord:
    return ci_metrics.DayRecord(
        day=day,
        complete=complete,
        stopped_reason=None if complete else "stopped",
        calls_used=0,
        call_budget=600,
        gate=(gate,),
        release=(),
        queued=1.0,
        worked=2.0,
        jobs=1,
        sampled_runs=0,
        sample_every=None,
        sample_state="none",
        night_present=True,
        night_red=red,
        drills=(),
    )


class RecordedDayTest(unittest.TestCase):
    """The recorded day, with every number worked out by hand."""

    record: ci_metrics.DayRecord

    @classmethod
    def setUpClass(cls) -> None:
        cls.record = collect(600)

    def test_the_day_is_complete_and_counts_its_calls(self) -> None:
        # 1 call for the workflow list, 4 for their runs, 3 for the needed jobs, 2 sampled.
        self.assertTrue(self.record.complete)
        self.assertEqual(self.record.calls_used, 10)

    def test_gate_and_release(self) -> None:
        self.assertEqual(self.record.gate, (10.0,))
        self.assertEqual(self.record.release, (40.0,))

    def test_waited_counts_needed_jobs_and_the_sample(self) -> None:
        # Queue 1 + 0.5 + 1 + 0.5 + 15 + 2 = 20 over work 9 + 4 + 29 + 7.5 + 20 + 8 = 77.5.
        self.assertEqual(self.record.queued, 20.0)
        self.assertEqual(self.record.worked, 77.5)
        self.assertEqual(self.record.jobs, 6)
        self.assertEqual(self.record.sampled_runs, 2)
        self.assertEqual(self.record.sample_every, 1)
        self.assertEqual(self.record.sample_state, "taken")

    def test_night_and_drill(self) -> None:
        self.assertTrue(self.record.night_present)
        self.assertTrue(self.record.night_red)
        self.assertEqual(self.record.drills, ("2026-12-07T06:00:00+00:00",))

    def test_every_request_names_the_day_and_the_workflow(self) -> None:
        source = RecordedSource()
        budget = ci_metrics.Budget(600, 50)
        ci_metrics.collect_day(ci_metrics.Metered(source, budget), REPO, DAY, budget)
        listed = [
            path for path in source.paths if "/actions/workflows/" in path and "/runs" in path
        ]
        self.assertTrue(all("created=2026-12-07" in path for path in listed))
        self.assertEqual(len(listed), 4)

    def test_the_day_file_round_trips(self) -> None:
        loaded = ci_metrics.day_from_json(ci_metrics.day_to_json(self.record))
        self.assertEqual(loaded, self.record)


class FlakyOnceSource:
    """Answers a server error for its first call, then serves the recorded day."""

    def __init__(self) -> None:
        self._inner = RecordedSource()
        self._failed = False

    def get(self, path: str) -> ci_metrics.Reply:
        if not self._failed:
            self._failed = True
            message = "GitHub answered 502"
            raise ci_metrics.ApiError(message, status=502)
        return self._inner.get(path)


class UnreadableRunTest(unittest.TestCase):
    def test_a_run_whose_jobs_cannot_be_listed_is_recorded_and_the_day_goes_on(self) -> None:
        class RunTwoNinetyOneBroken:
            def __init__(self) -> None:
                self._inner = RecordedSource()

            def get(self, path: str) -> ci_metrics.Reply:
                if "/runs/301/jobs" in path:
                    message = "GitHub answered 502"
                    raise ci_metrics.ApiError(message, status=502)
                return self._inner.get(path)

        budget = ci_metrics.Budget(600, 50)
        record = ci_metrics.collect_day(
            ci_metrics.Metered(RunTwoNinetyOneBroken(), budget), REPO, DAY, budget
        )
        self.assertTrue(record.complete)
        self.assertEqual(record.unreadable_runs, (301,))
        self.assertEqual(record.release, ())
        self.assertEqual(record.gate, (10.0,))
        # Without run 301: queue 1.5 + 1 + 2 = 4.5 over work 9 + 4 + 29 + 8 = 50.
        self.assertEqual(record.queued, 4.5)
        self.assertEqual(record.worked, 50.0)
        self.assertEqual(
            ci_metrics.day_from_json(ci_metrics.day_to_json(record)).unreadable_runs, (301,)
        )


class BudgetTest(unittest.TestCase):
    def test_a_server_error_is_retried_and_the_retry_is_counted(self) -> None:
        budget = ci_metrics.Budget(600, 50)
        source = ci_metrics.Metered(FlakyOnceSource(), budget)
        record = ci_metrics.collect_day(source, REPO, DAY, budget)
        self.assertTrue(record.complete)
        self.assertEqual(record.calls_used, 11)

    def test_a_server_error_that_repeats_stops_the_run(self) -> None:
        class AlwaysFails:
            def get(self, path: str) -> ci_metrics.Reply:
                message = "GitHub answered 502"
                raise ci_metrics.ApiError(message, status=502)

        budget = ci_metrics.Budget(600, 50)
        record = ci_metrics.collect_day(
            ci_metrics.Metered(AlwaysFails(), budget), REPO, DAY, budget
        )
        self.assertFalse(record.complete)
        self.assertEqual(record.calls_used, ci_metrics.SERVER_ERROR_ATTEMPTS)

    def test_a_budget_used_up_mid_day_leaves_a_partial_day(self) -> None:
        record = collect(5)
        self.assertFalse(record.complete)
        self.assertEqual(record.calls_used, 5)
        self.assertIn("budget", record.stopped_reason or "")

    def test_a_budget_exactly_enough_for_the_needed_jobs_skips_the_sample(self) -> None:
        record = collect(8)
        self.assertTrue(record.complete)
        self.assertEqual(record.sample_state, "no budget left")
        self.assertEqual(record.sampled_runs, 0)
        self.assertEqual(record.queued, 18.0)
        self.assertEqual(record.worked, 69.5)
        self.assertEqual(record.jobs, 5)

    def test_the_sample_is_every_nth_run_and_is_stated(self) -> None:
        # One call is left for two other runs, so every second run is sampled: run 501 only.
        record = collect(9)
        self.assertTrue(record.complete)
        self.assertEqual(record.sample_every, 2)
        self.assertEqual(record.sampled_runs, 1)
        self.assertEqual(record.sample_state, "taken")

    def test_the_rate_floor_stops_the_run_before_the_next_call(self) -> None:
        record = collect(600, floor=50, remaining=10)
        self.assertFalse(record.complete)
        self.assertEqual(record.calls_used, 1)
        self.assertIn("floor", record.stopped_reason or "")

    def test_a_call_past_the_limit_is_refused(self) -> None:
        budget = ci_metrics.Budget(1, 0)
        budget.spend()
        with self.assertRaises(ci_metrics.RunStopError):
            budget.spend()


class WindowsAndTrendTest(unittest.TestCase):
    def days_with_gate(self, first: int, last: int) -> dict[date, ci_metrics.DayRecord]:
        return {
            date(2026, 12, number): make_day(date(2026, 12, number), float(number))
            for number in range(first, last + 1)
        }

    def test_windows_use_complete_days_only(self) -> None:
        days = self.days_with_gate(1, 7)
        days[date(2026, 12, 4)] = make_day(date(2026, 12, 4), 99.0, complete=False)
        figures = ci_metrics.window_figures(days, date(2026, 12, 7), 7)
        self.assertEqual(figures.days, 6)
        self.assertEqual(figures.gate.n, 6)
        self.assertEqual(figures.gate.median, 4.0)

    def test_a_number_rising_three_days_running_is_flagged(self) -> None:
        days = self.days_with_gate(1, 8)
        trend = ci_metrics.trend_for("pr_gate_green_minutes", date(2026, 12, 8), days)
        self.assertTrue(trend.flagged)
        self.assertEqual(len(trend.series), 4)

    def test_a_steady_number_is_not_flagged(self) -> None:
        days = {
            date(2026, 12, number): make_day(date(2026, 12, number), 5.0) for number in range(1, 9)
        }
        trend = ci_metrics.trend_for("pr_gate_green_minutes", date(2026, 12, 8), days)
        self.assertFalse(trend.flagged)

    def test_a_missing_day_is_never_flagged(self) -> None:
        days = self.days_with_gate(1, 8)
        del days[date(2026, 12, 6)]
        trend = ci_metrics.trend_for("pr_gate_green_minutes", date(2026, 12, 8), days)
        self.assertFalse(trend.flagged)
        self.assertIsNone(trend.series[1])


class HistoryTest(unittest.TestCase):
    def test_a_complete_copy_of_a_day_wins_over_a_partial_one(self) -> None:
        partial = make_day(DAY, 1.0, complete=False)
        complete = make_day(DAY, 2.0)
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "a"
            second = Path(tmp) / "b"
            first.mkdir()
            second.mkdir()
            ci_metrics.write_day(first, partial)
            ci_metrics.write_day(second, complete)
            loaded = ci_metrics.load_history([first, second])
        self.assertEqual(loaded[DAY].gate, (2.0,))

    def test_a_partial_copy_never_replaces_a_complete_one(self) -> None:
        complete = make_day(DAY, 2.0)
        partial = make_day(DAY, 1.0, complete=False)
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            ci_metrics.write_day(directory, complete)
            path = directory / f"ci-metrics-day-{DAY.isoformat()}.json"
            copy = directory / "copy"
            copy.mkdir()
            (copy / path.name).write_text(
                json.dumps(ci_metrics.day_to_json(partial)), encoding="utf-8"
            )
            loaded = ci_metrics.load_history([directory])
        self.assertEqual(loaded[DAY].gate, (2.0,))


class ReportTest(unittest.TestCase):
    def test_markdown_is_plain_and_says_how_full_the_windows_are(self) -> None:
        days = {DAY: make_day(DAY, 10.0)}
        text = ci_metrics.build_report(REPO, DAY, NOW, days).to_markdown()
        self.assertIn("Days with data so far: 1 of 7", text)
        self.assertIn("Moving the wrong way three days running?", text)
        self.assertIn("| Merged changes not yet on a host | Not computed:", text)
        self.assertIn("Last restore drill: none stored in the last 30 days.", text)


def at(minute: int, hour: int = 12) -> datetime:
    return datetime(2026, 12, 7, hour, 0, tzinfo=UTC) + timedelta(minutes=minute)


def job(
    name: str,
    attempt: int,
    conclusion: str | None,
    created: int,
    started: int,
    completed: int,
) -> ci_metrics.Job:
    """A job whose three times are minutes after 12:00 on the recorded day."""
    return ci_metrics.Job(
        run_id=1,
        name=name,
        attempt=attempt,
        conclusion=conclusion,
        created=at(created),
        started=at(started),
        completed=at(completed),
    )


def run(workflow: str, event: str, created: int = 0) -> ci_metrics.Run:
    return ci_metrics.Run(
        run_id=1,
        workflow=workflow,
        name=workflow,
        event=event,
        status="completed",
        conclusion="success",
        created=at(created),
        head_branch="main",
    )


def run_doc(
    run_id: int,
    event: str,
    status: str,
    conclusion: str | None,
    created: str,
    branch: str = "main",
) -> dict[str, object]:
    return {
        "id": run_id,
        "name": "run",
        "event": event,
        "status": status,
        "conclusion": conclusion,
        "created_at": created,
        "head_branch": branch,
    }


def job_doc(
    run_id: int, name: str, conclusion: str, created: str, started: str, completed: str
) -> dict[str, object]:
    return {
        "id": run_id * 10,
        "run_id": run_id,
        "run_attempt": 1,
        "name": name,
        "status": "completed",
        "conclusion": conclusion,
        "created_at": created,
        "started_at": started,
        "completed_at": completed,
    }


APPLY = "delivery / Apply the planned commit (after approval)"


class LatestAttemptTest(unittest.TestCase):
    def test_a_job_carried_over_to_a_re_run_counts_once(self) -> None:
        # Both attempts list "lint" with the same times: only the newest entry is kept.
        jobs = [job("lint", 1, "success", 0, 1, 11), job("lint", 2, "success", 0, 1, 11)]
        kept = ci_metrics.latest_attempt(jobs)
        self.assertEqual([entry.attempt for entry in kept], [2])
        queued, worked, counted = ci_metrics.waited_totals({1: jobs})
        self.assertEqual((queued, worked, counted), (1.0, 10.0, 1))

    def test_a_job_the_re_run_did_not_list_keeps_its_own_latest_attempt(self) -> None:
        jobs = [
            job("lint", 1, "success", 0, 2, 12),
            job("test", 1, "failure", 0, 1, 5),
            job("test", 2, "success", 20, 23, 30),
        ]
        kept = ci_metrics.latest_attempt(jobs)
        self.assertEqual(
            sorted((entry.name, entry.attempt) for entry in kept),
            [
                ("lint", 1),
                ("test", 2),
            ],
        )
        # lint: waited 2, ran 10. test attempt 2: waited 3, ran 7. The failed attempt 1 is gone.
        self.assertEqual(ci_metrics.waited_totals({1: jobs}), (5.0, 17.0, 2))

    def test_three_attempts_keep_only_the_third(self) -> None:
        jobs = [job("a", n, "failure", 0, n, 10 * n) for n in (1, 2, 3)]
        self.assertEqual([entry.attempt for entry in ci_metrics.latest_attempt(jobs)], [3])
        self.assertEqual(ci_metrics.latest_attempt([]), [])

    def test_two_jobs_with_one_name_in_one_attempt_both_stay(self) -> None:
        jobs = [job("shard", 1, "success", 0, 1, 5), job("shard", 1, "success", 0, 2, 9)]
        self.assertEqual(len(ci_metrics.latest_attempt(jobs)), 2)

    def test_the_gate_and_the_release_read_the_latest_attempt(self) -> None:
        pr = run("ansible.yml", "pull_request")
        delivery = run("ansible-delivery.yml", "push")
        gate_jobs = [
            job(ci_metrics.GATE_JOB, 1, "success", 0, 1, 10),
            job(ci_metrics.GATE_JOB, 2, "failure", 0, 1, 40),
        ]
        # The first attempt went green, the re-run did not: the gate is not green.
        self.assertEqual(ci_metrics.day_gate([pr], {1: gate_jobs}), [])
        gate_jobs.append(job(ci_metrics.GATE_JOB, 3, "success", 0, 1, 25))
        self.assertEqual(ci_metrics.day_gate([pr], {1: gate_jobs}), [25.0])
        apply_jobs = [job(APPLY, 1, "failure", 0, 1, 30), job(APPLY, 2, "success", 0, 1, 60)]
        self.assertEqual(ci_metrics.day_release([delivery], {1: apply_jobs}), [60.0])
        self.assertEqual(ci_metrics.day_release([delivery], {1: apply_jobs}, "failure"), [])


class WaitedRatioRulesTest(unittest.TestCase):
    def test_cancelled_and_skipped_jobs_are_not_counted(self) -> None:
        jobs = [
            job("ran", 1, "success", 0, 2, 12),
            job("broke", 1, "failure", 0, 1, 4),
            job("cancelled", 1, "cancelled", 0, 90, 99),
            job("skipped", 1, "skipped", 0, 50, 51),
            job("unfinished", 1, None, 0, 40, 41),
        ]
        # ran: waited 2, ran 10. broke: waited 1, ran 3. The other three would add 130 and more.
        self.assertEqual(ci_metrics.waited_totals({1: jobs}), (3.0, 13.0, 2))

    def test_a_job_with_a_missing_time_is_not_counted_and_a_negative_wait_is_zero(self) -> None:
        early = ci_metrics.Job(1, "early", 1, "success", at(10), at(5), at(15))
        no_start = ci_metrics.Job(1, "never", 1, "failure", at(0), None, at(3))
        self.assertEqual(ci_metrics.waited_totals({1: [early, no_start]}), (0.0, 10.0, 1))


class DeliverySplitTest(unittest.TestCase):
    def test_successes_failures_and_cancellations_are_kept_apart(self) -> None:
        delivery = run("ansible-delivery.yml", "push", created=0)
        jobs = [
            job(APPLY, 1, "success", 0, 5, 50),
            job("delivery / Apply the second thing", 1, "failure", 0, 5, 70),
            job("delivery / Apply the third thing", 1, "cancelled", 0, 5, 90),
            job("delivery / Plan the apply", 1, "failure", 0, 5, 20),
        ]
        part = ci_metrics.contribution([delivery], {1: jobs})
        self.assertEqual(part.release, (50.0,))
        self.assertEqual(part.release_failed, (70.0,))

    def test_a_run_that_is_not_a_delivery_is_not_a_release(self) -> None:
        other = run("ansible-offline.yml", "push")
        jobs = [job(APPLY, 1, "success", 0, 5, 50)]
        self.assertEqual(ci_metrics.contribution([other], {1: jobs}).release, ())


class SummariseTest(unittest.TestCase):
    def test_p90_is_the_nearest_rank(self) -> None:
        ten = [float(number) for number in range(1, 11)]
        self.assertEqual(ci_metrics.summarise(ten).p90, 9.0)
        twenty = [float(number) for number in range(1, 21)]
        self.assertEqual(ci_metrics.summarise(twenty).p90, 18.0)
        eleven = [float(number) for number in range(1, 12)]
        self.assertEqual(ci_metrics.summarise(eleven).p90, 10.0)
        forty_five = [float(number) for number in range(1, 46)]
        self.assertEqual(ci_metrics.summarise(forty_five).p90, 41.0)

    def test_one_value_and_no_values(self) -> None:
        self.assertEqual(ci_metrics.summarise([7.0]), ci_metrics.Summary(1, 7.0, 7.0))
        self.assertEqual(ci_metrics.summarise([]), ci_metrics.Summary(0, None, None))


class DrillTest(unittest.TestCase):
    def test_a_drill_is_a_run_of_a_drill_workflow_file(self) -> None:
        api = Api()
        # A run whose name says drill, in a workflow that is not a drill file, is not a drill.
        api.add_run("3", run_doc(602, "push", "completed", "success", "2026-12-07T13:00:00Z"))
        api.runs["3"][-1]["name"] = "Restore drill rehearsal"
        api.jobs["602"] = []
        budget = ci_metrics.Budget(600, 50)
        record = ci_metrics.collect_day(
            ci_metrics.Metered(RecordedSource(api=api), budget), REPO, DAY, budget
        )
        self.assertEqual(record.drills, ("2026-12-07T06:00:00+00:00",))

    def test_a_failed_drill_is_not_a_drill_run(self) -> None:
        api = Api()
        api.runs["4"][0]["conclusion"] = "failure"
        budget = ci_metrics.Budget(600, 50)
        record = ci_metrics.collect_day(
            ci_metrics.Metered(RecordedSource(api=api), budget), REPO, DAY, budget
        )
        self.assertEqual(record.drills, ())


def collect_with(api: Api, limit: int = 600) -> tuple[ci_metrics.DayRecord, RecordedSource]:
    source = RecordedSource(api=api)
    budget = ci_metrics.Budget(limit, 50)
    return ci_metrics.collect_day(ci_metrics.Metered(source, budget), REPO, DAY, budget), source


def late_delivery(api: Api, run_id: int, status: str, conclusion: str | None) -> None:
    api.add_run("2", run_doc(run_id, "push", status, conclusion, "2026-12-07T23:00:00Z"))
    api.jobs[str(run_id)] = [
        job_doc(
            run_id,
            APPLY,
            "success",
            "2026-12-07T23:00:00Z",
            "2026-12-07T23:10:00Z",
            "2026-12-07T23:50:00Z",
        )
    ]


class LateRunTest(unittest.TestCase):
    def test_a_run_still_open_is_recorded_and_not_counted(self) -> None:
        api = Api()
        late_delivery(api, 701, "in_progress", None)
        record, _ = collect_with(api)
        self.assertTrue(record.complete)
        self.assertEqual([entry.run_id for entry in record.open_runs], [701])
        self.assertEqual(record.open_runs[0].workflow, "ansible-delivery.yml")
        self.assertEqual(record.release, (40.0,))
        self.assertEqual(record.calls_used, 10)

    def test_a_run_that_finished_since_is_added_to_its_day(self) -> None:
        api = Api()
        late_delivery(api, 701, "in_progress", None)
        record, _ = collect_with(api)
        api.runs["2"][-1].update({"status": "completed", "conclusion": "success"})
        days = {DAY: record}
        budget = ci_metrics.Budget(600, 50)
        source = ci_metrics.Metered(RecordedSource(api=api), budget)
        self.assertIsNone(ci_metrics.refresh_open_runs(source, REPO, days, DAY, budget))
        added = days[DAY]
        self.assertEqual(added.release, (40.0, 50.0))
        self.assertEqual(added.open_runs, ())
        self.assertEqual(added.refreshed_runs, 1)
        # Queue 20 + 10 over work 77.5 + 40, and one more job.
        self.assertEqual((added.queued, added.worked, added.jobs), (30.0, 117.5, 7))
        # One call for the run, one for its jobs.
        self.assertEqual(budget.used, 2)
        self.assertEqual(added.calls_used, record.calls_used + 2)

    def test_a_run_still_open_costs_one_call_and_stays_open(self) -> None:
        api = Api()
        late_delivery(api, 701, "waiting", None)
        record, _ = collect_with(api)
        days = {DAY: record}
        budget = ci_metrics.Budget(600, 50)
        source = ci_metrics.Metered(RecordedSource(api=api), budget)
        self.assertIsNone(ci_metrics.refresh_open_runs(source, REPO, days, DAY, budget))
        self.assertEqual(days[DAY].open_runs, record.open_runs)
        self.assertEqual(days[DAY].release, (40.0,))
        self.assertEqual(budget.used, 1)

    def test_a_late_failed_scheduled_run_turns_its_night_red(self) -> None:
        api = Api()
        api.runs["1"][1].update({"status": "in_progress", "conclusion": None})
        record, _ = collect_with(api)
        self.assertFalse(record.night_red)
        self.assertEqual([entry.run_id for entry in record.open_runs], [202])
        api.runs["1"][1].update({"status": "completed", "conclusion": "failure"})
        days = {DAY: record}
        budget = ci_metrics.Budget(600, 50)
        source = ci_metrics.Metered(RecordedSource(api=api), budget)
        ci_metrics.refresh_open_runs(source, REPO, days, DAY, budget)
        self.assertTrue(days[DAY].night_red)
        self.assertTrue(days[DAY].night_present)

    def test_the_refresh_spends_no_more_than_its_cap(self) -> None:
        api = Api()
        for run_id in range(800, 840):
            late_delivery(api, run_id, "in_progress", None)
        record, _ = collect_with(api)
        self.assertEqual(len(record.open_runs), 40)
        for row in api.runs["2"][1:]:
            row.update({"status": "completed", "conclusion": "success"})
        days = {DAY: record}
        budget = ci_metrics.Budget(600, 50)
        source = ci_metrics.Metered(RecordedSource(api=api), budget)
        self.assertIsNone(ci_metrics.refresh_open_runs(source, REPO, days, DAY, budget))
        self.assertLessEqual(budget.used, ci_metrics.REFRESH_CALLS)
        added = days[DAY]
        self.assertGreater(len(added.open_runs), 0)
        self.assertEqual(len(added.open_runs) + added.refreshed_runs, 40)

    def test_a_day_older_than_the_window_is_not_re_read(self) -> None:
        api = Api()
        late_delivery(api, 701, "in_progress", None)
        record, _ = collect_with(api)
        old = replace(record, day=DAY - timedelta(days=ci_metrics.REFRESH_DAYS + 1))
        days = {old.day: old}
        budget = ci_metrics.Budget(600, 50)
        source = ci_metrics.Metered(RecordedSource(api=api), budget)
        ci_metrics.refresh_open_runs(source, REPO, days, DAY, budget)
        self.assertEqual(budget.used, 0)
        self.assertEqual(days[old.day], old)

    def test_a_partial_day_is_left_for_a_whole_re_read(self) -> None:
        api = Api()
        late_delivery(api, 701, "in_progress", None)
        record, _ = collect_with(api)
        partial = replace(record, complete=False, stopped_reason="stopped")
        days = {DAY: partial}
        budget = ci_metrics.Budget(600, 50)
        source = ci_metrics.Metered(RecordedSource(api=api), budget)
        ci_metrics.refresh_open_runs(source, REPO, days, DAY, budget)
        self.assertEqual(budget.used, 0)

    def test_a_run_github_no_longer_has_is_dropped(self) -> None:
        api = Api()
        late_delivery(api, 701, "in_progress", None)
        record, _ = collect_with(api)
        api.runs["2"].pop()
        days = {DAY: record}
        budget = ci_metrics.Budget(600, 50)
        source = ci_metrics.Metered(RecordedSource(api=api), budget)
        ci_metrics.refresh_open_runs(source, REPO, days, DAY, budget)
        self.assertEqual(days[DAY].open_runs, ())
        self.assertEqual(days[DAY].refreshed_runs, 0)
        self.assertEqual(days[DAY].release, (40.0,))

    def test_a_stop_during_the_refresh_is_reported_and_keeps_the_run_open(self) -> None:
        api = Api()
        late_delivery(api, 701, "in_progress", None)
        record, _ = collect_with(api)
        api.runs["2"][-1].update({"status": "completed", "conclusion": "success"})
        days = {DAY: record}
        budget = ci_metrics.Budget(1, 50)
        source = ci_metrics.Metered(RecordedSource(api=api), budget)
        stopped = ci_metrics.refresh_open_runs(source, REPO, days, DAY, budget)
        self.assertIn("budget", stopped or "")
        self.assertEqual(len(days[DAY].open_runs), 1)

    def test_open_runs_and_the_new_fields_survive_the_day_file(self) -> None:
        api = Api()
        late_delivery(api, 701, "in_progress", None)
        record, _ = collect_with(api)
        full = replace(record, release_failed=(12.5,), refreshed_runs=2)
        self.assertEqual(ci_metrics.day_from_json(ci_metrics.day_to_json(full)), full)

    def test_a_day_file_written_before_these_fields_still_loads(self) -> None:
        record, _ = collect_with(Api())
        document = ci_metrics.day_to_json(record)
        for key in ("release_failed_minutes", "open_runs", "refreshed_runs", "capped_workflows"):
            del document[key]
        waited = as_dict(document["waited"])
        del waited["other_runs"]
        document["waited"] = waited
        loaded = ci_metrics.day_from_json(document)
        self.assertEqual(loaded.open_runs, ())
        self.assertEqual(loaded.release_failed, ())
        self.assertEqual(loaded.other_runs, 0)

    def test_the_copy_with_fewer_open_runs_wins_in_history(self) -> None:
        api = Api()
        late_delivery(api, 701, "in_progress", None)
        before, _ = collect_with(api)
        after = replace(before, open_runs=(), refreshed_runs=1)
        with tempfile.TemporaryDirectory() as tmp:
            for name, record in (("a", after), ("b", before)):
                directory = Path(tmp) / name
                directory.mkdir()
                ci_metrics.write_day(directory, record)
            loaded = ci_metrics.load_history([Path(tmp) / "a", Path(tmp) / "b"])
        self.assertEqual(loaded[DAY].open_runs, ())


class RunsQueryCapTest(unittest.TestCase):
    def test_a_full_thousand_runs_makes_the_day_partial_and_names_the_workflow(self) -> None:
        api = Api()
        for run_id in range(1000, 1998):
            api.add_run(
                "3", run_doc(run_id, "push", "completed", "success", "2026-12-07T01:00:00Z")
            )
        self.assertEqual(len(api.runs["3"]), 999)
        api.add_run("3", run_doc(2000, "push", "completed", "success", "2026-12-07T01:00:00Z"))
        record, source = collect_with(api)
        self.assertFalse(record.complete)
        self.assertEqual(record.capped_workflows, ("ansible-offline.yml",))
        self.assertIn("ansible-offline.yml", record.stopped_reason or "")
        self.assertIn("1000", record.stopped_reason or "")
        self.assertFalse(any("/jobs" in path for path in source.paths))

    def test_a_total_count_over_a_thousand_makes_the_day_partial(self) -> None:
        api = Api()
        api.total_counts["1"] = 1500
        record, _ = collect_with(api)
        self.assertFalse(record.complete)
        self.assertEqual(record.capped_workflows, ("ansible.yml",))

    def test_just_under_the_cap_is_a_complete_day(self) -> None:
        api = Api()
        for run_id in range(1000, 1997):
            api.add_run(
                "3", run_doc(run_id, "push", "completed", "success", "2026-12-07T01:00:00Z")
            )
            api.jobs[str(run_id)] = []
        self.assertEqual(len(api.runs["3"]), 998)
        api.total_counts["3"] = 998
        record, _ = collect_with(api)
        self.assertTrue(record.complete)
        self.assertEqual(record.capped_workflows, ())

    def test_a_capped_day_is_kept_and_is_not_read_again(self) -> None:
        api = Api()
        api.total_counts["1"] = 1500
        record, _ = collect_with(api)
        loaded = ci_metrics.day_from_json(ci_metrics.day_to_json(record))
        self.assertEqual(loaded.capped_workflows, ("ansible.yml",))
        self.assertFalse(loaded.complete)


class SampledRunTest(unittest.TestCase):
    def test_a_sampled_run_whose_jobs_cannot_be_listed_does_not_spoil_the_day(self) -> None:
        class SampleBroken:
            def __init__(self) -> None:
                self._inner = RecordedSource()

            def get(self, path: str) -> ci_metrics.Reply:
                if "/runs/601/jobs" in path:
                    message = "GitHub answered 502"
                    raise ci_metrics.ApiError(message, status=502)
                return self._inner.get(path)

        budget = ci_metrics.Budget(600, 50)
        record = ci_metrics.collect_day(
            ci_metrics.Metered(SampleBroken(), budget), REPO, DAY, budget
        )
        self.assertTrue(record.complete)
        self.assertEqual(record.unreadable_runs, (601,))
        self.assertEqual(record.sampled_runs, 1)
        self.assertEqual(record.other_runs, 2)


class DataQualityTest(unittest.TestCase):
    def markdown(self, days: dict[date, ci_metrics.DayRecord]) -> str:
        return ci_metrics.build_report(REPO, DAY, NOW, days).to_markdown()

    def test_a_trend_with_fewer_than_four_complete_days_says_not_enough_days(self) -> None:
        text = self.markdown({DAY: make_day(DAY, 10.0)})
        self.assertIn("| not enough days |", text)
        self.assertNotIn("| No |", text)
        document = ci_metrics.build_report(REPO, DAY, NOW, {DAY: make_day(DAY, 10.0)}).to_json()
        gate = as_dict(as_dict(document["numbers"])["pr_gate_green_minutes"])
        trend = as_dict(gate["trend"])
        self.assertEqual(trend["enough_days"], False)
        self.assertEqual(trend["complete_days"], 1)

    def test_with_four_complete_days_the_trend_says_no_or_yes(self) -> None:
        days = {
            date(2026, 12, number): make_day(date(2026, 12, number), 5.0) for number in range(4, 8)
        }
        text = self.markdown(days)
        self.assertNotIn("| not enough days |", text)
        self.assertIn("| No |", text)

    def test_the_summary_says_what_was_unreadable_partial_and_cut_short(self) -> None:
        good = make_day(DAY, 10.0)
        bad = replace(
            make_day(date(2026, 12, 6), 10.0),
            unreadable_runs=(11, 12, 13),
            sample_state="cut short",
            sample_every=3,
            sampled_runs=4,
            other_runs=12,
            open_runs=(ci_metrics.OpenRun(5, "ansible-delivery.yml", "push", at(0)),),
        )
        partial = make_day(date(2026, 12, 5), 1.0, complete=False)
        starved = replace(
            make_day(date(2026, 12, 4), 10.0), sample_state="no budget left", other_runs=9
        )
        capped = replace(
            make_day(date(2026, 12, 3), 1.0, complete=False),
            capped_workflows=("ansible.yml",),
            stopped_reason="cap",
        )
        days = {record.day: record for record in (good, bad, partial, starved, capped)}
        text = self.markdown(days)
        self.assertIn("3 run(s) could not be read", text)
        self.assertIn("2026-12-06", text)
        self.assertIn("2026-12-05 (stopped)", text)
        self.assertIn("1 in 3", text)
        self.assertIn("4 of 21 other completed runs", text)
        self.assertIn("cut short", text)
        self.assertIn("No budget was left to sample on 2026-12-04", text)
        self.assertIn("reached on 2026-12-03 (ansible.yml)", text)
        self.assertIn("1 are being re-read", text)

    def test_an_older_day_without_the_other_run_count_is_said_plainly(self) -> None:
        old = replace(make_day(DAY, 10.0), sampled_runs=420, sample_every=2, other_runs=0)
        text = self.markdown({DAY: old})
        self.assertIn("420 other completed runs were read (1 in 2)", text)
        self.assertIn("not recorded for the older days", text)

    def test_a_clean_run_says_so(self) -> None:
        text = self.markdown({DAY: make_day(DAY, 10.0)})
        self.assertIn("None is partial.", text)
        self.assertIn("No day reached GitHub's 1000-runs-per-query cap.", text)
        self.assertIn("Every run that was tried could be read.", text)

    def test_every_label_states_what_it_is_counted_over(self) -> None:
        report = ci_metrics.build_report(REPO, DAY, NOW, {DAY: make_day(DAY, 10.0)})
        numbers = as_dict(report.to_json()["numbers"])
        for key in (
            "pr_gate_green_minutes",
            "release_apply_finished_minutes",
            "release_apply_failed_minutes",
            "waited_per_run_minute",
            "nights_sweep_red",
        ):
            self.assertIn(" n is ", str(as_dict(numbers[key])["label"]), key)
        release = str(as_dict(numbers["release_apply_finished_minutes"])["label"])
        self.assertIn("not merge-to-host", release)
        self.assertIn("successful routine apply jobs only", release)
        self.assertIn(
            "failed routine apply jobs only",
            str(as_dict(numbers["release_apply_failed_minutes"])["label"]),
        )
        self.assertIsNone(as_dict(numbers["apply_seconds_per_host"])["value"])
        text = report.to_markdown()
        self.assertIn("not merge-to-host", text)
        self.assertIn("Apply seconds for each host", text)

    def test_the_failed_delivery_row_has_no_trend(self) -> None:
        record = replace(make_day(DAY, 10.0), release_failed=(30.0, 50.0, 70.0))
        text = self.markdown({DAY: record})
        self.assertIn("Delivery time to apply failed, median", text)
        self.assertIn("50.0 min (n=3 apply jobs)", text)


class MainTest(unittest.TestCase):
    def test_missing_token_exits_two_without_a_network_call(self) -> None:
        saved = os.environ.pop("GH_TOKEN", None)
        try:
            with tempfile.TemporaryDirectory() as out:
                self.assertEqual(ci_metrics.main([REPO, "--out-dir", out]), ci_metrics.EXIT_USAGE)
        finally:
            if saved is not None:
                os.environ["GH_TOKEN"] = saved

    def test_a_bad_repo_name_exits_two(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            self.assertEqual(
                ci_metrics.main(["not a repo", "--out-dir", out]), ci_metrics.EXIT_USAGE
            )


class _CutShort:
    """A reply whose body stops early, as a dropped connection leaves it."""

    def __enter__(self) -> _CutShort:
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def read(self) -> bytes:
        raise http.client.IncompleteRead(b"", 357520)


class IncompleteReplyTest(unittest.TestCase):
    def test_a_reply_cut_short_is_an_api_error_not_a_crash(self) -> None:
        with (
            mock.patch.object(urllib.request, "urlopen", return_value=_CutShort()),
            self.assertRaises(ci_metrics.ApiError),
        ):
            ci_metrics.GitHub("token").get("repos/branchLeft/shared-infra/actions/runs")


class ReleaseByTagTest(unittest.TestCase):
    def test_a_routine_release_apply_job_counts_in_the_release_numbers(self) -> None:
        release = run(ci_metrics.RELEASE_WORKFLOW, "schedule")
        jobs = [job(ci_metrics.ROUTINE_APPLY_JOB, 1, "success", 0, 1, 40)]
        part = ci_metrics.contribution([release], {1: jobs})
        self.assertEqual(part.release, (40.0,))

    def test_a_delivery_run_counts_in_the_release_numbers(self) -> None:
        delivery = run("ansible-delivery.yml", "push")
        part = ci_metrics.contribution([delivery], {1: [job(APPLY, 1, "success", 0, 1, 50)]})
        self.assertEqual(part.release, (50.0,))

    def test_a_release_apply_job_must_be_named_routine_or_held_and_only_routine_is_timed(
        self,
    ) -> None:
        release = run(ci_metrics.RELEASE_WORKFLOW, "schedule")
        jobs = [
            job("other / Apply host one", 1, "success", 0, 1, 40),
            job(ci_metrics.ROUTINE_APPLY_JOB, 1, "success", 0, 1, 30),
            job(ci_metrics.HELD_APPLY_JOB, 1, "success", 0, 1, 25),
        ]
        part = ci_metrics.contribution([release], {1: jobs})
        self.assertEqual(part.release, (30.0,))

    def test_the_tag_count_is_stored_and_summed_over_the_window(self) -> None:
        record = replace(make_day(DAY, 10.0), release_by_tag=2)
        self.assertEqual(ci_metrics.day_from_json(ci_metrics.day_to_json(record)).release_by_tag, 2)
        self.assertEqual(ci_metrics.window_figures({DAY: record}, DAY, 7).release_by_tag, 2)


# The step names of the reusable apply job, as GitHub lists them in a release.yml delivery.
APPLY_STEP = "Apply on each host, then run it again to prove nothing is left to change"
REQUIRE_STEP = "Require every job to have ended as expected"


def step(name: str, conclusion: str, minute: int) -> ci_metrics.JobStep:
    return ci_metrics.JobStep(name, conclusion, at(minute))


def apply_job(conclusion: str | None, steps: list[ci_metrics.JobStep]) -> ci_metrics.Job:
    """A routine apply job created at 0 and completed at 40, with the given steps."""
    return ci_metrics.Job(
        run_id=1,
        name=ci_metrics.ROUTINE_APPLY_JOB,
        attempt=1,
        conclusion=conclusion,
        created=at(0),
        started=at(0),
        completed=at(40),
        steps=tuple(steps),
    )


class ApplyLandedTest(unittest.TestCase):
    def release_counts(self, apply: ci_metrics.Job) -> ci_metrics.Contribution:
        return ci_metrics.contribution([run(ci_metrics.RELEASE_WORKFLOW, "schedule")], {1: [apply]})

    def test_today_shape_apply_green_gate_red_counts_as_applied(self) -> None:
        apply = apply_job(
            "success",
            [step("Set up job", "success", 0), step(APPLY_STEP, "success", 35)],
        )
        self.assertEqual(self.release_counts(apply).release, (40.0,))
        self.assertEqual(ci_metrics.applied_end(ci_metrics.RELEASE_WORKFLOW, [apply]), at(40))

    def test_new_shape_apply_red_only_at_the_final_step_counts_as_applied(self) -> None:
        apply = apply_job(
            "failure",
            [
                step("Set up job", "success", 0),
                step(APPLY_STEP, "success", 35),
                step(REQUIRE_STEP, "failure", 40),
                step("Complete job", "success", 40),
            ],
        )
        counts = self.release_counts(apply)
        self.assertEqual(counts.release, (35.0,))
        self.assertEqual(counts.release_failed, ())
        self.assertEqual(ci_metrics.applied_end(ci_metrics.RELEASE_WORKFLOW, [apply]), at(35))

    def test_an_apply_step_that_failed_does_not_count(self) -> None:
        apply = apply_job(
            "failure",
            [step(APPLY_STEP, "failure", 35), step(REQUIRE_STEP, "failure", 40)],
        )
        counts = self.release_counts(apply)
        self.assertEqual(counts.release, ())
        self.assertEqual(counts.release_failed, (40.0,))
        self.assertIsNone(ci_metrics.applied_end(ci_metrics.RELEASE_WORKFLOW, [apply]))

    def test_a_failed_step_other_than_the_final_check_does_not_count(self) -> None:
        apply = apply_job(
            "failure",
            [
                step(APPLY_STEP, "success", 35),
                step("Stop the SSH agent", "failure", 36),
                step(REQUIRE_STEP, "failure", 40),
            ],
        )
        self.assertEqual(self.release_counts(apply).release, ())
        self.assertIsNone(ci_metrics.applied_end(ci_metrics.RELEASE_WORKFLOW, [apply]))

    def test_no_apply_step_in_the_data_does_not_count(self) -> None:
        apply = apply_job("failure", [step(REQUIRE_STEP, "failure", 40)])
        self.assertEqual(self.release_counts(apply).release, ())

    def test_data_with_no_steps_is_judged_by_the_job_conclusion(self) -> None:
        green = self.release_counts(apply_job("success", []))
        self.assertEqual(green.release, (40.0,))
        red = self.release_counts(apply_job("failure", []))
        self.assertEqual(red.release, ())
        self.assertEqual(red.release_failed, (40.0,))


def under_ansible(paths: tuple[str, ...]) -> bool:
    """A stand-in for the real reach test: a change under ansible/ reaches a host."""
    return any(path.startswith("ansible/") for path in paths)


class MergedNotOnHostTest(unittest.TestCase):
    def test_only_commits_that_reach_a_host_are_counted(self) -> None:
        commits = (
            ("a", ("ansible/roles/x/tasks/main.yml",)),
            ("b", ("README.md",)),
            ("c", ("ansible/roles/y/tasks/main.yml",)),
        )
        self.assertEqual(ci_metrics.count_not_on_host(commits, under_ansible), 2)

    def test_the_delivery_head_is_the_newest_run_whose_apply_succeeded(self) -> None:
        delivery = ci_metrics.DELIVERY_WORKFLOW
        candidates = [
            ("newest", delivery, [job(APPLY, 1, "failure", 0, 1, 5)]),
            ("older", delivery, [job(APPLY, 1, "success", 0, 1, 5)]),
            ("oldest", delivery, [job(APPLY, 1, "success", 0, 1, 5)]),
        ]
        self.assertEqual(ci_metrics.newest_applied_head(candidates), "older")
        self.assertIsNone(ci_metrics.newest_applied_head(candidates[:1]))


class ReturnDrillFileTest(unittest.TestCase):
    def write(self, text: str) -> Path:
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
        with handle:
            handle.write(text)
        self.addCleanup(Path(handle.name).unlink)
        return Path(handle.name)

    def test_an_empty_list_means_no_drill_yet(self) -> None:
        self.assertIsNone(ci_metrics.latest_drill(ci_metrics.read_drills(self.write("[]"))))

    def test_the_latest_drill_is_the_one_with_the_latest_date(self) -> None:
        text = json.dumps(
            [
                {"host": "h1", "date": "2026-11-01", "run": 5},
                {"host": "h2", "date": "2026-12-01", "run": 9},
            ]
        )
        latest = ci_metrics.latest_drill(ci_metrics.read_drills(self.write(text)))
        self.assertEqual(latest, ci_metrics.Drill("h2", date(2026, 12, 1), 9))

    def test_the_committed_drill_file_parses(self) -> None:
        self.assertIsInstance(ci_metrics.read_drills(ci_metrics.DRILL_FILE), tuple)

    def test_a_malformed_entry_is_refused(self) -> None:
        with self.assertRaises(TypeError):
            ci_metrics.read_drills(self.write('[{"host": "h1"}]'))


class ReleaseDeliveryTest(unittest.TestCase):
    """A delivery is a push of ansible-delivery.yml, or a scheduled or manual release.yml run."""

    def test_a_push_schedule_or_manual_release_run_is_a_delivery(self) -> None:
        for event in ("push", "schedule", "workflow_dispatch"):
            self.assertTrue(ci_metrics.is_needed(run(ci_metrics.RELEASE_WORKFLOW, event)), event)

    def test_a_release_run_that_only_decided_is_not_a_delivery(self) -> None:
        release = run(ci_metrics.RELEASE_WORKFLOW, "schedule")
        jobs = [
            job("decide / Decide what this release does", 1, "success", 0, 1, 2),
            job(ci_metrics.ROUTINE_APPLY_JOB, 1, "skipped", 0, 1, 1),
        ]
        part = ci_metrics.contribution([release], {1: jobs})
        self.assertEqual((part.release, part.release_failed), ((), ()))

    def test_a_held_apply_job_waits_for_the_owner_so_it_is_not_delivery_time(self) -> None:
        release = run(ci_metrics.RELEASE_WORKFLOW, "workflow_dispatch")
        jobs = [
            job(ci_metrics.HELD_APPLY_JOB, 1, "success", 0, 1, 30),
            job(ci_metrics.ROUTINE_APPLY_JOB, 1, "success", 0, 1, 20),
        ]
        part = ci_metrics.contribution([release], {1: jobs})
        self.assertEqual(part.release, (20.0,))

    def test_delivery_time_label_says_it_counts_routine_apply_jobs_only(self) -> None:
        self.assertIn("routine apply jobs only", ci_metrics.RELEASE_LABEL)

    def test_a_release_run_is_recognised_only_by_an_apply_job_under_the_expected_names(
        self,
    ) -> None:
        release = run(ci_metrics.RELEASE_WORKFLOW, "push")
        named_otherwise = {
            1: [job("decide / Decide what this release does", 1, "success", 0, 1, 2)]
        }
        self.assertEqual(ci_metrics.recognised_release_runs([release], named_otherwise), 0)
        recognised = {1: [job(ci_metrics.ROUTINE_APPLY_JOB, 1, "success", 0, 1, 1)]}
        self.assertEqual(ci_metrics.recognised_release_runs([release], recognised), 1)

    def test_a_manual_release_whose_apply_failed_counts_as_a_failed_delivery(self) -> None:
        release = run(ci_metrics.RELEASE_WORKFLOW, "workflow_dispatch")
        part = ci_metrics.contribution(
            [release], {1: [job(ci_metrics.ROUTINE_APPLY_JOB, 1, "failure", 0, 1, 30)]}
        )
        self.assertEqual(part.release_failed, (30.0,))


SCHEDULE_TIMES = {
    10: "2026-12-07T10:00:00Z",
    21: "2026-12-07T10:30:00Z",
    20: "2026-12-07T11:00:00Z",
}


class ScriptedSource:
    """A source that answers from a table of path prefixes, as a recorded API would."""

    def __init__(self, table: dict[str, object]) -> None:
        self._table = table

    def get(self, path: str) -> ci_metrics.Reply:
        for prefix, body in self._table.items():
            if path.startswith(prefix):
                return ci_metrics.Reply(body, None)
        message = f"no reply for {path}"
        raise ci_metrics.ApiError(message, status=404)


class NewestDeliveryTest(unittest.TestCase):
    def test_the_newest_applied_delivery_may_be_a_release_run(self) -> None:
        repo = "branchLeft/shared-infra"
        source = ScriptedSource(
            {
                f"repos/{repo}/actions/workflows?": {
                    "workflows": [
                        {"id": 1, "path": ".github/workflows/ansible-delivery.yml"},
                        {"id": 2, "path": ".github/workflows/release.yml"},
                    ]
                },
                # Run 10: an older push of the delivery workflow, applied.
                f"repos/{repo}/actions/workflows/1/runs?": {
                    "workflow_runs": [
                        {
                            **run_doc(10, "push", "completed", "success", SCHEDULE_TIMES[10]),
                            "head_sha": "sha10",
                        }
                    ]
                },
                # Run 21: a manual release that applied, newer than run 10.
                # Run 20: a scheduled release that only decided, newest of all.
                f"repos/{repo}/actions/workflows/2/runs?": {
                    "workflow_runs": [
                        {
                            **run_doc(20, "schedule", "completed", "success", SCHEDULE_TIMES[20]),
                            "head_sha": "sha20",
                        },
                        {
                            **run_doc(
                                21, "workflow_dispatch", "completed", "success", SCHEDULE_TIMES[21]
                            ),
                            "head_sha": "sha21",
                        },
                    ]
                },
                f"repos/{repo}/actions/runs/10/jobs": {
                    "jobs": [
                        job_doc(
                            10,
                            APPLY,
                            "success",
                            SCHEDULE_TIMES[10],
                            SCHEDULE_TIMES[10],
                            SCHEDULE_TIMES[10],
                        )
                    ]
                },
                f"repos/{repo}/actions/runs/21/jobs": {
                    "jobs": [
                        job_doc(
                            21,
                            ci_metrics.ROUTINE_APPLY_JOB,
                            "success",
                            SCHEDULE_TIMES[21],
                            SCHEDULE_TIMES[21],
                            SCHEDULE_TIMES[21],
                        )
                    ]
                },
                f"repos/{repo}/actions/runs/20/jobs": {
                    "jobs": [
                        job_doc(
                            20,
                            "decide / Decide what this release does",
                            "success",
                            SCHEDULE_TIMES[20],
                            SCHEDULE_TIMES[20],
                            SCHEDULE_TIMES[20],
                        )
                    ]
                },
            }
        )
        workflow_ids = ci_metrics.workflow_ids(source, repo)
        candidates = ci_metrics.delivery_candidates(source, repo, workflow_ids)
        self.assertEqual(ci_metrics.newest_applied_head(candidates), "sha21")


def at_utc(day: int, hour: int, minute: int = 0) -> datetime:
    return datetime(2026, 12, day, hour, minute, tzinfo=UTC)


class MergedToHostTest(unittest.TestCase):
    def test_each_commit_counts_once_from_the_first_apply_that_contains_it(self) -> None:
        applied = [("h0", at_utc(11, 10)), ("h1", at_utc(12, 10)), ("h2", at_utc(12, 14))]
        between = {
            "h1": [("a", at_utc(12, 9))],
            "h2": [("b", at_utc(12, 11))],
        }
        values = ci_metrics.running_minutes(
            applied, date(2026, 12, 12), lambda _previous, head: between[head]
        )
        self.assertEqual(values, [60.0, 180.0])

    def test_a_day_without_an_apply_has_no_values(self) -> None:
        applied = [("h0", at_utc(11, 10)), ("h1", at_utc(12, 10))]
        values = ci_metrics.running_minutes(applied, date(2026, 12, 13), lambda _p, _h: [])
        self.assertEqual(values, [])

    def test_a_day_older_than_the_window_is_not_computed(self) -> None:
        applied = [("h0", at_utc(11, 10)), ("h1", at_utc(12, 10))]
        with self.assertRaises(ci_metrics.NotComputedError):
            ci_metrics.running_minutes(applied, date(2026, 12, 10), lambda _p, _h: [])

    def test_the_oldest_apply_in_the_window_has_no_start_so_it_is_not_computed(self) -> None:
        applied = [("h0", at_utc(11, 10)), ("h1", at_utc(12, 10))]
        with self.assertRaises(ci_metrics.NotComputedError):
            ci_metrics.running_minutes(applied, date(2026, 12, 11), lambda _p, _h: [])


class DayNumbersTest(unittest.TestCase):
    def test_the_day_counts_round_trip_through_the_day_file(self) -> None:
        record = replace(make_day(DAY, 10.0), merged_minutes=(60.0, 180.0))
        again = ci_metrics.day_from_json(ci_metrics.day_to_json(record))
        self.assertEqual(again.merged_minutes, (60.0, 180.0))

    def test_a_day_file_that_holds_the_retired_returnable_field_still_loads(self) -> None:
        document = ci_metrics.day_to_json(make_day(DAY, 10.0))
        document["returnable"] = {"returnable": 2, "pairs": 3, "note": None}
        self.assertEqual(ci_metrics.day_from_json(document).day, DAY)

    def test_the_merged_label_says_a_commit_is_live_when_every_host_has_it(self) -> None:
        self.assertIn("on every host it reaches", ci_metrics.MERGED_HOST_LABEL)
        self.assertIn("waited for the owner", ci_metrics.MERGED_WAITED_LABEL)


class IndependentNumbersTest(unittest.TestCase):
    def test_a_number_that_cannot_be_computed_leaves_the_others_published(self) -> None:
        record = replace(make_day(DAY, 10.0), merged_note="Not computed: no earlier delivery")
        report = ci_metrics.build_report(REPO, DAY, NOW, {DAY: record})
        text = report.to_markdown()
        self.assertIn("Not computed: no earlier delivery", text)
        self.assertIn("10.0 min", text)
        numbers = as_dict(as_dict(report.to_json())["numbers"])
        self.assertIn("merged_to_host_minutes", numbers)
        self.assertNotIn("returnable_share", numbers)

    def test_a_missing_checkout_says_why_and_stops_no_number(self) -> None:
        missing = Path("/nonexistent-ci-metrics-checkout")
        merged = ci_metrics.measure_merged_days(missing, RecordedSource(), REPO, [DAY])
        self.assertIsNone(merged[DAY][0])
        self.assertTrue(str(merged[DAY][1]).startswith("Not computed:"))

    def test_an_unexpected_exception_still_leaves_the_day_stored(self) -> None:
        days = {DAY: make_day(DAY, 10.0)}
        with tempfile.TemporaryDirectory() as directory:
            out_dir = Path(directory)
            failing = mock.patch.object(
                ci_metrics, "measure_merged_days", side_effect=RuntimeError("not published")
            )
            with failing, self.assertRaises(RuntimeError):
                metered = ci_metrics.Metered(RecordedSource(), ci_metrics.Budget(100, 0))
                ci_metrics.measure_and_store(out_dir, REPO, metered, days, [DAY])
            stored = ci_metrics.load_history([out_dir])
        self.assertEqual(stored[DAY].gate, (10.0,))
        self.assertIsNone(stored[DAY].merged_minutes)


IDENTITY = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.com",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.com",
    "GIT_CONFIG_COUNT": "1",
    "GIT_CONFIG_KEY_0": "commit.gpgsign",
    "GIT_CONFIG_VALUE_0": "false",
}


class MergedFromMainTest(unittest.TestCase):
    def test_commits_are_counted_from_main_and_not_from_the_checked_out_branch(self) -> None:
        git = ci_metrics._git
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, IDENTITY):
            root = Path(directory)
            git(root, "init", "-q", "-b", "main")
            (root / "f").write_text("1", encoding="utf-8")
            git(root, "add", "f")
            git(root, "commit", "-q", "-m", "one")
            applied = git(root, "rev-parse", "HEAD").strip()
            (root / "f").write_text("2", encoding="utf-8")
            git(root, "commit", "-q", "-am", "two")
            main_tip = git(root, "rev-parse", "HEAD").strip()
            git(root, "update-ref", "refs/remotes/origin/main", main_tip)
            git(root, "checkout", "-q", "-b", "branch", applied)
            (root / "f").write_text("3", encoding="utf-8")
            git(root, "commit", "-q", "-am", "three on the branch")
            self.assertEqual(ci_metrics.unmerged_commits(root, applied), [main_tip])


class ApplyEndTest(unittest.TestCase):
    def test_a_multi_host_delivery_ends_when_its_last_apply_finishes(self) -> None:
        jobs = [
            job("delivery / Apply host one", 1, "success", 0, 1, 10),
            job("delivery / Apply host two", 1, "success", 0, 1, 20),
        ]
        self.assertEqual(ci_metrics.applied_end(ci_metrics.DELIVERY_WORKFLOW, jobs), at(20))

    def test_a_delivery_with_one_failed_apply_has_not_reached_every_host(self) -> None:
        jobs = [
            job("delivery / Apply host one", 1, "success", 0, 1, 10),
            job("delivery / Apply host two", 1, "failure", 0, 1, 20),
        ]
        self.assertIsNone(ci_metrics.applied_end(ci_metrics.DELIVERY_WORKFLOW, jobs))

    def test_a_release_by_tag_counts_deliver_and_deliver_held_only(self) -> None:
        jobs = [
            job(ci_metrics.ROUTINE_APPLY_JOB, 1, "success", 0, 1, 10),
            job(ci_metrics.HELD_APPLY_JOB, 1, "success", 0, 1, 30),
            job("other / Apply host three", 1, "success", 0, 1, 50),
        ]
        self.assertEqual(ci_metrics.applied_end(ci_metrics.RELEASE_WORKFLOW, jobs), at(30))


class GitReplyTest(unittest.TestCase):
    def test_a_reply_cut_short_in_its_json_body_is_an_api_error(self) -> None:
        response = mock.MagicMock()
        response.read.return_value = b'{"jobs": ['
        response.headers.get.return_value = None
        opened = mock.MagicMock()
        opened.__enter__.return_value = response
        with mock.patch("urllib.request.urlopen", return_value=opened):
            with self.assertRaises(ci_metrics.ApiError):
                ci_metrics.GitHub("token").get("repos/branchLeft/shared-infra/actions/runs")


class SamplingReserveTest(unittest.TestCase):
    def test_the_sample_leaves_the_calls_the_merged_number_needs(self) -> None:
        # The recorded day reads its two other runs at one call each: the needed reads cost
        # the rest. The budget then leaves exactly one call above the reserve for the sample.
        full = collect(600, reserve=0)
        needed = full.calls_used - full.other_runs
        budget = ci_metrics.Budget(needed + ci_metrics.MERGED_RESERVE_CALLS + 1, 0)
        source = ci_metrics.Metered(RecordedSource(None), budget)
        record = ci_metrics.collect_day(source, REPO, DAY, budget)
        self.assertTrue(record.complete)
        self.assertEqual(record.sampled_runs, 1)
        self.assertGreaterEqual(budget.left(), ci_metrics.MERGED_RESERVE_CALLS)


class WorkflowHistoryTest(unittest.TestCase):
    def test_the_checkout_fetches_the_whole_history(self) -> None:
        path = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci-metrics.yml"
        self.assertIn("fetch-depth: 0", path.read_text(encoding="utf-8"))


SHA_A = "a" * 40
SHA_B = "b" * 40


def tag_node(
    name: str,
    *,
    commit: str = SHA_A,
    message: str | None = None,
    at: str = "2026-12-13T09:15:00+01:00",
    annotated: bool = True,
) -> dict[str, object]:
    """One refs node in the shape GitHub answers for an annotated release tag (name relative)."""
    if not annotated:
        return {
            "name": name,
            "target": {"__typename": "Commit", "oid": commit},
        }
    return {
        "name": name,
        "target": {
            "__typename": "Tag",
            "oid": "c" * 40,
            "message": f"release of ops1 at {commit} (routine)\n" if message is None else message,
            "tagger": {"date": at},
            "target": {"__typename": "Commit", "oid": commit},
        },
    }


def tags_answer(hosts: dict[str, list[dict[str, object]]], more: bool = False) -> dict[str, object]:
    """A tags_query answer with one alias per host, in the order given."""
    repository: dict[str, object] = {}
    for index, nodes in enumerate(hosts.values()):
        repository[f"h{index}"] = {"nodes": nodes, "pageInfo": {"hasNextPage": more}}
    return {"data": {"repository": repository}}


class HostTagsTest(unittest.TestCase):
    """The tag reader, on answers in the shape GitHub gives (refs names are relative)."""

    def test_annotated_tag_reads_host_commit_time_and_held(self) -> None:
        answer = tags_answer({"ops1": [tag_node("2026.12.13.1", commit=SHA_A)]})
        tags = ci_metrics.read_host_tags(answer, ["ops1"])["ops1"]
        self.assertTrue(tags.complete)
        (tag,) = tags.tags
        self.assertEqual(tag.host, "ops1")
        self.assertEqual(tag.name, "2026.12.13.1")
        self.assertEqual(tag.commit, SHA_A)
        self.assertFalse(tag.held)
        # 09:15 at +01:00 is 08:15 UTC: the tagger date is the time the tag was cut.
        self.assertEqual(tag.at, datetime(2026, 12, 13, 8, 15, tzinfo=UTC))

    def test_held_message_sets_held(self) -> None:
        message = f"release of ops1 at {SHA_A} (held)\n"
        answer = tags_answer({"ops1": [tag_node("2026.12.13.2", message=message)]})
        (tag,) = ci_metrics.read_host_tags(answer, ["ops1"])["ops1"].tags
        self.assertTrue(tag.held)

    def test_lightweight_tag_is_unread(self) -> None:
        answer = tags_answer({"ops1": [tag_node("2026.12.13.1", annotated=False)]})
        with self.assertRaisesRegex(ci_metrics.TagsUnreadError, "not annotated"):
            ci_metrics.read_host_tags(answer, ["ops1"])

    def test_message_without_the_word_is_unread(self) -> None:
        message = f"release of ops1 at {SHA_A}\n"
        answer = tags_answer({"ops1": [tag_node("2026.12.13.1", message=message)]})
        with self.assertRaisesRegex(ci_metrics.TagsUnreadError, "no release message"):
            ci_metrics.read_host_tags(answer, ["ops1"])

    def test_message_naming_another_commit_is_unread(self) -> None:
        message = f"release of ops1 at {SHA_B} (routine)\n"
        answer = tags_answer({"ops1": [tag_node("2026.12.13.1", message=message)]})
        with self.assertRaisesRegex(ci_metrics.TagsUnreadError, "no release message"):
            ci_metrics.read_host_tags(answer, ["ops1"])

    def test_message_naming_another_host_is_unread(self) -> None:
        message = f"release of edge1 at {SHA_A} (routine)\n"
        answer = tags_answer({"ops1": [tag_node("2026.12.13.1", message=message)]})
        with self.assertRaisesRegex(ci_metrics.TagsUnreadError, "no release message"):
            ci_metrics.read_host_tags(answer, ["ops1"])

    def test_tag_that_points_at_a_tree_is_unread(self) -> None:
        node: dict[str, object] = {
            "name": "2026.12.13.1",
            "target": {
                "__typename": "Tag",
                "oid": "c" * 40,
                "message": f"release of ops1 at {SHA_A} (routine)\n",
                "tagger": {"date": "2026-12-13T09:15:00+01:00"},
                "target": {"__typename": "Tree", "oid": SHA_A},
            },
        }
        with self.assertRaisesRegex(ci_metrics.TagsUnreadError, "does not point at a commit"):
            ci_metrics.read_host_tags(tags_answer({"ops1": [node]}), ["ops1"])

    def test_name_that_is_not_a_release_day_is_unread_with_a_reason(self) -> None:
        answer = tags_answer({"ops1": [tag_node("hotfix-7")]})
        with self.assertRaisesRegex(ci_metrics.TagsUnreadError, "not YYYY.MM.DD.N"):
            ci_metrics.read_host_tags(answer, ["ops1"])

    def test_impossible_day_is_unread(self) -> None:
        answer = tags_answer({"ops1": [tag_node("2026.02.30.1")]})
        with self.assertRaisesRegex(ci_metrics.TagsUnreadError, "no such day"):
            ci_metrics.read_host_tags(answer, ["ops1"])

    def test_graphql_error_beside_data_is_unread(self) -> None:
        answer = tags_answer({"ops1": [tag_node("2026.12.13.1")]})
        answer["errors"] = [{"message": "rate limited"}]
        with self.assertRaisesRegex(ci_metrics.TagsUnreadError, "GraphQL error"):
            ci_metrics.read_host_tags(answer, ["ops1"])

    def test_missing_alias_is_unread(self) -> None:
        answer = tags_answer({"ops1": []})
        with self.assertRaisesRegex(ci_metrics.TagsUnreadError, "missing from the read"):
            ci_metrics.read_host_tags(answer, ["ops1", "edge1"])

    def test_more_tags_than_read_is_recorded_not_complete(self) -> None:
        answer = tags_answer({"ops1": [tag_node("2026.12.13.1")]}, more=True)
        self.assertFalse(ci_metrics.read_host_tags(answer, ["ops1"])["ops1"].complete)

    def test_no_tags_is_an_empty_complete_answer(self) -> None:
        answer = tags_answer({"ops1": []})
        found = ci_metrics.read_host_tags(answer, ["ops1"])["ops1"]
        self.assertEqual((found.tags, found.complete), ((), True))

    def test_query_names_each_host_by_alias_with_a_slash_prefix(self) -> None:
        query = ci_metrics.tags_query("branchLeft/shared-infra", ["ops1", "edge1"])
        self.assertIn('refPrefix: "refs/tags/ops1/"', query)
        self.assertIn('refPrefix: "refs/tags/edge1/"', query)
        self.assertIn("h0: refs(", query)
        self.assertIn("h1: refs(", query)
        self.assertIn('repository(owner: "branchLeft", name: "shared-infra")', query)

    def test_host_that_is_not_a_tag_prefix_is_refused(self) -> None:
        with self.assertRaisesRegex(ci_metrics.TagsUnreadError, "not a tag prefix"):
            ci_metrics.tags_query("branchLeft/shared-infra", ["ops 1"])

    def test_one_graphql_call_is_one_budgeted_call(self) -> None:
        budget = ci_metrics.Budget(limit=5, floor=0)
        metered = ci_metrics.Metered(source=mock.Mock(), budget=budget)
        answer = tags_answer({"ops1": [tag_node("2026.12.13.1")], "edge1": []})
        sent: list[str] = []

        def send(query: str) -> ci_metrics.Reply:
            sent.append(query)
            return ci_metrics.Reply(answer, remaining=4000)

        found = ci_metrics.fetch_host_tags(
            send, metered, "branchLeft/shared-infra", ["ops1", "edge1"]
        )
        self.assertEqual(len(sent), 1)
        self.assertEqual(budget.used, 1)
        self.assertEqual(len(found["ops1"].tags), 1)


def sha(number: int) -> str:
    return f"{number:040x}"


def clock(hour: int, minute: int = 0) -> datetime:
    return datetime(2026, 12, 13, hour, minute, tzinfo=UTC)


def line_of_commits(*newest_first: str) -> ci_metrics.Holds:
    """A holds for commits in one line: a delivery holds the commit itself and its older ones."""
    position = {commit: index for index, commit in enumerate(newest_first)}

    def holds(delivered: str, commit: str) -> bool:
        return position[commit] >= position[delivered]

    return holds


def tag_of(
    host: str, commit: str, hour: int, held: bool = False, minute: int = 0
) -> ci_metrics.Delivery:
    return ci_metrics.Delivery(commit, clock(hour, minute), held, frozenset({host}))


def apply_of(commit: str, hour: int) -> ci_metrics.Delivery:
    return ci_metrics.Delivery(commit, clock(hour), False, None)


def merged_at(commit: str, hour: int, *hosts: str) -> ci_metrics.Merge:
    return ci_metrics.Merge(commit, clock(hour), tuple(hosts))


class LandingTest(unittest.TestCase):
    """When a commit was on every host it reaches, and whether it waited for the owner."""

    def test_five_merges_in_one_release_all_go_live_at_its_tag(self) -> None:
        commits = [sha(n) for n in range(1, 6)]
        holds = line_of_commits(*commits)
        deliveries = [tag_of("ops1", commits[0], 12)]
        for commit in commits:
            found = ci_metrics.landing(merged_at(commit, 9, "ops1"), deliveries, holds)
            self.assertEqual(found, (clock(12), False))

    def test_commit_on_two_hosts_tagged_at_different_times_is_live_at_the_later(self) -> None:
        holds = line_of_commits(sha(1))
        deliveries = [tag_of("ops1", sha(1), 10), tag_of("edge1", sha(1), 12)]
        found = ci_metrics.landing(merged_at(sha(1), 9, "ops1", "edge1"), deliveries, holds)
        self.assertEqual(found, (clock(12), False))

    def test_held_host_tagged_four_hours_later_is_waited_and_live_at_its_tag(self) -> None:
        holds = line_of_commits(sha(1))
        deliveries = [tag_of("ops1", sha(1), 10), tag_of("edge1", sha(1), 14, held=True)]
        found = ci_metrics.landing(merged_at(sha(1), 9, "ops1", "edge1"), deliveries, holds)
        self.assertEqual(found, (clock(14), True))

    def test_host_that_failed_settles_in_the_next_release(self) -> None:
        holds = line_of_commits(sha(2), sha(1))
        # edge1 had no tag holding sha(1) in the first release; the next release tags sha(2).
        deliveries = [tag_of("ops1", sha(1), 10), tag_of("edge1", sha(2), 16)]
        found = ci_metrics.landing(merged_at(sha(1), 9, "ops1", "edge1"), deliveries, holds)
        self.assertEqual(found, (clock(16), False))

    def test_green_release_that_tagged_nothing_leaves_the_commit_not_yet_live(self) -> None:
        holds = line_of_commits(sha(1))
        found = ci_metrics.landing(merged_at(sha(1), 9, "ops1"), [], holds)
        self.assertIsNone(found)

    def test_sixty_quiet_releases_in_a_day_use_the_first_delivery_holding_the_commit(self) -> None:
        newer = [sha(n) for n in range(100, 160)]
        holds = line_of_commits(*newer, sha(1))
        deliveries = [
            tag_of("ops1", commit, 10, minute=index) for index, commit in enumerate(newer)
        ]
        found = ci_metrics.landing(merged_at(sha(1), 9, "ops1"), deliveries, holds)
        self.assertEqual(found, (clock(10, 0), False))

    def test_old_applies_and_tags_in_one_window_take_each_hosts_first(self) -> None:
        holds = line_of_commits(sha(1))
        deliveries = [tag_of("ops1", sha(1), 10), apply_of(sha(1), 11)]
        # ops1 is first delivered by its tag at 10; edge1 has only the apply, at 11.
        found = ci_metrics.landing(merged_at(sha(1), 9, "ops1", "edge1"), deliveries, holds)
        self.assertEqual(found, (clock(11), False))

    def test_apply_that_reached_every_host_is_the_first_for_a_host_with_no_tag(self) -> None:
        holds = line_of_commits(sha(1))
        found = ci_metrics.landing(
            merged_at(sha(1), 9, "ops1", "edge1"), [apply_of(sha(1), 11)], holds
        )
        self.assertEqual(found, (clock(11), False))

    def test_commit_not_on_all_its_hosts_has_no_landing(self) -> None:
        holds = line_of_commits(sha(1))
        found = ci_metrics.landing(
            merged_at(sha(1), 9, "ops1", "edge1"), [tag_of("ops1", sha(1), 10)], holds
        )
        self.assertIsNone(found)

    def test_an_older_delivery_does_not_hold_a_newer_merge(self) -> None:
        holds = line_of_commits(sha(2), sha(1))
        found = ci_metrics.landing(
            merged_at(sha(2), 11, "ops1"), [tag_of("ops1", sha(1), 10)], holds
        )
        self.assertIsNone(found)

    def test_commit_that_reaches_no_host_has_no_landing(self) -> None:
        holds = line_of_commits(sha(1))
        found = ci_metrics.landing(merged_at(sha(1), 9), [apply_of(sha(1), 11)], holds)
        self.assertIsNone(found)


class ReadLandedGitTest(unittest.TestCase):
    """read_landed over a real three-commit history; the reach and the apply read are fixed."""

    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.root = Path(self._dir.name)
        self._git("init", "-q", "-b", "main")
        # The list of delivered hosts as the checkout has it: zed1 is excluded from releases.
        checks = self.root / "ansible" / "checks"
        checks.mkdir(parents=True)
        listed = {
            "schema": 1,
            "delivered": {"ops1": "pull"},
            "excluded": {"zed1": "excluded from releases by rule"},
            "not_enrolled": {},
        }
        (checks / "delivered_hosts.json").write_text(json.dumps(listed), encoding="utf-8")
        # A base commit, older than the window, so that every counted commit has a parent.
        (self.root / "base.txt").write_text("base", encoding="utf-8")
        self._git("add", "base.txt")
        self._git("commit", "-q", "-m", "base", date="2026-12-01T00:00:00Z")
        self.commits: list[str] = []
        for hour in (8, 9, 10):
            name = f"file{hour}.txt"
            (self.root / name).write_text(str(hour), encoding="utf-8")
            self._git("add", name)
            self._git("commit", "-q", "-m", f"change {hour}", date=f"2026-12-13T{hour:02d}:00:00Z")
            self.commits.append(self._git("rev-parse", "HEAD"))

    def tearDown(self) -> None:
        self._dir.cleanup()

    def _git(self, *args: str, date: str | None = None) -> str:
        env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.invalid",
        }
        if date is not None:
            env["GIT_AUTHOR_DATE"] = date
            env["GIT_COMMITTER_DATE"] = date
        with mock.patch.dict(os.environ, env):
            return ci_metrics._git(self.root, "-c", "commit.gpgsign=false", *args).strip()

    def read(
        self,
        answer: dict[str, object],
        reaches: Callable[[tuple[str, ...]], tuple[str, ...]] | None = None,
        applied: tuple[str, datetime] | None = None,
        sent: list[str] | None = None,
    ) -> ci_metrics.LandedRead | None:
        """Read the landing. The graph has ops1 (delivered) and zed1 (excluded from releases).

        applied is an apply of ansible-delivery.yml: (its head, when it ended).
        """
        metered = ci_metrics.Metered(mock.Mock(), ci_metrics.Budget(50, 0))
        graph = SimpleNamespace(hosts={"zed1", "ops1"})
        everything = reaches or (lambda paths: ("ops1", "zed1") if paths else ())
        candidates: list[tuple[str, str, list[ci_metrics.Job]]] = (
            [] if applied is None else [(applied[0], "ansible-delivery.yml", [])]
        )
        ended = None if applied is None else applied[1]

        def send(query: str) -> ci_metrics.Reply:
            if sent is not None:
                sent.append(query)
            return ci_metrics.Reply(answer, None)

        with (
            mock.patch.object(ci_metrics, "MAIN_REF", "main"),
            mock.patch.object(ci_metrics, "workflow_ids", return_value={"ansible-delivery.yml": 1}),
            mock.patch.object(ci_metrics, "delivery_candidates", return_value=candidates),
            mock.patch.object(ci_metrics, "applied_end", return_value=ended),
            mock.patch("release_select.build_graph", return_value=graph),
            mock.patch.object(ci_metrics, "_host_reach", lambda root: everything),
        ):
            return ci_metrics.read_landed(self.root, metered, "branchLeft/shared-infra", send)

    def require(self, answer: dict[str, object]) -> ci_metrics.LandedRead:
        read = self.read(answer)
        if read is None:
            self.fail("the tags named a host tag, so the landing read must be made")
        return read

    def test_one_routine_tag_takes_every_commit_on_main_live_at_its_time(self) -> None:
        tagged = tags_answer(
            {
                "ops1": [
                    tag_node(
                        "2026.12.13.1",
                        commit=self.commits[2],
                        at="2026-12-13T12:00:00+00:00",
                    )
                ]
            }
        )
        read = self.require(tagged)
        self.assertEqual(read.tagged, ((date(2026, 12, 13), self.commits[2]),))
        self.assertEqual(read.commits, 3)
        self.assertEqual(read.not_landed, 0)
        self.assertEqual(
            sorted(minutes for _day, minutes, _waited in read.rows), [120.0, 180.0, 240.0]
        )
        self.assertTrue(all(waited is False for _day, _minutes, waited in read.rows))

    def test_a_held_tag_marks_every_commit_it_takes_as_waited(self) -> None:
        held = tags_answer(
            {
                "ops1": [
                    tag_node(
                        "2026.12.13.1",
                        commit=self.commits[2],
                        at="2026-12-13T12:00:00+00:00",
                        message=f"release of ops1 at {self.commits[2]} (held)\n",
                    )
                ]
            }
        )
        read = self.require(held)
        self.assertEqual(ci_metrics.landed_day(read, date(2026, 12, 13))[0], ())
        self.assertEqual(
            sorted(ci_metrics.landed_day(read, date(2026, 12, 13))[1]), [120.0, 180.0, 240.0]
        )

    def test_an_older_tag_takes_only_the_commits_it_holds(self) -> None:
        oldest = tags_answer(
            {
                "ops1": [
                    tag_node(
                        "2026.12.13.1",
                        commit=self.commits[0],
                        at="2026-12-13T12:00:00+00:00",
                    )
                ]
            }
        )
        read = self.require(oldest)
        self.assertEqual([minutes for _day, minutes, _waited in read.rows], [240.0])
        self.assertEqual(read.not_landed, 2)

    def test_no_host_tag_gives_no_landing_read_so_the_old_path_is_used(self) -> None:
        self.assertIsNone(self.read(tags_answer({"ops1": []})))

    def test_only_delivered_hosts_are_asked_for_tags(self) -> None:
        sent: list[str] = []
        self.read(tags_answer({"ops1": []}), sent=sent)
        self.assertIn('refPrefix: "refs/tags/ops1/"', sent[0])
        self.assertNotIn("zed1", sent[0])

    def test_a_commit_reaching_only_an_undelivered_host_is_in_no_figure(self) -> None:
        def reaches(paths: tuple[str, ...]) -> tuple[str, ...]:
            return ("zed1",) if "file8.txt" in paths else ("ops1", "zed1")

        tagged = tags_answer(
            {
                "ops1": [
                    tag_node(
                        "2026.12.13.1",
                        commit=self.commits[2],
                        at="2026-12-13T12:00:00+00:00",
                    )
                ]
            }
        )
        read = self.require_with(tagged, reaches)
        self.assertEqual(read.commits, 2)
        self.assertEqual(read.not_landed, 0)
        self.assertEqual(sorted(minutes for _day, minutes, _waited in read.rows), [120.0, 180.0])
        self.assertIn("1 more change only hosts that no release delivers to", read.note)

    def test_a_commit_is_counted_on_the_day_it_went_live_not_the_day_it_merged(self) -> None:
        tagged = tags_answer(
            {
                "ops1": [
                    tag_node(
                        "2026.12.14.1",
                        commit=self.commits[2],
                        at="2026-12-14T12:00:00+00:00",
                    )
                ]
            }
        )
        read = self.require(tagged)
        self.assertEqual({day for day, _minutes, _waited in read.rows}, {date(2026, 12, 14)})

    def test_an_old_apply_takes_the_commits_it_holds_on_every_host(self) -> None:
        tagged = tags_answer(
            {
                "ops1": [
                    tag_node(
                        "2026.12.13.1",
                        commit=self.commits[2],
                        at="2026-12-13T12:00:00+00:00",
                    )
                ]
            }
        )
        ended = datetime(2026, 12, 13, 11, 0, tzinfo=UTC)
        read = self.require_applied(tagged, (self.commits[0], ended))
        # The apply at 11:00 takes the first commit an hour before the tag would.
        self.assertEqual(
            sorted(minutes for _day, minutes, _waited in read.rows), [120.0, 180.0, 180.0]
        )

    def test_more_tags_than_read_is_recorded_with_the_oldest_one_read(self) -> None:
        answer = tags_answer(
            {
                "ops1": [
                    tag_node("2026.12.13.1", commit=self.commits[2], at="2026-12-13T12:00:00+00:00")
                ]
            },
            more=True,
        )
        read = self.require(answer)
        self.assertEqual(read.incomplete, (("ops1", datetime(2026, 12, 13, 12, tzinfo=UTC)),))

    def require_with(
        self, answer: dict[str, object], reaches: Callable[[tuple[str, ...]], tuple[str, ...]]
    ) -> ci_metrics.LandedRead:
        read = self.read(answer, reaches=reaches)
        if read is None:
            self.fail("the tags named a host tag, so the landing read must be made")
        return read

    def require_applied(
        self, answer: dict[str, object], applied: tuple[str, datetime]
    ) -> ci_metrics.LandedRead:
        read = self.read(answer, applied=applied)
        if read is None:
            self.fail("the tags named a host tag, so the landing read must be made")
        return read


class ReleasesByTagTest(unittest.TestCase):
    """Releases by tag counts the distinct commits tagged on the day, not the tags."""

    def test_sixty_tags_of_two_commits_in_a_day_count_two(self) -> None:
        tag_day = date(2026, 12, 13)
        commits = (sha(1), sha(2))
        read = ci_metrics.LandedRead(
            rows=(),
            not_landed=0,
            commits=0,
            note="",
            tagged=tuple((tag_day, commits[index % 2]) for index in range(60)),
        )
        days = {tag_day: make_day(tag_day, 10.0)}
        with mock.patch.object(ci_metrics, "read_landed", return_value=read):
            metered = ci_metrics.Metered(mock.Mock(), ci_metrics.Budget(10, 0))
            ci_metrics.measure_collected(
                REPO, metered, days, [tag_day], send=lambda query: ci_metrics.Reply(None, None)
            )
        self.assertEqual(days[tag_day].release_by_tag, 2)


class TagReadOutcomeTest(unittest.TestCase):
    """What a day shows when its tags were read, read empty, unread, or only partly read."""

    def measure(
        self,
        days: dict[date, ci_metrics.DayRecord],
        read: ci_metrics.LandedRead | None = None,
        error: Exception | None = None,
    ) -> None:
        metered = ci_metrics.Metered(mock.Mock(), ci_metrics.Budget(10, 0))

        def merged(root: Path, source: object, repo: str, found: list[date]) -> dict[date, object]:
            return {day: ((), None) for day in found}

        with (
            mock.patch.object(ci_metrics, "read_landed", return_value=read, side_effect=error),
            mock.patch.object(ci_metrics, "measure_merged_days", side_effect=merged),
        ):
            ci_metrics.measure_collected(
                REPO,
                metered,
                days,
                list(days),
                send=lambda query: ci_metrics.Reply(None, None),
            )

    def test_tags_read_and_empty_count_zero(self) -> None:
        day = date(2026, 12, 13)
        days = {day: make_day(day, 10.0)}
        self.measure(days, read=None)
        self.assertEqual(days[day].release_by_tag, 0)

    def test_tags_unread_give_no_count_and_the_reason(self) -> None:
        day = date(2026, 12, 13)
        days = {day: make_day(day, 10.0)}
        self.measure(days, error=ci_metrics.NotComputedError("the release tags are unread: x"))
        self.assertIsNone(days[day].release_by_tag)
        self.assertIn("unread", days[day].merged_note or "")

    def test_a_window_with_a_day_unread_has_no_releases_by_tag_figure(self) -> None:
        first, second = date(2026, 12, 13), date(2026, 12, 12)
        days = {
            first: replace(make_day(first, 10.0), release_by_tag=2),
            second: make_day(second, 10.0),
        }
        self.assertIsNone(ci_metrics.window_figures(days, first, 7).release_by_tag)
        complete = {first: replace(make_day(first, 10.0), release_by_tag=2)}
        self.assertEqual(ci_metrics.window_figures(complete, first, 7).release_by_tag, 2)

    def test_routine_and_held_minutes_are_kept_apart(self) -> None:
        day = date(2026, 12, 13)
        days = {day: make_day(day, 10.0)}
        read = ci_metrics.LandedRead(
            rows=((day, 10.0, False), (day, 40.0, True)), not_landed=0, commits=2, note=""
        )
        self.measure(days, read=read)
        self.assertEqual(days[day].merged_minutes, (10.0,))
        self.assertEqual(days[day].merged_held_minutes, (40.0,))

    def test_a_day_whose_window_needs_unread_tags_has_no_figure_and_names_the_host(self) -> None:
        needs, covered = date(2026, 12, 13), date(2026, 12, 21)
        days = {needs: make_day(needs, 10.0), covered: make_day(covered, 10.0)}
        read = ci_metrics.LandedRead(
            rows=(),
            not_landed=0,
            commits=0,
            note="",
            incomplete=(("ops1", datetime(2026, 12, 13, 12, tzinfo=UTC)),),
        )
        self.measure(days, read=read)
        self.assertIsNone(days[needs].merged_minutes)
        self.assertIn("ops1", days[needs].merged_note or "")
        self.assertEqual(days[covered].merged_minutes, ())

    def test_a_late_run_does_not_change_the_releases_by_tag_count(self) -> None:
        day = date(2026, 12, 13)
        record = replace(make_day(day, 10.0), release_by_tag=1)
        late = run(ci_metrics.RELEASE_WORKFLOW, "workflow_dispatch")
        found = [job(ci_metrics.ROUTINE_APPLY_JOB, 1, "success", 0, 1, 30)]
        self.assertEqual(ci_metrics.add_late_run(record, late, found).release_by_tag, 1)


def quiet_jobs() -> list[ci_metrics.Job]:
    """The jobs of a quiet release, as GitHub lists them (run 49146322183): the caller jobs of
    the held and routine hosts are skipped, and no apply job ran under them."""
    return [
        job("Decide what this release does", 1, "success", 0, 1, 2),
        job("Plan every host, apply the routine hosts", 1, "skipped", 0, 2, 2),
        job("Wait for the owner, then re-check the held hosts", 1, "skipped", 0, 2, 2),
        job("Tag the routine hosts that settled", 1, "skipped", 0, 2, 2),
        job("Plan again, apply the held hosts the owner approved", 1, "skipped", 0, 2, 2),
        job("Tag the held hosts the owner approved", 1, "skipped", 0, 2, 2),
    ]


def release_run(run_id: int, event: str, conclusion: str = "success") -> ci_metrics.Run:
    return ci_metrics.Run(
        run_id=run_id,
        workflow=ci_metrics.RELEASE_WORKFLOW,
        name=ci_metrics.RELEASE_WORKFLOW,
        event=event,
        status="completed",
        conclusion=conclusion,
        created=at(0),
        head_branch="main",
    )


class NoApplyJobNoteTest(unittest.TestCase):
    """Nothing is blanked for job names. A day with a host tag and no recognised apply job keeps
    its figures and says so, once, in its note. Any other day has no note."""

    def measure(
        self, pairs: list[tuple[ci_metrics.Run, list[ci_metrics.Job]]], tags: int
    ) -> ci_metrics.DayRecord:
        runs = [found for found, _ in pairs]
        jobs = {found.run_id: listed for found, listed in pairs}
        part = ci_metrics.contribution(runs, jobs)
        record = replace(
            make_day(DAY, 10.0),
            release=part.release,
            release_failed=part.release_failed,
            release_recognised=ci_metrics.recognised_release_runs(runs, jobs),
        )
        days = {DAY: record}
        read = ci_metrics.LandedRead(
            rows=(),
            not_landed=0,
            commits=0,
            note="",
            tagged=tuple((DAY, sha(index)) for index in range(1, tags + 1)),
        )
        metered = ci_metrics.Metered(mock.Mock(), ci_metrics.Budget(10, 0))
        with mock.patch.object(ci_metrics, "read_landed", return_value=read):
            ci_metrics.measure_collected(
                REPO, metered, days, [DAY], send=lambda query: ci_metrics.Reply(None, None)
            )
        return days[DAY]

    def test_a_quiet_release_beside_a_real_apply_keeps_the_figure_and_no_note(self) -> None:
        pairs = [
            (release_run(1, "schedule"), quiet_jobs()),
            (
                release_run(2, "push"),
                [
                    job("Decide what this release does", 1, "success", 0, 1, 2),
                    job(ci_metrics.ROUTINE_APPLY_JOB, 1, "success", 0, 1, 40),
                ],
            ),
        ]
        day = self.measure(pairs, tags=1)
        self.assertEqual(day.release, (40.0,))
        self.assertIsNone(day.release_note)
        self.assertEqual(day.release_by_tag, 1)

    def test_four_quiet_runs_and_no_tag_have_no_note(self) -> None:
        pairs = [(release_run(run_id, "schedule"), quiet_jobs()) for run_id in range(1, 5)]
        day = self.measure(pairs, tags=0)
        self.assertEqual((day.release, day.release_failed), ((), ()))
        self.assertIsNone(day.release_note)

    def test_a_day_with_tags_and_no_recognised_apply_keeps_its_figures_and_says_so(self) -> None:
        delivery = ci_metrics.Run(
            run_id=3,
            workflow=ci_metrics.DELIVERY_WORKFLOW,
            name=ci_metrics.DELIVERY_WORKFLOW,
            event="push",
            status="completed",
            conclusion="success",
            created=at(0),
            head_branch="main",
        )
        pairs = [
            (release_run(1, "schedule"), quiet_jobs()),
            (delivery, [job(APPLY, 1, "success", 0, 1, 40)]),
        ]
        day = self.measure(pairs, tags=1)
        self.assertEqual(day.release, (40.0,))
        self.assertEqual(
            day.release_note,
            "Servers were marked as released that day but no apply job was seen: either every "
            "server was already up to date, or the job names have changed.",
        )

    def test_a_cancelled_and_a_red_run_that_never_reached_the_apply_blank_nothing(self) -> None:
        def reached_nothing(state: str) -> list[ci_metrics.Job]:
            return [
                job("Decide what this release does", 1, "success", 0, 1, 2),
                job("Plan every host, apply the routine hosts", 1, state, 0, 2, 3),
            ]

        pairs = [
            (release_run(1, "push", conclusion="cancelled"), reached_nothing("cancelled")),
            (release_run(2, "schedule", conclusion="failure"), reached_nothing("failure")),
            (
                release_run(3, "push"),
                [
                    job("Decide what this release does", 1, "success", 0, 1, 2),
                    job(ci_metrics.ROUTINE_APPLY_JOB, 1, "success", 0, 1, 40),
                ],
            ),
        ]
        day = self.measure(pairs, tags=1)
        self.assertEqual(day.release, (40.0,))
        self.assertEqual(day.release_failed, ())
        self.assertIsNone(day.release_note)


class ReleaseJobNamesTest(unittest.TestCase):
    """The apply jobs are recognised by the names release.yml gives them. A rename goes red."""

    def test_the_apply_job_names_are_the_ones_release_yml_gives(self) -> None:
        # Pinned here as literals, so renaming the constant alone goes red.
        self.assertEqual(
            ci_metrics.ROUTINE_APPLY_JOB,
            "Plan every host, apply the routine hosts / Apply the planned commit (after approval)",
        )
        self.assertEqual(
            ci_metrics.HELD_APPLY_JOB,
            "Plan again, apply the held hosts the owner approved / "
            "Apply the planned commit (after approval)",
        )

    def test_release_yml_names_its_two_caller_jobs_as_the_figures_expect(self) -> None:
        path = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "release.yml"
        if not path.exists():
            self.skipTest("release.yml is not on this tree yet")
        text = path.read_text(encoding="utf-8")
        for name in (ci_metrics.ROUTINE_APPLY_JOB, ci_metrics.HELD_APPLY_JOB):
            caller = name.split(" / ", 1)[0]
            self.assertIn(f"name: {caller}", text)


class NotLandedTest(unittest.TestCase):
    """A commit that reaches a host whose newest delivery does not hold it is not yet on it."""

    def test_commit_on_a_host_with_no_delivery_is_counted_not_landed(self) -> None:
        holds = line_of_commits(sha(2), sha(1))
        deliveries = [tag_of("ops1", sha(1), 10)]
        newest = ci_metrics.newest_commits(["edge1", "ops1"], deliveries)
        merges = [merged_at(sha(2), 11, "edge1"), merged_at(sha(1), 9, "ops1")]
        self.assertEqual(ci_metrics.count_not_landed(merges, newest, holds), 1)

    def test_apply_reaching_every_host_is_the_newest_for_each(self) -> None:
        deliveries = [tag_of("ops1", sha(1), 10), apply_of(sha(2), 12)]
        newest = ci_metrics.newest_commits(["edge1", "ops1"], deliveries)
        self.assertEqual(newest, {"ops1": sha(2), "edge1": sha(2)})

    def test_waited_when_a_held_tag_is_the_first_on_any_host_not_only_the_last(self) -> None:
        holds = line_of_commits(sha(1))
        deliveries = [
            ci_metrics.Delivery(sha(1), clock(10), True, frozenset({"ops1"})),
            tag_of("edge1", sha(1), 11),
        ]
        found = ci_metrics.landing(merged_at(sha(1), 9, "ops1", "edge1"), deliveries, holds)
        self.assertEqual(found, (clock(11), True))

    def test_a_commit_that_reaches_no_host_is_not_counted_as_not_landed(self) -> None:
        newest = {"ops1": sha(1)}
        merges = [merged_at(sha(1), 9)]
        self.assertEqual(ci_metrics.count_not_landed(merges, newest, line_of_commits(sha(1))), 0)

    def test_a_held_day_is_split_from_the_routine_day(self) -> None:
        read = ci_metrics.LandedRead(
            rows=((date(2026, 12, 13), 193.2, False), (date(2026, 12, 13), 40.0, True)),
            not_landed=6,
            commits=16,
            note="",
        )
        self.assertEqual(ci_metrics.landed_day(read, date(2026, 12, 13)), ((193.2,), (40.0,)))
        self.assertEqual(ci_metrics.landed_day(read, date(2026, 12, 12)), ((), ()))


RELEASE_RUN_ID = 902


def release_apply_jobs(run_id: int) -> list[dict[str, object]]:
    return [
        job_doc(
            run_id,
            ci_metrics.ROUTINE_APPLY_JOB,
            "success",
            "2026-12-07T12:00:00Z",
            "2026-12-07T12:01:00Z",
            "2026-12-07T12:40:00Z",
        )
    ]


def add_release_workflow(api: Api) -> None:
    api.workflows.append({"id": 5, "path": ".github/workflows/release.yml"})


class MainOnlyTest(unittest.TestCase):
    """Only a run on main delivers. A run started by hand on another branch is not a delivery, in
    a day's figures or in a late re-read; a run whose answer names no branch is not one either."""

    def test_a_release_started_by_hand_on_another_branch_is_not_counted(self) -> None:
        raw = run_doc(
            901, "workflow_dispatch", "completed", "success", "2026-12-07T12:00:00Z", "fix/x"
        )
        found = ci_metrics.parse_run(raw, ci_metrics.RELEASE_WORKFLOW)
        jobs = {901: [job(ci_metrics.ROUTINE_APPLY_JOB, 1, "success", 0, 1, 40)]}
        part = ci_metrics.contribution([found], jobs)
        self.assertEqual((part.release, part.release_failed), ((), ()))
        self.assertEqual(ci_metrics.recognised_release_runs([found], jobs), 0)

    def test_the_same_release_started_by_hand_on_main_still_counts(self) -> None:
        raw = run_doc(
            901, "workflow_dispatch", "completed", "success", "2026-12-07T12:00:00Z", "main"
        )
        found = ci_metrics.parse_run(raw, ci_metrics.RELEASE_WORKFLOW)
        jobs = {901: [job(ci_metrics.ROUTINE_APPLY_JOB, 1, "success", 0, 1, 40)]}
        self.assertEqual(ci_metrics.contribution([found], jobs).release, (40.0,))

    def test_a_delivery_push_on_another_branch_is_not_a_delivery(self) -> None:
        raw = run_doc(903, "push", "completed", "success", "2026-12-07T12:00:00Z", "fix/x")
        found = ci_metrics.parse_run(raw, ci_metrics.DELIVERY_WORKFLOW)
        self.assertFalse(ci_metrics.is_delivery(found))

    def test_a_run_whose_answer_names_no_branch_is_not_a_delivery(self) -> None:
        raw = run_doc(904, "push", "completed", "success", "2026-12-07T12:00:00Z")
        del raw["head_branch"]
        found = ci_metrics.parse_run(raw, ci_metrics.DELIVERY_WORKFLOW)
        self.assertFalse(ci_metrics.is_delivery(found))

    def late_read_of_hand_release(
        self, branch: str
    ) -> tuple[ci_metrics.DayRecord, ci_metrics.DayRecord]:
        """A release started by hand that was open when its day was read, then finished.

        Returns the day as it was read and the day after the late re-read.
        """
        api = Api()
        add_release_workflow(api)
        api.add_run(
            "5",
            run_doc(
                RELEASE_RUN_ID,
                "workflow_dispatch",
                "in_progress",
                None,
                "2026-12-07T12:00:00Z",
                branch,
            ),
        )
        api.jobs[str(RELEASE_RUN_ID)] = release_apply_jobs(RELEASE_RUN_ID)
        record, _ = collect_with(api)
        open_day = replace(
            record,
            open_runs=(
                ci_metrics.OpenRun(
                    RELEASE_RUN_ID, ci_metrics.RELEASE_WORKFLOW, "workflow_dispatch", at(0)
                ),
            ),
        )
        api.runs["5"][-1].update({"status": "completed", "conclusion": "success"})
        days = {DAY: open_day}
        budget = ci_metrics.Budget(600, 50)
        source = ci_metrics.Metered(RecordedSource(api=api), budget)
        ci_metrics.refresh_open_runs(source, REPO, days, DAY, budget)
        return record, days[DAY]

    def test_a_late_re_read_of_a_release_on_another_branch_adds_nothing(self) -> None:
        record, after = self.late_read_of_hand_release("fix/x")
        self.assertEqual(after.release, record.release)
        self.assertEqual(after.open_runs, ())

    def test_a_late_re_read_of_a_release_on_main_still_counts(self) -> None:
        record, after = self.late_read_of_hand_release("main")
        self.assertEqual(after.release, (*record.release, 40.0))
        self.assertEqual(after.refreshed_runs, 1)


if __name__ == "__main__":
    unittest.main()
