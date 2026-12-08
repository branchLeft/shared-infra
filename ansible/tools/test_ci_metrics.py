"""Tests for ci_metrics.py. They read recorded API replies from fixtures/ci_metrics and never
touch the network."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
import urllib.parse
from datetime import UTC, date, datetime
from pathlib import Path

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


class RecordedSource:
    """Serves the recorded day. Each call answers with the given remaining count."""

    def __init__(self, remaining: int | None = 4000) -> None:
        document = json.loads((FIXTURES / "recorded_api.json").read_text(encoding="utf-8"))
        document = as_dict(document)
        self._workflows = [as_dict(item) for item in _list(document["workflows"])]
        self._runs = as_rows_by_key(document["runs_by_workflow"])
        self._jobs = as_rows_by_key(document["jobs_by_run"])
        self._remaining = remaining
        self.paths: list[str] = []

    def get(self, path: str) -> ci_metrics.Reply:
        self.paths.append(path)
        base, _, query = path.partition("?")
        params = dict(urllib.parse.parse_qsl(query))
        page = int(params.get("page", "1"))
        size = int(params.get("per_page", "100"))
        start = (page - 1) * size
        if base.endswith("/jobs"):
            items = self._jobs.get(base.split("/")[-2], [])
            body: dict[str, object] = {"jobs": items[start : start + size]}
        elif "/actions/workflows/" in base:
            workflow_id = base.split("/")[-2]
            items = self._runs.get(workflow_id, [])
            body = {"workflow_runs": items[start : start + size]}
        else:
            body = {"workflows": self._workflows[start : start + size]}
        return ci_metrics.Reply(body, self._remaining)


def _list(value: object) -> list[object]:
    if not isinstance(value, list):
        message = "expected a list"
        raise TypeError(message)
    return list(value)


def collect(
    budget_limit: int, floor: int = 50, remaining: int | None = 4000
) -> ci_metrics.DayRecord:
    budget = ci_metrics.Budget(budget_limit, floor)
    source = ci_metrics.Metered(RecordedSource(remaining), budget)
    return ci_metrics.collect_day(source, REPO, DAY, budget)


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
        self.assertIn(
            "Merged changes not yet on a host. This needs the workspace's state.py.", text
        )
        self.assertIn("Last restore drill: none stored in the last 30 days.", text)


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


if __name__ == "__main__":
    unittest.main()
