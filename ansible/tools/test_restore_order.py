# ruff: noqa: TRY003
"""Tests for the restore order tool.

The drill: a Professional test tenant listed last in the records is restored first. The window is a
parameter that defaults to 7 days. The ordering test is run against a stand-in that sorts by slug
alone to show it goes red without the rule.
"""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

import restore_order as tool

NOW = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)

RECORDS: list[dict[str, str]] = [
    {"slug": "alpha-essentials", "plan": "Essentials"},
    {"slug": "bravo-essentials", "plan": "essentials"},
    {"slug": "zulu-pro-test", "plan": "Professional"},
    {"slug": "mike-pro", "plan": " PROFESSIONAL "},
]


def dump(slug: str, days_ago: float, key: str | None = None) -> dict[str, str]:
    taken = NOW - timedelta(days=days_ago)
    return {
        "slug": slug,
        "key": key or f"dumps/{slug}/{taken:%Y%m%dT%H%M%SZ}.sql.age",
        "taken_at": taken.isoformat().replace("+00:00", "Z"),
    }


def all_dumps(days_ago: float = 1) -> list[dict[str, str]]:
    return [dump(record["slug"], days_ago) for record in RECORDS]


PlanBuilder = Callable[[Sequence[tool.Tenant], Sequence[tool.Dump], datetime, int], tool.Plan]


def slug_only_plan(
    tenants: Sequence[tool.Tenant], dumps: Sequence[tool.Dump], now: datetime, window_days: int
) -> tool.Plan:
    """A stand-in with the Professional rule removed."""
    plan = tool.build_plan(tenants, dumps, now, window_days)
    return tool.Plan(
        plan.window_days,
        tuple(sorted(plan.steps, key=lambda step: step.tenant.slug)),
        plan.unrestorable,
    )


class OrderTests(unittest.TestCase):
    def order(self, builder: PlanBuilder = tool.build_plan) -> list[str]:
        plan = builder(
            tool.parse_tenants(RECORDS),
            tool.parse_dumps(all_dumps()),
            NOW,
            tool.DEFAULT_WINDOW_DAYS,
        )
        return [step.tenant.slug for step in plan.steps]

    def test_professional_sites_come_first_then_the_rest_by_slug(self) -> None:
        self.assertEqual(
            self.order(),
            ["mike-pro", "zulu-pro-test", "alpha-essentials", "bravo-essentials"],
        )

    def test_the_professional_test_tenant_listed_last_in_the_records_is_still_first_of_its_kind(
        self,
    ) -> None:
        records = [*RECORDS[:2], RECORDS[3], RECORDS[2]]
        plan = tool.build_plan(tool.parse_tenants(records), tool.parse_dumps(all_dumps()), NOW, 7)
        self.assertEqual(plan.steps[0].tenant.slug, "mike-pro")
        self.assertEqual(plan.steps[1].tenant.slug, "zulu-pro-test")

    def test_the_order_does_not_follow_the_input_order(self) -> None:
        forward = tool.build_plan(
            tool.parse_tenants(RECORDS), tool.parse_dumps(all_dumps()), NOW, 7
        )
        backward = tool.build_plan(
            tool.parse_tenants(list(reversed(RECORDS))), tool.parse_dumps(all_dumps()), NOW, 7
        )
        self.assertEqual(forward.steps, backward.steps)

    def test_a_standin_without_the_rule_fails_the_ordering_test(self) -> None:
        self.assertNotEqual(
            self.order(slug_only_plan)[0],
            "mike-pro",
            "the stand-in sorts by slug alone, so Professional is not first",
        )
        self.assertEqual(self.order(slug_only_plan)[0], "alpha-essentials")

    def test_an_unknown_plan_restores_after_professional(self) -> None:
        records = [{"slug": "odd", "plan": "something-new"}, RECORDS[2]]
        plan = tool.build_plan(
            tool.parse_tenants(records),
            tool.parse_dumps([dump("odd", 1), dump("zulu-pro-test", 1)]),
            NOW,
            7,
        )
        self.assertEqual([s.tenant.slug for s in plan.steps], ["zulu-pro-test", "odd"])


class WindowTests(unittest.TestCase):
    def plan(self, days_ago: float, window_days: int | None = None) -> tool.Plan:
        tenants = tool.parse_tenants([RECORDS[2]])
        dumps = tool.parse_dumps([dump("zulu-pro-test", days_ago)])
        if window_days is None:
            return tool.build_plan(tenants, dumps, NOW)
        return tool.build_plan(tenants, dumps, NOW, window_days)

    def test_the_default_window_is_seven_days(self) -> None:
        self.assertEqual(tool.DEFAULT_WINDOW_DAYS, 7)
        self.assertEqual(self.plan(1).window_days, 7)

    def test_a_dump_eight_days_old_is_outside_the_default_window(self) -> None:
        plan = self.plan(8)
        self.assertEqual(plan.steps, ())
        self.assertEqual([row.slug for row in plan.unrestorable], ["zulu-pro-test"])

    def test_the_same_dump_is_inside_a_wider_window_given_as_a_parameter(self) -> None:
        self.assertEqual(len(self.plan(8, window_days=30).steps), 1)
        self.assertEqual(len(self.plan(29, window_days=30).steps), 1)
        self.assertEqual(self.plan(31, window_days=30).steps, ())

    def test_the_edge_of_the_window_is_inside_it(self) -> None:
        self.assertEqual(len(self.plan(7).steps), 1)

    def test_a_dump_dated_after_now_is_never_chosen(self) -> None:
        self.assertEqual(self.plan(-1).steps, ())

    def test_the_newest_dump_in_the_window_is_chosen(self) -> None:
        dumps = tool.parse_dumps(
            [
                dump("zulu-pro-test", 5, "dumps/old.sql.age"),
                dump("zulu-pro-test", 2, "dumps/new.sql.age"),
            ]
        )
        plan = tool.build_plan(tool.parse_tenants([RECORDS[2]]), dumps, NOW)
        self.assertEqual(plan.steps[0].dump.key, "dumps/new.sql.age")

    def test_a_bad_window_is_refused(self) -> None:
        for value in (0, -1, 366, 7.5, True, "7"):
            with self.subTest(value=value), self.assertRaises(tool.RestoreOrderError):
                tool.parse_window_days(value)


class InputTests(unittest.TestCase):
    def test_bad_inputs_are_refused(self) -> None:
        cases: list[tuple[str, Callable[[], object]]] = [
            ("records not a list", lambda: tool.parse_tenants({"slug": "a"})),
            ("row not an object", lambda: tool.parse_tenants(["a"])),
            ("no plan", lambda: tool.parse_tenants([{"slug": "a"}])),
            ("bad slug", lambda: tool.parse_tenants([{"slug": "A b", "plan": "x"}])),
            ("duplicate", lambda: tool.parse_tenants([{"slug": "a", "plan": "x"}] * 2)),
            ("key with dots", lambda: tool.parse_dumps([dump("a", 1, "dumps/../x")])),
            ("absolute key", lambda: tool.parse_dumps([dump("a", 1, "/etc/passwd")])),
            ("key with leading dash", lambda: tool.parse_dumps([dump("a", 1, "-x")])),
            ("key with space", lambda: tool.parse_dumps([dump("a", 1, "dumps/a b")])),
            ("time without zone", lambda: tool.parse_time("2026-12-01T00:00:00")),
            ("time not a time", lambda: tool.parse_time("yesterday")),
        ]
        for name, call in cases:
            with self.subTest(name), self.assertRaises(tool.RestoreOrderError):
                call()

    def test_a_site_with_no_dump_is_listed_not_dropped(self) -> None:
        plan = tool.build_plan(
            tool.parse_tenants(RECORDS), tool.parse_dumps([dump("mike-pro", 1)]), NOW
        )
        self.assertEqual([s.tenant.slug for s in plan.steps], ["mike-pro"])
        self.assertEqual(
            [row.slug for row in plan.unrestorable],
            ["alpha-essentials", "bravo-essentials", "zulu-pro-test"],
        )


class DriveTests(unittest.TestCase):
    def test_sites_are_restored_in_plan_order_and_a_failure_does_not_stop_the_rest(self) -> None:
        plan = tool.build_plan(tool.parse_tenants(RECORDS), tool.parse_dumps(all_dumps()), NOW)
        seen: list[str] = []

        def restore(step: tool.Step) -> None:
            seen.append(step.tenant.slug)
            if step.tenant.slug == "mike-pro":
                raise RuntimeError("secret detail that must not be echoed")

        outcomes = tool.drive(plan, restore)
        self.assertEqual(seen, [s.tenant.slug for s in plan.steps])
        self.assertEqual([o.ok for o in outcomes], [False, True, True, True])
        self.assertNotIn("secret", " ".join(o.detail for o in outcomes))

    def test_the_command_fills_the_slug_and_key_one_word_at_a_time(self) -> None:
        step = tool.build_plan(
            tool.parse_tenants([RECORDS[2]]),
            tool.parse_dumps([dump("zulu-pro-test", 1, "dumps/k.age")]),
            NOW,
        ).steps[0]
        self.assertEqual(
            tool.command_for(["restore", "--site={slug}", "{dump_key}"], step),
            ["restore", "--site=zulu-pro-test", "dumps/k.age"],
        )

    def test_a_tie_on_the_time_goes_to_the_greater_key_whatever_the_listing_order(self) -> None:
        rows = [dump("zulu-pro-test", 2, "dumps/a.age"), dump("zulu-pro-test", 2, "dumps/b.age")]
        tenants = tool.parse_tenants([RECORDS[2]])
        for ordering in (rows, list(reversed(rows))):
            with self.subTest(first=ordering[0]["key"]):
                plan = tool.build_plan(tenants, tool.parse_dumps(ordering), NOW)
                self.assertEqual(plan.steps[0].dump.key, "dumps/b.age")


class CommandRestorerTests(unittest.TestCase):
    def test_the_command_runs_as_an_argument_list_with_no_shell(self) -> None:
        step = tool.build_plan(
            tool.parse_tenants([RECORDS[2]]),
            tool.parse_dumps([dump("zulu-pro-test", 1, "dumps/k.age")]),
            NOW,
        ).steps[0]
        with mock.patch.object(subprocess, "run") as run:
            tool.command_restorer(["restore", "--site={slug}"])(step)
        run.assert_called_once_with(["restore", "--site=zulu-pro-test"], check=True, shell=False)


class CommandLineTests(unittest.TestCase):
    def run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = tool.main(argv)
        return code, out.getvalue(), err.getvalue()

    def files(self, directory: Path, dumps: list[dict[str, str]] | None = None) -> list[str]:
        tenants_file = directory / "tenants.json"
        dumps_file = directory / "dumps.json"
        tenants_file.write_text(json.dumps(RECORDS), encoding="utf-8")
        dumps_file.write_text(json.dumps(all_dumps() if dumps is None else dumps), encoding="utf-8")
        return [
            "--tenants",
            str(tenants_file),
            "--dumps",
            str(dumps_file),
            "--now",
            NOW.isoformat(),
        ]

    def test_plan_prints_the_order_with_the_default_window(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = self.run_cli(["plan", *self.files(Path(tmp))])
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertEqual(lines[0], "restore window: 7 days")
        self.assertTrue(lines[1].startswith("1. mike-pro (professional)"))
        self.assertTrue(lines[2].startswith("2. zulu-pro-test (professional)"))

    def test_plan_takes_the_window_as_a_parameter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            files = self.files(Path(tmp), all_dumps(days_ago=10))
            code_default, out_default, _ = self.run_cli(["plan", *files])
            code_wide, out_wide, _ = self.run_cli(["plan", *files, "--window-days", "14"])
        self.assertEqual(code_default, 1)
        self.assertIn("unrestorable: mike-pro", out_default)
        self.assertEqual(code_wide, 0)
        self.assertIn("restore window: 14 days", out_wide)

    def test_run_without_execute_restores_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "ran"
            command = json.dumps(["touch", str(marker)])
            code, _, _ = self.run_cli(["run", *self.files(Path(tmp)), "--command-json", command])
            self.assertEqual(code, 0)
            self.assertFalse(marker.exists())

    def test_run_with_execute_runs_the_command_once_per_site_in_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "log"
            command = json.dumps(["sh", "-c", 'echo "$0" >> "$1"', "{slug}", str(log)])
            code, out, _ = self.run_cli(
                ["run", *self.files(Path(tmp)), "--command-json", command, "--execute"]
            )
            self.assertEqual(code, 0)
            self.assertEqual(
                log.read_text(encoding="utf-8").split(),
                ["mike-pro", "zulu-pro-test", "alpha-essentials", "bravo-essentials"],
            )
        self.assertIn("mike-pro: ok restored", out)

    def test_run_exits_nonzero_when_a_site_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = self.run_cli(
                [
                    "run",
                    *self.files(Path(tmp)),
                    "--command-json",
                    json.dumps(["false"]),
                    "--execute",
                ]
            )
        self.assertEqual(code, 1)
        self.assertEqual(out.count("FAILED"), 4)

    def test_a_window_outside_the_range_is_refused_at_the_command_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            files = self.files(Path(tmp))
            for value in ("0", "366"):
                with self.subTest(value=value):
                    code, out, err = self.run_cli(["plan", *files, "--window-days", value])
                    self.assertEqual(code, 2)
                    self.assertEqual(out, "")
                    self.assertIn("window_days must be from 1 to 365", err)

    def test_run_needs_a_command_and_a_bad_argument_is_not_echoed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, _, err = self.run_cli(["run", *self.files(Path(tmp)), "--execute"])
            self.assertEqual(code, 2)
            self.assertIn("--command-json", err)
            code, _, err = self.run_cli(["plan", "--sentinel-secret-value"])
            self.assertEqual(code, 2)
            self.assertNotIn("sentinel-secret-value", err)


if __name__ == "__main__":
    unittest.main()
