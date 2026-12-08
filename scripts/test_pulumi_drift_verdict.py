#!/usr/bin/env python3
"""Tests for pulumi_drift_verdict: only one input combination is CLEAN, every other is red.

Each test below changes one input from the clean combination. See pulumi_drift_verdict.md.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import pulumi_drift_verdict as verdict

BEFORE = "a" * 64
AFTER = "a" * 64
CHANGED = "b" * 64
ROOT_ONLY = json.dumps({"steps": [{"op": "same", "urn": "urn:x"}], "changeSummary": {"same": 3}})


def preview(*ops: str) -> str:
    return json.dumps({"steps": [{"op": op, "urn": "urn:x"} for op in ops]})


def decide(
    outcome: str = "success",
    text: str | None = ROOT_ONLY,
    has_changes: str = "false",
    before: str = BEFORE,
    after: str = AFTER,
) -> verdict.Verdict:
    return verdict.decide(outcome, text, has_changes, before, after)


class DecideTests(unittest.TestCase):
    def test_the_one_clean_combination_is_clean(self) -> None:
        self.assertEqual(decide().verdict, verdict.CLEAN)

    def test_a_clean_stack_with_a_stack_reference_read_is_clean(self) -> None:
        self.assertEqual(decide(text=preview("same", "read")).verdict, verdict.CLEAN)

    def test_a_failed_preview_is_unreadable_whatever_else_says(self) -> None:
        for outcome in ("failure", "cancelled", "skipped", ""):
            with self.subTest(outcome=outcome):
                self.assertEqual(decide(outcome=outcome).verdict, verdict.UNREADABLE)

    def test_a_missing_or_broken_preview_is_unreadable(self) -> None:
        for text in (None, "", "not json", "[]", "{}", '{"steps": 3}', '{"steps": [3]}', '{"steps": [{}]}'):
            with self.subTest(text=text):
                self.assertEqual(decide(text=text).verdict, verdict.UNREADABLE)

    def test_a_missing_fingerprint_is_unreadable(self) -> None:
        for before, after in (("", AFTER), (BEFORE, ""), ("short", "short"), (verdict.EMPTY_INPUT_HASH,) * 2):
            with self.subTest(before=before, after=after):
                self.assertEqual(decide(before=before, after=after).verdict, verdict.UNREADABLE)

    def test_a_state_that_changed_during_the_check_is_unreadable_even_if_the_preview_is_clean(self) -> None:
        result = decide(after=CHANGED)
        self.assertEqual(result.verdict, verdict.UNREADABLE)
        self.assertEqual(result.reason, verdict.REASON_STATE_CHANGED)

    def test_each_changing_operation_is_drift(self) -> None:
        for op in ("create", "update", "replace", "delete", "create-replacement", "delete-replaced"):
            with self.subTest(op=op):
                result = decide(text=preview("same", op), has_changes="true")
                self.assertEqual(result.verdict, verdict.DRIFT)
                self.assertEqual(result.counts, {op: 1})

    def test_a_clean_verdict_that_contradicts_the_steps_is_drift(self) -> None:
        result = decide(text=preview("same", "update"), has_changes="false")
        self.assertEqual(result.verdict, verdict.DRIFT)
        self.assertEqual(result.reason, verdict.REASON_CONTRADICTION)

    def test_changes_with_no_resource_step_is_drift_and_says_why(self) -> None:
        result = decide(has_changes="true")
        self.assertEqual(result.verdict, verdict.DRIFT)
        self.assertEqual(result.reason, verdict.REASON_NO_STEPS)

    def test_no_verdict_from_plan_has_changes_is_never_clean(self) -> None:
        for value in ("", "maybe", "True", "FALSE"):
            with self.subTest(value=value):
                self.assertEqual(decide(has_changes=value).verdict, verdict.UNREADABLE)

    def test_counts_are_by_operation_and_leave_same_out(self) -> None:
        result = decide(text=preview("same", "update", "update", "delete"), has_changes="true")
        self.assertEqual(result.counts, {"update": 2, "delete": 1})
        self.assertEqual(verdict.format_counts(result.counts), "delete=1 update=2")
        self.assertEqual(verdict.format_counts({}), "none")

    def test_an_odd_operation_name_is_counted_as_other_and_never_printed(self) -> None:
        result = decide(text=preview("update", "Bad Op; rm"), has_changes="true")
        self.assertEqual(result.counts, {"update": 1, "other": 1})


class FilesTests(unittest.TestCase):
    def run_check(self, text: str | None, env: dict[str, str]) -> tuple[int, str, str]:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / "preview.json"
            if text is not None:
                path.write_text(text, encoding="utf-8")
            output, summary = root / "output", root / "summary"
            output.touch()
            summary.touch()
            with mock.patch.dict(os.environ, env, clear=True):
                code = verdict.check("mail", path, output, summary)
            return code, output.read_text(encoding="utf-8"), summary.read_text(encoding="utf-8")

    def good_env(self) -> dict[str, str]:
        return {
            "PREVIEW_OUTCOME": "success",
            "HAS_CHANGES": "false",
            "STATE_BEFORE": BEFORE,
            "STATE_AFTER": AFTER,
        }

    def test_clean_exits_zero_and_writes_the_outputs_and_one_row(self) -> None:
        code, output, summary = self.run_check(ROOT_ONLY, self.good_env())
        self.assertEqual(code, 0)
        self.assertIn("verdict=CLEAN\n", output)
        self.assertIn("counts=none\n", output)
        self.assertIn("| mail | CLEAN | none |", summary)

    def test_drift_exits_one(self) -> None:
        env = dict(self.good_env(), HAS_CHANGES="true")
        code, output, summary = self.run_check(preview("update"), env)
        self.assertEqual(code, 1)
        self.assertIn("verdict=DRIFT\n", output)
        self.assertIn("| mail | DRIFT | update=1 |", summary)

    def test_a_missing_preview_file_is_unreadable_and_exits_one(self) -> None:
        code, output, _ = self.run_check(None, self.good_env())
        self.assertEqual(code, 1)
        self.assertIn("verdict=UNREADABLE\n", output)

    def test_an_empty_environment_is_unreadable(self) -> None:
        code, output, _ = self.run_check(ROOT_ONLY, {})
        self.assertEqual(code, 1)
        self.assertIn("verdict=UNREADABLE\n", output)

    def test_no_resource_name_or_value_reaches_the_summary(self) -> None:
        secret = {"steps": [{"op": "update", "urn": "urn:pulumi:production::p::hcloud:index/server:Server::secret-host-name"}]}
        env = dict(self.good_env(), HAS_CHANGES="true")
        _, output, summary = self.run_check(json.dumps(secret), env)
        for text in (output, summary):
            self.assertNotIn("secret-host-name", text)
            self.assertNotIn("hcloud", text)


class OverviewTests(unittest.TestCase):
    def run_overview(self, env: dict[str, str]) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as folder:
            summary = Path(folder) / "summary"
            summary.touch()
            with mock.patch.dict(os.environ, env, clear=True):
                code = verdict.overview(["mail", "estate"], summary)
            return code, summary.read_text(encoding="utf-8")

    def test_every_stack_clean_exits_zero(self) -> None:
        env = {"MAIL_VERDICT": "CLEAN", "MAIL_COUNTS": "none", "ESTATE_VERDICT": "CLEAN", "ESTATE_COUNTS": "none"}
        code, text = self.run_overview(env)
        self.assertEqual(code, 0)
        self.assertIn("| estate | CLEAN | none |", text)

    def test_one_drift_is_red(self) -> None:
        env = {"MAIL_VERDICT": "CLEAN", "MAIL_COUNTS": "none", "ESTATE_VERDICT": "DRIFT", "ESTATE_COUNTS": "update=1"}
        code, text = self.run_overview(env)
        self.assertEqual(code, 1)
        self.assertIn("| estate | DRIFT | update=1 |", text)

    def test_a_job_with_no_verdict_is_unreadable_and_names_how_it_ended(self) -> None:
        env = {"MAIL_VERDICT": "CLEAN", "MAIL_COUNTS": "none", "ESTATE_RESULT": "skipped"}
        code, text = self.run_overview(env)
        self.assertEqual(code, 1)
        self.assertIn("| estate | UNREADABLE | unknown |", text)
        self.assertIn("(job skipped)", text)

    def test_a_job_output_that_is_not_a_known_form_is_not_printed(self) -> None:
        env = {
            "MAIL_VERDICT": "CLEAN",
            "MAIL_COUNTS": "none | injected",
            "MAIL_RESULT": "weird text",
            "ESTATE_VERDICT": "CLEAN",
            "ESTATE_COUNTS": "none",
        }
        code, text = self.run_overview(env)
        self.assertEqual(code, 0)
        self.assertNotIn("injected", text)
        self.assertIn("| mail | CLEAN | unknown |", text)

    def test_an_unknown_job_result_is_not_printed(self) -> None:
        env = {"MAIL_RESULT": "weird text", "ESTATE_VERDICT": "CLEAN", "ESTATE_COUNTS": "none"}
        _, text = self.run_overview(env)
        self.assertNotIn("weird text", text)
        self.assertIn("(job unknown)", text)


if __name__ == "__main__":
    unittest.main()
