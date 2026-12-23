#!/usr/bin/env python3
"""Tests for pulumi_drift_verdict: only one input combination is CLEAN, every other is red,
and a stack is SKIPPED only when the guard read the Actions API and found an apply in flight.

The preview shapes here are the engine's: with `--refresh` the root stack is listed twice, a `refresh`
step and then its real step, whose new state holds no outputs (the recorded previews in
pulumi_drift_fixtures are the real shape; the hand-made ones here copy it),
a replace of three steps counted once as `replace`, and a changeSummary that counts only the
logical operations (pkg/resource/deploy/step.go: Create and Delete are not logical when replacing).
Each test below changes one input from the clean combination. See pulumi_drift_verdict.md.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import pulumi_drift_verdict as verdict

BEFORE = "a" * 64
AFTER = "a" * 64
CHANGED = "b" * 64
# The recorded no-op preview of the engine's own probe stack, copied from the plan-has-changes fixture.
REAL_NO_OP = json.dumps(
    {
        "steps": [
            {
                "op": "same",
                "urn": "urn:pulumi:production::planprobe::pulumi:pulumi:Stack::planprobe-production",
                "oldState": {
                    "urn": "urn:pulumi:production::planprobe::pulumi:pulumi:Stack::planprobe-production",
                    "custom": False,
                    "type": "pulumi:pulumi:Stack",
                    "sourcePosition": "project:///Pulumi.yaml#1",
                    "id": "ID",
                    "outputs": {"netId": "stable-output-value"},
                },
                "newState": {
                    "urn": "urn:pulumi:production::planprobe::pulumi:pulumi:Stack::planprobe-production",
                    "custom": False,
                    "type": "pulumi:pulumi:Stack",
                    "sourcePosition": "project:///Pulumi.yaml#9",
                },
            }
        ],
        "duration": 572,
        "changeSummary": {"same": 4},
    }
)
# The same preview with the refresh of its root stack that `--refresh` adds beside the root's own step.
# The recording's previews are that shape; REAL_NO_OP above, taken from a run without --refresh, is not.
REAL_NO_OP_REFRESHED = json.dumps(
    {
        **json.loads(REAL_NO_OP),
        "steps": [{**json.loads(REAL_NO_OP)["steps"][0], "op": "refresh"}, json.loads(REAL_NO_OP)["steps"][0]],
    }
)
NETWORK_URN = "urn:pulumi:production::hetzner-network::pulumi:pulumi:Stack::hetzner-network-production"
ESTATE_URN = "urn:pulumi:production::hetzner-estate::pulumi:pulumi:Stack::hetzner-estate-production"
TENANTS_URN = "urn:pulumi:production::hetzner-tenants::pulumi:pulumi:Stack::hetzner-tenants-production"
RESOURCE_URN = "urn:pulumi:production::example::hcloud:index/example:Example::example-resource"
PROVIDER_URN = "urn:pulumi:production::example::pulumi:providers:hcloud::default_5_0_0"
# The operations changeSummary counts: a step counts only when the engine calls it logical.
LOGICAL = frozenset({"create", "update", "delete", "replace", "import"})


def summarised(ops: list[str] | tuple[str, ...]) -> dict[str, int]:
    """The changeSummary of these steps, as the engine counts them: logical operations only."""
    counts: dict[str, int] = {}
    for op in ops:
        if op in LOGICAL:
            counts[op] = counts.get(op, 0) + 1
    return counts


def root_step(urn: str = NETWORK_URN, ip: str = "10.0.0.1") -> dict[str, object]:
    """The root stack step as the engine writes it: the old state holds the outputs, the new state none."""
    return {
        "op": "same",
        "urn": urn,
        "oldState": {"urn": urn, "custom": False, "type": "pulumi:pulumi:Stack", "outputs": {"ip": ip}},
        "newState": {"urn": urn, "custom": False, "type": "pulumi:pulumi:Stack"},
    }


def root_refresh(ip: str = "10.0.0.1", urn: str = NETWORK_URN) -> dict[str, object]:
    """The root stack's refresh step, which `--refresh` writes beside its real step: the refreshed state
    is both its old and its new state, and it carries the outputs."""
    refreshed = root_step(urn, ip)["oldState"]
    return {"op": "refresh", "urn": urn, "oldState": refreshed, "newState": refreshed}


def preview(*ops: str) -> str:
    steps: list[dict[str, object]] = [root_refresh(), root_step()]
    steps.extend({"op": op, "urn": "urn:x"} for op in ops)
    return json.dumps({"steps": steps, "changeSummary": summarised(ops)})


ROOT_ONLY = json.dumps({"steps": [root_refresh(), root_step()], "changeSummary": {}})


AUTO = object()


def decide(
    outcome: str = "success",
    text: str | None = ROOT_ONLY,
    has_changes: str = "false",
    before: str = BEFORE,
    after: str = AFTER,
    filtered: object = AUTO,
) -> verdict.Verdict:
    """The verdict, with the refresh-free copy the check would build from `text` unless a test gives one
    (None, to test a missing copy)."""
    if filtered is AUTO:
        filtered = verdict.without_refresh(text) if text is not None else None
    return verdict.decide(outcome, text, has_changes, before, after, filtered)


def step(op: str, urn: str, old: dict[str, object] | None = None, new: dict[str, object] | None = None) -> dict[str, object]:
    """A preview step with the fields a `pulumi preview --json` step carries."""
    entry: dict[str, object] = {"op": op, "urn": urn, "provider": PROVIDER_URN}
    if old is not None:
        entry["oldState"] = old
    if new is not None:
        entry["newState"] = new
    return entry


def network_state(ip_range: str = "10.0.0.0/16") -> dict[str, object]:
    return {"type": "hcloud:index/network:Network", "inputs": {"ip_range": ip_range}, "outputs": {"id": "1"}}


def stack_same(ip: str = "10.0.0.1", urn: str = NETWORK_URN) -> dict[str, object]:
    return root_step(urn, ip)


def network_refresh() -> dict[str, object]:
    return step("refresh", RESOURCE_URN, network_state(), network_state())


def preview_with(*steps: dict[str, object]) -> str:
    return json.dumps({"steps": list(steps), "changeSummary": summarised([str(s["op"]) for s in steps])})


def checked(text: str, has_changes: str) -> verdict.Verdict:
    """The verdict for a preview, given plan-has-changes' answer on its refresh-free copy."""
    return decide(text=text, has_changes=has_changes, filtered=verdict.without_refresh(text))


class PinnedHeadlineTests(unittest.TestCase):
    """The not-understood headline this check matches is the pinned plan-has-changes action's own
    HEADLINE_NOT_UNDERSTOOD. Run where the pinned checkout exists (the pulumi-real-preview job sets
    PLAN_HAS_CHANGES_SCRIPT to it); elsewhere it is skipped. A pin bump that renames the headline
    fails here, not silently in the nightly check."""

    def test_the_headline_matches_the_pinned_action(self) -> None:
        path = os.environ.get("PLAN_HAS_CHANGES_SCRIPT", "")
        if not path:
            self.skipTest("PLAN_HAS_CHANGES_SCRIPT is not set: run where the pinned checkout is")
        source = Path(path).read_text(encoding="utf-8")
        found = re.findall(r'^HEADLINE_NOT_UNDERSTOOD = "(.*)"$', source, flags=re.MULTILINE)
        self.assertEqual(found, [verdict.NOT_UNDERSTOOD_HEADLINE], "the pinned plan-has-changes headline changed")


class RefreshStepTests(unittest.TestCase):
    def test_only_refresh_and_same_steps_are_clean(self) -> None:
        result = checked(preview_with(root_refresh(), stack_same(), network_refresh()), "false")
        self.assertEqual(result.verdict, verdict.CLEAN)
        self.assertEqual(result.reason, verdict.REASON_REFRESH_ONLY)

    def test_a_refresh_step_plus_an_update_is_drift(self) -> None:
        update = step("update", RESOURCE_URN, network_state(), network_state("10.1.0.0/16"))
        result = checked(preview_with(root_refresh(), stack_same(), network_refresh(), update), "true")
        self.assertEqual(result.verdict, verdict.DRIFT)
        self.assertEqual(result.reason, verdict.REASON_STEPS)

    def test_a_refresh_step_plus_a_same_step_with_a_difference_is_clean_with_a_note(self) -> None:
        # The engine lists this resource as `same`: no step changes it, so the stack is in step.
        differs = step("same", RESOURCE_URN, network_state("10.0.0.0/16"), network_state("10.1.0.0/16"))
        result = checked(preview_with(root_refresh(), stack_same(), network_refresh(), differs), "true")
        self.assertEqual(result.verdict, verdict.CLEAN)
        self.assertEqual(result.reason, verdict.REASON_NO_STEP_CHANGES)

    def test_refresh_steps_do_not_change_the_answer_of_a_no_op(self) -> None:
        with_refresh = checked(preview_with(root_refresh(), stack_same(), network_refresh()), "true")
        without_refresh = checked(preview_with(root_refresh(), stack_same()), "true")
        self.assertEqual((with_refresh.verdict, with_refresh.reason), (without_refresh.verdict, without_refresh.reason))
        self.assertEqual(with_refresh.verdict, verdict.CLEAN)

    def test_a_refresh_with_no_refresh_free_copy_is_unreadable(self) -> None:
        result = decide(text=preview_with(root_refresh(), stack_same(), network_refresh()), has_changes="false", filtered=None)
        self.assertEqual(result.verdict, verdict.UNREADABLE)
        self.assertEqual(result.reason, verdict.REASON_FILTER_UNREADABLE)

    def test_a_refresh_free_copy_that_still_has_a_refresh_is_unreadable(self) -> None:
        text = preview_with(root_refresh(), stack_same(), network_refresh())
        result = decide(text=text, has_changes="false", filtered=text)
        self.assertEqual(result.verdict, verdict.UNREADABLE)
        self.assertEqual(result.reason, verdict.REASON_FILTER_UNREADABLE)

    def test_a_broken_preview_with_a_refresh_is_unreadable(self) -> None:
        text = preview_with(root_refresh(), stack_same(), network_refresh())
        self.assertEqual(checked("{not json", "false").verdict, verdict.UNREADABLE)
        failed = decide(outcome="failure", text=text, has_changes="false", filtered=verdict.without_refresh(text))
        self.assertEqual((failed.verdict, failed.reason), (verdict.UNREADABLE, verdict.REASON_PREVIEW_FAILED))


class WithoutRefreshTests(unittest.TestCase):
    def test_the_refresh_steps_and_their_count_are_taken_out_and_nothing_else(self) -> None:
        update = step("update", RESOURCE_URN, network_state(), network_state("10.1.0.0/16"))
        data = json.loads(verdict.without_refresh(preview_with(root_refresh(), stack_same(), network_refresh(), update)) or "null")
        self.assertEqual([entry["op"] for entry in data["steps"]], ["same", "update"])
        self.assertEqual(data["changeSummary"], {"update": 1})

    def test_a_text_that_is_not_a_preview_has_no_copy(self) -> None:
        self.assertIsNone(verdict.without_refresh("{"))
        self.assertIsNone(verdict.without_refresh('{"steps": 3}'))


class DecideTests(unittest.TestCase):
    def test_the_one_clean_combination_is_clean(self) -> None:
        self.assertEqual(decide().verdict, verdict.CLEAN)

    def test_a_clean_stack_with_a_stack_reference_read_is_clean(self) -> None:
        self.assertEqual(decide(text=preview("read")).verdict, verdict.CLEAN)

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
        for op in ("create", "update", "replace", "delete", "create-replacement", "delete-replaced", "import", "import-replacement"):
            with self.subTest(op=op):
                result = decide(text=preview(op), has_changes="true")
                self.assertEqual(result.verdict, verdict.DRIFT)

    def test_an_import_is_drift_and_is_named_like_the_others(self) -> None:
        # An import brings a resource under management, so an apply changes the stack: DRIFT, named by its step.
        imported = step("import", RESOURCE_URN, None, network_state())
        result = checked(preview_with(root_refresh(), stack_same(), imported), "true")
        self.assertEqual((result.verdict, result.reason), (verdict.DRIFT, verdict.REASON_STEPS))
        self.assertTrue(result.detail.startswith("import hcloud:index/example:Example example-resource"), result.detail)

    def test_an_import_is_counted_as_logical_so_the_summary_must_count_it(self) -> None:
        imported = step("import", RESOURCE_URN, None, network_state())
        listed = json.dumps({"steps": [root_refresh(), stack_same(), imported], "changeSummary": {"import": 1, "same": 2}})
        self.assertEqual(checked(listed, "true").verdict, verdict.DRIFT)
        missing = json.dumps({"steps": [root_refresh(), stack_same(), imported], "changeSummary": {}})
        self.assertEqual(checked(missing, "true").reason, verdict.REASON_COUNT_MISMATCH)

    def test_a_preview_with_no_refresh_of_its_root_is_unreadable_even_with_no_change(self) -> None:
        # A preview that did not look at the real resources cannot be CLEAN.
        result = checked(preview_with(stack_same()), "false")
        self.assertEqual((result.verdict, result.reason), (verdict.UNREADABLE, verdict.REASON_NO_REFRESH))

    def test_a_clean_verdict_that_contradicts_the_steps_is_drift(self) -> None:
        result = decide(text=preview("update"), has_changes="false")
        self.assertEqual(result.verdict, verdict.DRIFT)
        self.assertEqual(result.reason, verdict.REASON_CONTRADICTION)

    def test_plan_has_changes_alone_is_a_note_not_drift(self) -> None:
        # The steps are the answer. Its reason (here the plan's shape it could not read) is kept as a note.
        result = verdict.decide(
            "success", ROOT_ONLY, "true", BEFORE, AFTER, verdict.without_refresh(ROOT_ONLY),
            note="plan-shape: unrecognised goal key(s): id",
        )
        self.assertEqual(result.verdict, verdict.CLEAN)
        self.assertEqual(result.reason, verdict.REASON_NO_STEP_CHANGES)
        self.assertEqual(result.detail, "plan-has-changes: plan-shape: unrecognised goal key(s): id")

    def test_a_plan_not_understood_is_never_clean_even_with_no_changing_step(self) -> None:
        for stack in ("mail", "dns", "tenants", "estate"):
            with self.subTest(stack=stack):
                result = verdict.decide(
                    "success", ROOT_ONLY, "true", BEFORE, AFTER, verdict.without_refresh(ROOT_ONLY), stack,
                    "plan-shape: unrecognised goal key(s): id", plan_unread=True,
                )
                self.assertEqual(result.verdict, verdict.UNREADABLE)

    def test_a_plan_not_understood_beside_a_listed_change_stays_drift(self) -> None:
        text = preview_with(root_refresh(), root_step(), step("update", RESOURCE_URN))
        result = verdict.decide(
            "success", text, "true", BEFORE, AFTER, verdict.without_refresh(text), "dns",
            "plan-shape: unrecognised goal key(s): id", plan_unread=True,
        )
        self.assertEqual(result.verdict, verdict.DRIFT)

    def test_plan_not_understood_is_read_from_the_summary_headline_only(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            unread = Path(folder) / "unread"
            unread.write_text(
                "Plan not understood, treated as changes: approval required\nplan-shape: unrecognised goal key(s): id\n\n",
                encoding="utf-8",
            )
            changed = Path(folder) / "changed"
            changed.write_text("1 change: approval required\n\n", encoding="utf-8")
            self.assertTrue(verdict.plan_not_understood(str(unread)))
            self.assertFalse(verdict.plan_not_understood(str(changed)))
            self.assertFalse(verdict.plan_not_understood(str(Path(folder) / "missing")))
            self.assertFalse(verdict.plan_not_understood(""))

    def test_no_verdict_from_plan_has_changes_is_never_clean(self) -> None:
        for value in ("", "maybe", "True", "FALSE"):
            for stack in ("mail", "estate"):
                with self.subTest(value=value, stack=stack):
                    result = verdict.decide("success", ROOT_ONLY, value, BEFORE, AFTER, verdict.without_refresh(ROOT_ONLY), stack)
                    self.assertEqual((result.verdict, result.reason), (verdict.UNREADABLE, verdict.REASON_NO_VERDICT))

    def test_a_replace_the_summary_counts_that_no_step_lists_is_unreadable(self) -> None:
        listed = json.dumps({"steps": [root_refresh(), root_step()], "changeSummary": {"replace": 1}})
        result = decide(text=listed, has_changes="false")
        self.assertEqual((result.verdict, result.reason), (verdict.UNREADABLE, verdict.REASON_COUNT_MISMATCH))

    def test_an_unknown_kind_of_step_is_unreadable_and_its_name_is_not_printed(self) -> None:
        for op in ("read-replacement", "discard-replaced", "Bad Op; rm"):
            with self.subTest(op=op):
                result = decide(text=preview(op), has_changes="true")
                self.assertEqual(result.verdict, verdict.UNREADABLE)
                self.assertEqual(result.reason, verdict.REASON_UNKNOWN_STEP)
                self.assertNotIn("rm", result.reason + result.detail)

    def test_a_change_summary_that_does_not_count_the_steps_is_unreadable(self) -> None:
        listed = json.dumps({"steps": [root_refresh(), root_step(),{"op": "update", "urn": "urn:x"}], "changeSummary": {"same": 1}})
        result = decide(text=listed, has_changes="true")
        self.assertEqual((result.verdict, result.reason), (verdict.UNREADABLE, verdict.REASON_COUNT_MISMATCH))

    def test_a_preview_with_no_change_summary_is_unreadable(self) -> None:
        bare = json.dumps({"steps": [root_refresh(), root_step()]})
        self.assertEqual(decide(text=bare, has_changes="false").verdict, verdict.UNREADABLE)

    def test_counts_are_by_operation_and_leave_same_out(self) -> None:
        result = decide(text=preview("update", "update", "delete"), has_changes="true")
        self.assertEqual(result.counts, {"refresh": 1, "update": 2, "delete": 1})
        self.assertEqual(verdict.format_counts(result.counts), "delete=1 refresh=1 update=2")
        self.assertEqual(verdict.format_counts({}), "none")

    def test_an_odd_operation_name_is_counted_as_other_and_never_printed(self) -> None:
        result = decide(text=preview("update", "Bad Op; rm"), has_changes="true")
        self.assertEqual(result.counts, {"refresh": 1, "update": 1, "other": 1})
        self.assertEqual(result.verdict, verdict.UNREADABLE)
        self.assertNotIn("Bad", result.reason + result.detail)

    def test_a_real_replace_is_drift_that_names_its_resource(self) -> None:
        # The engine writes three steps and counts one: replace is logical, create and delete are not when replacing.
        text = json.dumps(
            {
                "steps": [
                    root_refresh(),
                    root_step(),
                    step("create-replacement", RESOURCE_URN, network_state(), network_state("10.1.0.0/16")),
                    step("replace", RESOURCE_URN, network_state(), network_state("10.1.0.0/16")),
                    step("delete-replaced", RESOURCE_URN, network_state(), network_state()),
                ],
                "changeSummary": {"replace": 1},
            }
        )
        result = decide(text=text, has_changes="true")
        self.assertEqual(result.verdict, verdict.DRIFT)
        self.assertEqual(result.reason, verdict.REASON_STEPS)
        self.assertIn("replace hcloud:index/example:Example example-resource (properties: ip_range)", result.detail)

    def test_a_summary_of_a_bool_is_not_a_count(self) -> None:
        text = json.dumps({"steps": [root_refresh(), root_step(),{"op": "update", "urn": "urn:x"}], "changeSummary": {"update": True}})
        result = decide(text=text, has_changes="true")
        self.assertEqual((result.verdict, result.reason), (verdict.UNREADABLE, verdict.REASON_COUNT_MISMATCH))

    def test_an_operation_the_summary_counts_that_is_unknown_is_unreadable(self) -> None:
        text = json.dumps({"steps": [root_refresh(), root_step()], "changeSummary": {"discard": 1}})
        result = decide(text=text, has_changes="false")
        self.assertEqual((result.verdict, result.reason), (verdict.UNREADABLE, verdict.REASON_SUMMARY_UNKNOWN))

    def test_a_preview_with_no_steps_is_unreadable(self) -> None:
        result = decide(text='{"steps": [], "changeSummary": {}}', has_changes="false")
        self.assertEqual((result.verdict, result.reason), (verdict.UNREADABLE, verdict.REASON_NO_ROOT))

    def test_a_preview_with_no_root_stack_step_is_unreadable_even_with_no_change(self) -> None:
        listed = json.dumps({"steps": [{"op": "read", "urn": "urn:x"}], "changeSummary": {}})
        result = decide(text=listed, has_changes="false")
        self.assertEqual((result.verdict, result.reason), (verdict.UNREADABLE, verdict.REASON_NO_ROOT))

    def test_a_preview_with_two_root_stack_steps_is_unreadable(self) -> None:
        listed = json.dumps({"steps": [root_refresh(), root_step(),root_step(ESTATE_URN)], "changeSummary": {}})
        result = decide(text=listed, has_changes="false")
        self.assertEqual((result.verdict, result.reason), (verdict.UNREADABLE, verdict.REASON_NO_ROOT))

    def test_the_real_root_shape_is_one_refresh_beside_one_real_root_step_and_is_clean(self) -> None:
        result = checked(preview_with(root_refresh(), stack_same()), "false")
        self.assertEqual((result.verdict, result.reason), (verdict.CLEAN, verdict.REASON_REFRESH_ONLY))

    def test_a_root_refresh_with_no_real_root_step_is_unreadable(self) -> None:
        result = checked(preview_with(root_refresh()), "false")
        self.assertEqual((result.verdict, result.reason), (verdict.UNREADABLE, verdict.REASON_NO_ROOT))

    def test_two_root_refresh_steps_beside_the_real_root_step_are_unreadable(self) -> None:
        result = checked(preview_with(root_refresh(), root_refresh(), stack_same()), "false")
        self.assertEqual((result.verdict, result.reason), (verdict.UNREADABLE, verdict.REASON_NO_ROOT))

    def test_two_real_root_steps_beside_a_root_refresh_are_unreadable(self) -> None:
        result = checked(preview_with(root_refresh(), stack_same(), stack_same(urn=ESTATE_URN)), "false")
        self.assertEqual((result.verdict, result.reason), (verdict.UNREADABLE, verdict.REASON_NO_ROOT))

    def test_maybe_corrupt_is_unreadable_unless_it_is_absent_or_false(self) -> None:
        for flag in (True, "yes", 1, None):
            with self.subTest(flag=flag):
                text = json.dumps({"steps": [root_refresh(), root_step()], "changeSummary": {}, "maybeCorrupt": flag})
                result = decide(text=text, has_changes="false")
                self.assertEqual((result.verdict, result.reason), (verdict.UNREADABLE, verdict.REASON_CORRUPT))
        self.assertEqual(decide(text=json.dumps({"steps": [root_refresh(), root_step()], "changeSummary": {}, "maybeCorrupt": False}), has_changes="false").verdict, verdict.CLEAN)
        self.assertEqual(decide(text=json.dumps({"steps": [root_refresh(), root_step()], "changeSummary": {}}), has_changes="false").verdict, verdict.CLEAN)


def with_diagnostics(*diagnostics: object, ops: tuple[str, ...] = ()) -> str:
    steps: list[dict[str, object]] = [root_refresh(), root_step()]
    steps.extend({"op": op} for op in ops)
    return json.dumps({"steps": steps, "changeSummary": summarised(ops), "diagnostics": list(diagnostics)})


class DiagnosticsTests(unittest.TestCase):
    def test_an_error_diagnostic_is_unreadable_not_drift_and_says_its_summary(self) -> None:
        text = with_diagnostics({"severity": "error", "message": "failed to read server\ndetail line two"})
        for has_changes in ("true", "false"):
            with self.subTest(has_changes=has_changes):
                result = decide(text=text, has_changes=has_changes)
                self.assertEqual(result.verdict, verdict.UNREADABLE)
                self.assertEqual(result.reason, f"{verdict.REASON_PREVIEW_ERROR}: failed to read server")
                self.assertNotIn("detail line two", result.reason)

    def test_an_error_diagnostic_beside_a_listed_change_is_still_unreadable(self) -> None:
        text = with_diagnostics({"severity": "error", "message": "boom"}, ops=("update",))
        self.assertEqual(decide(text=text, has_changes="true").verdict, verdict.UNREADABLE)

    def test_a_warning_or_info_diagnostic_is_not_an_error(self) -> None:
        text = with_diagnostics({"severity": "warning", "message": "w"}, {"severity": "info", "message": "i"})
        self.assertEqual(decide(text=text).verdict, verdict.CLEAN)

    def test_the_summary_is_one_clean_printable_line(self) -> None:
        raw = "\x1b[31m  error: bad | `x` <b> [y](z) $HOMEé\x07 \x1b[0m\nsecond"
        line = verdict.summary_line(raw)
        self.assertEqual(line, "error: bad ? ?x? ?b? ?y?(z) ?HOME??")
        self.assertNotIn("second", line)
        for char in "|`<>[]$\\&":
            self.assertNotIn(char, line)

    def test_an_output_name_in_a_long_summary_line_is_kept_whole(self) -> None:
        # Three output names of plan-has-changes, each with its kinds, run past the old 120-character cut.
        names = "output(s): hcloud:index/server:Server updates firewall.applyTos old=list new=list; " * 2
        self.assertGreater(len(names), 120)
        self.assertLessEqual(len(names), verdict.SUMMARY_LIMIT)
        self.assertEqual(verdict.summary_line(names), names.strip())

    def test_the_summary_is_cut_and_has_a_fallback(self) -> None:
        self.assertEqual(len(verdict.summary_line("x" * 500)), verdict.SUMMARY_LIMIT)
        for message in (None, 3, "", "\n \n", "\x1b[0m"):
            with self.subTest(message=message):
                self.assertEqual(verdict.summary_line(message), "no message")

    def test_a_reason_with_a_summary_cannot_break_the_job_output(self) -> None:
        text = with_diagnostics({"severity": "error", "message": "a\nverdict=CLEAN"})
        result = decide(text=text)
        self.assertNotIn("\n", result.reason)


class RedactionTests(unittest.TestCase):
    """The first line of a failed preview's error is printed, so it must not carry an address, a mail
    address or a secret. A mail address is one token (its domain is part of it); a secret split by `/`,
    `+` or `=` is one run, not the pieces."""

    def failed(self, message: str) -> str:
        return decide(outcome="failure", text=with_diagnostics({"severity": "error", "message": message})).reason

    def test_a_host_name_and_a_url_are_never_printed(self) -> None:
        for message, leaked in (
            ("failed to reach t-appt1.example.co.uk", "example"),
            ("GET https://secret-host.example.com/path?token=1 failed", "secret-host"),
            ("GET https://secret-host.example.com/path?token=1 failed", "token=1"),
        ):
            with self.subTest(message=message):
                summary = verdict.error_summary({"diagnostics": [{"severity": "error", "message": message}]})
                self.assertIsNotNone(summary)
                self.assertNotIn(leaked, summary or "")

    def test_a_version_number_is_not_a_host_name_and_stays_readable(self) -> None:
        summary = verdict.error_summary({"diagnostics": [{"severity": "error", "message": "needs Pulumi 3.278.0"}]})
        self.assertEqual(summary, "needs Pulumi 3.278.0")

    def test_an_ip_address_is_never_printed(self) -> None:
        reason = self.failed("cannot reach 203.0.113.7 from the edge")
        self.assertNotIn("203.0.113.7", reason)
        self.assertIn("cannot reach", reason)

    def test_an_ipv6_address_is_never_printed(self) -> None:
        self.assertNotIn("2001:db8:85a3::8a2e:370:7334", self.failed("route 2001:db8:85a3::8a2e:370:7334 failed"))

    def test_a_mail_address_is_never_printed_as_a_whole_or_in_part(self) -> None:
        reason = self.failed("cannot mail jo@newsroom.example today")
        self.assertNotIn("jo", reason)
        self.assertNotIn("newsroom", reason)
        self.assertNotIn("example", reason)

    def test_a_secret_with_slashes_is_never_printed(self) -> None:
        secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        reason = self.failed(f"login failed with {secret}")
        self.assertNotIn("bPxRfi", reason)
        self.assertNotIn("K7MDENG", reason)

    def test_a_secret_at_the_end_of_a_long_error_line_is_never_printed(self) -> None:
        # The line is cut at SUMMARY_LIMIT (240) characters: a secret redacted only after the cut would leave its first
        # characters, which are too short to match a run.
        secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        reason = self.failed("step " * 46 + "key " + secret)
        self.assertNotIn(secret[:10], reason)
        self.assertNotIn("wJalrX", reason)

    def test_a_compressed_ipv6_address_is_never_printed(self) -> None:
        for address in ("fe80::1", "2a01::1"):
            with self.subTest(address=address):
                self.assertNotIn(address, self.failed(f"route {address} failed"))

    def test_names_with_a_double_colon_and_no_digit_stay_readable(self) -> None:
        for text in ("a::b", "urn:pulumi:x::y::z", "hcloud:index/server:Server"):
            with self.subTest(text=text):
                self.assertEqual(verdict.redact(text), text)

    def test_an_ordinary_error_line_is_kept(self) -> None:
        self.assertEqual(self.failed("no such stack: production"), f"{verdict.REASON_PREVIEW_FAILED}: no such stack: production")


class FilesTests(unittest.TestCase):
    def run_check(self, text: str | None, env: dict[str, str]) -> tuple[int, str, str]:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / "preview.json"
            filtered = root / "preview-no-refresh.json"
            copy = None
            if text is not None:
                path.write_text(text, encoding="utf-8")
                # The refresh-free copy the workflow's filter step writes beside the preview.
                copy = verdict.without_refresh(text)
                if copy is not None:
                    filtered.write_text(copy, encoding="utf-8")
            output, summary = root / "output", root / "summary"
            output.touch()
            summary.touch()
            with mock.patch.dict(os.environ, env, clear=True):
                code = verdict.check("mail", path, output, summary, filtered if copy is not None else None)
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
        self.assertIn("counts=refresh=1\n", output)
        self.assertIn("| mail | CLEAN | refresh=1 |", summary)

    def test_drift_exits_one(self) -> None:
        env = dict(self.good_env(), HAS_CHANGES="true")
        code, output, summary = self.run_check(preview("update"), env)
        self.assertEqual(code, 1)
        self.assertIn("verdict=DRIFT\n", output)
        self.assertIn("| mail | DRIFT | refresh=1 update=1 |", summary)

    def test_a_missing_preview_file_is_unreadable_and_exits_one(self) -> None:
        code, output, _ = self.run_check(None, self.good_env())
        self.assertEqual(code, 1)
        self.assertIn("verdict=UNREADABLE\n", output)

    def test_an_empty_environment_is_unreadable(self) -> None:
        code, output, _ = self.run_check(ROOT_ONLY, {})
        self.assertEqual(code, 1)
        self.assertIn("verdict=UNREADABLE\n", output)

    def test_an_error_diagnostic_is_unreadable_in_the_outputs_with_its_summary(self) -> None:
        text = with_diagnostics({"severity": "error", "message": "provider said no\nsecret=hunter2"})
        code, output, summary = self.run_check(text, self.good_env())
        self.assertEqual(code, 1)
        self.assertIn("verdict=UNREADABLE\n", output)
        self.assertIn("provider said no", summary)
        self.assertNotIn("hunter2", output + summary)

    def test_a_drift_names_the_resource_and_property_but_no_value_reaches_the_summary(self) -> None:
        update = {
            "op": "update",
            "urn": RESOURCE_URN,
            "oldState": {"inputs": {"example-property": "203.0.113.7"}},
            "newState": {"inputs": {"example-property": "198.51.100.9"}},
        }
        text = json.dumps({"steps": [root_refresh(), root_step(),update], "changeSummary": {"update": 1}})
        _, output, summary = self.run_check(text, dict(self.good_env(), HAS_CHANGES="true"))
        expected = "update hcloud:index/example:Example example-resource (properties: example-property)"
        self.assertIn(expected, summary)
        self.assertIn(expected, output)
        for leaked in ("203.0.113.7", "198.51.100.9"):
            self.assertNotIn(leaked, output + summary)


def recorded(
    counts: dict[str, int], changed: list[dict[str, object]] | None = None, root: str = NETWORK_URN
) -> str:
    """A preview shaped like a recorded run's: the root stack's refresh and its real step, then `counts`
    steps per operation, then the changed steps. changeSummary counts the logical operations only, as the
    engine does."""
    steps: list[dict[str, object]] = [root_refresh(urn=root), root_step(root)]
    for op, n in counts.items():
        for i in range(n):
            steps.append({"op": op, "urn": f"urn:pulumi:production::example::hcloud:index/example:Example::{op}-{i}"})
    steps.extend(changed or [])
    summary = summarised([str(s["op"]) for s in steps])
    return json.dumps({"steps": steps, "changeSummary": summary})


class RecordedRunTests(unittest.TestCase):
    """Shapes of the first red run of branchLeft/shared-infra (run 49140656871), rebuilt from the step
    counts its job logs recorded. The stacks' resources are not named: the logs do not name them."""

    def test_tenants_no_op_whose_plan_is_not_understood_is_unreadable_not_clean(self) -> None:
        # The first red run's shape. plan-has-changes could not read the plan (unknown goal key `id`),
        # so its `true` is not a note: the verdict must not be CLEAN.
        text = recorded({"read": 1, "refresh": 21}, root=TENANTS_URN)
        result = verdict.decide(
            "success", text, "true", BEFORE, AFTER, verdict.without_refresh(text), "tenants",
            "plan-shape: unrecognised goal key(s): id", plan_unread=True,
        )
        self.assertEqual((result.verdict, result.reason), (verdict.UNREADABLE, verdict.REASON_PLAN_NOT_UNDERSTOOD))
        self.assertEqual(result.detail, "plan-has-changes: plan-shape: unrecognised goal key(s): id")

    def test_a_no_op_plan_that_plan_has_changes_read_is_still_clean_with_a_note(self) -> None:
        text = recorded({"read": 1, "refresh": 21}, root=TENANTS_URN)
        result = verdict.decide(
            "success", text, "true", BEFORE, AFTER, verdict.without_refresh(text), "tenants",
            "plan-shape: unrecognised goal key(s): id", plan_unread=False,
        )
        self.assertEqual((result.verdict, result.reason), (verdict.CLEAN, verdict.REASON_NO_STEP_CHANGES))

    def test_estate_with_no_saved_plan_to_name_its_outputs_is_drift(self) -> None:
        # The preview cannot say which output: the new state holds no outputs. Without the saved plan the
        # changed outputs cannot be named, so the stack stays red.
        text = recorded({"read": 1, "refresh": 11}, root=ESTATE_URN)
        result = verdict.decide(
            "success", text, "true", BEFORE, AFTER, verdict.without_refresh(text), "estate", "output-changed",
        )
        self.assertEqual((result.verdict, result.reason), (verdict.DRIFT, verdict.REASON_PLAN_MISSING))
        self.assertEqual(result.detail, "plan-has-changes: output-changed")

    def test_network_no_op_is_clean_even_though_others_read_its_outputs(self) -> None:
        text = recorded({"refresh": 4}, root=NETWORK_URN)
        result = verdict.decide("success", text, "false", BEFORE, AFTER, verdict.without_refresh(text), "network")
        self.assertEqual((result.verdict, result.reason), (verdict.CLEAN, verdict.REASON_REFRESH_ONLY))

    def test_a_real_no_op_preview_without_a_refresh_of_its_root_is_unreadable(self) -> None:
        # The run without --refresh: nothing looked at the resources, so it cannot be CLEAN.
        result = verdict.decide("success", REAL_NO_OP, "false", BEFORE, AFTER, verdict.without_refresh(REAL_NO_OP), "dns")
        self.assertEqual((result.verdict, result.reason), (verdict.UNREADABLE, verdict.REASON_NO_REFRESH))

    def test_a_real_no_op_preview_is_in_step_for_a_stack_nobody_reads(self) -> None:
        result = verdict.decide("success", REAL_NO_OP_REFRESHED, "false", BEFORE, AFTER, verdict.without_refresh(REAL_NO_OP_REFRESHED), "dns")
        self.assertEqual((result.verdict, result.reason), (verdict.CLEAN, verdict.REASON_REFRESH_ONLY))

    def test_a_real_no_op_preview_with_plan_has_changes_true_is_clean_for_a_stack_nobody_reads(self) -> None:
        result = verdict.decide("success", REAL_NO_OP_REFRESHED, "true", BEFORE, AFTER, verdict.without_refresh(REAL_NO_OP_REFRESHED), "tenants", "output-changed")
        self.assertEqual((result.verdict, result.reason), (verdict.CLEAN, verdict.REASON_NO_STEP_CHANGES))

    def test_a_real_no_op_preview_with_plan_has_changes_true_is_drift_for_a_stack_others_read(self) -> None:
        result = verdict.decide("success", REAL_NO_OP_REFRESHED, "true", BEFORE, AFTER, verdict.without_refresh(REAL_NO_OP_REFRESHED), "estate", "output-changed")
        self.assertEqual((result.verdict, result.reason), (verdict.DRIFT, verdict.REASON_PLAN_MISSING))

    def test_a_real_no_op_preview_is_never_drift_for_a_root_output_it_does_not_hold(self) -> None:
        # A new state that holds no outputs must not make every old output read as changed.
        result = verdict.decide("success", REAL_NO_OP_REFRESHED, "false", BEFORE, AFTER, verdict.without_refresh(REAL_NO_OP_REFRESHED), "network")
        self.assertEqual(result.verdict, verdict.CLEAN)

    def test_mail_style_update_is_drift_naming_the_resource_and_the_property(self) -> None:
        update = {
            "op": "update",
            "urn": RESOURCE_URN,
            "oldState": {"inputs": {"example-property": "a"}, "outputs": {"example-output": "x"}},
            "newState": {"inputs": {"example-property": "b"}},
        }
        text = recorded({"read": 2, "refresh": 3}, [update], root=NETWORK_URN)
        result = verdict.decide("success", text, "true", BEFORE, AFTER, verdict.without_refresh(text), "mail")
        self.assertEqual((result.verdict, result.reason), (verdict.DRIFT, verdict.REASON_STEPS))
        self.assertEqual(
            result.detail, "update hcloud:index/example:Example example-resource (properties: example-property)"
        )
        self.assertNotIn("example-output", result.detail)
        self.assertEqual(result.counts, {"read": 2, "refresh": 4, "update": 1})

    def test_dns_failed_preview_says_the_first_line_of_its_error(self) -> None:
        text = with_diagnostics({"severity": "error", "message": "no such stack: production\nsecond line"})
        result = verdict.decide("failure", text, "true", BEFORE, AFTER)
        self.assertEqual(result.verdict, verdict.UNREADABLE)
        self.assertEqual(result.reason, f"{verdict.REASON_PREVIEW_FAILED}: no such stack: production")


REAL_FIXTURES = Path(__file__).resolve().parent / "pulumi_drift_fixtures"
RECORDED_CASES = ("unchanged", "update", "create", "delete", "replace", "output_only", "throws", "behind_back")


def recorded_case(name: str) -> tuple[str, str]:
    """The preview and its refresh-free copy, as the recording job wrote them for one case."""
    folder = REAL_FIXTURES / name
    return (
        (folder / "preview.json").read_text(encoding="utf-8"),
        (folder / "preview-no-refresh.json").read_text(encoding="utf-8"),
    )


class RecordedCaseTests(unittest.TestCase):
    """The eight cases the recording job wrote from a made-up project (pulumi_drift_fixtures), judged as
    the drift check judges them. `production` is read by no other stack; `network` stands in for a stack
    that others read. plan-has-changes' answer is each case's own, as its plan.log recorded it."""

    def judge(self, name: str, outcome: str, has_changes: str, stack: str = "production", note: str = "") -> verdict.Verdict:
        text, _ = recorded_case(name)
        # The judge's own refresh-free copy, which the committed copy must equal as JSON (below).
        return verdict.decide(outcome, text, has_changes, BEFORE, AFTER, verdict.without_refresh(text), stack, note)

    def test_each_recorded_preview_has_one_real_root_step_and_one_refresh_of_it(self) -> None:
        for name in RECORDED_CASES:
            with self.subTest(case=name):
                text, committed_copy = recorded_case(name)
                steps = json.loads(text)["steps"]
                self.assertEqual(len(verdict.root_steps(steps)), 1)
                self.assertEqual(len(verdict.root_refreshes(steps)), 1)
                copy = verdict.without_refresh(text)
                self.assertEqual(json.loads(committed_copy), json.loads(copy or "null"))

    def test_unchanged_is_clean(self) -> None:
        result = self.judge("unchanged", "success", "false")
        self.assertEqual((result.verdict, result.reason), (verdict.CLEAN, verdict.REASON_REFRESH_ONLY))

    def test_update_is_drift_and_names_the_resource_and_what_differs(self) -> None:
        result = self.judge("update", "success", "true")
        self.assertEqual((result.verdict, result.reason), (verdict.DRIFT, verdict.REASON_STEPS))
        self.assertEqual(result.detail, "update pulumi-nodejs:dynamic:Resource a (properties: contents)")

    def test_create_is_drift_and_names_the_resource(self) -> None:
        result = self.judge("create", "success", "true")
        self.assertEqual((result.verdict, result.reason), (verdict.DRIFT, verdict.REASON_STEPS))
        self.assertTrue(result.detail.startswith("create pulumi-nodejs:dynamic:Resource c"), result.detail)

    def test_delete_is_drift_and_names_the_resource(self) -> None:
        result = self.judge("delete", "success", "true")
        self.assertEqual((result.verdict, result.reason), (verdict.DRIFT, verdict.REASON_STEPS))
        self.assertTrue(result.detail.startswith("delete pulumi-nodejs:dynamic:Resource b"), result.detail)

    def test_replace_is_drift_and_is_named_by_its_replace_step(self) -> None:
        result = self.judge("replace", "success", "true")
        self.assertEqual((result.verdict, result.reason), (verdict.DRIFT, verdict.REASON_STEPS))
        self.assertTrue(result.detail.startswith("replace pulumi-nodejs:dynamic:Resource b"), result.detail)
        self.assertEqual(result.counts, {"read": 1, "refresh": 4, "replace": 1})

    def test_output_only_is_clean_with_its_note_for_a_stack_nobody_reads(self) -> None:
        result = self.judge("output_only", "success", "true", note="output-changed")
        self.assertEqual((result.verdict, result.reason), (verdict.CLEAN, verdict.REASON_NO_STEP_CHANGES))
        self.assertEqual(result.detail, "plan-has-changes: output-changed")

    def test_output_only_is_drift_for_a_stack_others_read(self) -> None:
        result = self.judge("output_only", "success", "true", stack="network", note="output-changed")
        self.assertEqual((result.verdict, result.reason), (verdict.DRIFT, verdict.REASON_PLAN_MISSING))

    def test_throws_is_unreadable_with_the_first_line_of_its_error(self) -> None:
        result = self.judge("throws", "failure", "true")
        self.assertEqual(result.verdict, verdict.UNREADABLE)
        self.assertTrue(result.reason.startswith(verdict.REASON_PREVIEW_FAILED + ": error: Running program"), result.reason)

    def test_behind_back_is_drift_and_names_the_resource_it_changed(self) -> None:
        # The change is in the outputs, and the engine's new state holds none: no property can be named.
        result = self.judge("behind_back", "success", "true")
        self.assertEqual((result.verdict, result.reason), (verdict.DRIFT, verdict.REASON_STEPS))
        self.assertEqual(result.detail, "update pulumi-nodejs:dynamic:Resource a")


class FragmentTests(unittest.TestCase):
    """A preview cut short, or empty, is never read as clean."""

    def test_a_cut_preview_is_unreadable(self) -> None:
        for text in ('{"steps": [{"op": "same"', "", "   "):
            with self.subTest(text=text):
                self.assertEqual(decide(text=text, has_changes="false").verdict, verdict.UNREADABLE)

    def test_a_cut_steps_list_whose_summary_still_lists_the_change_is_unreadable(self) -> None:
        cut = json.dumps({"steps": [root_refresh(), root_step()], "changeSummary": {"update": 1}})
        result = decide(text=cut, has_changes="false")
        self.assertEqual((result.verdict, result.reason), (verdict.UNREADABLE, verdict.REASON_COUNT_MISMATCH))


class DetailTests(unittest.TestCase):
    def test_a_name_is_printed_plain_and_cannot_break_a_table_or_a_link(self) -> None:
        name = verdict.name_text("evil|name`x`[y](z)$&<b>")
        for char in "|`[]()$&<>":
            self.assertNotIn(char, name)

    def test_a_token_shaped_name_is_never_printed(self) -> None:
        self.assertIn("?", verdict.name_text("ghp" + "a1" * 12))
        self.assertNotIn("a1a1a1", verdict.name_text("ghp" + "a1" * 12))

    def test_a_long_name_is_cut(self) -> None:
        self.assertEqual(len(verdict.name_text("x" * 300)), verdict.NAME_LIMIT)

    def test_table_text_is_one_cut_line_with_no_table_or_link_character(self) -> None:
        text = verdict.table_text("a\nb | `c` <d> [e] $f & g\\h", 200)
        self.assertNotIn("\n", text)
        for char in "|`<>[]$&\\":
            self.assertNotIn(char, text)
        self.assertEqual(len(verdict.table_text("y" * 900, verdict.DETAIL_LIMIT)), verdict.DETAIL_LIMIT)

    def test_an_unreadable_urn_is_printed_as_question_marks(self) -> None:
        changed = [{"op": "update", "urn": "junk"}]
        text = recorded({}, changed)
        result = verdict.decide("success", text, "true", BEFORE, AFTER, verdict.without_refresh(text))
        self.assertEqual(result.detail, "update ? ?")

    def test_plan_note_is_the_last_line_of_the_action_summary(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            summary = Path(folder) / "summary"
            summary.write_text("Plan not understood\nplan-shape: unrecognised goal key(s): id\n", encoding="utf-8")
            self.assertEqual(verdict.plan_note(str(summary)), "plan-shape: unrecognised goal key(s): id")
            self.assertEqual(verdict.plan_note(str(Path(folder) / "missing")), "")
            self.assertEqual(verdict.plan_note(""), "")


# A StackReference assigned to a name, and a read of one of its outputs by name. Every such read is matched;
# a call that does not match (a name that is not a string literal, a reader of an unknown reference) is a problem.
STACK_REF_DECL = re.compile(r"(\w+)\s*=\s*new pulumi\.StackReference\(\s*['\"]organization/([\w-]+)/production['\"]")
STACK_REF_ANY = re.compile(r"new pulumi\.StackReference\(")
OUTPUT_READ = re.compile(r"(\w+)\s*\.\s*(?:requireOutput|getOutput)\(\s*['\"]([^'\"]+)['\"]")
OUTPUT_CALL = re.compile(r"\.\s*(?:requireOutput|getOutput)\(")


def readers_in(text: str) -> tuple[set[tuple[str, str]], list[str]]:
    """The (stack project, output name) pairs that `text` reads through a StackReference, and the problems:
    a reference or a read this cannot parse."""
    refs = {var: project for var, project in STACK_REF_DECL.findall(text)}
    pairs: set[tuple[str, str]] = set()
    problems: list[str] = []
    if len(STACK_REF_ANY.findall(text)) != len(refs):
        problems.append("a StackReference that is not a plain `const` of an organization stack")
    reads = OUTPUT_READ.findall(text)
    if len(OUTPUT_CALL.findall(text)) != len(reads):
        problems.append("a requireOutput/getOutput call whose output name is not a string literal")
    for var, name in reads:
        if var not in refs:
            problems.append(f"a read of {name} through {var}, which is not a StackReference")
        else:
            pairs.add((refs[var], name))
    return pairs, problems


def production_sources() -> dict[str, str]:
    """The program sources of hetzner/ and mail/ (not their tests, fixtures or scanners), by path."""
    root = Path(__file__).resolve().parent.parent
    found: dict[str, str] = {}
    for folder in ("hetzner", "mail"):
        for path in sorted((root / folder).rglob("*.ts")):
            if "node_modules" in path.parts or path.name.endswith((".test.ts", ".fixtures.ts", ".scan.ts")):
                continue
            found[str(path.relative_to(root))] = path.read_text(encoding="utf-8")
    return found


class ConsumedOutputTests(unittest.TestCase):
    def test_the_sources_are_found(self) -> None:
        sources = production_sources()
        self.assertIn("hetzner/estate.ts", sources)
        self.assertIn("mail/firewall.ts", sources)

    def test_every_reader_in_the_sources_is_parsed(self) -> None:
        for path, text in production_sources().items():
            with self.subTest(file=path):
                _pairs, problems = readers_in(text)
                self.assertEqual(problems, [])

    def here_reads(self) -> set[tuple[str, str]]:
        pairs: set[tuple[str, str]] = set()
        for text in production_sources().values():
            found, _problems = readers_in(text)
            pairs |= found
        return pairs

    def test_every_output_read_here_is_in_the_set_kept_for_this_repository(self) -> None:
        # Every stack whose program is in this repository, not only those already in the set: a first reader of
        # a new stack must add it. A read of another repository's stack (mail/firewall.ts reads app1PublicIpv4
        # from ghost-platform's hosts stack) is out of reach: no drift check here sees that stack's outputs.
        root = Path(__file__).resolve().parent.parent
        files = [path for folder in ("hetzner", "mail") for path in (root / folder).rglob("Pulumi.yaml") if "node_modules" not in path.parts]
        ours = {found for path in files for found in re.findall(r"^name: (\S+)", path.read_text(encoding="utf-8"), re.MULTILINE)}
        self.assertIn("branchleft-hetzner-estate", ours)
        self.assertIn("branchleft-mail", ours)
        for project, name in sorted(self.here_reads()):
            if project not in ours:
                continue
            with self.subTest(project=project, name=name):
                stack = project.removeprefix("branchleft-").removeprefix("hetzner-")
                self.assertIn(name, verdict.CONSUMED_HERE.get(stack, frozenset()))

    def test_the_set_kept_for_this_repository_names_nothing_unread_here(self) -> None:
        pairs = self.here_reads()
        for stack, names in sorted(verdict.CONSUMED_HERE.items()):
            with self.subTest(stack=stack):
                read = {name for project, name in pairs if project == f"branchleft-hetzner-{stack}"}
                self.assertFalse(names - read, f"in the set but read by nobody here: {sorted(names - read)}")

    def test_every_name_in_either_set_is_exported_by_its_stack_program(self) -> None:
        # The network stack's program is hetzner/index.ts (hetzner/Pulumi.yaml has no `main:`); the estate's
        # is hetzner/estate.ts (hetzner/estate/Pulumi.yaml, `main: ../estate.ts`).
        root = Path(__file__).resolve().parent.parent
        programs = {"network": "hetzner/index.ts", "estate": "hetzner/estate.ts"}
        for stack, names in sorted(verdict.CONSUMED_OUTPUTS.items()):
            exported = set(re.findall(r"^export const (\w+)", (root / programs[stack]).read_text(encoding="utf-8"), re.MULTILINE))
            with self.subTest(stack=stack):
                self.assertFalse(names - exported, f"not exported by {programs[stack]}: {sorted(names - exported)}")

    def test_a_reader_the_parser_cannot_read_is_a_problem(self) -> None:
        _pairs, problems = readers_in("const x = new pulumi.StackReference('organization/p/production');\n"
                                      "const y = x.requireOutput(name);\n")
        self.assertTrue(problems)
        _pairs, problems = readers_in("const y = other.requireOutput('edge1PublicIpv4');\n")
        self.assertTrue(problems)


def saved_plan(root: str, adds: tuple[str, ...] = (), updates: tuple[str, ...] = (), deletes: tuple[str, ...] = ()) -> dict[str, object]:
    """A saved update plan whose root stack lists these outputs as changed, with values that must never be printed."""
    diff = {
        "adds": {name: {"value": "SECRET-VALUE-A"} for name in adds},
        "updates": {name: {"old": "SECRET-VALUE-B", "new": "SECRET-VALUE-C"} for name in updates},
        "deletes": list(deletes),
    }
    return {"resourcePlans": {root: {"goal": {"outputDiff": diff}}}}


class PlanOutputsTests(unittest.TestCase):
    def read(self, document: object | None = None, raw: str | None = None) -> verdict.PlanOutputs:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "preview-plan.json"
            if raw is not None:
                path.write_text(raw, encoding="utf-8")
            elif document is not None:
                path.write_text(json.dumps(document), encoding="utf-8")
            return verdict.plan_outputs(path)

    def judge(self, plan: verdict.PlanOutputs, stack: str = "estate") -> verdict.Verdict:
        root = NETWORK_URN if stack == "network" else ESTATE_URN
        text = recorded({"read": 1, "refresh": 11}, root=root)
        return verdict.decide(
            "success", text, "true", BEFORE, AFTER, verdict.without_refresh(text), stack, "output-changed", plan=plan,
        )

    def test_edge1_and_ops1_changed_is_clean_and_both_names_are_printed(self) -> None:
        result = self.judge(self.read(saved_plan(ESTATE_URN, updates=("edge1", "ops1"))))
        self.assertEqual((result.verdict, result.reason), (verdict.CLEAN, verdict.REASON_NO_STEP_CHANGES))
        self.assertIn("changed outputs: edge1, ops1", result.detail)
        self.assertIn("no other stack reads them", result.detail)

    def test_edge1PublicIpv4_changed_is_drift_and_names_it(self) -> None:
        result = self.judge(self.read(saved_plan(ESTATE_URN, updates=("edge1PublicIpv4",))))
        self.assertEqual(result.verdict, verdict.DRIFT)
        self.assertTrue(result.reason.startswith(verdict.REASON_CONSUMED_CHANGED), result.reason)
        self.assertTrue(result.reason.endswith("edge1PublicIpv4"), result.reason)

    def test_both_changed_is_drift_and_the_reason_names_only_the_read_one(self) -> None:
        result = self.judge(self.read(saved_plan(ESTATE_URN, updates=("edge1", "edge1PublicIpv4"))))
        self.assertEqual(result.verdict, verdict.DRIFT)
        self.assertTrue(result.reason.endswith("edge1PublicIpv4"), result.reason)

    def test_a_consumed_output_removed_is_drift(self) -> None:
        result = self.judge(self.read(saved_plan(ESTATE_URN, deletes=("edge1PublicIpv4",))))
        self.assertEqual(result.verdict, verdict.DRIFT)
        self.assertIn("edge1PublicIpv4", result.reason)

    def test_estateLocation_changed_is_drift_and_named(self) -> None:
        # Read by ghost-platform's infra stack, not by this repository: it is in the joined map all the same.
        result = self.judge(self.read(saved_plan(ESTATE_URN, updates=("estateLocation",))))
        self.assertEqual(result.verdict, verdict.DRIFT)
        self.assertTrue(result.reason.endswith("estateLocation"), result.reason)

    def test_network_consumed_output_added_is_drift_and_other_network_outputs_are_clean(self) -> None:
        self.assertEqual(self.judge(self.read(saved_plan(NETWORK_URN, adds=("networkId",))), "network").verdict, verdict.DRIFT)
        self.assertEqual(self.judge(self.read(saved_plan(NETWORK_URN, updates=("other",))), "network").verdict, verdict.CLEAN)

    def test_no_saved_plan_is_drift(self) -> None:
        self.assertEqual(self.judge(self.read()).reason, verdict.REASON_PLAN_MISSING)
        self.assertEqual(self.judge(verdict.PlanOutputs()).reason, verdict.REASON_PLAN_MISSING)

    def test_a_broken_plan_is_drift(self) -> None:
        self.assertEqual(self.judge(self.read(raw="{not json")).reason, verdict.REASON_PLAN_MISSING)

    def test_a_plan_of_a_shape_not_known_is_drift(self) -> None:
        self.assertEqual(self.judge(self.read({"nope": 1})).reason, verdict.REASON_PLAN_SHAPE)
        bad_diff = {"resourcePlans": {ESTATE_URN: {"goal": {"outputDiff": []}}}}
        self.assertEqual(self.judge(self.read(bad_diff)).reason, verdict.REASON_PLAN_SHAPE)
        odd_delete = {"resourcePlans": {ESTATE_URN: {"goal": {"outputDiff": {"deletes": [1]}}}}}
        self.assertEqual(self.judge(self.read(odd_delete)).reason, verdict.REASON_PLAN_SHAPE)
        entry = {"goal": {"outputDiff": {"adds": {"unread": "x"}}}}
        two_roots = {"resourcePlans": {ESTATE_URN: entry, f"{ESTATE_URN}-second": entry}}
        self.assertEqual(self.judge(self.read(two_roots)).reason, verdict.REASON_PLAN_SHAPE)

    def test_a_plan_listing_no_changed_output_is_drift(self) -> None:
        result = self.judge(self.read(saved_plan(ESTATE_URN)))
        self.assertEqual((result.verdict, result.reason), (verdict.DRIFT, verdict.REASON_PLAN_NO_OUTPUTS))

    def test_no_value_from_the_plan_is_printed(self) -> None:
        for result in (
            self.judge(self.read(saved_plan(ESTATE_URN, updates=("edge1", "ops1")))),
            self.judge(self.read(saved_plan(ESTATE_URN, adds=("edge1PublicIpv4",)))),
        ):
            with self.subTest(verdict=result.verdict):
                printed = result.reason + result.detail
                self.assertNotIn("SECRET-VALUE", printed)


class OverviewReasonTests(unittest.TestCase):
    def test_a_drift_row_names_its_reason_and_what_it_is_about(self) -> None:
        row = verdict.overview_row(
            verdict.PROCEED, "", verdict.DRIFT, "update=1", "success", "", "",
            verdict.REASON_STEPS, "update hcloud:index/example:Example example-resource (properties: example-property)",
        )
        self.assertEqual(row[0], verdict.DRIFT)
        self.assertIn("(properties: example-property)", row[2])

    def test_a_drift_row_for_an_unnamed_plan_says_why(self) -> None:
        row = verdict.overview_row(
            verdict.PROCEED, "", verdict.DRIFT, "none", "success", "", "", verdict.REASON_PLAN_MISSING, "",
        )
        self.assertIn("missing or unreadable", row[2])

    def test_a_detail_cannot_break_the_row(self) -> None:
        row = verdict.overview_row(verdict.PROCEED, "", verdict.DRIFT, "update=1", "success", "", "", "r", "a | b")
        self.assertNotIn("|", row[2])


MAIL_APPLY = verdict.APPLY_JOB_NAMES["mail"]
TENANTS_APPLY = verdict.APPLY_JOB_NAMES["tenants"]


def active(workflow: str, run_id: int, name: str, status: str) -> verdict.ActiveRun:
    return verdict.ActiveRun(workflow, run_id, ((name, status), ("Test (scripts)", "completed")))


class GuardDecisionTests(unittest.TestCase):
    def test_no_run_in_flight_proceeds(self) -> None:
        for stack in verdict.APPLY_JOB_NAMES:
            with self.subTest(stack=stack):
                self.assertEqual(verdict.guard_decision(stack, []), verdict.Guard(verdict.PROCEED))

    def test_an_api_error_is_unreadable_never_skipped(self) -> None:
        for stack in verdict.APPLY_JOB_NAMES:
            with self.subTest(stack=stack):
                self.assertEqual(verdict.guard_decision(stack, None), verdict.Guard(verdict.UNREAD))

    def test_only_an_apply_in_progress_defers(self) -> None:
        found = verdict.guard_decision("mail", [active("ci.yml", 7, MAIL_APPLY, "in_progress")])
        self.assertEqual(found, verdict.Guard(verdict.DEFER, "ci.yml", 7))

    def test_an_apply_queued_or_waiting_for_approval_does_not_defer(self) -> None:
        for status in ("queued", "waiting", "pending", "requested"):
            with self.subTest(status=status):
                found = verdict.guard_decision("mail", [active("ci.yml", 7, MAIL_APPLY, status)])
                self.assertEqual(found.state, verdict.PROCEED)

    def test_a_run_waiting_for_the_mail_approval_does_not_defer_the_mail_check(self) -> None:
        waiting = active("ci.yml", 48013878897, MAIL_APPLY, "waiting")
        self.assertEqual(verdict.guard_decision("mail", [waiting]), verdict.Guard(verdict.PROCEED))

    def test_a_completed_apply_does_not_defer(self) -> None:
        found = verdict.guard_decision("mail", [active("ci.yml", 7, MAIL_APPLY, "completed")])
        self.assertEqual(found.state, verdict.PROCEED)

    def test_another_stacks_apply_in_flight_does_not_defer(self) -> None:
        other = verdict.APPLY_JOB_NAMES["dns"]
        run_in_flight = verdict.ActiveRun("ci.yml", 7, ((other, "in_progress"), (MAIL_APPLY, "completed")))
        self.assertEqual(verdict.guard_decision("mail", [run_in_flight]).state, verdict.PROCEED)
        self.assertEqual(verdict.guard_decision("dns", [run_in_flight]).state, verdict.DEFER)

    def test_an_active_run_with_no_apply_job_in_progress_does_not_defer(self) -> None:
        bare = verdict.ActiveRun("ci.yml", 9, (("Test (scripts)", "in_progress"),))
        self.assertEqual(verdict.guard_decision("estate", [bare]).state, verdict.PROCEED)
        self.assertEqual(verdict.guard_decision("estate", [verdict.ActiveRun("ci.yml", 9, ())]).state, verdict.PROCEED)

    def test_the_tenants_dispatch_workflows_defer_only_the_tenants_stack(self) -> None:
        preview_run = active("tenants-preview.yml", 11, TENANTS_APPLY, "in_progress")
        rewrap_run = active("tenants-state-rewrap.yml", 12, verdict.REWRAP_JOB_NAME, "in_progress")
        self.assertEqual(verdict.guard_decision("tenants", [preview_run]), verdict.Guard(verdict.DEFER, "tenants-preview.yml", 11))
        self.assertEqual(verdict.guard_decision("tenants", [rewrap_run]), verdict.Guard(verdict.DEFER, "tenants-state-rewrap.yml", 12))
        for stack in ("mail", "network", "estate", "dns"):
            with self.subTest(stack=stack):
                self.assertEqual(verdict.guard_decision(stack, [preview_run, rewrap_run]).state, verdict.PROCEED)

    def test_the_read_only_inspect_job_of_the_rewrap_does_not_defer(self) -> None:
        inspect = verdict.ActiveRun(
            "tenants-state-rewrap.yml", 12, (("Inspect the tenants state (read only)", "in_progress"), (verdict.REWRAP_JOB_NAME, "completed"))
        )
        self.assertEqual(verdict.guard_decision("tenants", [inspect]).state, verdict.PROCEED)

    def test_the_lowest_run_id_is_named_so_the_answer_does_not_depend_on_order(self) -> None:
        runs = [active("ci.yml", 30, MAIL_APPLY, "in_progress"), active("ci.yml", 20, MAIL_APPLY, "in_progress")]
        self.assertEqual(verdict.guard_decision("mail", runs).run_id, 20)
        self.assertEqual(verdict.guard_decision("mail", list(reversed(runs))).run_id, 20)


class FakeApi:
    """GetJson over a fixed table of answers; a path not in the table raises ApiError."""

    def __init__(self, answers: dict[str, object]) -> None:
        self.answers = answers
        self.paths: list[str] = []

    def __call__(self, path: str) -> object:
        self.paths.append(path)
        if path not in self.answers:
            raise verdict.ApiError("no answer")
        answer = self.answers[path]
        if isinstance(answer, Exception):
            raise answer
        return answer


REPO = "branchLeft/shared-infra"


def runs_path(workflow: str, status: str) -> str:
    event = verdict.WORKFLOW_EVENTS[workflow]
    return f"repos/{REPO}/actions/workflows/{workflow}/runs?status={status}&per_page=100" + (f"&event={event}" if event else "")


def jobs_path(run_id: int) -> str:
    return f"repos/{REPO}/actions/runs/{run_id}/jobs?per_page=100"


def quiet_answers() -> dict[str, object]:
    answers: dict[str, object] = {}
    for workflow in verdict.WORKFLOW_EVENTS:
        for status in verdict.ACTIVE_STATUSES:
            answers[runs_path(workflow, status)] = {"total_count": 0, "workflow_runs": []}
    return answers


def with_run(answers: dict[str, object], workflow: str, status: str, run_id: int, name: str, job_status: str) -> dict[str, object]:
    """One active run. A ci.yml run lists every stack's apply job, the others skipped (completed)."""
    answers[runs_path(workflow, status)] = {"total_count": 1, "workflow_runs": [{"id": run_id}]}
    listed = [{"name": name, "status": job_status}]
    if workflow == "ci.yml":
        listed += [
            {"name": other, "status": "completed"} for other in verdict.APPLY_JOB_NAMES.values() if other != name
        ]
    answers[jobs_path(run_id)] = {"total_count": len(listed), "jobs": listed}
    return answers


ALL_STACKS = list(verdict.APPLY_JOB_NAMES)


class GuardFetchTests(unittest.TestCase):
    def test_nothing_in_flight_proceeds_for_every_stack(self) -> None:
        answers = verdict.guard_all(REPO, ALL_STACKS, FakeApi(quiet_answers()))
        self.assertEqual({s: a.state for s, a in answers.items()}, {s: verdict.PROCEED for s in ALL_STACKS})

    def test_a_waiting_apply_found_defers_only_its_stack(self) -> None:
        answers = with_run(quiet_answers(), "ci.yml", "in_progress", 555, verdict.APPLY_JOB_NAMES["dns"], "in_progress")
        found = verdict.guard_all(REPO, ALL_STACKS, FakeApi(answers))
        self.assertEqual(found["dns"], verdict.Guard(verdict.DEFER, "ci.yml", 555))
        self.assertEqual([s for s, a in found.items() if a.state != verdict.PROCEED], ["dns"])

    def test_ci_is_read_for_pushes_only(self) -> None:
        api = FakeApi(quiet_answers())
        verdict.guard_all(REPO, ["mail"], api)
        self.assertTrue(all("&event=push" in p for p in api.paths))
        self.assertEqual(len(api.paths), 3)

    def test_a_tenants_dispatch_apply_found_defers_tenants(self) -> None:
        answers = with_run(quiet_answers(), "tenants-preview.yml", "in_progress", 66, TENANTS_APPLY, "in_progress")
        found = verdict.guard_all(REPO, ALL_STACKS, FakeApi(answers))
        self.assertEqual(found["tenants"], verdict.Guard(verdict.DEFER, "tenants-preview.yml", 66))

    def test_a_failed_runs_read_is_unreadable_for_the_stacks_that_watch_it(self) -> None:
        answers = quiet_answers()
        del answers[runs_path("ci.yml", "waiting")]
        found = verdict.guard_all(REPO, ALL_STACKS, FakeApi(answers))
        self.assertEqual({s: a.state for s, a in found.items()}, {s: verdict.UNREAD for s in ALL_STACKS})

    def test_a_failed_read_of_a_tenants_workflow_is_unreadable_for_tenants_only(self) -> None:
        answers = quiet_answers()
        del answers[runs_path("tenants-state-rewrap.yml", "in_progress")]
        found = verdict.guard_all(REPO, ALL_STACKS, FakeApi(answers))
        self.assertEqual(found["tenants"].state, verdict.UNREAD)
        self.assertEqual(found["mail"].state, verdict.PROCEED)

    def test_a_failed_read_beats_a_run_found_elsewhere(self) -> None:
        # ci.yml shows an apply in flight for tenants, but the rewrap read failed: never SKIPPED.
        answers = with_run(quiet_answers(), "ci.yml", "waiting", 5, TENANTS_APPLY, "waiting")
        del answers[runs_path("tenants-state-rewrap.yml", "queued")]
        found = verdict.guard_all(REPO, ALL_STACKS, FakeApi(answers))
        self.assertEqual(found["tenants"].state, verdict.UNREAD)

    def test_a_failed_jobs_read_is_unreadable(self) -> None:
        answers = quiet_answers()
        answers[runs_path("ci.yml", "queued")] = {"total_count": 1, "workflow_runs": [{"id": 8}]}
        found = verdict.guard_all(REPO, ["mail"], FakeApi(answers))
        self.assertEqual(found["mail"].state, verdict.UNREAD)

    def test_an_error_object_in_place_of_an_answer_is_unreadable(self) -> None:
        answers = quiet_answers()
        answers[runs_path("ci.yml", "queued")] = verdict.ApiError("403")
        self.assertEqual(verdict.guard_all(REPO, ["mail"], FakeApi(answers))["mail"].state, verdict.UNREAD)

    def test_a_page_that_is_not_whole_is_unreadable(self) -> None:
        bad_pages: list[object] = [
            None,
            [],
            {},
            {"total_count": 2, "workflow_runs": [{"id": 1}]},
            {"total_count": "1", "workflow_runs": [{"id": 1}]},
            {"total_count": True, "workflow_runs": [{"id": 1}]},
            {"total_count": 1, "workflow_runs": [3]},
            {"total_count": 1, "workflow_runs": [{"id": "x"}]},
            {"total_count": 1, "workflow_runs": [{}]},
        ]
        for page in bad_pages:
            with self.subTest(page=page):
                answers = quiet_answers()
                answers[runs_path("ci.yml", "queued")] = page
                self.assertEqual(verdict.guard_all(REPO, ["mail"], FakeApi(answers))["mail"].state, verdict.UNREAD)

    def test_a_jobs_page_that_is_not_whole_or_has_no_name_is_unreadable(self) -> None:
        for jobs_page in (
            {"total_count": 150, "jobs": [{"name": "a", "status": "completed"}]},
            {"total_count": 1, "jobs": [{"status": "completed"}]},
            {"total_count": 1, "jobs": [{"name": "a"}]},
            {"total_count": 1},
        ):
            with self.subTest(page=jobs_page):
                answers = with_run(quiet_answers(), "ci.yml", "queued", 8, "x", "queued")
                answers[jobs_path(8)] = jobs_page
                self.assertEqual(verdict.guard_all(REPO, ["mail"], FakeApi(answers))["mail"].state, verdict.UNREAD)

    def test_a_run_seen_under_two_statuses_is_read_once(self) -> None:
        answers = with_run(quiet_answers(), "ci.yml", "queued", 3, MAIL_APPLY, "queued")
        answers[runs_path("ci.yml", "in_progress")] = {"total_count": 1, "workflow_runs": [{"id": 3}]}
        api = FakeApi(answers)
        verdict.guard_all(REPO, ["mail"], api)
        self.assertEqual(api.paths.count(jobs_path(3)), 1)

    def test_the_guard_command_writes_one_state_and_one_run_per_stack(self) -> None:
        answers = with_run(quiet_answers(), "ci.yml", "in_progress", 555, verdict.APPLY_JOB_NAMES["dns"], "in_progress")
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "output"
            output.touch()
            with mock.patch.object(verdict, "gh_json", FakeApi(answers)):
                code = verdict.guard(REPO, ["mail", "dns"], output)
            text = output.read_text(encoding="utf-8")
        self.assertEqual(code, 0)
        self.assertEqual(
            text, "mail=proceed\nmail_run=\nmail_reason=\ndns=skipped\ndns_run=ci.yml:555\ndns_reason=\n"
        )


class OverviewTests(unittest.TestCase):
    def run_overview(self, env: dict[str, str]) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as folder:
            summary = Path(folder) / "summary"
            summary.touch()
            with mock.patch.dict(os.environ, env, clear=True):
                code = verdict.overview(["mail", "estate"], summary)
            return code, summary.read_text(encoding="utf-8")

    @staticmethod
    def stack(name: str, **values: str) -> dict[str, str]:
        key = name.upper()
        found = {f"{key}_GUARD": "proceed", f"{key}_VERDICT": "CLEAN", f"{key}_COUNTS": "none"}
        for suffix, value in values.items():
            found[f"{key}_{suffix.upper()}"] = value
        return found

    def test_every_stack_clean_exits_zero(self) -> None:
        code, text = self.run_overview({**self.stack("mail"), **self.stack("estate")})
        self.assertEqual(code, 0)
        self.assertIn("| estate | CLEAN | none |", text)

    def test_one_drift_is_red(self) -> None:
        env = {**self.stack("mail"), **self.stack("estate", verdict="DRIFT", counts="update=1")}
        code, text = self.run_overview(env)
        self.assertEqual(code, 1)
        self.assertIn("| estate | DRIFT | update=1 |", text)

    def test_a_job_with_no_verdict_is_unreadable_and_names_how_it_ended(self) -> None:
        env = {**self.stack("mail"), **self.stack("estate", verdict="", counts="", result="skipped")}
        code, text = self.run_overview(env)
        self.assertEqual(code, 1)
        self.assertIn("| estate | UNREADABLE | unknown |", text)
        self.assertIn("(job skipped)", text)

    def test_a_job_output_that_is_not_a_known_form_is_not_printed(self) -> None:
        env = {**self.stack("mail", counts="none | injected", result="weird text"), **self.stack("estate")}
        code, text = self.run_overview(env)
        self.assertEqual(code, 0)
        self.assertNotIn("injected", text)
        self.assertIn("| mail | CLEAN | unknown |", text)

    def test_an_unknown_job_result_is_not_printed(self) -> None:
        env = {**self.stack("mail", verdict="", result="weird text"), **self.stack("estate")}
        _, text = self.run_overview(env)
        self.assertNotIn("weird text", text)
        self.assertIn("(job unknown)", text)

    def test_a_deferred_stack_is_skipped_with_its_run_and_is_not_red(self) -> None:
        env = {**self.stack("mail"), **self.stack("estate", guard="skipped", deferred="ci.yml:555", verdict="")}
        code, text = self.run_overview({**env, "GITHUB_REPOSITORY": REPO})
        self.assertEqual(code, 0)
        self.assertIn("| estate | SKIPPED | none | deferred to [ci.yml run 555](https://github.com/branchLeft/shared-infra/actions/runs/555)", text)

    def test_a_deferred_stack_with_an_odd_run_text_names_no_run(self) -> None:
        env = {**self.stack("mail"), **self.stack("estate", guard="skipped", deferred="x](http://evil) ")}
        code, text = self.run_overview(env)
        self.assertEqual(code, 0)
        self.assertNotIn("evil", text)
        self.assertIn("deferred to a run in flight", text)

    def test_a_guard_that_could_not_read_the_api_is_unreadable_and_red(self) -> None:
        env = {**self.stack("mail"), **self.stack("estate", guard="unreadable", verdict="")}
        code, text = self.run_overview(env)
        self.assertEqual(code, 1)
        self.assertIn("| estate | UNREADABLE | unknown | " + verdict.REASON_GUARD_UNREADABLE, text)

    def guard_reason_of_a_failed_read(self, stderr: str) -> str:
        """Drive one failed Actions API read through api_failure and guard, as the guard job does."""
        failure = verdict.api_failure(stderr, "")

        def failing(path: str) -> object:
            raise failure

        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "output"
            output.write_text("", encoding="utf-8")
            with mock.patch.object(verdict, "gh_json", failing):
                verdict.guard(REPO, ["estate"], output)
            written = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
        return written["estate_reason"]

    def test_an_unreadable_guard_row_names_the_http_status_and_message_of_the_failed_read(self) -> None:
        reason = self.guard_reason_of_a_failed_read("gh: Resource not accessible by integration (HTTP 403)\n")
        env = {**self.stack("mail"), **self.stack("estate", guard="unreadable", verdict="", guard_reason=reason)}
        code, text = self.run_overview({**env, "GITHUB_REPOSITORY": REPO})
        self.assertEqual(code, 1)
        self.assertIn(
            "| estate | UNREADABLE | unknown | " + verdict.REASON_GUARD_UNREADABLE
            + ": reading ci.yml runs failed: HTTP 403: gh: Resource not accessible by integration |",
            text,
        )

    def test_an_unreadable_guard_reason_cannot_break_the_table_row(self) -> None:
        reason = self.guard_reason_of_a_failed_read("gh: bad | `x` <y> [z] (HTTP 500)\n")
        env = {**self.stack("mail"), **self.stack("estate", guard="unreadable", verdict="", guard_reason=reason)}
        _, text = self.run_overview(env)
        row = next(line for line in text.splitlines() if line.startswith("| estate |"))
        self.assertEqual(row.count("|"), 5)
        self.assertNotIn("`", row)
        self.assertNotIn("<", row)

    def test_a_guard_that_gave_no_answer_is_unreadable_and_red(self) -> None:
        for guard in ("", "maybe"):
            with self.subTest(guard=guard):
                env = {**self.stack("mail"), **self.stack("estate", guard=guard)}
                code, text = self.run_overview(env)
                self.assertEqual(code, 1)
                self.assertIn(verdict.REASON_GUARD_MISSING, text)

    def test_a_skipped_stack_is_never_a_way_to_hide_a_red_one(self) -> None:
        env = {**self.stack("mail", verdict="DRIFT", counts="delete=1"), **self.stack("estate", guard="skipped", deferred="ci.yml:1")}
        code, _ = self.run_overview(env)
        self.assertEqual(code, 1)


class ApiFailureReportingTests(unittest.TestCase):
    """A failed Actions API read names its HTTP status and message, in the guard's log."""

    def test_a_gh_failure_keeps_its_status_and_message(self) -> None:
        result = mock.Mock(returncode=1, stdout="", stderr="gh: Resource not accessible by integration (HTTP 403)\n")
        with mock.patch.object(verdict.subprocess, "run", return_value=result):
            with self.assertRaises(verdict.ApiError) as raised:
                verdict.gh_json(runs_path("ci.yml", "queued"))
        self.assertEqual(raised.exception.status, "403")
        self.assertEqual(raised.exception.describe(), "HTTP 403: gh: Resource not accessible by integration")

    def test_a_gh_failure_without_stderr_takes_the_message_from_the_body(self) -> None:
        result = mock.Mock(returncode=1, stdout='{"message": "Not Found"}', stderr="")
        with mock.patch.object(verdict.subprocess, "run", return_value=result):
            with self.assertRaises(verdict.ApiError) as raised:
                verdict.gh_json(runs_path("ci.yml", "queued"))
        self.assertEqual(raised.exception.status, "")
        self.assertEqual(raised.exception.describe(), "Not Found")

    def test_a_failed_read_of_a_workflow_gives_the_stacks_that_watch_it_its_reason(self) -> None:
        answers = quiet_answers()
        answers[runs_path("ci.yml", "queued")] = verdict.ApiError("Not Found", status="404")
        found = verdict.guard_all(REPO, ALL_STACKS, FakeApi(answers))
        for stack in ALL_STACKS:
            with self.subTest(stack=stack):
                self.assertEqual(found[stack].state, verdict.UNREAD)
                self.assertIn("reading ci.yml runs failed: HTTP 404: Not Found", found[stack].reason)
        self.assertEqual(found["mail"], verdict.Guard(verdict.UNREAD))

    def test_the_guard_log_names_the_status_and_message_of_the_failed_read(self) -> None:
        def failing(path: str) -> object:
            raise verdict.ApiError("Resource not accessible by integration", status="403")

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            output.write_text("")
            with mock.patch.object(verdict, "gh_json", failing):
                buffer = io.StringIO()
                with contextlib.redirect_stdout(buffer):
                    code = verdict.guard(REPO, ["mail"], output)
            written = output.read_text()
        self.assertEqual(code, 0)
        text = buffer.getvalue()
        self.assertIn("mail: unreadable", text)
        self.assertIn("HTTP 403: Resource not accessible by integration", text)
        self.assertIn("mail=unreadable\n", written)


if __name__ == "__main__":
    unittest.main()
