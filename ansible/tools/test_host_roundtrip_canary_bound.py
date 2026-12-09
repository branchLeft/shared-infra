# ruff: noqa: TRY003, DOC501
"""Tests that the canary pass cannot cost the real result, by being slow or by never ending.

The pass runs after the real comparison is complete. What the comparison found (its differences,
the verdict it reads as) is printed and written to result.json before the first canary is planted,
so a hung daemon in the pass, and the job that is cancelled for it, lose nothing; and the pass has
a deadline of its own, after which it is a canary failure like any other. Also here: a leftover's
`reason` is never the canary reason, and nothing that names a difference returns a value.
Nothing here starts a container.
"""

from __future__ import annotations

import contextlib
import io
import json
import signal
import tempfile
import time
import unittest
from collections.abc import Callable, Mapping, Sequence
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import host_roundtrip as rt
from test_host_roundtrip import FakeRunner, make_runner
from test_host_roundtrip_canary import (
    CONTENT_NAME,
    ModelEngine,
    Wrong,
    demo_scenario,
    run_model,
    states,
    without,
)

LEFT = "left behind: file:/etc/left = x"
MARK_VALUE = "VALUE-MARKER-TEXT"


class Cancelled(BaseException):
    """What a cancelled job is to the process: it ends, and nothing after this point runs."""


class Hanging(ModelEngine):
    """An engine whose canary pass never ends: the job is cancelled while it plants."""

    def plant(self, name: str, operations: Sequence[Mapping[str, object]]) -> list[dict[str, str]]:
        raise Cancelled


class Slow(ModelEngine):
    """An engine whose every plant takes longer than the deadline the test sets."""

    def plant(self, name: str, operations: Sequence[Mapping[str, object]]) -> list[dict[str, str]]:
        time.sleep(0.5)
        return super().plant(name, operations)


Published = list[tuple[str, str]]


def late_pass(self: rt.Runner, name: str, captured: list[rt.State]) -> None:
    """The pass as it was: nothing is said before it starts."""
    self.result.canary_required = True
    try:
        self.plant_and_compare(name, captured[-1])
    except Exception as error:  # noqa: BLE001
        self.result.canary_failure = str(error)


class EarlyResultTest(unittest.TestCase):
    """The real result is out before the pass starts."""

    def cancelled_run(self, leftover: bool) -> Published:
        """Run until the job is cancelled in the pass; return what was published by then."""
        driver = make_runner(Hanging(states(leftover=leftover)), FakeRunner, demo_scenario())
        driver.canaries = True
        published: Published = []
        driver.publish = lambda result: published.append(
            (rt.render_real(result), rt.result_json(result))
        )
        with self.assertRaises(Cancelled):
            driver.run()
        return published

    def check_a_real_leftover_is_out_before_the_pass(self) -> None:
        published = self.cancelled_run(leftover=True)
        if len(published) != 1:
            self.fail(
                f"fail-open: the pass hung and nothing of the real result was out: {published}"
            )
        text, raw = published[0]
        data = json.loads(raw)
        problems = [
            ("real comparison: leftover" in text, True),
            (LEFT in text, True),
            ("result:" in text, False),
            (data["verdict"], "leftover"),
            (data["differences"], [LEFT]),
            (data["captures_compared"], 4),
            (data["reason"], ""),
            (data["canaries"]["pending"], True),
        ]
        for got, wanted in problems:
            if got != wanted:
                self.fail(f"fail-open: the real leftover was not out before the pass: {problems}")

    def test_a_hung_pass_with_a_real_leftover_has_already_said_its_differences(self) -> None:
        self.check_a_real_leftover_is_out_before_the_pass()

    def test_sabotage_a_pass_that_says_nothing_before_it_starts_is_red(self) -> None:
        with (
            mock.patch.object(rt.Runner, "canary_pass", late_pass),
            self.assertRaisesRegex(AssertionError, "fail-open: the pass hung and nothing"),
        ):
            self.check_a_real_leftover_is_out_before_the_pass()

    def test_a_hung_pass_with_a_real_clean_has_written_not_proven_never_clean(self) -> None:
        ((text, raw),) = self.cancelled_run(leftover=False)
        data = json.loads(raw)
        self.assertIn("real comparison: clean", text)
        self.assertEqual(data["verdict"], "not proven")
        self.assertTrue(data["reason"].startswith("canary pass: not finished"), data["reason"])
        self.assertEqual(data["differences"], [])

    def test_the_command_line_has_the_real_result_in_stdout_and_result_json_before_the_pass(
        self,
    ) -> None:
        directory = Path(tempfile.mkdtemp())
        out = io.StringIO()

        def fake_round_trip(
            args: object,
            env: object,
            work: object,
            tools: object,
            runner: object,
            publish: Callable[[rt.Result], None] | None = None,
        ) -> rt.Result:
            driver = make_runner(Hanging(states(leftover=True)), FakeRunner, demo_scenario())
            driver.canaries = True
            driver.publish = publish
            return driver.run()

        argv = ["--host", "micros1", "--older", "abcdef1", "--newer", "abcdef2"]
        with (
            redirect_stdout(out),
            mock.patch.object(rt, "round_trip", fake_round_trip),
            self.assertRaises(Cancelled),
        ):
            rt.main([*argv, "--out", str(directory)], {})
        self.assertIn(LEFT, out.getvalue())
        data = json.loads((directory / "result.json").read_text(encoding="utf-8"))
        self.assertEqual((data["verdict"], data["differences"]), ("leftover", [LEFT]))

    def test_a_pass_that_ends_says_the_final_result_again_after_the_early_one(self) -> None:
        directory = Path(tempfile.mkdtemp())
        out = io.StringIO()

        def fake_round_trip(
            args: object,
            env: object,
            work: object,
            tools: object,
            runner: object,
            publish: Callable[[rt.Result], None] | None = None,
        ) -> rt.Result:
            driver = make_runner(ModelEngine(states()), FakeRunner, demo_scenario())
            driver.canaries = True
            driver.publish = publish
            return driver.run()

        argv = ["--host", "micros1", "--older", "abcdef1", "--newer", "abcdef2"]
        with redirect_stdout(out), mock.patch.object(rt, "round_trip", fake_round_trip):
            code = rt.main([*argv, "--out", str(directory)], {})
        text = out.getvalue()
        self.assertEqual(code, 0)
        self.assertLess(text.index("real comparison: clean"), text.index("result: clean"))
        data = json.loads((directory / "result.json").read_text(encoding="utf-8"))
        self.assertEqual((data["verdict"], data["canaries"]["pending"]), ("clean", False))

    def test_a_failure_to_say_it_early_changes_nothing_of_the_result(self) -> None:
        def broken(result: rt.Result) -> None:
            raise OSError("disk full")

        driver = make_runner(ModelEngine(states(leftover=True)), FakeRunner, demo_scenario())
        driver.canaries = True
        driver.publish = broken
        result = driver.run()
        self.assertEqual((result.verdict, result.exit_code), ("leftover", 1))
        self.assertEqual(result.not_proven, "")


class DeadlineTest(unittest.TestCase):
    """The whole pass has CANARY_PASS_SECONDS; past them it is a canary failure."""

    def run_late(self, leftover: bool) -> rt.Result:
        with mock.patch.object(rt, "CANARY_PASS_SECONDS", 0.1):
            return run_model(Slow(states(leftover=leftover)))

    def check_a_pass_past_its_deadline_is_a_canary_failure(self) -> None:
        result = self.run_late(leftover=False)
        problems = [
            (result.verdict, "not proven"),
            (result.exit_code, 3),
            ("canary pass: ran past its deadline of 0.1s" in result.reason, True),
            ("not proven: canary pass: ran past its deadline of 0.1s" in rt.render(result), True),
            (result.captures_compared, 4),
        ]
        for got, wanted in problems:
            if got != wanted:
                self.fail(
                    f"fail-open: a pass past its deadline did not fail the canaries: {problems}"
                )

    def test_a_pass_past_its_deadline_turns_a_real_clean_not_proven_naming_it(self) -> None:
        self.check_a_pass_past_its_deadline_is_a_canary_failure()

    def test_sabotage_a_pass_with_no_deadline_is_red(self) -> None:
        with (
            mock.patch.object(rt, "pass_deadline", lambda seconds: contextlib.nullcontext()),
            self.assertRaisesRegex(AssertionError, "fail-open: a pass past its deadline"),
        ):
            self.check_a_pass_past_its_deadline_is_a_canary_failure()

    def test_a_pass_past_its_deadline_leaves_a_real_leftover_a_leftover(self) -> None:
        result = self.run_late(leftover=True)
        self.assertEqual((result.verdict, result.exit_code), ("leftover", 1))
        self.assertEqual([d.name for d in result.differences], ["file:/etc/left"])
        self.assertIn("ran past its deadline of 0.1s", result.canary_reason)
        self.assertIn(
            "not proven (canaries): canary pass: ran past its deadline", rt.render(result)
        )

    def test_the_deadline_leaves_no_timer_or_handler_behind(self) -> None:
        before = signal.getsignal(signal.SIGALRM)
        self.run_late(leftover=False)
        run_model(ModelEngine(states()))
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        self.assertIs(signal.getsignal(signal.SIGALRM), before)

    def test_a_pass_inside_its_deadline_is_untouched(self) -> None:
        result = run_model(ModelEngine(states()))
        self.assertEqual(result.verdict, "clean")

    def test_the_deadline_is_about_ten_minutes_and_inside_one_probe(self) -> None:
        self.assertGreater(rt.CANARY_PASS_SECONDS, 0)
        self.assertLessEqual(rt.CANARY_PASS_SECONDS, 600)
        self.assertLess(rt.CANARY_PASS_SECONDS, rt.PROBE_SECONDS)

    def test_the_deadline_interrupts_a_wait_and_stops_what_it_started(self) -> None:
        started = time.monotonic()
        with self.assertRaises(rt.PassDeadlineError), rt.pass_deadline(0.1):
            time.sleep(30)
        self.assertLess(time.monotonic() - started, 10)


class ReasonTest(unittest.TestCase):
    """A leftover's `reason` is empty; the canary reason is only under `canaries.reason`."""

    def test_a_leftover_carries_the_canary_reason_only_under_the_canaries(self) -> None:
        data = json.loads(rt.result_json(run_model(Wrong(states(leftover=True)))))
        self.assertEqual(data["verdict"], "leftover")
        self.assertEqual(data["reason"], "")
        self.assertIn("unexpected KeyError", data["canaries"]["reason"])

    def test_a_blind_canary_beside_a_leftover_is_the_same(self) -> None:
        engine = ModelEngine(states(leftover=True), blind=lambda n: n == "user:hostrt-canary")
        data = json.loads(rt.result_json(run_model(engine)))
        self.assertEqual((data["verdict"], data["reason"]), ("leftover", ""))
        self.assertIn("blind to account", data["canaries"]["reason"])

    def test_a_not_proven_result_carries_its_reason_at_the_top(self) -> None:
        data = json.loads(rt.result_json(run_model(Wrong(states()))))
        self.assertEqual(data["verdict"], "not proven")
        self.assertIn("unexpected KeyError", data["reason"])
        self.assertEqual(data["reason"], data["canaries"]["reason"])


def pairs() -> tuple[rt.State, rt.State]:
    """What two sides hold of each kind of name, every value one a secret could be in."""
    returned = {
        "file:/etc/x": f"file 0644 0:0 14 sha256={MARK_VALUE}",
        "file:/etc/l": f"link 0:0 -> {MARK_VALUE}",
        "file:/etc/d": f"dir 0755 {MARK_VALUE}",
        "package:p:all": MARK_VALUE,
        "unit:u": f"enabled-state={MARK_VALUE} active={MARK_VALUE}",
        "user:u": MARK_VALUE,
        "container:c": f"image=x state={MARK_VALUE} config={MARK_VALUE}",
        "volume:v": (
            f"driver=local project={MARK_VALUE} labels=a "
            f"label_hash={MARK_VALUE} config={MARK_VALUE}"
        ),
        "network:n": f"driver=bridge internal={MARK_VALUE} config={MARK_VALUE}",
        "file:/etc/only": MARK_VALUE,
    }
    control = {
        "file:/etc/x": "file 0600 0:0 14 sha256=aa",
        "file:/etc/l": "link 0:0 -> b",
        "file:/etc/d": "dir 0700 other",
        "package:p:all": "1",
        "unit:u": "enabled-state=other active=other",
        "user:u": "1:1",
        "container:c": "image=x state=other config=other",
        "volume:v": "driver=local project=other labels=a label_hash=other config=other",
        "network:n": "driver=bridge internal=other config=other",
    }
    return returned, control


class NoValueTest(unittest.TestCase):
    """What names a difference says where it differs, never what the value is: the log is public."""

    def check_no_value_is_returned(self) -> None:
        returned, control = pairs()
        left, changed = rt.named_differences(returned, control, [])
        fields = [rt.changed_fields(n, returned[n], control[n]) for n in control]
        shown = json.dumps([sorted(left), changed, fields])
        if MARK_VALUE in shown:
            raise AssertionError(f"fail-open: a value came out of the comparison's answer: {shown}")
        if not changed or "file:/etc/only" not in left:
            raise AssertionError(f"the check read nothing: {left} {changed}")

    def test_changed_fields_and_named_differences_return_no_value(self) -> None:
        self.check_no_value_is_returned()

    def test_sabotage_a_changed_fields_that_returns_the_value_is_red(self) -> None:
        with (
            mock.patch.object(rt, "changed_fields", lambda name, returned, control: [returned]),
            self.assertRaisesRegex(AssertionError, "fail-open: a value came out"),
        ):
            self.check_no_value_is_returned()

    def test_no_line_of_a_run_that_is_blind_to_a_change_holds_a_value(self) -> None:
        blind = without(CONTENT_NAME, r"sha256=\S+", "sha256=x")

        def reads(name: str, value: str) -> str:
            read = blind(name, value)
            return (
                f"{read} {MARK_VALUE}" if name.startswith(("file:", "package:", "unit:")) else read
            )

        result = run_model(ModelEngine(states(), reads=reads))
        self.assertIn("blind to change of file content", result.reason)
        text = rt.render(result)
        self.assertNotIn(MARK_VALUE, text)
        self.assertNotIn(MARK_VALUE, rt.result_json(result))
        self.assertNotIn(MARK_VALUE, rt.render_real(result))


if __name__ == "__main__":
    unittest.main()
