"""Tests for release_steps.py: the switch, the lists handed on, the target, the recheck and the cut.

Every command a step runs goes through a fake runner, so nothing here reaches GitHub or a host. The
sabotage tests break one mechanism at a time (the switch on by default, an empty list printed, a
target that is not the run's commit, a recheck that passes anything) and require the real code to
refuse; then the unbroken code to pass: red, then green.
"""

from __future__ import annotations

import datetime
import io
import os
import subprocess
import tempfile
import unittest
from collections.abc import Mapping, Sequence
from pathlib import Path
from unittest import mock

import release_gate
import release_steps

SHA = "a" * 40
OTHER_SHA = "b" * 40
REPOSITORY = "branchLeft/shared-infra"
NIGHT = datetime.datetime(2026, 12, 12, 4, 30, tzinfo=datetime.UTC)
DAY = datetime.datetime(2026, 12, 12, 10, 0, tzinfo=datetime.UTC)

GOOD_SPLIT = "\n".join(
    [
        "routine_hosts=app1,edge1",
        "later_hosts=db1",
        "held_hosts=ops1",
        "held_tags=ops1=none",
        "reason_app1=routine: the owner merged it",
        "reason_db1=later: not returnable at night",
        "reason_edge1=routine: the owner merged it",
        "reason_ops1=held: no tag yet",
    ]
)
GOOD_ENVIRONMENT = {
    "name": "release-approval",
    "protection_rules": [
        {
            "type": "required_reviewers",
            "reviewers": [{"type": "Team", "reviewer": {"slug": "branchleft-admin"}}],
        }
    ],
    "deployment_branch_policy": {"custom_branch_policies": True},
}
GOOD_POLICIES = {"branch_policies": [{"name": "main", "type": "branch"}]}


class Quiet(unittest.TestCase):
    """A test case whose steps print their summary to nowhere."""

    def setUp(self) -> None:
        patch = mock.patch("sys.stdout", io.StringIO())
        patch.start()
        self.addCleanup(patch.stop)


def done(
    stdout: str = "", returncode: int = 0, stderr: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


class FakeRunner:
    """Answer each command from a table and record every command run."""

    def __init__(self, split: str = GOOD_SPLIT, split_status: int = 0) -> None:
        self.split = split
        self.split_status = split_status
        self.calls: list[tuple[list[str], dict[str, str]]] = []
        self.environment: object = GOOD_ENVIRONMENT
        self.policies: object = GOOD_POLICIES
        self.recheck_output = "recheck=ok\n"
        self.recheck_status = 0
        self.refuse_check: set[str] = set()
        self.created: list[str] = []

    def __call__(
        self, argv: Sequence[str], env: Mapping[str, str]
    ) -> subprocess.CompletedProcess[str]:
        command = list(argv)
        self.calls.append((command, dict(env)))
        if command[0] == "gh":
            return self.gh(command)
        program = Path(command[1]).name
        if program == "release_gate.py":
            if "split" in command:
                return done(self.split + "\n", self.split_status)
            return done(self.recheck_output, self.recheck_status)
        if "next-tag" in command:
            return done(f"{command[command.index('--host') + 1]}/2026.12.12.1\n")
        host = command[command.index("--host") + 1]
        if host in self.refuse_check:
            return done("", 1, "refused: the tag is older than the host's latest")
        return done(command[command.index("--tag") + 1] + "\n")

    def gh(self, command: list[str]) -> subprocess.CompletedProcess[str]:
        import json

        path = next(item for item in command if item.startswith("repos/"))
        if path.endswith("/deployment-branch-policies"):
            return done(json.dumps(self.policies))
        if "/environments/" in path:
            return done(json.dumps(self.environment))
        if path.endswith("/rulesets"):
            return done("[]")
        if path.endswith("/git/tags"):
            return done("c" * 40 + "\n")
        self.created.append(command[command.index("-f") + 1])
        return done("{}")

    def gate_calls(self) -> list[list[str]]:
        return [c for c, _ in self.calls if len(c) > 1 and Path(c[1]).name == "release_gate.py"]


def schedule_env(**overrides: str) -> dict[str, str]:
    env = {
        "EVENT_NAME": "schedule",
        "EVENT_SCHEDULE": release_steps.DAY_CRON,
        "REF": release_steps.MAIN_REF,
        "TARGET": SHA,
        "REPOSITORY": REPOSITORY,
    }
    env.update(overrides)
    return env


def read_outputs(path: Path) -> dict[str, str]:
    return dict(line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines())


class DecideTests(Quiet):
    def setUp(self) -> None:
        super().setUp()
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.outputs = Path(self.directory.name) / "output"
        self.summary = Path(self.directory.name) / "summary"

    def decide(
        self,
        runner: FakeRunner | None = None,
        now: datetime.datetime = DAY,
        **overrides: str,
    ) -> tuple[FakeRunner, dict[str, str]]:
        fake = runner or FakeRunner()
        env = schedule_env(GITHUB_OUTPUT=str(self.outputs), GITHUB_STEP_SUMMARY=str(self.summary))
        env.update(overrides)
        self.assertEqual(0, release_steps.decide(env, fake, now))
        return fake, read_outputs(self.outputs)

    def refused(self, runner: FakeRunner | None = None, **overrides: str) -> str:
        env = schedule_env(GITHUB_OUTPUT=str(self.outputs), GITHUB_STEP_SUMMARY=str(self.summary))
        env.update(overrides)
        with self.assertRaises(release_steps.StepRefused) as caught:
            release_steps.decide(env, runner or FakeRunner(), DAY)
        self.assertFalse(self.outputs.exists(), "a refusal hands nothing on")
        return str(caught.exception)

    # ---- the switch -----------------------------------------------------------------------

    def test_the_switch_ships_off(self) -> None:
        self.assertEqual([], switch_pin_findings(release_steps.DELIVERY_ENABLED))

    def test_sabotage_the_switch_on_by_default(self) -> None:
        self.assertEqual(
            ["the delivery switch is on in the committed tree"], switch_pin_findings(True)
        )
        with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
            self.assertNotEqual([], switch_pin_findings(release_steps.DELIVERY_ENABLED))
            _, outputs = self.decide()
            self.assertEqual("on", outputs["switch"])
        self.assertEqual([], switch_pin_findings(release_steps.DELIVERY_ENABLED))

    def test_a_scheduled_run_with_the_switch_off_only_prints_what_it_would_do(self) -> None:
        fake, outputs = self.decide()
        self.assertEqual("off", outputs["switch"])
        self.assertEqual("app1 edge1", outputs["routine_only"])
        text = self.summary.read_text(encoding="utf-8")
        self.assertIn("Delivery is switched off", text)
        self.assertIn("routine hosts, applied now: app1 edge1", text)
        self.assertEqual(1, len(fake.gate_calls()), "the gate is asked, nothing else is")
        self.assertEqual([], [c for c, _ in fake.calls if c[0] == "gh"], "no environment read yet")

    def test_the_environment_is_read_only_once_switched_on(self) -> None:
        with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
            fake, _ = self.decide()
        paths = [c[-1] for c, _ in fake.calls if c[0] == "gh"]
        self.assertEqual(
            [
                f"repos/{REPOSITORY}/environments/release-approval",
                f"repos/{REPOSITORY}/environments/release-approval/deployment-branch-policies",
            ],
            paths,
        )

    def test_a_missing_or_reviewerless_environment_refuses_once_switched_on(self) -> None:
        bare = {**GOOD_ENVIRONMENT, "protection_rules": []}
        answers: list[object] = [{"message": "Not Found"}, bare, []]
        for answer in answers:
            fake = FakeRunner()
            fake.environment = answer
            with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
                message = self.refused(fake)
            self.assertEqual([], fake.gate_calls(), "refused before the gate is asked")
            self.assertTrue("was not returned" in message or "no reviewer" in message, message)

    def test_an_environment_that_deploys_from_another_branch_refuses(self) -> None:
        fake = FakeRunner()
        fake.policies = {"branch_policies": [{"name": "dev", "type": "branch"}]}
        with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
            self.assertIn("must deploy from the branch main alone", self.refused(fake))

    def test_an_environment_that_cannot_be_read_refuses(self) -> None:
        class Failing(FakeRunner):
            def gh(self, command: list[str]) -> subprocess.CompletedProcess[str]:
                return done("", 1)

        with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
            self.assertIn("failed", self.refused(Failing()))

    # ---- the target -----------------------------------------------------------------------

    def test_the_gate_is_given_the_commit_of_the_run_and_main_as_the_ref(self) -> None:
        fake, _ = self.decide()
        (call,) = fake.gate_calls()
        self.assertEqual(SHA, call[call.index("--target") + 1])
        self.assertEqual("refs/heads/main", call[call.index("--ref") + 1])
        self.assertEqual("day", call[call.index("--window") + 1])

    def test_sabotage_a_target_that_is_not_a_full_commit_is_refused(self) -> None:
        for target in ("main", "refs/heads/main", "HEAD", SHA[:12], SHA.upper(), "", SHA + "\n"):
            fake = FakeRunner()
            self.refused(fake, TARGET=target)
            self.assertEqual([], fake.gate_calls(), target)
        self.decide()

    def test_a_run_that_is_not_on_main_or_not_a_release_event_is_refused(self) -> None:
        for overrides in (
            {"REF": "refs/heads/feature"},
            {"REF": "refs/tags/v1"},
            {"REF": ""},
            {"EVENT_NAME": "push"},
            {"EVENT_NAME": "pull_request"},
        ):
            fake = FakeRunner()
            self.refused(fake, **overrides)
            self.assertEqual([], fake.gate_calls(), overrides)
        self.decide()

    # ---- the window and the justification -------------------------------------------------

    def test_a_schedule_is_the_window_of_its_cron(self) -> None:
        for cron, window in ((release_steps.NIGHT_CRON, "night"), (release_steps.DAY_CRON, "day")):
            fake, outputs = self.decide(EVENT_SCHEDULE=cron)
            self.assertEqual(window, outputs["window"])
            (call,) = fake.gate_calls()
            self.assertEqual(window, call[call.index("--window") + 1])
            self.outputs.unlink()

    def test_a_schedule_that_is_neither_cron_is_refused(self) -> None:
        for cron in ("", "5 5 * * *", release_steps.DAY_CRON + " "):
            self.refused(EVENT_SCHEDULE=cron)

    def test_a_manual_run_takes_the_window_of_the_clock(self) -> None:
        for hour, window in ((3, "night"), (7, "night"), (8, "day"), (19, "day"), (20, "night")):
            now = datetime.datetime(2026, 12, 12, hour, 15, tzinfo=datetime.UTC)
            _, outputs = self.decide(
                now=now, EVENT_NAME="workflow_dispatch", EXPEDITE="the fix must go out"
            )
            self.assertEqual(window, outputs["window"], hour)
            self.outputs.unlink()

    def test_a_manual_run_needs_a_justification_and_writes_it_to_the_record(self) -> None:
        for text in ("", "   ", "two\nlines", "x" * (release_steps.EXPEDITE_MAX + 1)):
            self.refused(EVENT_NAME="workflow_dispatch", EXPEDITE=text)
        self.decide(
            EVENT_NAME="workflow_dispatch",
            EXPEDITE="the fix must go out <now>",
            ACTOR="an-agent",
            TRIGGERING_ACTOR="an-agent",
        )
        text = self.summary.read_text(encoding="utf-8")
        self.assertIn("expedited by an-agent", text)
        self.assertIn("the fix must go out  now", text)
        self.assertNotIn("<now>", text)

    # ---- the lists handed on ---------------------------------------------------------------

    def test_a_list_with_no_host_is_none_never_empty(self) -> None:
        split = "\n".join(
            [
                "routine_hosts=none",
                "later_hosts=none",
                "held_hosts=none",
                "held_tags=none",
                "reason_app1=held: x",
            ]
        ).replace("held: x", "later: x")
        # app1 is placed nowhere above, so the answer is refused; place it to read the case.
        self.refused(FakeRunner(split))
        placed = split.replace("later_hosts=none", "later_hosts=app1")
        _, outputs = self.decide(FakeRunner(placed))
        self.assertEqual("none", outputs["routine_only"])
        self.assertEqual("none", outputs["held_only"])
        self.assertEqual("none", outputs["held_hosts"])
        self.assertNotIn("", outputs.values())

    def test_sabotage_an_empty_list_printed_by_the_gate_is_refused(self) -> None:
        # The hosts a blanked list named lose their reasons too, so the answer is otherwise whole:
        # only the empty value itself is left to refuse.
        gone = {
            "routine_hosts": ("reason_app1=", "reason_edge1="),
            "later_hosts": ("reason_db1=",),
            "held_hosts": ("reason_ops1=",),
            "held_tags": (),
        }
        for key, reasons in gone.items():
            lines = [
                f"{key}=" if line.startswith(f"{key}=") else line
                for line in GOOD_SPLIT.splitlines()
                if not line.startswith(reasons)
            ]
            self.refused(FakeRunner("\n".join(lines)))
        self.decide()

    def test_every_output_is_non_empty_for_a_normal_answer(self) -> None:
        _, outputs = self.decide()
        self.assertEqual(
            {"switch", "window", "routine_only", "held_only", "held_hosts", "held_tags"},
            set(outputs),
        )
        self.assertTrue(all(value for value in outputs.values()), outputs)

    def test_a_gate_that_refuses_hands_nothing_on(self) -> None:
        self.assertIn("refused", self.refused(FakeRunner(split_status=1)))


def switch_pin_findings(enabled: bool) -> list[str]:
    """The pin the committed tree is held to: delivery is not switched on until the owner says."""
    return ["the delivery switch is on in the committed tree"] if enabled else []


class ParseSplitTests(unittest.TestCase):
    def test_a_good_answer_is_read_whole(self) -> None:
        answer = release_steps.parse_split(GOOD_SPLIT)
        self.assertEqual(("app1", "edge1"), answer.routine)
        self.assertEqual(("db1",), answer.later)
        self.assertEqual(("ops1",), answer.held)
        self.assertEqual("ops1=none", answer.held_tags)

    def test_the_gates_own_rendering_is_read(self) -> None:
        # The format is the gate's, not this module's: read what the gate itself prints, so a change
        # of its output that this reader cannot follow is red here and not on a night run.
        decisions = (
            release_gate.HostDecision("app1", release_gate.ROUTINE, "routine: ok", "none"),
            release_gate.HostDecision("db1", release_gate.LATER, "later: x", "none"),
            release_gate.HostDecision("ops1", release_gate.HELD, "held: first", "none"),
            release_gate.HostDecision(
                "edge1", release_gate.HELD, "held: y", "edge1/2026.12.01.1@" + "a" * 40
            ),
        )
        answer = release_steps.parse_split(release_gate.Split(decisions).render())
        self.assertEqual(("app1",), answer.routine)
        self.assertEqual(("edge1", "ops1"), answer.held)
        self.assertEqual("edge1=edge1/2026.12.01.1@" + "a" * 40 + ",ops1=none", answer.held_tags)
        nothing = release_gate.Split(
            (release_gate.HostDecision("app1", release_gate.LATER, "later: x", "none"),)
        )
        parsed = release_steps.parse_split(nothing.render())
        self.assertEqual((), parsed.routine)
        self.assertEqual("none", release_steps.only_hosts_value(parsed.routine))

    def test_every_malformed_answer_is_refused(self) -> None:
        cases = {
            "a line that is not key=value": GOOD_SPLIT + "\nnoise",
            "an unknown key": GOOD_SPLIT + "\nextra=1",
            "a key twice": GOOD_SPLIT + "\nheld_hosts=ops1",
            "a missing key": "\n".join(GOOD_SPLIT.splitlines()[1:]),
            "a host in two lists": GOOD_SPLIT.replace("later_hosts=db1", "later_hosts=db1,app1"),
            "a host with no reason": GOOD_SPLIT.replace("reason_ops1", "reason_zzz"),
            "a mixed none": GOOD_SPLIT.replace("later_hosts=db1", "later_hosts=none,db1"),
            "a repeated name": GOOD_SPLIT.replace("app1,edge1", "app1,app1"),
            "an uppercase host": GOOD_SPLIT.replace("db1", "DB1"),
            "a never-host": GOOD_SPLIT.replace("held_hosts=ops1", "held_hosts=ops1,mx1").replace(
                "reason_ops1=", "reason_mx1=held: x\nreason_ops1="
            ),
            "a held_tags with a space": GOOD_SPLIT.replace("ops1=none", "ops1=a b"),
            "a reason twice": GOOD_SPLIT + "\nreason_app1=again",
        }
        for label, text in cases.items():
            with self.subTest(label), self.assertRaises(release_steps.StepRefused):
                release_steps.parse_split(text)

    def test_the_only_hosts_value_is_never_empty(self) -> None:
        self.assertEqual("none", release_steps.only_hosts_value(()))
        self.assertEqual("a b", release_steps.only_hosts_value(("a", "b")))


class RecheckTests(Quiet):
    def env(self, **overrides: str) -> dict[str, str]:
        env = {
            "TARGET": SHA,
            "REPOSITORY": REPOSITORY,
            "HELD_HOSTS": "ops1",
            "HELD_TAGS": "ops1=none",
        }
        env.update(overrides)
        return env

    def test_it_passes_the_target_and_what_split_printed_to_the_gate(self) -> None:
        fake = FakeRunner()
        self.assertEqual(0, release_steps.recheck(self.env(), fake))
        (call,) = fake.gate_calls()
        self.assertEqual("recheck", call[call.index("--repo") + 2])
        self.assertEqual(SHA, call[call.index("--target") + 1])
        self.assertEqual("refs/heads/main", call[call.index("--ref") + 1])
        self.assertEqual("ops1=none", call[call.index("--held-tags") + 1])
        self.assertEqual("ops1", call[call.index("--held-hosts") + 1])

    def test_sabotage_a_target_that_is_not_the_commit_of_the_run_is_refused(self) -> None:
        for target in ("main", "HEAD", "", SHA[:7]):
            fake = FakeRunner()
            with self.assertRaises(release_steps.StepRefused):
                release_steps.recheck(self.env(TARGET=target), fake)
            self.assertEqual([], fake.gate_calls(), target)
        self.assertEqual(0, release_steps.recheck(self.env(), FakeRunner()))

    def test_sabotage_a_recheck_that_does_not_say_ok_is_not_a_pass(self) -> None:
        for output, status in (("", 0), ("recheck=refused\n", 0), ("recheck=ok\n", 1), ("ok\n", 0)):
            fake = FakeRunner()
            fake.recheck_output, fake.recheck_status = output, status
            with self.assertRaises(release_steps.StepRefused):
                release_steps.recheck(self.env(), fake)
        self.assertEqual(0, release_steps.recheck(self.env(), FakeRunner()))

    def test_no_held_host_means_nothing_to_approve(self) -> None:
        for held in ("none", "", "OPS1", "ops1,ops1"):
            with self.assertRaises(release_steps.StepRefused):
                release_steps.recheck(self.env(HELD_HOSTS=held), FakeRunner())


class CutTests(Quiet):
    def env(self, **overrides: str) -> dict[str, str]:
        env = {
            "TARGET": SHA,
            "REPOSITORY": REPOSITORY,
            "TAG_TOKEN": "app-token",
            "GH_TOKEN": "read-token",
            "SETTLED_ROUTINE": "app1 edge1",
            "SETTLED_HELD": "ops1",
        }
        env.update(overrides)
        return env

    def test_each_settled_host_is_checked_then_tagged(self) -> None:
        fake = FakeRunner()
        self.assertEqual(0, release_steps.cut(self.env(), fake))
        self.assertEqual(
            [
                "tag=app1/2026.12.12.1",
                "ref=refs/tags/app1/2026.12.12.1",
                "tag=edge1/2026.12.12.1",
                "ref=refs/tags/edge1/2026.12.12.1",
                "tag=ops1/2026.12.12.1",
                "ref=refs/tags/ops1/2026.12.12.1",
            ],
            [
                item
                for command, _ in fake.calls
                if command[0] == "gh" and "-X" in command
                for item in command
                if item.startswith(("tag=", "ref="))
            ],
        )

    def test_only_the_write_calls_carry_the_app_token(self) -> None:
        fake = FakeRunner()
        release_steps.cut(self.env(), fake)
        for command, env in fake.calls:
            writes = command[0] == "gh" and "-X" in command
            self.assertEqual("app-token" if writes else "read-token", env["GH_TOKEN"], command)

    def test_the_cut_program_is_asked_before_any_tag_is_written(self) -> None:
        fake = FakeRunner()
        release_steps.cut(self.env(SETTLED_ROUTINE="app1", SETTLED_HELD=""), fake)
        order = [
            "check"
            if "check" in c and Path(c[1]).name == "release_cut.py"
            else "write"
            if c[0] == "gh" and "-X" in c
            else "other"
            for c, _ in fake.calls
        ]
        self.assertLess(order.index("check"), order.index("write"))

    def test_a_refused_tag_is_not_written_and_the_others_still_are(self) -> None:
        fake = FakeRunner()
        fake.refuse_check = {"edge1"}
        self.assertEqual(1, release_steps.cut(self.env(), fake))
        self.assertNotIn("ref=refs/tags/edge1/2026.12.12.1", fake.created)
        self.assertIn("ref=refs/tags/app1/2026.12.12.1", fake.created)
        self.assertIn("ref=refs/tags/ops1/2026.12.12.1", fake.created)

    def test_no_settled_host_cuts_nothing_and_reads_nothing(self) -> None:
        fake = FakeRunner()
        self.assertEqual(0, release_steps.cut(self.env(SETTLED_ROUTINE="", SETTLED_HELD=""), fake))
        self.assertEqual([], fake.calls)

    def test_a_host_name_that_may_not_be_tagged_is_refused_before_anything_is_written(self) -> None:
        for name in ("mx1", "micros1", "EDGE1", "edge1/x", "edge1;rm"):
            fake = FakeRunner()
            with self.assertRaises(release_steps.StepRefused):
                release_steps.cut(self.env(SETTLED_ROUTINE=name), fake)
            self.assertEqual([], fake.calls, name)

    def test_a_host_settled_by_both_calls_is_tagged_once(self) -> None:
        fake = FakeRunner()
        release_steps.cut(self.env(SETTLED_ROUTINE="app1", SETTLED_HELD="app1"), fake)
        self.assertEqual(["ref=refs/tags/app1/2026.12.12.1"], fake.created)

    def test_the_tag_message_names_the_host_and_the_commit_only(self) -> None:
        self.assertEqual(f"release of app1 at {SHA}", release_steps.tag_message("app1", SHA))


class KeyCheckTests(Quiet):
    def test_a_key_that_is_set_passes(self) -> None:
        self.assertEqual(0, release_steps.check_key({"KEY_SET": "true"}))

    def test_sabotage_a_key_that_is_not_set_is_refused_in_plain_words(self) -> None:
        for value in ("false", "", "1", "True", " true"):
            with self.assertRaises(release_steps.StepRefused) as caught:
                release_steps.check_key({"KEY_SET": value})
            self.assertIn(
                "RELEASE_APP_PRIVATE_KEY is not set in the release-cut", str(caught.exception)
            )
        with self.assertRaises(release_steps.StepRefused):
            release_steps.check_key({})
        self.assertEqual(0, release_steps.check_key({"KEY_SET": "true"}))

    def test_cut_with_no_token_touches_no_tag(self) -> None:
        for token in ("", None):
            fake = FakeRunner()
            env = {
                "TARGET": SHA,
                "REPOSITORY": REPOSITORY,
                "SETTLED_ROUTINE": "app1",
            }
            if token is not None:
                env["TAG_TOKEN"] = token
            with self.assertRaises(release_steps.StepRefused) as caught:
                release_steps.cut(env, fake)
            self.assertIn("RELEASE_APP_PRIVATE_KEY", str(caught.exception))
            self.assertEqual([], fake.calls, "no tag, ruleset or program is touched")

    def test_the_app_id_is_the_plain_constant(self) -> None:
        self.assertEqual("6125341", release_steps.TAG_APP_ID)


class MainTests(unittest.TestCase):
    def test_the_switch_command_prints_the_switch(self) -> None:
        import contextlib

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(0, release_steps.main(["switch"]))
        self.assertEqual("switch=off\n", output.getvalue())

    def test_a_refusal_exits_one_and_prints_nothing_on_standard_output(self) -> None:
        import contextlib

        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            self.assertEqual(1, release_steps.main(["decide"]))
        self.assertEqual("", out.getvalue())
        self.assertIn("refused", err.getvalue())


if __name__ == "__main__":
    unittest.main()
