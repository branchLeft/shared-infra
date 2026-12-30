"""Tests for release_steps.py: the switch, the lists handed on, the target, the recheck and the cut.

Every command a step runs goes through a fake runner, so nothing here reaches GitHub or a host. The
sabotage tests break one mechanism at a time (the switch on by default, an empty list printed, a
target that is not the run's commit, a recheck that passes anything) and require the real code to
refuse; then the unbroken code to pass: red, then green.
"""

from __future__ import annotations

import contextlib
import copy
import datetime
import hashlib
import importlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager
from pathlib import Path
from unittest import mock

import go_live
import release_cut
import release_gate
import release_steps
from test_release_gate import GOOD_REVIEWS, FakeAnswers, Spec
from test_release_select import Repository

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


def sweep_run(**overrides: object) -> dict[str, object]:
    """One run of the daily sweep of ansible.yml, as GitHub lists it, green and of this commit."""
    run: dict[str, object] = {
        "head_sha": SHA,
        "head_branch": "main",
        "event": "schedule",
        "status": "completed",
        "conclusion": "success",
        "created_at": "2026-12-12T02:41:10Z",
    }
    run.update(overrides)
    return run


def green_sweep_runner() -> FakeRunner:
    fake = FakeRunner()
    fake.sweep = {"workflow_runs": [sweep_run()]}
    return fake


def git(repository: Path, env: Mapping[str, str], argv: Sequence[str]) -> str:
    """Run git in a scratch repository and return what it printed."""
    return subprocess.run(  # noqa: S603 - fixed argv in a scratch repository
        ["/usr/bin/env", "git", *argv],
        cwd=repository,
        env=dict(env),
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def release_run(number: int, status: str) -> dict[str, object]:
    """One run of the release workflow, as GitHub lists it."""
    return {"id": number, "status": status, "html_url": f"https://example.invalid/runs/{number}"}


def job_row(name: str, status: str) -> dict[str, object]:
    """One job of a run, as GitHub lists it."""
    return {"name": name, "status": status}


def finished_row(name: str, conclusion: str) -> dict[str, object]:
    """One finished job of a run, with the conclusion GitHub gives it, as GitHub lists it."""
    return {"name": name, "status": "completed", "conclusion": conclusion}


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
        self.split_stderr = ""
        self.calls: list[tuple[list[str], dict[str, str]]] = []
        self.environment: object = GOOD_ENVIRONMENT
        self.policies: object = GOOD_POLICIES
        self.recheck_output = "recheck=ok\n"
        self.recheck_status = 0
        self.refuse_check: set[str] = set()
        self.created: list[str] = []
        # The tags that already point at the target, by host, as `git tag --points-at` prints them.
        self.tagged_at_target: dict[str, str] = {}
        self.tag_listing_status = 0
        # The answer of the runs of the daily sweep, and whether the call that reads it works.
        self.sweep: object = {"workflow_runs": []}
        self.sweep_status = 0
        # The other runs of the release workflow, and the jobs of each by run id.
        self.release_runs: object = {"workflow_runs": []}
        self.release_runs_status = 0
        self.jobs: Mapping[str, object] = {}
        self.jobs_status = 0
        # The unfinished runs of the removed push workflow on main: each status named here has one
        # run. A non-zero return code or raw text answers in its place.
        self.push_unfinished: tuple[str, ...] = ()
        self.push_returncode = 0
        self.push_stderr = ""
        self.push_stdout: str | None = None

    def __call__(
        self, argv: Sequence[str], env: Mapping[str, str]
    ) -> subprocess.CompletedProcess[str]:
        command = list(argv)
        self.calls.append((command, dict(env)))
        if command[0] == "gh":
            return self.gh(command)
        if command[0] == "git":
            host = command[-1].removesuffix("/*")
            return done(self.tagged_at_target.get(host, ""), self.tag_listing_status)
        program = Path(command[1]).name
        if program == "release_gate.py":
            if "split" in command:
                return done(self.split + "\n", self.split_status, self.split_stderr)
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
        if "/actions/workflows/release.yml/runs" in path:
            return done(json.dumps(self.release_run_page(path)), self.release_runs_status)
        if "/actions/runs/" in path and "/jobs" in path:
            run_id = path.split("/actions/runs/")[1].split("/")[0]
            if run_id not in self.jobs:
                return done("", 1)
            return done(json.dumps(self.jobs[run_id]), self.jobs_status)
        if "/actions/workflows/ansible-delivery.yml/runs" in path:
            return self.push_reply(path)
        if "/actions/workflows/" in path:
            return done(json.dumps(self.sweep), self.sweep_status)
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

    def push_reply(self, path: str) -> subprocess.CompletedProcess[str]:
        """Answer one status query of the removed push workflow's runs, as GitHub counts them."""
        if self.push_returncode:
            return done("", self.push_returncode, self.push_stderr)
        if self.push_stdout is not None:
            return done(self.push_stdout)
        status = path.split("status=")[1].split("&")[0]
        hits = [{"id": 7, "status": status}] if status in self.push_unfinished else []
        return done(json.dumps({"total_count": len(hits), "workflow_runs": hits}))

    def release_run_page(self, path: str) -> object:
        """Serve the runs of the release workflow a page at a time, as GitHub does (100 a page)."""
        listed = (
            self.release_runs.get("workflow_runs") if isinstance(self.release_runs, dict) else None
        )
        runs = self.release_runs
        if not isinstance(runs, dict) or not isinstance(runs.get("workflow_runs"), list):
            return runs
        listed = runs["workflow_runs"]
        page = int(path.split("&page=")[1].split("&")[0]) if "&page=" in path else 1
        total = runs.get("total_count", len(listed))
        return {"workflow_runs": listed[(page - 1) * 100 : page * 100], "total_count": total}

    def gate_calls(self) -> list[list[str]]:
        return [c for c, _ in self.calls if len(c) > 1 and Path(c[1]).name == "release_gate.py"]


class FakeClock:
    """A pause that moves a fake clock forward instead of sleeping; ``on_sleep`` runs each time."""

    def __init__(self, on_sleep: Callable[[], None] | None = None) -> None:
        self.now = 0.0
        self.sleeps = 0
        self.on_sleep = on_sleep

    def sleep(self, seconds: float) -> None:
        self.now += seconds
        self.sleeps += 1
        if self.on_sleep is not None:
            self.on_sleep()

    def elapsed(self) -> float:
        return self.now

    def pause(self) -> release_steps.Pause:
        return release_steps.Pause(sleep=self.sleep, elapsed=self.elapsed)


def release_env(**overrides: str) -> dict[str, str]:
    env = {
        "EVENT_NAME": "push",
        "REF": release_steps.MAIN_REF,
        "TARGET": SHA,
        "REPOSITORY": REPOSITORY,
        "RUN_ATTEMPT": "1",
        "GITHUB_RUN_ID": "1000",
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
        self.clock = FakeClock()

    def decide(
        self,
        runner: FakeRunner | None = None,
        now: datetime.datetime = DAY,
        **overrides: str,
    ) -> tuple[FakeRunner, dict[str, str]]:
        fake = runner or FakeRunner()
        env = release_env(GITHUB_OUTPUT=str(self.outputs), GITHUB_STEP_SUMMARY=str(self.summary))
        env.update(overrides)
        self.assertEqual(0, release_steps.decide(env, fake, now, pause=self.clock.pause()))
        return fake, read_outputs(self.outputs)

    def refused(self, runner: FakeRunner | None = None, **overrides: str) -> str:
        env = release_env(GITHUB_OUTPUT=str(self.outputs), GITHUB_STEP_SUMMARY=str(self.summary))
        env.update(overrides)
        with self.assertRaises(release_steps.StepRefused) as caught:
            release_steps.decide(env, runner or FakeRunner(), DAY, pause=self.clock.pause())
        self.assertFalse(self.outputs.exists(), "a refusal hands nothing on")
        return str(caught.exception)

    # ---- the switch -----------------------------------------------------------------------

    def test_the_switch_is_on_in_the_committed_tree(self) -> None:
        self.assertEqual([], switch_pin_findings(release_steps.DELIVERY_ENABLED))

    def test_sabotage_the_switch_off_in_the_committed_tree_is_refused(self) -> None:
        self.assertEqual(
            ["the delivery switch is off in the committed tree"], switch_pin_findings(False)
        )
        with mock.patch.object(release_steps, "DELIVERY_ENABLED", False):
            self.assertNotEqual([], switch_pin_findings(release_steps.DELIVERY_ENABLED))
            _, outputs = self.decide()
            self.assertEqual("off", outputs["switch"])
        self.assertEqual([], switch_pin_findings(release_steps.DELIVERY_ENABLED))

    def test_a_push_with_the_switch_off_only_prints_what_it_would_do(self) -> None:
        with mock.patch.object(release_steps, "DELIVERY_ENABLED", False):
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
        paths = [c[-1] for c, _ in fake.calls if c[0] == "gh" and "/environments/" in c[-1]]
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
            {"EVENT_NAME": "pull_request"},
        ):
            fake = FakeRunner()
            self.refused(fake, **overrides)
            self.assertEqual([], fake.gate_calls(), overrides)
        self.decide()

    # ---- the window and the justification -------------------------------------------------

    def test_a_push_takes_the_window_of_the_clock_when_it_starts(self) -> None:
        for hour, window in ((8, "day"), (14, "day"), (19, "day"), (20, "night"), (3, "night")):
            now = datetime.datetime(2026, 12, 12, hour, 40, tzinfo=datetime.UTC)
            fake, outputs = self.decide(now=now)
            self.assertEqual(window, outputs["window"], hour)
            (call,) = fake.gate_calls()
            self.assertEqual(window, call[call.index("--window") + 1])
            self.outputs.unlink()

    def test_a_scheduled_start_by_day_delivers_and_by_night_delivers_nothing(self) -> None:
        # The backstop: a scheduled start obeys the rules of a push, day only.
        day = datetime.datetime(2026, 12, 12, 8, 30, tzinfo=datetime.UTC)
        _, outputs = self.decide(now=day, EVENT_NAME="schedule")
        self.assertEqual(("day", "on"), (outputs["window"], outputs["switch"]))
        self.outputs.unlink()
        night = datetime.datetime(2026, 12, 12, 0, 30, tzinfo=datetime.UTC)
        with mock.patch.object(release_steps, "NIGHT_DELIVERY", False):
            _, outputs = self.decide(now=night, EVENT_NAME="schedule")
        self.assertEqual(("night", "off"), (outputs["window"], outputs["switch"]))
        self.assertIn("outside the day window", self.summary.read_text(encoding="utf-8"))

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
            {
                "switch",
                "changes",
                "approvable",
                "expedite",
                "window",
                "routine_only",
                "held_only",
                "held_hosts",
                "held_tags",
            },
            set(outputs),
        )
        self.assertTrue(all(value for value in outputs.values()), outputs)

    def test_a_gate_that_refuses_hands_nothing_on(self) -> None:
        self.assertIn("refused", self.refused(FakeRunner(split_status=1)))

    def test_the_reason_the_gate_printed_reaches_the_refusal(self) -> None:
        fake = FakeRunner(split_status=1)
        fake.split_stderr = (
            "release_gate: refused: 1234567890ab is not the tip of main (c6e060d6de87)\n"
        )
        message = self.refused(fake)
        self.assertIn("is not the tip of main (c6e060d6de87)", message)

    # ---- a run started again ---------------------------------------------------------------

    def test_sabotage_a_rerun_is_refused_before_the_gate_is_asked(self) -> None:
        for attempt in ("2", "3", "0", "", "x"):
            fake = FakeRunner()
            message = self.refused(fake, RUN_ATTEMPT=attempt)
            self.assertEqual([], fake.gate_calls(), attempt)
            self.assertTrue("start a new run" in message or "missing" in message, message)
        self.decide(RUN_ATTEMPT="1")

    # ---- the nightly sweep -----------------------------------------------------------------

    def night(self, runner: FakeRunner | None = None) -> tuple[FakeRunner, dict[str, str]]:
        """Decide a manual run at night with delivery on: the one way to a night release."""
        fake = runner or FakeRunner()
        with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
            return self.decide(
                fake, now=NIGHT, EVENT_NAME="workflow_dispatch", EXPEDITE="the fix must go out"
            )

    def test_an_attended_expedite_at_night_hands_the_gate_the_flag_and_says_so(self) -> None:
        fake = FakeRunner()
        fake.sweep = {"workflow_runs": [sweep_run()]}
        _, outputs = self.night(fake)
        self.assertEqual(
            ("night", "on", "yes"), (outputs["window"], outputs["switch"], outputs["approvable"])
        )
        gate = [c for c, _ in fake.calls if "split" in c]
        self.assertEqual(1, len(gate), gate)
        self.assertIn("--expedite", gate[0])

    def test_a_night_run_after_the_expiry_is_no_expedite_and_the_gate_is_not_asked_for_one(
        self,
    ) -> None:
        fake = FakeRunner()
        fake.sweep = {"workflow_runs": [sweep_run()]}
        after = datetime.datetime(2027, 3, 1, 4, 30, tzinfo=datetime.UTC)
        with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
            _, outputs = self.decide(fake, now=after, EVENT_NAME="workflow_dispatch", EXPEDITE="x")
        self.assertEqual("no", outputs["approvable"])
        gate = [c for c, _ in fake.calls if "split" in c]
        self.assertNotIn("--expedite", gate[0])

    def test_the_approval_hosts_are_the_gates_expedite_hosts(self) -> None:
        self.assertEqual(release_gate.EXPEDITE_NIGHT_HOSTS, release_steps.EXPEDITE_APPROVAL_HOSTS)

    def test_a_follow_on_dispatch_at_night_is_never_an_expedite(self) -> None:
        fake = FakeRunner()
        fake.sweep = {"workflow_runs": [sweep_run()]}
        with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
            _, outputs = self.decide(
                fake,
                now=NIGHT,
                EVENT_NAME="workflow_dispatch",
                EXPEDITE="follow-on",
                TRIGGERING_ACTOR=release_steps.BOT_ACTOR,
            )
        self.assertEqual("no", outputs["approvable"])

    def test_the_expedite_is_only_for_a_person_at_night_before_the_expiry(self) -> None:
        before = datetime.datetime(2027, 2, 28, 23, 59, 59, tzinfo=datetime.UTC)
        expiry = datetime.datetime(2027, 3, 1, 0, 0, 0, tzinfo=datetime.UTC)
        person = "someone"
        self.assertTrue(release_steps.expedites_at_night("workflow_dispatch", person, before))
        self.assertFalse(release_steps.expedites_at_night("workflow_dispatch", person, expiry))
        self.assertFalse(release_steps.expedites_at_night("push", person, before))
        self.assertFalse(release_steps.expedites_at_night("schedule", "", before))
        self.assertFalse(
            release_steps.expedites_at_night("workflow_dispatch", release_steps.BOT_ACTOR, before)
        )

    def test_a_night_expedite_approves_only_ops1_and_edge1_and_every_other_held_host_stays_held(
        self,
    ) -> None:
        split = "\n".join(
            [
                "routine_hosts=app1",
                "later_hosts=db1",
                "held_hosts=edge1,micros1,mx1,ops1",
                "held_tags=edge1=none,micros1=none,mx1=none,ops1=none",
                "reason_app1=routine: the owner merged it",
                "reason_db1=later: not returnable at night",
                "reason_edge1=held: attended night expedite",
                "reason_micros1=held: no usable release tag",
                "reason_mx1=held: every change to this host waits for the owner",
                "reason_ops1=held: attended night expedite",
            ]
        )
        fake = FakeRunner(split)
        fake.sweep = {"workflow_runs": [sweep_run()]}
        _, outputs = self.night(fake)
        self.assertEqual("yes", outputs["approvable"])
        self.assertEqual("yes", outputs["expedite"])
        self.assertEqual("edge1 ops1", outputs["held_only"])
        self.assertEqual("edge1,micros1,mx1,ops1", outputs["held_hosts"])

    def test_sabotage_a_night_expedite_with_no_ops1_or_edge1_held_offers_no_approval(self) -> None:
        split = "\n".join(
            [
                "routine_hosts=app1,edge1,ops1",
                "later_hosts=db1",
                "held_hosts=micros1",
                "held_tags=micros1=none",
                "reason_app1=routine: the owner merged it",
                "reason_db1=later: not returnable at night",
                "reason_edge1=routine: the owner merged it",
                "reason_micros1=held: no usable release tag",
                "reason_ops1=routine: the owner merged it",
            ]
        )
        fake = FakeRunner(split)
        fake.sweep = {"workflow_runs": [sweep_run()]}
        _, outputs = self.night(fake)
        self.assertEqual("no", outputs["approvable"])
        self.assertEqual("none", outputs["held_only"])
        self.assertEqual("micros1", outputs["held_hosts"])

    def test_a_day_run_approves_every_held_host_as_before(self) -> None:
        split = "\n".join(
            [
                "routine_hosts=app1",
                "later_hosts=db1",
                "held_hosts=micros1,mx1",
                "held_tags=micros1=none,mx1=none",
                "reason_app1=routine: the owner merged it",
                "reason_db1=later: not returnable at night",
                "reason_micros1=held: no usable release tag",
                "reason_mx1=held: every change to this host waits for the owner",
            ]
        )
        _, outputs = self.decide(FakeRunner(split))
        self.assertEqual(
            ("yes", "micros1 mx1", "no"),
            (outputs["approvable"], outputs["held_only"], outputs["expedite"]),
        )

    def test_a_night_release_goes_ahead_when_the_sweep_of_this_commit_finished_green(self) -> None:
        fake = FakeRunner()
        fake.sweep = {"workflow_runs": [sweep_run()]}
        _, outputs = self.night(fake)
        self.assertEqual("on", outputs["switch"])
        asked = [
            c[-1] for c, _ in fake.calls if c[0] == "gh" and "/workflows/ansible.yml/" in c[-1]
        ]
        self.assertEqual(1, len(asked), asked)
        self.assertIn(f"repos/{REPOSITORY}/actions/workflows/ansible.yml/runs", asked[0])
        self.assertIn(f"head_sha={SHA}", asked[0])
        self.assertIn("branch=main", asked[0])

    def test_sabotage_a_night_release_does_not_go_ahead_without_a_green_sweep_of_this_commit(
        self,
    ) -> None:
        cases: dict[str, object] = {
            "no run at all": {"workflow_runs": []},
            "still running": {"workflow_runs": [sweep_run(status="in_progress", conclusion=None)]},
            "queued": {"workflow_runs": [sweep_run(status="queued", conclusion=None)]},
            "re-running over an old green": {
                "workflow_runs": [sweep_run(status="in_progress", conclusion="success")]
            },
            "red": {"workflow_runs": [sweep_run(conclusion="failure")]},
            "cancelled": {"workflow_runs": [sweep_run(conclusion="cancelled")]},
            "timed out": {"workflow_runs": [sweep_run(conclusion="timed_out")]},
            "skipped": {"workflow_runs": [sweep_run(conclusion="skipped")]},
            "another commit": {"workflow_runs": [sweep_run(head_sha=OTHER_SHA)]},
            "a push run, not the sweep": {"workflow_runs": [sweep_run(event="push")]},
            "a pull request run": {"workflow_runs": [sweep_run(event="pull_request")]},
            "another branch": {"workflow_runs": [sweep_run(head_branch="feature")]},
            "the newest is red": {
                "workflow_runs": [
                    sweep_run(created_at="2026-12-12T02:41:00Z"),
                    sweep_run(created_at="2026-12-12T03:50:00Z", conclusion="failure"),
                ]
            },
            "not a list": {"workflow_runs": "ok"},
            "not an object": [],
            "a run that is not an object": {"workflow_runs": ["success"]},
            "no time to order by": {"workflow_runs": [sweep_run(created_at=None)]},
        }
        for label, answer in cases.items():
            fake = FakeRunner()
            fake.sweep = answer
            _, outputs = self.night(fake)
            self.assertEqual("off", outputs["switch"], label)
            text = self.summary.read_text(encoding="utf-8")
            self.assertIn("no night release", text, label)
            self.assertIn("nightly sweep", text, label)
            self.outputs.unlink()
            self.summary.unlink()
        self.assertEqual("on", self.night(green_sweep_runner())[1]["switch"], "the unbroken case")

    def test_sabotage_a_sweep_that_cannot_be_read_is_no_night_release_and_not_a_pass(self) -> None:
        for status in (1, 4, 124):
            fake = FakeRunner()
            fake.sweep_status = status
            _, outputs = self.night(fake)
            self.assertEqual("off", outputs["switch"], status)
            self.assertIn("could not be read", self.summary.read_text(encoding="utf-8"))
            self.outputs.unlink()
            self.summary.unlink()

    def test_the_newest_sweep_of_this_commit_decides_not_an_older_red_one(self) -> None:
        fake = FakeRunner()
        fake.sweep = {
            "workflow_runs": [
                sweep_run(created_at="2026-12-12T01:00:00Z", conclusion="failure"),
                sweep_run(created_at="2026-12-12T03:00:00Z", event="workflow_dispatch"),
            ]
        }
        self.assertEqual("on", self.night(fake)[1]["switch"])

    def test_a_manual_release_at_night_waits_for_the_sweep_too(self) -> None:
        fake = FakeRunner()
        with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
            _, outputs = self.decide(
                fake,
                now=NIGHT,
                EVENT_NAME="workflow_dispatch",
                EXPEDITE="the fix must go out",
            )
        self.assertEqual("night", outputs["window"])
        self.assertEqual("off", outputs["switch"])

    def test_a_day_release_does_not_wait_for_the_sweep_and_does_not_read_it(self) -> None:
        # Owner ruling: a failure the sweep would find is found by the next nightly sweep.
        fake = FakeRunner()
        fake.sweep = {"workflow_runs": [sweep_run(conclusion="failure")]}
        with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
            _, outputs = self.decide(fake)
        self.assertEqual("on", outputs["switch"])
        self.assertEqual("day", outputs["window"])
        self.assertEqual([], [c for c, _ in fake.calls if "/workflows/ansible.yml/" in c[-1]])

    def test_the_sweep_is_not_read_while_delivery_is_off(self) -> None:
        fake = FakeRunner()
        with mock.patch.object(release_steps, "DELIVERY_ENABLED", False):
            self.decide(fake, now=NIGHT)
        self.assertEqual([], [c for c, _ in fake.calls if c[0] == "gh"])

    # ---- a start that arrives outside the day window ---------------------------------------

    def test_sabotage_a_push_outside_the_day_window_delivers_nothing(self) -> None:
        # Until the hosts return by themselves a night release would page the owner at night, so a
        # push at night is read, printed and green: every job after decide is off, the sweep is not
        # asked, and the summary says why.
        for hour, minute in ((20, 0), (21, 15), (23, 59), (0, 5), (4, 30), (7, 59)):
            now = datetime.datetime(2026, 12, 12, hour, minute, tzinfo=datetime.UTC)
            fake = green_sweep_runner()
            with (
                mock.patch.object(release_steps, "DELIVERY_ENABLED", True),
                mock.patch.object(release_steps, "NIGHT_DELIVERY", False),
            ):
                _, outputs = self.decide(fake, now=now)
            self.assertEqual("off", outputs["switch"], (hour, minute))
            self.assertEqual("night", outputs["window"])
            text = self.summary.read_text(encoding="utf-8")
            self.assertIn("outside the day window", text)
            self.assertIn("08:00 to 20:00 UTC", text)
            self.assertEqual(
                [], [c for c, _ in fake.calls if "/workflows/ansible.yml/" in c[-1]], "no sweep"
            )
            self.outputs.unlink()
            self.summary.unlink()

    def test_a_push_inside_the_day_window_goes_ahead(self) -> None:
        for hour, minute in ((8, 0), (9, 50), (14, 10), (19, 59)):
            now = datetime.datetime(2026, 12, 12, hour, minute, tzinfo=datetime.UTC)
            with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
                _, outputs = self.decide(now=now)
            self.assertEqual("on", outputs["switch"], (hour, minute))
            self.outputs.unlink()

    def test_a_follow_on_started_by_the_bot_never_takes_the_night_path(self) -> None:
        # The bot's start is a follow-on: at night it delivers nothing, even with a green sweep and
        # even when started by hand would have gone ahead.
        for event, reason in (
            ("workflow_dispatch", "follow-on delivers by day only"),
            ("push", "outside the day window"),
        ):
            fake = green_sweep_runner()
            with (
                mock.patch.object(release_steps, "DELIVERY_ENABLED", True),
                mock.patch.object(release_steps, "NIGHT_DELIVERY", False),
            ):
                _, outputs = self.decide(
                    fake,
                    now=NIGHT,
                    EVENT_NAME=event,
                    TRIGGERING_ACTOR="github-actions[bot]",
                    EXPEDITE="follow-on of run 1000",
                )
            self.assertEqual("off", outputs["switch"], event)
            text = self.summary.read_text(encoding="utf-8")
            self.assertIn(reason, text, event)
            self.assertEqual([], [c for c, _ in fake.calls if "/workflows/ansible.yml/" in c[-1]])
            self.outputs.unlink()
            self.summary.unlink()

    def test_night_delivery_lets_a_night_push_schedule_and_follow_on_deliver(self) -> None:
        # Before go-live (NIGHT_DELIVERY True) a night push, a night scheduled start and a night
        # follow-on deliver like a day one: the window is still night, and the switch is on.
        starts = (
            {"EVENT_NAME": "push"},
            {"EVENT_NAME": "schedule"},
            {
                "EVENT_NAME": "workflow_dispatch",
                "TRIGGERING_ACTOR": "github-actions[bot]",
                "EXPEDITE": "follow-on of run 1000",
            },
        )
        for overrides in starts:
            label = (overrides["EVENT_NAME"], overrides.get("TRIGGERING_ACTOR"))
            with self.subTest(label):
                fake = FakeRunner()
                with (
                    mock.patch.object(release_steps, "DELIVERY_ENABLED", True),
                    mock.patch.object(release_steps, "NIGHT_DELIVERY", True),
                ):
                    _, outputs = self.decide(fake, now=NIGHT, **overrides)
                self.assertEqual(("night", "on"), (outputs["window"], outputs["switch"]))
                self.outputs.unlink()
                self.summary.unlink()

    def test_night_delivery_off_refuses_a_night_push_schedule_and_follow_on(self) -> None:
        # The go-live setting: every automatic start at night delivers nothing and says why.
        starts = (
            ({"EVENT_NAME": "push"}, "outside the day window"),
            ({"EVENT_NAME": "schedule"}, "outside the day window"),
            (
                {
                    "EVENT_NAME": "workflow_dispatch",
                    "TRIGGERING_ACTOR": "github-actions[bot]",
                    "EXPEDITE": "follow-on of run 1000",
                },
                "follow-on delivers by day only",
            ),
        )
        for overrides, reason in starts:
            label = (overrides["EVENT_NAME"], overrides.get("TRIGGERING_ACTOR"))
            with self.subTest(label):
                fake = green_sweep_runner()
                with (
                    mock.patch.object(release_steps, "DELIVERY_ENABLED", True),
                    mock.patch.object(release_steps, "NIGHT_DELIVERY", False),
                ):
                    _, outputs = self.decide(fake, now=NIGHT, **overrides)
                self.assertEqual("off", outputs["switch"])
                self.assertIn(reason, self.summary.read_text(encoding="utf-8"))
                self.outputs.unlink()
                self.summary.unlink()

    def test_night_delivery_on_still_makes_a_person_at_night_wait_for_the_sweep(self) -> None:
        # NIGHT_DELIVERY covers only the automatic starts: a manual run by a person keeps its rule.
        with (
            mock.patch.object(release_steps, "DELIVERY_ENABLED", True),
            mock.patch.object(release_steps, "NIGHT_DELIVERY", True),
        ):
            _, outputs = self.decide(
                FakeRunner(),
                now=NIGHT,
                EVENT_NAME="workflow_dispatch",
                TRIGGERING_ACTOR="robert",
                EXPEDITE="the fix must go out",
            )
        self.assertEqual("off", outputs["switch"])
        self.assertIn("no night release", self.summary.read_text(encoding="utf-8"))

    def test_the_night_switch_is_on_in_the_committed_tree(self) -> None:
        self.assertEqual([], night_switch_pin_findings(release_steps.NIGHT_DELIVERY))

    def test_sabotage_the_night_switch_off_in_the_committed_tree_is_refused(self) -> None:
        self.assertEqual(
            ["the night delivery switch is off in the committed tree"],
            night_switch_pin_findings(False),
        )

    def test_the_night_switch_follows_the_one_go_live_setting(self) -> None:
        self.assertIs(False, go_live.GO_LIVE)
        self.assertEqual(not go_live.GO_LIVE, release_steps.NIGHT_DELIVERY)
        with go_live_on():
            self.assertIs(False, release_steps.NIGHT_DELIVERY)
        self.assertIs(True, release_steps.NIGHT_DELIVERY)

    def test_live_a_night_push_schedule_and_follow_on_deliver_nothing(self) -> None:
        starts = (
            ({"EVENT_NAME": "push"}, "outside the day window"),
            ({"EVENT_NAME": "schedule"}, "outside the day window"),
            (
                {
                    "EVENT_NAME": "workflow_dispatch",
                    "TRIGGERING_ACTOR": "github-actions[bot]",
                    "EXPEDITE": "follow-on of run 1000",
                },
                "follow-on delivers by day only",
            ),
        )
        with go_live_on():
            for overrides, reason in starts:
                label = (overrides["EVENT_NAME"], overrides.get("TRIGGERING_ACTOR"))
                with self.subTest(label):
                    fake = green_sweep_runner()
                    with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
                        _, outputs = self.decide(fake, now=NIGHT, **overrides)
                    self.assertEqual("off", outputs["switch"])
                    self.assertIn(reason, self.summary.read_text(encoding="utf-8"))
                    self.outputs.unlink()
                    self.summary.unlink()

    def test_live_a_scheduled_day_start_is_read_and_its_hosts_are_held_by_the_gate(self) -> None:
        # The day start still runs its gate, which now holds every changed host (see the gate's
        # tests); the switch stays on by day, so nothing is refused here for the clock.
        day = datetime.datetime(2026, 12, 12, 8, 30, tzinfo=datetime.UTC)
        with go_live_on(), mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
            _, outputs = self.decide(now=day, EVENT_NAME="schedule")
        self.assertEqual(("day", "on"), (outputs["window"], outputs["switch"]))
        self.outputs.unlink()
        self.summary.unlink()

    def test_the_bot_by_day_goes_ahead_and_a_person_at_night_still_needs_the_sweep(
        self,
    ) -> None:
        with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
            _, by_day = self.decide(
                now=DAY,
                EVENT_NAME="workflow_dispatch",
                TRIGGERING_ACTOR="github-actions[bot]",
                EXPEDITE="follow-on of run 1000",
            )
            self.outputs.unlink()
            _, by_hand = self.decide(
                green_sweep_runner(),
                now=NIGHT,
                EVENT_NAME="workflow_dispatch",
                TRIGGERING_ACTOR="robert",
                EXPEDITE="the fix must go out",
            )
        self.assertEqual("on", by_day["switch"])
        self.assertEqual("on", by_hand["switch"])
        self.assertEqual("night", by_hand["window"])

    # ---- the removed push workflow's unfinished runs --------------------------------------------

    def test_an_unfinished_run_of_the_push_workflow_on_main_is_refused_red(self) -> None:
        for status in ("queued", "in_progress", "waiting", "pending", "requested"):
            with self.subTest(status=status):
                fake = FakeRunner()
                fake.push_unfinished = (status,)
                with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
                    message = self.refused(fake)
                self.assertIn("ansible-delivery.yml", message)
                self.assertIn(f"run 7 ({status})", message)
                self.assertIn("reject or cancel it", message)
                self.assertIn("do not approve it", message)
                self.assertIn("then start a release", message)
                self.assertFalse(self.outputs.exists())

    def test_with_no_unfinished_run_of_the_push_workflow_the_release_goes_ahead(self) -> None:
        self.assertEqual("on", self.decide()[1]["switch"])

    def test_a_push_workflow_that_does_not_exist_answers_404_and_means_no_run(self) -> None:
        fake = FakeRunner()
        fake.push_returncode = 1
        fake.push_stderr = "gh: Not Found (HTTP 404)"
        self.assertEqual("on", self.decide(fake)[1]["switch"])

    def test_sabotage_an_unreadable_push_workflow_delivers_nothing(self) -> None:
        for name, setup in (
            ("failed call", {"push_returncode": 1, "push_stderr": "gh: HTTP 500"}),
            ("not json", {"push_stdout": "<html>"}),
            ("no count", {"push_stdout": json.dumps({"workflow_runs": []})}),
        ):
            with self.subTest(case=name):
                fake = FakeRunner()
                for attribute, value in setup.items():
                    setattr(fake, attribute, value)
                with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
                    message = self.refused(fake)
                self.assertIn("could not be read", message)
                self.assertIn("nothing is delivered", message)

    # ---- two releases that overlap -----------------------------------------------------------

    def overlapped(
        self, runs: list[dict[str, object]], jobs: Mapping[str, object]
    ) -> tuple[FakeRunner, dict[str, str]]:
        """Decide a day run (id 1000) with delivery on, beside the other runs and their jobs."""
        fake = FakeRunner()
        fake.release_runs = {"total_count": len(runs), "workflow_runs": runs}
        fake.jobs = jobs
        with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
            return fake, self.decide(fake)[1]

    def test_with_no_other_run_the_release_goes_ahead(self) -> None:
        fake, outputs = self.overlapped([release_run(1000, "in_progress")], {})
        self.assertEqual("on", outputs["switch"])
        paths = [c[-1] for c, _ in fake.calls if "/workflows/release.yml/runs" in c[-1]]
        self.assertEqual(1, len(paths), paths)
        self.assertIn("branch=main", paths[0])

    def test_sabotage_an_older_run_still_working_on_a_host_blocks_this_one(self) -> None:
        for family in release_steps.BLOCKING_JOBS:
            for status in ("queued", "in_progress", "waiting", "pending"):
                name = release_steps.JOB_NAMES[family]
                jobs = {"900": {"total_count": 1, "jobs": [job_row(name + " / apply", status)]}}
                _, outputs = self.overlapped([release_run(900, "in_progress")], jobs)
                self.assertEqual("off", outputs["switch"], (family, status))
                text = self.summary.read_text(encoding="utf-8")
                self.assertIn("older release run 900", text)
                self.assertIn(name, text)
                self.outputs.unlink()
                self.summary.unlink()

    def test_an_older_run_that_only_waits_for_the_owners_click_does_not_block(self) -> None:
        jobs = {
            "900": {
                "total_count": 3,
                "jobs": [
                    job_row(release_steps.JOB_NAMES["decide"], "completed"),
                    job_row(release_steps.JOB_NAMES["deliver"] + " / apply", "completed"),
                    job_row(release_steps.JOB_NAMES["approve"], "waiting"),
                ],
            }
        }
        _, outputs = self.overlapped([release_run(900, "waiting")], jobs)
        self.assertEqual("on", outputs["switch"])

    def test_sabotage_an_older_run_that_waits_but_is_also_cutting_blocks_this_one(self) -> None:
        jobs = {
            "900": {
                "total_count": 2,
                "jobs": [
                    job_row(release_steps.JOB_NAMES["approve"], "waiting"),
                    job_row(release_steps.JOB_NAMES["cut"], "in_progress"),
                ],
            }
        }
        _, outputs = self.overlapped([release_run(900, "waiting")], jobs)
        self.assertEqual("off", outputs["switch"])

    def test_sabotage_an_older_run_between_jobs_blocks_this_one(self) -> None:
        # Nothing of the four is running yet (decide is, or the owner has just clicked and the next
        # job is not made yet) and the run is not waiting for the owner: it is about to deliver.
        for rows in (
            [job_row(release_steps.JOB_NAMES["decide"], "in_progress")],
            [
                job_row(release_steps.JOB_NAMES["approve"], "completed"),
                job_row(release_steps.JOB_NAMES["deliver"] + " / apply", "completed"),
            ],
            [],
        ):
            jobs = {"900": {"total_count": len(rows), "jobs": rows}}
            _, outputs = self.overlapped([release_run(900, "in_progress")], jobs)
            self.assertEqual("off", outputs["switch"], rows)
            self.assertIn("older release run 900", self.summary.read_text(encoding="utf-8"))
            self.outputs.unlink()
            self.summary.unlink()

    def test_sabotage_an_approved_older_run_between_jobs_blocks_a_later_decide(self) -> None:
        # The owner approved run 900 and its recheck passed: from then until its held hosts are
        # applied and tagged, a later decide must not deliver. Each state is a moment in between.
        done = release_steps.JOB_NAMES
        moments = (
            # approve is still finishing its recheck step
            [
                finished_row(done["decide"], "success"),
                job_row(done["approve"], "in_progress"),
            ],
            # approve has passed; deliver-held is not listed yet
            [
                finished_row(done["decide"], "success"),
                finished_row(done["approve"], "success"),
            ],
            # deliver-held applied; cut-held is not listed yet
            [
                finished_row(done["decide"], "success"),
                finished_row(done["approve"], "success"),
                finished_row(done["deliver-held"], "success"),
            ],
        )
        for rows in moments:
            jobs = {"900": {"total_count": len(rows), "jobs": rows}}
            _, outputs = self.overlapped([release_run(900, "in_progress")], jobs)
            self.assertEqual("off", outputs["switch"], [row["name"] for row in rows])
            self.assertIn("older release run 900", self.summary.read_text(encoding="utf-8"))
            self.outputs.unlink()
            self.summary.unlink()

    def test_a_finished_run_a_newer_run_and_this_run_do_not_block(self) -> None:
        busy = {"total_count": 1, "jobs": [job_row(release_steps.JOB_NAMES["deliver"], "queued")]}
        runs = [
            release_run(900, "completed"),
            release_run(1000, "in_progress"),
            release_run(1100, "in_progress"),
        ]
        fake, outputs = self.overlapped(runs, {"900": busy, "1000": busy, "1100": busy})
        self.assertEqual("on", outputs["switch"])
        asked = [c[-1] for c, _ in fake.calls if "/actions/runs/" in c[-1]]
        self.assertEqual([], asked, "only an older run that is not finished has its jobs read")

    def test_a_run_whose_decide_was_dropped_neither_blocks_nor_counts_as_delivered(self) -> None:
        # A newer pending run displaced this run's decide from release-decide: GitHub cancels that
        # job, and every job after it is skipped, so nothing reached a host.
        rows = [
            finished_row(release_steps.JOB_NAMES["decide"], "cancelled"),
            *(
                finished_row(release_steps.JOB_NAMES[name], "skipped")
                for name in ("deliver", "approve", "deliver-held", "cut", "cut-held")
            ),
        ]
        fake = FakeRunner()
        fake.jobs = {"900": {"total_count": len(rows), "jobs": rows}}
        self.assertFalse(release_steps.past_decide(fake, {}, REPOSITORY, 900))
        _, outputs = self.overlapped([release_run(900, "completed")], {})
        self.assertEqual("on", outputs["switch"])

    def delivery_rows(
        self, apply: str, gate: str, plan: str = "success"
    ) -> list[dict[str, object]]:
        # A called workflow lists one row per inner job under the family's name; the gate row is
        # listed last, as GitHub lists it once the gate is skipped on a delivery.
        base = release_steps.JOB_NAMES["deliver"]
        return [
            finished_row(release_steps.JOB_NAMES["decide"], "success"),
            finished_row(f"{base} / plan", plan),
            finished_row(f"{base} / apply", apply),
            finished_row(f"{base} / Ansible checks passed", gate),
        ]

    def past_decide_of(self, rows: list[dict[str, object]]) -> bool:
        fake = FakeRunner()
        fake.jobs = {"900": {"total_count": len(rows), "jobs": rows}}
        return release_steps.past_decide(fake, {}, REPOSITORY, 900)

    def test_a_delivery_that_ran_its_gate_and_apply_is_past_its_decision(self) -> None:
        # Today's list: the gate ran and passed, so the family is not skipped.
        self.assertTrue(self.past_decide_of(self.delivery_rows("success", "success")))

    def test_a_run_whose_every_row_is_skipped_is_not_past_its_decision(self) -> None:
        rows = self.delivery_rows("skipped", "skipped", plan="skipped")
        rows += [
            finished_row(release_steps.JOB_NAMES[name], "skipped")
            for name in ("cut", "cut-held", "deliver-held")
        ]
        self.assertFalse(self.past_decide_of(rows))

    def test_sabotage_a_skipped_gate_listed_last_does_not_hide_a_failed_apply(self) -> None:
        # The new list: the apply failed and the gate is skipped, listed after it. Read by its last
        # row alone, the family looks skipped and the run looks as if it never delivered.
        rows = self.delivery_rows("failure", "skipped")
        rows += [
            finished_row(release_steps.JOB_NAMES[name], "skipped")
            for name in ("cut", "cut-held", "deliver-held")
        ]
        self.assertTrue(self.past_decide_of(rows))

    def test_a_run_whose_approve_was_cancelled_counts_as_delivered_only_for_what_it_applied(
        self,
    ) -> None:
        # approve is not a job that changes a host: its cancellation alone is no delivery.
        nothing_applied = [
            finished_row(release_steps.JOB_NAMES["decide"], "success"),
            finished_row(release_steps.JOB_NAMES["deliver"], "skipped"),
            finished_row(release_steps.JOB_NAMES["approve"], "cancelled"),
            finished_row(release_steps.JOB_NAMES["deliver-held"], "skipped"),
            finished_row(release_steps.JOB_NAMES["cut"], "skipped"),
            finished_row(release_steps.JOB_NAMES["cut-held"], "skipped"),
        ]
        fake = FakeRunner()
        fake.jobs = {"900": {"total_count": len(nothing_applied), "jobs": nothing_applied}}
        self.assertFalse(release_steps.past_decide(fake, {}, REPOSITORY, 900))
        # The routine delivery before it did reach hosts, so that run counts as delivered.
        applied = [
            row for row in nothing_applied if row["name"] != release_steps.JOB_NAMES["deliver"]
        ] + [finished_row(release_steps.JOB_NAMES["deliver"], "success")]
        fake.jobs = {"900": {"total_count": len(applied), "jobs": applied}}
        self.assertTrue(release_steps.past_decide(fake, {}, REPOSITORY, 900))

    def test_an_older_run_whose_approve_was_cancelled_does_not_block_a_later_one(self) -> None:
        rows = [
            finished_row(release_steps.JOB_NAMES["decide"], "success"),
            finished_row(release_steps.JOB_NAMES["approve"], "cancelled"),
        ]
        _, outputs = self.overlapped(
            [release_run(900, "completed")],
            {"900": {"total_count": len(rows), "jobs": rows}},
        )
        self.assertEqual("on", outputs["switch"])

    def test_an_older_run_still_waiting_for_the_decide_slot_blocks_a_later_run(self) -> None:
        # Not finished, and not waiting at approve: it may still deliver, so the later run waits.
        jobs = {
            "900": {
                "total_count": 1,
                "jobs": [job_row(release_steps.JOB_NAMES["decide"], "queued")],
            }
        }
        _, outputs = self.overlapped([release_run(900, "queued")], jobs)
        self.assertEqual("off", outputs["switch"])
        text = self.summary.read_text(encoding="utf-8")
        self.assertIn("older release run 900", text)
        self.assertIn("not waiting for the owner", text)

    def test_sabotage_what_cannot_be_read_delivers_nothing(self) -> None:
        busy_rows = {"total_count": 1, "jobs": [job_row("Something else", "completed")]}
        cases: dict[str, tuple[object, int, dict[str, object], int]] = {
            "the runs call fails": ({"workflow_runs": []}, 1, {}, 0),
            "an answer of another shape": ([], 0, {}, 0),
            "runs that are not a list": ({"workflow_runs": "x"}, 0, {}, 0),
            "a run that is not an object": ({"workflow_runs": ["x"]}, 0, {}, 0),
            "a run with no id": ({"workflow_runs": [{"status": "queued"}]}, 0, {}, 0),
            "a run with no status": ({"workflow_runs": [{"id": 900}]}, 0, {}, 0),
            "the jobs call fails": (
                {"workflow_runs": [release_run(900, "in_progress")]},
                0,
                {"900": busy_rows},
                1,
            ),
            "the jobs of the older run are not there": (
                {"workflow_runs": [release_run(900, "in_progress")]},
                0,
                {},
                0,
            ),
            "more jobs than were listed": (
                {"workflow_runs": [release_run(900, "in_progress")]},
                0,
                {"900": {"total_count": 150, "jobs": busy_rows["jobs"]}},
                0,
            ),
            "jobs that are not a list": (
                {"workflow_runs": [release_run(900, "in_progress")]},
                0,
                {"900": {"total_count": 1, "jobs": "x"}},
                0,
            ),
        }
        for label, (runs, runs_status, jobs, jobs_status) in cases.items():
            fake = FakeRunner()
            fake.release_runs, fake.release_runs_status = runs, runs_status
            fake.jobs, fake.jobs_status = jobs, jobs_status
            with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
                message = self.refused(fake)
            self.assertIn("could not be read", message, label)
            self.assertIn("nothing is delivered", message, label)

    def test_sabotage_an_older_busy_run_on_a_later_page_of_the_list_still_blocks_this_one(
        self,
    ) -> None:
        # 101 runs: the older busy one is the last, on the second page. Only a read of
        # every page finds it.
        newer = [release_run(2000 + index, "completed") for index in range(100)]
        jobs = {
            "900": {
                "total_count": 1,
                "jobs": [job_row(release_steps.JOB_NAMES["deliver"], "queued")],
            }
        }
        _, outputs = self.overlapped([*newer, release_run(900, "in_progress")], jobs)
        self.assertEqual("off", outputs["switch"])
        self.assertIn("older release run 900", self.summary.read_text(encoding="utf-8"))

    def test_sabotage_a_run_list_that_is_not_complete_delivers_nothing(self) -> None:
        # The list says 101 runs exist, but the pages hold only 100: it is not read whole.
        fake = FakeRunner()
        fake.release_runs = {
            "workflow_runs": [release_run(2000 + index, "completed") for index in range(100)],
            "total_count": 101,
        }
        with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
            message = self.refused(fake)
        self.assertIn("could not be read", message)
        self.assertIn("nothing is delivered", message)

    def stuck_refusal(
        self, started: str | None, created: str | None, now: datetime.datetime
    ) -> str:
        """Decide at ``now`` beside an older run 900 holding its deliver job; return the refusal."""
        job: dict[str, object] = {
            "name": release_steps.JOB_NAMES["deliver"],
            "status": "in_progress",
        }
        if started is not None:
            job["started_at"] = started
        older = release_run(900, "in_progress")
        if created is not None:
            older["created_at"] = created
        fake = FakeRunner()
        fake.release_runs = {"workflow_runs": [older]}
        fake.jobs = {"900": {"total_count": 1, "jobs": [job]}}
        with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
            with self.assertRaises(release_steps.StepRefused) as caught:
                self.decide(fake, now=now)
        return str(caught.exception)

    def test_sabotage_an_older_run_blocking_for_more_than_twelve_hours_ends_this_one_red(
        self,
    ) -> None:
        now = datetime.datetime(2026, 12, 13, 12, 0, tzinfo=datetime.UTC)
        message = self.stuck_refusal("2026-12-12T23:59:00Z", None, now)
        self.assertIn("older release run 900", message)
        self.assertIn("twelve hours", message)

    def test_an_older_run_blocking_for_less_than_twelve_hours_only_stops_this_one(self) -> None:
        now = datetime.datetime(2026, 12, 13, 12, 0, tzinfo=datetime.UTC)
        fake = FakeRunner()
        fake.release_runs = {"workflow_runs": [release_run(900, "in_progress")]}
        job = {"name": release_steps.JOB_NAMES["deliver"], "status": "in_progress"}
        job["started_at"] = "2026-12-13T00:01:00Z"
        fake.jobs = {"900": {"total_count": 1, "jobs": [job]}}
        with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
            _, outputs = self.decide(fake, now=now)
        self.assertEqual("off", outputs["switch"])

    def test_a_queued_older_run_is_timed_from_when_it_was_created(self) -> None:
        now = datetime.datetime(2026, 12, 13, 12, 0, tzinfo=datetime.UTC)
        message = self.stuck_refusal(None, "2026-12-12T23:00:00Z", now)
        self.assertIn("older release run 900", message)
        self.assertIn("twelve hours", message)

    def test_a_run_id_that_is_not_known_is_red_and_delivers_nothing(self) -> None:
        for value in ("", "x", "10 00"):
            with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
                message = self.refused(FakeRunner(), GITHUB_RUN_ID=value)
            self.assertIn("nothing is delivered", message, value)

    def test_the_other_runs_are_not_read_while_delivery_is_off(self) -> None:
        fake = FakeRunner()
        with mock.patch.object(release_steps, "DELIVERY_ENABLED", False):
            self.decide(fake)
        self.assertEqual([], [c for c, _ in fake.calls if c[0] == "gh"])

    def test_the_job_names_are_the_ones_release_yml_gives_its_jobs(self) -> None:
        import check_delivery
        from check_pins import load_yaml

        document, problem = load_yaml(release_steps.REPO_ROOT / check_delivery.RELEASE)
        self.assertIsNone(problem)
        jobs = document["jobs"] if isinstance(document, dict) else {}
        for key, name in release_steps.JOB_NAMES.items():
            self.assertEqual(name, jobs[key].get("name"), key)

    def test_the_sweep_is_the_workflow_the_repository_runs_nightly(self) -> None:
        self.assertEqual("ansible.yml", release_steps.SWEEP_WORKFLOW)
        self.assertEqual(frozenset({"schedule", "workflow_dispatch"}), release_steps.SWEEP_EVENTS)


def switch_pin_findings(enabled: bool) -> list[str]:
    """The pin the committed tree is held to: the release delivers, so the switch is on."""
    return [] if enabled else ["the delivery switch is off in the committed tree"]


@contextlib.contextmanager
def go_live_on() -> Iterator[None]:
    """Run with go_live.GO_LIVE True and release_steps re-read, so NIGHT_DELIVERY follows it."""
    try:
        with mock.patch.object(go_live, "GO_LIVE", True):
            importlib.reload(release_steps)
            yield
    finally:
        importlib.reload(release_steps)


def night_switch_pin_findings(enabled: bool) -> list[str]:
    """The pin the committed tree is held to: before go-live a night automatic start delivers."""
    return [] if enabled else ["the night delivery switch is off in the committed tree"]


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
            "a never-host": GOOD_SPLIT.replace("held_hosts=ops1", "held_hosts=ops1,zed9").replace(
                "reason_ops1=", "reason_zed9=held: x\nreason_ops1="
            ),
            "a held_tags with a space": GOOD_SPLIT.replace("ops1=none", "ops1=a b"),
            "a reason twice": GOOD_SPLIT + "\nreason_app1=again",
        }
        with mock.patch.object(release_steps, "NEVER_HOSTS", frozenset({"zed9"})):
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
            "GITHUB_RUN_ID": "1000",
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

    def test_sabotage_a_night_expedite_is_not_rechecked_or_applied_after_its_expiry(self) -> None:
        before = datetime.datetime(2027, 2, 28, 23, 59, 59, tzinfo=datetime.UTC)
        after = datetime.datetime(2027, 3, 1, 0, 0, 1, tzinfo=datetime.UTC)
        fake = FakeRunner()
        with self.assertRaises(release_steps.StepRefused):
            release_steps.recheck(self.env(NIGHT_EXPEDITE="yes"), fake, now=after)
        self.assertEqual([], fake.gate_calls())
        self.assertEqual(
            0, release_steps.recheck(self.env(NIGHT_EXPEDITE="yes"), FakeRunner(), now=before)
        )
        self.assertEqual(
            0, release_steps.recheck(self.env(NIGHT_EXPEDITE="no"), FakeRunner(), now=after)
        )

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

    # ---- a newer release that has got past decide ---------------------------------------------

    def with_newer_run(
        self, rows: Sequence[Mapping[str, object]], total: object = None
    ) -> FakeRunner:
        """A fake whose run 1100 (newer than this run, 1000) has the given jobs."""
        fake = FakeRunner()
        fake.release_runs = {"workflow_runs": [release_run(1100, "in_progress")]}
        fake.jobs = {"1100": {"total_count": len(rows) if total is None else total, "jobs": rows}}
        return fake

    def test_sabotage_a_newer_run_that_got_past_decide_refuses_the_held_hosts(self) -> None:
        for family in ("deliver", "deliver-held", "cut", "cut-held"):
            for status, conclusion in (
                ("queued", None),
                ("in_progress", None),
                ("completed", "success"),
                ("completed", "failure"),
            ):
                row: dict[str, object] = {
                    "name": release_steps.JOB_NAMES[family],
                    "status": status,
                    "conclusion": conclusion,
                }
                fake = self.with_newer_run([row])
                with self.assertRaises(release_steps.StepRefused) as caught:
                    release_steps.recheck(self.env(), fake)
                self.assertIn("1100", str(caught.exception), (family, status))
                self.assertIn("start a new release", str(caught.exception))
                self.assertEqual([], fake.gate_calls(), (family, status))

    def test_a_newer_run_whose_decide_is_only_queued_does_not_refuse_the_approval(self) -> None:
        # Queued behind the decide slot, it has read nothing: it will read this run when it starts,
        # and the overlap read there refuses it while this run's held hosts are applied.
        for status in ("queued", "waiting", "pending", "requested"):
            rows = [
                {"name": release_steps.JOB_NAMES["decide"], "status": status, "conclusion": None}
            ]
            fake = self.with_newer_run(rows)
            self.assertEqual(0, release_steps.recheck(self.env(), fake), status)
            self.assertEqual(1, len(fake.gate_calls()), status)

    def test_a_newer_run_whose_decide_is_under_way_refuses_the_held_hosts(self) -> None:
        # Its decide may already have read this run: it counts until its decide is finished.
        rows = [
            {
                "name": release_steps.JOB_NAMES["decide"],
                "status": "in_progress",
                "conclusion": None,
            }
        ]
        fake = self.with_newer_run(rows)
        with self.assertRaises(release_steps.StepRefused) as caught:
            release_steps.recheck(self.env(), fake)
        self.assertIn("1100", str(caught.exception))
        self.assertEqual([], fake.gate_calls())

    def test_a_newer_run_that_only_decided_and_skipped_its_deliveries_does_not_refuse(self) -> None:
        rows = [
            {
                "name": release_steps.JOB_NAMES["decide"],
                "status": "completed",
                "conclusion": "success",
            },
            {
                "name": release_steps.JOB_NAMES["deliver"],
                "status": "completed",
                "conclusion": "skipped",
            },
            {
                "name": release_steps.JOB_NAMES["cut"],
                "status": "completed",
                "conclusion": "skipped",
            },
            {
                "name": release_steps.JOB_NAMES["deliver-held"],
                "status": "completed",
                "conclusion": "skipped",
            },
            {
                "name": release_steps.JOB_NAMES["cut-held"],
                "status": "completed",
                "conclusion": "skipped",
            },
        ]
        self.assertEqual(0, release_steps.recheck(self.env(), self.with_newer_run(rows)))

    def test_sabotage_an_older_or_this_run_does_not_refuse_the_recheck(self) -> None:
        busy = [
            {"name": release_steps.JOB_NAMES["deliver"], "status": "queued", "conclusion": None}
        ]
        for number in (900, 1000):
            fake = FakeRunner()
            fake.release_runs = {"workflow_runs": [release_run(number, "in_progress")]}
            fake.jobs = {str(number): {"total_count": 1, "jobs": busy}}
            self.assertEqual(0, release_steps.recheck(self.env(), fake), number)

    def test_sabotage_a_newer_run_that_cannot_be_read_refuses_the_recheck(self) -> None:
        busy = [
            {
                "name": release_steps.JOB_NAMES["decide"],
                "status": "completed",
                "conclusion": "success",
            }
        ]
        cases: dict[str, FakeRunner] = {}
        unreadable_runs = FakeRunner()
        unreadable_runs.release_runs_status = 1
        cases["the run list call fails"] = unreadable_runs
        cases["the jobs call fails"] = self.with_newer_run(busy)
        cases["the jobs call fails"].jobs = {}
        cases["more jobs than were listed"] = self.with_newer_run(busy, total=150)
        cases["a run id that is not known"] = self.with_newer_run(busy)
        for label, fake in cases.items():
            env = (
                self.env(GITHUB_RUN_ID="x") if label == "a run id that is not known" else self.env()
            )
            with self.assertRaises(release_steps.StepRefused, msg=label):
                release_steps.recheck(env, fake)
            self.assertEqual([], fake.gate_calls(), label)


class HeldHostTaggedByANewerReleaseTests(unittest.TestCase):
    """A held host an older run waits on is refused once a newer release has tagged it.

    The recheck of the older run reads the newest tag of each held host from GitHub and compares it
    with what ``split`` recorded, so a tag the newer release cut, whichever way, is a refusal. This
    runs the gate's own ``recheck``, not a fake of it.
    """

    COMMIT = "c" * 40

    class Answers:
        def __init__(self, tags: list[dict[str, object]], status: str = "identical") -> None:
            self.tags = tags
            self.status = status

        def get_object(self, path: str) -> object:
            if path.endswith("/git/ref/heads/main"):
                return {"object": {"sha": "d" * 40}}
            return {"status": self.status}

        def get_list(self, path: str) -> object:
            return self.tags

    def recheck(self, tags: list[dict[str, object]], recorded: str) -> None:
        release_gate.recheck(
            release_cut.Delivered({"ops1": "pull"}, {}, {}),
            SHA,
            release_steps.MAIN_REF,
            recorded,
            "ops1",
            self.Answers(tags),
            REPOSITORY,
        )

    def tag(self, name: str) -> dict[str, object]:
        return {"ref": f"refs/tags/{name}", "object": {"type": "commit", "sha": self.COMMIT}}

    def test_an_untouched_held_host_passes_the_recheck(self) -> None:
        self.recheck([], "ops1=none")
        self.recheck([self.tag("ops1/2026.12.12.1")], f"ops1=ops1/2026.12.12.1@{self.COMMIT}")

    def test_sabotage_a_tag_cut_by_a_newer_release_on_a_held_host_is_refused(self) -> None:
        with self.assertRaises(release_gate.GateRefused) as caught:
            self.recheck([self.tag("ops1/2026.12.12.1")], "ops1=none")
        self.assertIn("changed while the release waited", str(caught.exception))
        with self.assertRaises(release_gate.GateRefused):
            self.recheck(
                [self.tag("ops1/2026.12.12.1"), self.tag("ops1/2026.12.12.2")],
                f"ops1=ops1/2026.12.12.1@{self.COMMIT}",
            )

    def test_the_step_that_runs_the_gate_turns_that_refusal_into_a_red_step(self) -> None:
        fake = FakeRunner()
        fake.recheck_output, fake.recheck_status = "", 1
        env = {
            "TARGET": SHA,
            "REPOSITORY": REPOSITORY,
            "HELD_HOSTS": "ops1",
            "HELD_TAGS": "ops1=none",
            "GITHUB_RUN_ID": "1000",
        }
        with mock.patch("sys.stdout", io.StringIO()), self.assertRaises(release_steps.StepRefused):
            release_steps.recheck(env, fake)


class CutTests(Quiet):
    """The routine cut: the hosts the plan settled, except the hosts held for the owner."""

    def env(self, **overrides: str) -> dict[str, str]:
        env = {
            "TARGET": SHA,
            "REPOSITORY": REPOSITORY,
            "TAG_TOKEN": "app-token",
            "GH_TOKEN": "read-token",
            "SETTLED_ROUTINE": "app1 edge1",
            "HELD_HOSTS": "ops1",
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
            ],
            [
                item
                for command, _ in fake.calls
                if command[0] == "gh" and "-X" in command
                for item in command
                if item.startswith(("tag=", "ref="))
            ],
        )

    def test_sabotage_a_held_host_that_the_plan_found_clean_is_not_tagged_by_the_routine_cut(
        self,
    ) -> None:
        # The plan runs every host, so a held host whose plan came back clean is among the settled
        # ones. Its tag is the owner's click, not a clean plan: only cut_held may write it.
        fake = FakeRunner()
        self.assertEqual(0, release_steps.cut(self.env(SETTLED_ROUTINE="app1 ops1"), fake))
        self.assertEqual(["ref=refs/tags/app1/2026.12.12.1"], fake.created)
        only_held = FakeRunner()
        self.assertEqual(0, release_steps.cut(self.env(SETTLED_ROUTINE="ops1"), only_held))
        self.assertEqual([], only_held.calls, "nothing is left to tag, so nothing is read")

    def test_the_routine_cut_never_reads_what_the_held_call_settled(self) -> None:
        fake = FakeRunner()
        release_steps.cut(self.env(SETTLED_HELD="ops1 app2"), fake)
        self.assertNotIn("ref=refs/tags/ops1/2026.12.12.1", fake.created)
        self.assertNotIn("ref=refs/tags/app2/2026.12.12.1", fake.created)

    def test_a_cut_that_is_not_told_the_held_hosts_refuses(self) -> None:
        for held in ("", "OPS1", "ops1,ops1"):
            fake = FakeRunner()
            with self.assertRaises(release_steps.StepRefused):
                release_steps.cut(self.env(HELD_HOSTS=held), fake)
            self.assertEqual([], fake.calls, held)

    def test_only_the_write_calls_carry_the_app_token(self) -> None:
        fake = FakeRunner()
        release_steps.cut(self.env(), fake)
        for command, env in fake.calls:
            writes = command[0] == "gh" and "-X" in command
            if command[0] == "git":
                continue
            self.assertEqual("app-token" if writes else "read-token", env["GH_TOKEN"], command)

    def test_the_cut_program_is_asked_before_any_tag_is_written(self) -> None:
        fake = FakeRunner()
        release_steps.cut(self.env(SETTLED_ROUTINE="app1"), fake)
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

    def test_no_settled_host_cuts_nothing_and_reads_nothing(self) -> None:
        fake = FakeRunner()
        self.assertEqual(0, release_steps.cut(self.env(SETTLED_ROUTINE=""), fake))
        self.assertEqual([], fake.calls)

    def test_a_host_name_that_may_not_be_tagged_is_refused_before_anything_is_written(self) -> None:
        with mock.patch.object(release_steps, "NEVER_HOSTS", frozenset({"zed9"})):
            for name in ("zed9", "EDGE1", "edge1/x", "edge1;rm"):
                fake = FakeRunner()
                with self.assertRaises(release_steps.StepRefused):
                    release_steps.cut(self.env(SETTLED_ROUTINE=name), fake)
                self.assertEqual([], fake.calls, name)

    def test_a_host_named_twice_is_tagged_once(self) -> None:
        fake = FakeRunner()
        release_steps.cut(self.env(SETTLED_ROUTINE="app1 app1"), fake)
        self.assertEqual(["ref=refs/tags/app1/2026.12.12.1"], fake.created)

    def test_the_tag_message_names_the_host_the_commit_and_the_kind(self) -> None:
        self.assertEqual(
            f"release of app1 at {SHA} (routine)", release_steps.tag_message("app1", SHA, "routine")
        )
        self.assertEqual(
            f"release of app1 at {SHA} (held)", release_steps.tag_message("app1", SHA, "held")
        )

    def test_the_tag_message_refuses_a_kind_it_does_not_know(self) -> None:
        with self.assertRaises(ValueError):
            release_steps.tag_message("app1", SHA, "night")

    def test_cut_writes_routine_and_cut_held_writes_held_into_the_tag_message(self) -> None:
        def messages(calls: list[tuple[list[str], dict[str, str]]]) -> list[str]:
            return [arg for argv, _ in calls for arg in argv if arg.startswith("message=")]

        routine = FakeRunner()
        release_steps.cut(self.env(SETTLED_ROUTINE="app1"), routine)
        self.assertEqual([f"message=release of app1 at {SHA} (routine)"], messages(routine.calls))
        held = FakeRunner()
        release_steps.cut_held(self.env(SETTLED_HELD="ops1"), held)
        self.assertEqual([f"message=release of ops1 at {SHA} (held)"], messages(held.calls))

    # ---- a host already tagged at this commit ---------------------------------------------

    def test_sabotage_a_host_already_tagged_at_this_commit_is_skipped_and_the_run_stays_green(
        self,
    ) -> None:
        # release_cut.py refuses a second tag on one commit, which made the day run red on the
        # night's commit. A host whose newest tag is this commit is done: say so, write nothing.
        fake = FakeRunner()
        fake.tagged_at_target = {"app1": "app1/2026.12.12.1\n"}
        self.assertEqual(0, release_steps.cut(self.env(), fake))
        self.assertNotIn("ref=refs/tags/app1/2026.12.12.1", fake.created)
        self.assertIn("ref=refs/tags/edge1/2026.12.12.1", fake.created)
        asked = [c for c, _ in fake.calls if len(c) > 2 and Path(c[1]).name == "release_cut.py"]
        self.assertFalse(any(c[c.index("--host") + 1] == "app1" for c in asked), asked)

    def test_the_skip_is_said_in_the_summary(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        summary = Path(directory.name) / "summary"
        fake = FakeRunner()
        fake.tagged_at_target = {"app1": "app1/2026.12.12.1\n", "edge1": "edge1/2026.12.12.1\n"}
        release_steps.cut(self.env(GITHUB_STEP_SUMMARY=str(summary)), fake)
        text = summary.read_text(encoding="utf-8")
        self.assertIn("app1: already tagged app1/2026.12.12.1 at this commit", text)
        self.assertIn("edge1: already tagged edge1/2026.12.12.1 at this commit", text)
        self.assertEqual([], fake.created)

    def test_sabotage_a_tag_of_another_host_or_another_shape_does_not_count_as_done(self) -> None:
        for listing in ("edge1/2026.12.12.1\n", "app1/latest\n", "app1/2026.12.12.01\n", "app1\n"):
            fake = FakeRunner()
            fake.tagged_at_target = {"app1": listing}
            release_steps.cut(self.env(SETTLED_ROUTINE="app1"), fake)
            self.assertEqual(["ref=refs/tags/app1/2026.12.12.1"], fake.created, listing)

    def test_a_tag_listing_that_fails_is_not_a_pass(self) -> None:
        fake = FakeRunner()
        fake.tag_listing_status = 128
        self.assertEqual(1, release_steps.cut(self.env(SETTLED_ROUTINE="app1"), fake))
        self.assertEqual([], fake.created)

    def test_git_itself_lists_an_annotated_tag_on_this_commit(self) -> None:
        # The listing is git's `--points-at`, which reads through an annotated tag to its commit,
        # and the tags cut here are annotated: read it from a real repository, not from a fake.
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory)
            identity = {
                "GIT_AUTHOR_NAME": "t",
                "GIT_AUTHOR_EMAIL": "t@example.invalid",
                "GIT_COMMITTER_NAME": "t",
                "GIT_COMMITTER_EMAIL": "t@example.invalid",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_CONFIG_SYSTEM": os.devnull,
                "PATH": os.environ["PATH"],
            }
            for argv in (
                ["init", "-q", "-b", "main"],
                ["commit", "-q", "--allow-empty", "-m", "first"],
                ["tag", "-a", "-m", "release", "app1/2026.12.12.1"],
                ["tag", "-a", "-m", "release", "edge1/2026.12.12.1"],
                ["commit", "-q", "--allow-empty", "-m", "second"],
                ["tag", "-a", "-m", "release", "app1/2026.12.13.1"],
            ):
                git(repository, identity, argv)
            first = git(repository, identity, ["rev-parse", "HEAD~1"]).strip()
            second = git(repository, identity, ["rev-parse", "HEAD"]).strip()
            run = release_steps.run_command
            self.assertEqual(
                ("app1/2026.12.12.1",),
                release_steps.tags_at_target("app1", first, run, identity, repository),
            )
            self.assertEqual(
                ("app1/2026.12.13.1",),
                release_steps.tags_at_target("app1", second, run, identity, repository),
            )
            self.assertEqual(
                (), release_steps.tags_at_target("db1", first, run, identity, repository)
            )


class CutHeldTests(Quiet):
    """The held cut: a held host is tagged only after the owner approved it in this run."""

    def env(self, **overrides: str) -> dict[str, str]:
        env = {
            "TARGET": SHA,
            "REPOSITORY": REPOSITORY,
            "TAG_TOKEN": "app-token",
            "GH_TOKEN": "read-token",
            "SETTLED_HELD": "ops1 dbx1",
            "HELD_HOSTS": release_steps.only_hosts_value(("dbx1", "ops1")),
        }
        env.update(overrides)
        return env

    def test_the_held_hosts_the_second_call_settled_are_tagged_and_no_other_host(self) -> None:
        fake = FakeRunner()
        self.assertEqual(0, release_steps.cut_held(self.env(), fake))
        self.assertEqual(
            ["ref=refs/tags/dbx1/2026.12.12.1", "ref=refs/tags/ops1/2026.12.12.1"],
            sorted(fake.created),
        )

    def test_two_approved_held_hosts_from_the_real_click_value_are_both_tagged(self) -> None:
        # The workflow passes decide's held_only, which only_hosts_value writes: spaces, not commas.
        fake = FakeRunner()
        held_only = release_steps.only_hosts_value(("edge1", "ops1"))
        env = self.env(SETTLED_HELD="edge1 ops1", HELD_HOSTS=held_only)
        self.assertEqual(0, release_steps.cut_held(env, fake))
        self.assertEqual(
            ["ref=refs/tags/edge1/2026.12.12.1", "ref=refs/tags/ops1/2026.12.12.1"],
            sorted(fake.created),
        )

    def test_a_clean_held_host_outside_the_clicks_list_is_not_tagged(self) -> None:
        # Night click covers ops1 and edge1 only; micros1 and mx1 planned clean in deliver-held.
        fake = FakeRunner()
        env = self.env(
            SETTLED_HELD="edge1 micros1 mx1 ops1",
            HELD_HOSTS=release_steps.only_hosts_value(("edge1", "ops1")),
        )
        self.assertEqual(0, release_steps.cut_held(env, fake))
        self.assertEqual(
            ["ref=refs/tags/edge1/2026.12.12.1", "ref=refs/tags/ops1/2026.12.12.1"],
            sorted(fake.created),
        )

    def test_a_host_that_is_not_held_is_never_tagged_here(self) -> None:
        fake = FakeRunner()
        release_steps.cut_held(self.env(SETTLED_HELD="app1 ops1"), fake)
        self.assertEqual(["ref=refs/tags/ops1/2026.12.12.1"], fake.created)

    def test_sabotage_a_host_clean_in_the_first_call_but_not_settled_by_the_second_is_not_tagged(
        self,
    ) -> None:
        # ops1 was clean in the first call (so it is among that call's settled hosts); the second
        # call planned it again and its apply failed, so it is missing from the second call's list.
        # The second call plans every held host again, so its list alone says which are done.
        for second in ("dbx1", "", "none"):
            fake = FakeRunner()
            env = self.env(SETTLED_ROUTINE="app1 ops1 dbx1", SETTLED_HELD=second)
            self.assertEqual(0, release_steps.cut_held(env, fake), second)
            self.assertNotIn("ref=refs/tags/ops1/2026.12.12.1", fake.created, second)
        fake = FakeRunner()
        self.assertEqual(
            0, release_steps.cut_held(self.env(SETTLED_ROUTINE="ops1", SETTLED_HELD=""), fake)
        )
        self.assertEqual([], fake.calls, "nothing settled, so nothing is read or written")

    def test_no_token_touches_nothing(self) -> None:
        fake = FakeRunner()
        env = self.env()
        env.pop("TAG_TOKEN")
        with self.assertRaises(release_steps.StepRefused):
            release_steps.cut_held(env, fake)
        self.assertEqual([], fake.calls)

    def test_a_held_cut_that_is_not_told_the_held_hosts_refuses(self) -> None:
        for held in ("", "none", "OPS1"):
            fake = FakeRunner()
            with self.assertRaises(release_steps.StepRefused):
                release_steps.cut_held(self.env(HELD_HOSTS=held), fake)
            self.assertEqual([], fake.calls, held)


class AttemptTests(Quiet):
    """A run started again reuses the first attempt's approvals and outputs, so it is refused."""

    def test_the_first_attempt_passes(self) -> None:
        self.assertEqual(0, release_steps.check_attempt({"RUN_ATTEMPT": "1"}))

    def test_sabotage_a_later_attempt_is_refused_with_a_message_saying_to_start_a_new_run(
        self,
    ) -> None:
        for value in ("2", "3", "10", "0", "", "01", "1 ", "x"):
            with self.assertRaises(release_steps.StepRefused) as caught:
                release_steps.check_attempt({"RUN_ATTEMPT": value})
            self.assertIn("start a new run of the Release workflow", str(caught.exception))
        with self.assertRaises(release_steps.StepRefused):
            release_steps.check_attempt({})
        self.assertEqual(0, release_steps.check_attempt({"RUN_ATTEMPT": "1"}))

    def test_main_runs_the_attempt_check(self) -> None:
        import contextlib

        for value, status in (("1", 0), ("2", 1)):
            err = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"RUN_ATTEMPT": value}, clear=True),
                contextlib.redirect_stderr(err),
            ):
                self.assertEqual(status, release_steps.main(["attempt"]))
            if status:
                self.assertIn("start a new run", err.getvalue())


class SecondRunOfADayTests(Quiet):
    """A second start of a day, on a commit already tagged everywhere, does nothing and is green."""

    HOSTS = "app1 edge1 ops1"

    def test_sabotage_the_second_run_on_a_tagged_commit_changes_nothing_and_stays_green(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            outputs = Path(directory) / "output"
            summary = Path(directory) / "summary"
            fake = FakeRunner()
            fake.split = GOOD_SPLIT.replace("later_hosts=db1", "later_hosts=none").replace(
                "reason_db1=later: not returnable at night\n", ""
            )
            base = release_env(GITHUB_OUTPUT=str(outputs), GITHUB_STEP_SUMMARY=str(summary))
            run_env = {
                "TARGET": SHA,
                "REPOSITORY": REPOSITORY,
                "TAG_TOKEN": "app-token",
                "GH_TOKEN": "read-token",
                "SETTLED_ROUTINE": self.HOSTS,
                "SETTLED_HELD": "ops1",
                "HELD_HOSTS": "ops1",
                "GITHUB_STEP_SUMMARY": str(summary),
            }

            # The first start of the day: the plan settles every host and the tags are cut.
            with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
                self.assertEqual(0, release_steps.decide(base, fake, DAY))
            self.assertEqual(0, release_steps.cut(run_env, fake))
            self.assertEqual(0, release_steps.cut_held(run_env, fake))
            self.assertEqual(
                [
                    "ref=refs/tags/app1/2026.12.12.1",
                    "ref=refs/tags/edge1/2026.12.12.1",
                    "ref=refs/tags/ops1/2026.12.12.1",
                ],
                sorted(fake.created),
            )

            # The second start, hours later, on the same commit: every host is tagged at it.
            fake.created.clear()
            fake.calls.clear()
            fake.tagged_at_target = {host: f"{host}/2026.12.12.1\n" for host in self.HOSTS.split()}
            summary.unlink()
            outputs.unlink()
            with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
                self.assertEqual(0, release_steps.decide(base, fake, DAY))
            self.assertEqual(0, release_steps.cut(run_env, fake), "the routine cut stays green")
            self.assertEqual(0, release_steps.cut_held(run_env, fake), "the held cut stays green")
            self.assertEqual([], fake.created, "no tag is written")
            asked = [c for c, _ in fake.calls if len(c) > 1 and Path(c[1]).name == "release_cut.py"]
            self.assertEqual([], asked, "release_cut.py is not even asked")
            writes = [c for c, _ in fake.calls if c[0] == "gh" and "-X" in c]
            self.assertEqual([], writes)
            text = summary.read_text(encoding="utf-8")
            self.assertEqual(3, text.count("already tagged"), text)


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
                "HELD_HOSTS": "ops1",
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
        self.assertEqual("switch=on\n", output.getvalue())

    def test_the_switch_command_prints_off_when_the_switch_is_off(self) -> None:
        import contextlib

        output = io.StringIO()
        with mock.patch.object(release_steps, "DELIVERY_ENABLED", False):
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


# ---- a fake GitHub for the runs of the release workflow ----------------------------------------
# The steps' own functions run against this world: its runs, their jobs and main's tip are read and
# written through the same ``gh`` commands the steps use. Each job is a state, and the burst walks
# every order in which the enabled steps may happen. One read of the other runs is one step here: a
# wait inside a read is not interleaved with other runs (BetweenJobsRetryTests covers that wait).

STATE_ROWS: dict[str, dict[str, str]] = {
    "queued": {"status": "queued"},
    "answering": {"status": "in_progress"},
    "running": {"status": "in_progress"},
    "waiting": {"status": "waiting"},
    "read": {"status": "in_progress"},
    "started": {"status": "in_progress"},
    "success": {"status": "completed", "conclusion": "success"},
    "refused": {"status": "completed", "conclusion": "success"},
    "failed": {"status": "completed", "conclusion": "failure"},
    "red": {"status": "completed", "conclusion": "failure"},
    "skipped": {"status": "completed", "conclusion": "skipped"},
    "cancelled": {"status": "completed", "conclusion": "cancelled"},
    "lost": {"status": "completed", "conclusion": "cancelled"},
}
# The text of an answer that says the other runs could not be read. Only an unreadable read may
# carry it: a refusal that says so must never be green.
UNREADABLE_TEXT = "could not be read"


class Release:
    """One run of the release workflow: the state of each of its jobs, and what decide answered."""

    def __init__(self, number: int, target: str, hold: bool) -> None:
        self.number = number
        self.target = target
        self.hold = hold
        self.decide = "queued"  # queued, answering, success, refused, red, cancelled
        self.answer: str | None = (
            None  # what the read of the other runs said, when it said anything
        )
        self.changes = ""  # yes, or no when every host is already at the target
        self.deliver = "none"  # none, running, success, failed, skipped
        self.cut = "none"  # none, running, success, skipped
        self.approve = "none"  # none, waiting, success, skipped
        self.dheld = "none"  # none, running, success, failed, skipped
        self.cheld = "none"  # none, running, success, skipped
        self.follow = "none"  # none, read, started, success, lost
        self.follow_tip: str | None = None
        self.follow_held = "none"  # none, read, started, success, lost, skipped
        self.follow_held_tip: str | None = None

    def jobs(self) -> tuple[tuple[str, str], ...]:
        return (
            ("decide", self.decide),
            ("deliver", self.deliver),
            ("approve", self.approve),
            ("deliver-held", self.dheld),
            ("cut", self.cut),
            ("cut-held", self.cheld),
            ("follow-on", self.follow),
            ("follow-on-held", self.follow_held),
        )

    def rows(self) -> list[dict[str, object]]:
        return [
            {"name": release_steps.JOB_NAMES[family], **STATE_ROWS[state]}
            for family, state in self.jobs()
            if state != "none"
        ]

    def settle_rest(self) -> None:
        """A decide that did not succeed: every later job is skipped.

        GitHub shows a job whose if is false as skipped.
        """
        for field in ("deliver", "cut", "approve", "dheld", "cheld", "follow", "follow_held"):
            if getattr(self, field) == "none":
                setattr(self, field, "skipped")

    def finished(self) -> bool:
        if self.decide in ("refused", "red", "cancelled"):
            return True
        if self.decide != "success":
            return False
        return (
            self.deliver in ("success", "failed", "skipped")
            and self.cut in ("success", "skipped")
            and self.approve in ("success", "failed", "skipped")
            and self.dheld in ("success", "failed", "skipped")
            and self.cheld in ("success", "skipped")
            and self.follow in ("success", "lost")
            and self.follow_held in ("success", "lost", "skipped")
        )


def blocking(run: Release) -> bool:
    """Whether a run is putting a commit or a tag on a host right now."""
    return "running" in (run.deliver, run.cut, run.dheld, run.cheld)


def tagged(world: World, target: str) -> bool:
    """Whether a finished release has tagged every host of ``target``: its cut, and any held cut."""
    return any(
        run.target == target and run.cut == "success" and (not run.hold or run.cheld == "success")
        for run in world.runs
    )


def failed(world: World) -> bool:
    """Whether a failure has happened here: a red decide, a failed deliver, a lost follow-on."""
    return any(
        run.decide == "red"
        or run.deliver == "failed"
        or run.dheld == "failed"
        or run.follow == "lost"
        or run.follow_held == "lost"
        for run in world.runs
    )


def violations(world: World) -> list[str]:
    """What this world breaks: two deliveries at once, or an unreadable answer that was green."""
    found: list[str] = []
    if sum(blocking(run) for run in world.runs) > 1:
        found.append("two deliveries at once")
    for run in world.runs:
        if run.decide == "refused" and run.answer is not None and UNREADABLE_TEXT in run.answer:
            found.append(f"run {run.number} ended green on an unreadable read")
    return found


class World:
    """Main's tip, the runs, and each job's state, each step a method the burst can order."""

    merge_budget = 10

    def __init__(self) -> None:
        self.tip = format(0, "040x")
        self.merges = 0
        self.runs: list[Release] = []
        self.next_number = 1000
        self.clock = FakeClock()
        self.dispatched: list[dict[str, object]] = []
        self.refuse_dispatch = False
        self.fail_reads = 0
        # Failures are injected before the backstop only: the backstop's own walk runs clean, so
        # what it must carry is what the failures before it left.
        self.failures_allowed = True

    def __call__(
        self, argv: Sequence[str], env: Mapping[str, str]
    ) -> subprocess.CompletedProcess[str]:
        command = list(argv)
        if command[0] != "gh":
            return done("", 1, "the world answers only gh")
        path = next(item for item in command if item.startswith("repos/"))
        if "POST" in command:
            body = json.loads(Path(command[command.index("--input") + 1]).read_text("utf-8"))
            if not path.endswith("/dispatches") or self.refuse_dispatch:
                return done("", 1, "HTTP 422")
            self.dispatched.append(body)
            self.start(self.tip, hold=False)
            return done("{}")
        if path == f"repos/{REPOSITORY}/branches/main":
            return done(json.dumps({"commit": {"sha": self.tip}}))
        if "/actions/workflows/ansible-delivery.yml/runs" in path:
            return done(json.dumps({"total_count": 0, "workflow_runs": []}))
        if "/actions/workflows/release.yml/runs" in path:
            if self.fail_reads > 0:
                self.fail_reads -= 1
                return done("", 1, "the world cannot answer this read")
            return done(json.dumps(self.run_page(path)))
        if "/actions/runs/" in path and "/jobs" in path:
            number = int(path.split("/actions/runs/")[1].split("/")[0])
            rows = self.run(number).rows()
            return done(json.dumps({"total_count": len(rows), "jobs": rows}))
        return done("", 1, "not answered by the world")

    def run_page(self, path: str) -> dict[str, object]:
        query = dict(part.split("=", 1) for part in path.split("?", 1)[1].split("&"))
        listed = [run for run in reversed(self.runs) if query.get("head_sha") in (None, run.target)]
        per_page = int(query.get("per_page", "30"))
        page = int(query.get("page", "1"))
        shown = listed[(page - 1) * per_page : page * per_page]
        return {
            "total_count": len(listed),
            "workflow_runs": [
                {"id": run.number, "status": run_status(run), "head_sha": run.target}
                for run in shown
            ],
        }

    def run(self, number: int) -> Release:
        return next(run for run in self.runs if run.number == number)

    def env(self, run: Release) -> dict[str, str]:
        return {"REPOSITORY": REPOSITORY, "TARGET": run.target, "GITHUB_RUN_ID": str(run.number)}

    def start(self, target: str, hold: bool) -> Release:
        # GitHub drops the older decide still queued when a newer one queues: it is
        # cancelled.
        for run in self.runs:
            if run.decide == "queued":
                run.decide = "cancelled"
                run.settle_rest()
        run = Release(self.next_number, target, hold)
        self.next_number += 1
        self.runs.append(run)
        return run

    def merge(self, hold: bool = False) -> Release:
        self.merges += 1
        self.tip = format(self.merges, "040x")
        return self.start(self.tip, hold)

    def slot_free(self) -> bool:
        """The decide group runs one decide at a time: a run answering holds the group."""
        return not any(run.decide == "answering" for run in self.runs)

    def read(self, run: Release, failures: int) -> None:
        """The decide job's read of the other runs, with the first ``failures`` tries unreadable."""
        self.fail_reads = failures
        try:
            run.answer = release_steps.overlap_problem(
                self, self.env(run), REPOSITORY, DAY, self.clock.pause()
            )
            run.decide = "answering"
        except release_steps.StepRefused:
            run.decide = "red"
            run.settle_rest()
        finally:
            self.fail_reads = 0

    def answer(self, run: Release) -> None:
        """The decide job's answer: the switch, the changes found, and which jobs come next."""
        if run.answer is not None:
            run.decide = "refused"
            run.settle_rest()
            return
        run.decide = "success"
        run.changes = "no" if not run.hold and tagged(self, run.target) else "yes"
        if run.changes == "no":
            run.deliver, run.cut = "skipped", "skipped"
        else:
            run.deliver = "running"
        if run.hold and run.changes == "yes":
            run.approve, run.dheld, run.cheld, run.follow_held = "none", "none", "none", "none"
        else:
            run.approve, run.dheld, run.cheld = "skipped", "skipped", "skipped"
            run.follow_held = "skipped"

    def gate_fails(self, run: Release) -> None:
        run.decide = "red"
        run.settle_rest()

    def deliver_done(self, run: Release) -> None:
        run.deliver = "success"
        if run.hold:
            run.approve = "waiting"

    def deliver_fails(self, run: Release) -> None:
        # A failed deliver settles no host: nothing is cut, and a held run never reaches its owner.
        run.deliver = "failed"
        run.cut = "skipped"
        run.approve = run.dheld = run.cheld = run.follow_held = "skipped"

    def cut_starts(self, run: Release) -> None:
        run.cut = "running"

    def cut_ends(self, run: Release) -> None:
        run.cut = "success"

    def approve_owner(self, run: Release) -> None:
        """The owner's approval, then the recheck: it refuses while a newer run is past decide."""
        if release_steps.newer_problem(self, self.env(run), REPOSITORY) is None:
            run.approve = "success"
            run.dheld = "running"
        else:
            run.approve = "failed"
            run.dheld = "skipped"
            run.cheld = "skipped"

    def dheld_done(self, run: Release) -> None:
        run.dheld = "success"

    def dheld_fails(self, run: Release) -> None:
        run.dheld = "failed"
        run.cheld = "skipped"

    def cheld_starts(self, run: Release) -> None:
        run.cheld = "running"

    def cheld_ends(self, run: Release) -> None:
        run.cheld = "success"

    def follow_action(self, run: Release, which: str, action: str) -> None:
        """One step of a follow-on job: its read of main, its start, its end, or its loss."""
        if action == "never runs":
            setattr(run, which, "lost")
        elif action == "reads main":
            tip = release_steps.follow_plan(self.env(run), self, DAY)
            setattr(run, which + "_tip", tip)
            setattr(run, which, "read")
        elif action == "starts":
            tip = getattr(run, which + "_tip")
            if tip is not None:
                release_steps.follow_start(self.env(run), tip, self)
            setattr(run, which, "started")
        else:
            setattr(run, which, "success")

    def follow_due(self, run: Release) -> bool:
        return (
            run.decide == "success"
            and run.deliver in ("success", "failed", "skipped")
            and run.cut in ("success", "skipped")
        )

    def held_follow_due(self, run: Release) -> bool:
        return (
            run.approve in ("success", "failed")
            and run.dheld in ("success", "failed", "skipped")
            and run.cheld in ("success", "skipped")
        )

    def enabled(self) -> list[tuple[str, str, int]]:
        """Each step that may happen now, as (label, verb, run number); a merge is run 0."""
        steps: list[tuple[str, str, int]] = []
        if self.merges < self.merge_budget:
            steps.append((f"merge {self.merges + 1}", "merge", 0))
        for run in self.runs:
            n = run.number
            if run.decide == "queued" and self.slot_free():
                steps.append((f"decide {n} reads", "read", n))
                if self.failures_allowed:
                    steps += [
                        (f"decide {n} reads, first try unreadable", "read_first", n),
                        (f"decide {n} reads, every try unreadable", "read_every", n),
                        (f"decide {n} gate refuses", "gate_fails", n),
                    ]
            if run.decide == "answering":
                steps.append((f"decide {n} answers", "answer", n))
            if run.deliver == "running":
                steps.append((f"deliver {n} ends", "deliver_done", n))
                if self.failures_allowed:
                    steps.append((f"deliver {n} fails", "deliver_fails", n))
            if run.deliver == "success" and run.cut == "none":
                steps.append((f"cut {n} starts", "cut_starts", n))
            if run.cut == "running":
                steps.append((f"cut {n} ends", "cut_ends", n))
            if run.approve == "waiting":
                steps.append((f"owner approves {n}", "approve_owner", n))
            if run.dheld == "running":
                steps.append((f"deliver-held {n} ends", "dheld_done", n))
                if self.failures_allowed:
                    steps.append((f"deliver-held {n} fails", "dheld_fails", n))
            if run.dheld == "success" and run.cheld == "none":
                steps.append((f"cut-held {n} starts", "cheld_starts", n))
            if run.cheld == "running":
                steps.append((f"cut-held {n} ends", "cheld_ends", n))
            steps += self.follow_steps(run, "follow", n, self.follow_due(run), "follow")
            steps += self.follow_steps(
                run, "follow_held", n, self.held_follow_due(run), "held follow"
            )
        return steps

    def follow_steps(
        self, run: Release, which: str, number: int, due: bool, label: str
    ) -> list[tuple[str, str, int]]:
        state = getattr(run, which)
        if not due:
            return []
        if state == "none":
            steps = [(f"{label}-on {number} reads main", f"{which}:reads main", number)]
            if self.failures_allowed:
                steps.append((f"{label}-on {number} never runs", f"{which}:never runs", number))
            return steps
        if state == "read":
            return [(f"{label}-on {number} starts", f"{which}:starts", number)]
        if state == "started":
            return [(f"{label}-on {number} ends", f"{which}:ends", number)]
        return []

    def decide(self, run: Release) -> None:
        """Read and answer in one step: the form the between-jobs and follow-on tests use."""
        self.read(run, 0)
        if run.decide == "answering":
            self.answer(run)

    def key(self) -> tuple[object, ...]:
        """What the world is, for the walk: main's tip and each run's jobs and what they decided."""
        runs = tuple(
            (
                run.number,
                run.target,
                run.hold,
                run.decide,
                run.answer,
                run.changes,
                run.deliver,
                run.cut,
                run.approve,
                run.dheld,
                run.cheld,
                run.follow,
                run.follow_tip,
                run.follow_held,
                run.follow_held_tip,
            )
            for run in self.runs
        )
        return (self.tip, self.merges, self.failures_allowed, runs)

    def step(self, verb: str, number: int) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            if verb == "merge":
                self.merge()
            elif verb == "read":
                self.read(self.run(number), 0)
            elif verb == "read_first":
                self.read(self.run(number), 1)
            elif verb == "read_every":
                self.read(self.run(number), release_steps.READ_ATTEMPTS)
            elif ":" in verb:
                which, action = verb.split(":")
                self.follow_action(self.run(number), which, action)
            else:
                getattr(self, verb)(self.run(number))


def run_status(run: Release) -> str:
    if run.decide == "queued":
        return "queued"
    return "completed" if run.finished() else "in_progress"


def backstop_of(world: World) -> World:
    """The world after the backstop: the scheduled day start, which starts a run at main's tip."""
    after = copy.deepcopy(world)
    after.failures_allowed = False
    with contextlib.redirect_stdout(io.StringIO()):
        after.start(after.tip, hold=False)
    return after


def every_order(world: World) -> tuple[list[tuple[tuple[str, ...], World]], list[str], int]:
    """Walk every order the enabled steps may take, once per distinct world they reach.

    Returns the orders that end, each with the world it ends in, the problems the worlds reached
    break, and how many distinct worlds the walk visited. Two orders that reach the same world are
    walked once: what is checked is a property of each world.
    """
    seen: set[tuple[object, ...]] = set()
    ended: list[tuple[tuple[str, ...], World]] = []
    broken: list[str] = []

    def walk(state: World, order: tuple[str, ...]) -> None:
        key = state.key()
        if key in seen:
            return
        seen.add(key)
        broken.extend(f"{problem} after {' > '.join(order)}" for problem in violations(state))
        steps = state.enabled()
        if not steps:
            ended.append((order, state))
            return
        for label, verb, number in steps:
            child = copy.deepcopy(state)
            child.step(verb, number)
            walk(child, (*order, label))

    walk(world, ())
    return ended, broken, len(seen)


class FollowOnTests(Quiet):
    """The follow-on: it starts one next release when main moved on, by day only."""

    def start_world(self) -> tuple[World, Release]:
        world = World()
        first = world.merge()
        world.decide(first)
        world.deliver_done(first)
        world.cut_starts(first)
        world.cut_ends(first)
        return world, first

    def follow(self, world: World, first: Release, now: datetime.datetime = DAY) -> str:
        summary = io.StringIO()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "summary"
            env = world.env(first) | {"GITHUB_STEP_SUMMARY": str(path)}
            self.assertEqual(0, release_steps.follow_on(env, world, now))
            summary.write(path.read_text(encoding="utf-8"))
        return summary.getvalue()

    def test_nothing_merged_since_the_run_read_main_starts_nothing(self) -> None:
        world, first = self.start_world()
        text = self.follow(world, first)
        self.assertIn("Nothing has merged since this release began.", text)
        self.assertEqual([], world.dispatched)

    def test_main_moved_on_in_the_day_starts_one_release_of_the_new_tip(self) -> None:
        world, first = self.start_world()
        world.merge()
        text = self.follow(world, first)
        self.assertEqual(1, len(world.dispatched), text)
        self.assertIn("Started a release", text)

    def test_a_refused_run_at_the_new_tip_is_carried_by_the_follow_on(self) -> None:
        world, first = self.start_world()
        refused = world.merge()
        world.runs[-1].decide = "refused"
        self.assertEqual("refused", refused.decide)
        text = self.follow(world, first)
        self.assertEqual(1, len(world.dispatched), text)
        body = world.dispatched[0]
        self.assertEqual("main", body["ref"])
        expedite = body["inputs"]["expedite"]  # type: ignore[index]
        self.assertNotIn("\n", expedite)
        self.assertIn(str(first.number), expedite)
        self.assertIn(world.tip[:12], expedite)
        self.assertIn("Started a release", text)

    def test_outside_the_day_window_main_moving_on_starts_nothing(self) -> None:
        world, first = self.start_world()
        world.merge()
        night = datetime.datetime(2026, 12, 12, 3, 0, tzinfo=datetime.UTC)
        text = self.follow(world, first, now=night)
        self.assertEqual([], world.dispatched)
        self.assertIn("outside the day window", text)

    def test_a_failed_delivery_starts_no_follow_on_for_the_same_hosts(self) -> None:
        # A host whose apply failed or answered unhealthy has no tag, and the next run would read
        # its tag as older and send it the same commits again. The failed run's follow-on stops.
        world, first = self.start_world()
        first.deliver = "failed"
        world.merge()
        text = self.follow(world, first)
        self.assertEqual([], world.dispatched, text)
        self.assertIn("not started", text)

    def test_a_failed_cut_starts_no_follow_on(self) -> None:
        world, first = self.start_world()
        first.cut = "failed"
        world.merge()
        text = self.follow(world, first)
        self.assertEqual([], world.dispatched, text)
        self.assertIn("not started", text)

    def test_a_failed_held_delivery_starts_no_follow_on_held(self) -> None:
        world, first = self.start_world()
        first.hold = True
        world.deliver_done(first)
        first.approve = "success"
        first.dheld = "failed"
        world.merge()
        text = self.follow(world, first)
        self.assertEqual([], world.dispatched, text)
        self.assertIn("not started", text)

    def test_sabotage_no_failed_conclusions_lets_a_failed_delivery_start_the_follow_on(
        self,
    ) -> None:
        # Break the mechanism: with no conclusion counted as a failure, the same failed release
        # starts its follow-on again. The scenario above rests on FAILED_CONCLUSIONS and goes red.
        world, first = self.start_world()
        first.deliver = "failed"
        world.merge()
        with mock.patch.object(release_steps, "FAILED_CONCLUSIONS", frozenset()):
            text = self.follow(world, first)
        self.assertEqual(1, len(world.dispatched), text)

    def test_a_refused_start_is_red(self) -> None:
        world, first = self.start_world()
        world.merge()
        world.refuse_dispatch = True
        with tempfile.TemporaryDirectory() as directory:
            env = world.env(first) | {"GITHUB_STEP_SUMMARY": str(Path(directory) / "s")}
            with self.assertRaises(release_steps.StepRefused):
                release_steps.follow_on(env, world, DAY)


class ScheduledAfterFailureTests(Quiet):
    """Once live, a scheduled start delivers nothing while the newest delivering run has failed.

    A host that run did not settle has no tag, so a schedule would read its older tag and send it
    the same commits again by itself. A push or a manual start is not held by this.
    """

    def setUp(self) -> None:
        live = mock.patch.object(go_live, "GO_LIVE", True)
        live.start()
        self.addCleanup(live.stop)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.outputs = Path(directory.name) / "outputs"
        self.summary = Path(directory.name) / "summary"

    @staticmethod
    def jobs(**conclusions: str | None) -> dict[str, object]:
        """The jobs of one earlier run: each keyword is a job family, with _ for -."""
        listed = [
            {
                "name": release_steps.JOB_NAMES[key.replace("_", "-")],
                "status": "completed" if value is not None else "in_progress",
                "conclusion": value,
            }
            for key, value in conclusions.items()
        ]
        return {"total_count": len(listed), "jobs": listed}

    FAILED = {"decide": "success", "deliver": "failure", "cut": "success"}
    NOTHING = {
        "decide": "success",
        "deliver": "skipped",
        "cut": "skipped",
        "deliver_held": "skipped",
        "cut_held": "skipped",
    }
    DELIVERED = {"decide": "success", "deliver": "success", "cut": "success"}

    def fake(self, earlier: Mapping[int, Mapping[str, str | None]]) -> FakeRunner:
        fake = FakeRunner()
        fake.release_runs = {
            "total_count": len(earlier),
            "workflow_runs": [
                {"id": number, "status": "completed", "created_at": "2026-12-12T08:00:00Z"}
                for number in earlier
            ],
        }
        fake.jobs = {str(number): self.jobs(**row) for number, row in earlier.items()}
        return fake

    def decide(
        self, fake: FakeRunner, event: str = "schedule", now: datetime.datetime = DAY
    ) -> dict[str, str]:
        env = release_env(GITHUB_OUTPUT=str(self.outputs), GITHUB_STEP_SUMMARY=str(self.summary))
        env["EVENT_NAME"] = event
        if event == "workflow_dispatch":
            env["EXPEDITE"] = "the fix must go out"
        self.assertEqual(0, release_steps.decide(env, fake, now, pause=FakeClock().pause()))
        return read_outputs(self.outputs)

    def test_a_scheduled_start_after_a_failed_delivery_delivers_nothing(self) -> None:
        outputs = self.decide(self.fake({999: self.FAILED}))
        self.assertEqual("off", outputs["switch"])
        text = self.summary.read_text(encoding="utf-8")
        self.assertIn("999", text)
        self.assertIn("manual start", text)

    def test_before_go_live_a_failed_delivery_warns_and_the_schedule_delivers(self) -> None:
        out = io.StringIO()
        with mock.patch.object(go_live, "GO_LIVE", False), contextlib.redirect_stdout(out):
            outputs = self.decide(self.fake({999: self.FAILED}))
        self.assertEqual("on", outputs["switch"])
        self.assertIn("::warning::Not blocked before go-live", out.getvalue())
        self.assertIn("999", out.getvalue())

    def test_before_go_live_an_unreadable_list_of_runs_still_delivers_nothing(self) -> None:
        fake = self.fake({999: self.FAILED})
        fake.release_runs_status = 1
        with mock.patch.object(go_live, "GO_LIVE", False):
            self.assertEqual("off", self.decide(fake)["switch"])

    def test_a_push_after_a_failed_delivery_is_not_held(self) -> None:
        self.assertEqual("on", self.decide(self.fake({999: self.FAILED}), event="push")["switch"])

    def test_a_manual_start_after_a_failed_delivery_is_not_held(self) -> None:
        outputs = self.decide(self.fake({999: self.FAILED}), event="workflow_dispatch")
        self.assertEqual("on", outputs["switch"])

    def test_an_intervening_run_that_delivered_nothing_does_not_hide_the_failure(self) -> None:
        outputs = self.decide(self.fake({998: self.FAILED, 999: self.NOTHING}))
        self.assertEqual("off", outputs["switch"])

    def test_a_later_delivery_that_succeeded_releases_the_hold(self) -> None:
        outputs = self.decide(self.fake({998: self.FAILED, 999: self.DELIVERED}))
        self.assertEqual("on", outputs["switch"])

    def test_a_delivery_cancelled_by_a_newer_run_does_not_block_schedules_for_ever(self) -> None:
        # The newest run that delivered decides: a cancel that a newer run superseded is not a
        # failure, and an older failure under it is not read past it.
        cancelled = {"decide": "success", "deliver": "cancelled", "cut": "skipped"}
        outputs = self.decide(self.fake({998: self.FAILED, 999: cancelled}))
        self.assertEqual("on", outputs["switch"])

    def test_sabotage_a_cancel_counted_as_a_failure_holds_schedules_for_ever(self) -> None:
        # Break the mechanism: with cancel counted as a failure, the superseded cancel holds every
        # later schedule. The scenario above rests on HELD_CONCLUSIONS and goes red.
        cancelled = {"decide": "success", "deliver": "cancelled", "cut": "skipped"}
        with mock.patch.object(release_steps, "HELD_CONCLUSIONS", release_steps.FAILED_CONCLUSIONS):
            outputs = self.decide(self.fake({999: cancelled}))
        self.assertEqual("off", outputs["switch"])

    def test_no_earlier_delivery_means_a_scheduled_start_delivers(self) -> None:
        self.assertEqual("on", self.decide(self.fake({999: self.NOTHING}))["switch"])

    def test_an_unreadable_list_of_runs_delivers_nothing(self) -> None:
        fake = self.fake({999: self.FAILED})
        fake.release_runs_status = 1
        outputs = self.decide(fake)
        self.assertEqual("off", outputs["switch"])
        self.assertIn("could not be read", self.summary.read_text(encoding="utf-8"))

    def test_a_job_list_not_read_whole_delivers_nothing(self) -> None:
        fake = self.fake({999: self.FAILED})
        listed = self.jobs(**self.FAILED)
        listed["total_count"] = 9
        fake.jobs = {**fake.jobs, "999": listed}
        self.assertEqual("off", self.decide(fake)["switch"])


class BetweenJobsRetryTests(Quiet):
    """An older run between jobs is read again for two minutes, and only then refuses."""

    def test_a_between_jobs_older_run_is_read_again_before_refusing(self) -> None:
        world = World()
        older = world.merge()
        world.decide(older)
        older.deliver = "none"
        older.cut = "none"
        older.approve = "skipped"
        newer = world.merge()
        world.decide(newer)
        self.assertEqual("refused", newer.decide)
        self.assertGreaterEqual(world.clock.now, release_steps.BETWEEN_JOBS_SECONDS)
        self.assertGreaterEqual(world.clock.sleeps, 12)

    def test_an_older_run_that_finishes_during_the_wait_lets_the_later_run_deliver(self) -> None:
        world = World()
        older = world.merge()
        world.decide(older)
        older.deliver = "none"
        older.cut = "none"
        older.approve = "skipped"

        def finish_older() -> None:
            # The delivery and the cut have ended; the follow-on has its row, queued, and changes
            # no host, so it never stops the newer run.
            older.deliver = "success"
            older.cut = "success"
            older.follow = "queued"

        world.clock.on_sleep = finish_older
        newer = world.merge()
        world.decide(newer)
        self.assertEqual("success", newer.decide)
        self.assertEqual("running", newer.deliver)
        self.assertGreaterEqual(world.clock.sleeps, 1)

    def test_an_older_run_with_only_a_follow_on_running_does_not_block(self) -> None:
        # A follow-on that is queued or running changes no host, so it never stops a run.
        world = World()
        older = world.merge()
        world.decide(older)
        world.deliver_done(older)
        world.cut_starts(older)
        world.cut_ends(older)
        older.follow = "read"
        newer = world.merge()
        world.decide(newer)
        self.assertEqual("success", newer.decide)
        self.assertEqual(0, world.clock.sleeps)

    def test_an_older_run_blocked_while_its_cut_is_running_still_refuses(self) -> None:
        world = World()
        older = world.merge()
        world.decide(older)
        world.deliver_done(older)
        older.cut = "running"
        newer = world.merge()
        world.decide(newer)
        self.assertEqual("refused", newer.decide)


BACKSTOP_WEEKS = 10_000
BACKSTOP_SEED = 20261213
WEEK_MINUTES = 7 * 24 * 60


def cron_offsets() -> list[int]:
    """Return the minute after midnight UTC of each backstop cron, in the order they are listed."""
    return [
        int(cron.split()[1]) * 60 + int(cron.split()[0]) for cron in release_steps.SCHEDULE_CRONS
    ]


class SeededDraws:
    """Whole-minute draws that repeat for a seed: each draw hashes the seed and the draw's count."""

    def __init__(self, seed: int) -> None:
        self.seed = seed
        self.count = 0

    def minutes(self, low: int, high: int) -> int:
        digest = hashlib.sha256(f"{self.seed}:{self.count}".encode("ascii")).digest()
        self.count += 1
        return low + int.from_bytes(digest[:8], "big") % (high - low + 1)


def in_day_window(minute: int) -> bool:
    """Return whether an absolute minute (from a midnight UTC) is in the day window of a run."""
    day_from = release_steps.DAY_FROM_HOUR * 60
    day_until = release_steps.DAY_UNTIL_HOUR * 60
    return day_from <= minute % (24 * 60) < day_until


def week_starts(lateness: Callable[[int, int], int]) -> list[int]:
    """Return the actual start of every cron from two days before the week to two after it.

    ``lateness(day, index)`` is the minutes the ``index``-th cron of ``day`` is late: each start has
    its own lateness, so no single delay is taken for all of them.
    """
    return sorted(
        day * 24 * 60 + offset + lateness(day, index)
        for day in range(-2, 9)
        for index, offset in enumerate(cron_offsets())
    )


def longest_wait(starts: Sequence[int]) -> int:
    """Return the longest wait, in minutes, for a delivering start over one week of ``starts``.

    A failure just after one delivering start waits for the next one, so the widest gap between two
    consecutive delivering starts is the longest wait the week holds.
    """
    delivering = [minute for minute in starts if in_day_window(minute)]
    gaps = [
        later - max(earlier, 0)
        for earlier, later in zip(delivering, delivering[1:], strict=False)
        if later > 0 and earlier < WEEK_MINUTES
    ]
    return max(gaps, default=0)


class BackstopTests(unittest.TestCase):
    """The backstop: four evenly spaced starts a day, each late by its own lateness.

    This is a likely bound and not a promise. The tests hold the arithmetic of the starts, one
    example in which a whole day has no delivering start, and the longest wait over seeded random
    weeks against the bound release_steps.md states.
    """

    def test_the_four_crons_are_evenly_spaced_from_half_past_midnight(self) -> None:
        self.assertEqual([30, 6 * 60 + 30, 12 * 60 + 30, 18 * 60 + 30], cron_offsets())

    def test_a_start_takes_its_own_lateness_so_a_whole_day_can_have_no_delivering_start(
        self,
    ) -> None:
        # Lateness by index: 00:30 on time, 06:30 on time, 12:30 eight hours late, 18:30 two hours
        # late. Their starts of the day are 00:30, 06:30, 20:30 and 20:30: all night.
        late = {0: 0, 1: 0, 2: 8 * 60, 3: 2 * 60}
        day_zero = [
            minute
            for minute in week_starts(lambda day, index: late[index] if day == 0 else 0)
            if 0 <= minute < 24 * 60
        ]
        self.assertEqual([30, 6 * 60 + 30, 20 * 60 + 30, 20 * 60 + 30], day_zero)
        self.assertEqual([], [minute for minute in day_zero if in_day_window(minute)])

    def test_over_ten_thousand_random_weeks_the_longest_wait_is_within_the_likely_bound(
        self,
    ) -> None:
        draws = SeededDraws(BACKSTOP_SEED)
        low = release_steps.BACKSTOP_LATE_LOW_HOURS * 60
        high = release_steps.BACKSTOP_LATE_HOURS * 60
        longest = 0
        for _ in range(BACKSTOP_WEEKS):
            starts = week_starts(lambda _day, _index: draws.minutes(low, high))
            longest = max(longest, longest_wait(starts))
        self.assertLessEqual(
            longest,
            release_steps.BACKSTOP_LIKELY_WAIT_HOURS * 60,
            "the longest wait over the seeded weeks is above the likely bound",
        )


class UnchangedTests(Quiet):
    """A run whose every host is already at its target delivers nothing: changes is no."""

    AT_TARGET = "\n".join(
        [
            "routine_hosts=app1,edge1",
            "later_hosts=none",
            "held_hosts=none",
            "held_tags=none",
            "reason_app1=routine: already at the target, nothing to read; class empty",
            "reason_edge1=routine: already at the target, nothing to read; class empty",
        ]
    )

    def decide_with(self, split: str) -> dict[str, str]:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        outputs = Path(directory.name) / "output"
        env = release_env(
            GITHUB_OUTPUT=str(outputs), GITHUB_STEP_SUMMARY=str(Path(directory.name) / "s")
        )
        self.assertEqual(
            0, release_steps.decide(env, FakeRunner(split=split), DAY, pause=FakeClock().pause())
        )
        return read_outputs(outputs)

    def test_every_host_at_its_target_is_unchanged(self) -> None:
        self.assertEqual("no", self.decide_with(self.AT_TARGET)["changes"])

    def test_one_host_with_commits_since_its_tag_is_a_change(self) -> None:
        split = self.AT_TARGET.replace(
            "reason_edge1=routine: already at the target, nothing to read; class empty",
            "reason_edge1=routine: 2 commit(s) since its tag, each merged and approved;"
            " class empty",
        )
        self.assertEqual("yes", self.decide_with(split)["changes"])

    def test_a_held_or_later_host_is_a_change(self) -> None:
        self.assertEqual("yes", self.decide_with(GOOD_SPLIT)["changes"])

    def test_no_host_at_all_is_a_change_so_the_deliveries_run_as_before(self) -> None:
        empty = "\n".join(
            [
                "routine_hosts=none",
                "later_hosts=none",
                "held_hosts=none",
                "held_tags=none",
            ]
        )
        self.assertEqual("yes", self.decide_with(empty)["changes"])

    def test_the_gate_and_the_steps_say_the_at_target_detail_the_same_way(self) -> None:
        self.assertEqual(release_gate.AT_TARGET_DETAIL, release_steps.AT_TARGET_DETAIL)

    def test_a_reason_that_only_begins_with_the_sentence_is_not_the_sentence(self) -> None:
        longer = self.AT_TARGET.replace(
            "reason_edge1=routine: already at the target, nothing to read; class empty",
            "reason_edge1=routine: already at the target, nothing to read and 2 commit(s) since"
            " its tag; class empty",
        )
        trailing = self.AT_TARGET.replace(
            "reason_edge1=routine: already at the target, nothing to read; class empty",
            "reason_edge1=routine: already at the target, nothing to read; class empty; more",
        )
        self.assertEqual("yes", self.decide_with(longer)["changes"])
        self.assertEqual("yes", self.decide_with(trailing)["changes"])


class UnchangedAgainstTheRealGateTests(unittest.TestCase):
    """The sentence is read from what release_gate.py's own split prints, on a real repository."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.repo = Repository(self.root)
        self.c1 = self.repo.commit({"f.txt": "1\n"}, "2026-12-01T10:00:00+00:00")
        self.c2 = self.repo.commit({"f.txt": "2\n"}, "2026-12-02T10:00:00+00:00")
        self.c3 = self.repo.commit({"f.txt": "3\n"}, "2026-12-03T10:00:00+00:00")
        self.repo.tag("edge1/2026.12.01.1", self.c2, annotated=True)
        self.repo.git("update-ref", release_cut.MAIN_TIP_REF, self.c2)

    def printed(self, target: str, answers: FakeAnswers) -> str:
        """Run the real gate's split for ``target`` and return what it prints. The classifier is a
        fixed one (every host is class empty): the sentence does not depend on the class."""
        delivered = release_cut.Delivered({"edge1": "pull"}, {}, {})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = release_gate.main(
                [
                    "--root",
                    str(self.root),
                    "--repo",
                    REPOSITORY,
                    "split",
                    "--target",
                    target,
                    "--ref",
                    release_cut.MAIN_REF,
                    "--window",
                    "day",
                ],
                answers=answers,
                classify=lambda _root, hosts, _base, _target: {host: "empty" for host in hosts},
                delivered=delivered,
            )
        self.assertEqual(0, code)
        return out.getvalue()

    def test_the_sentence_is_printed_when_the_tag_is_at_the_target(self) -> None:
        answer = release_steps.parse_split(self.printed(self.c2, FakeAnswers({})))
        self.assertEqual(
            "routine: already at the target, nothing to read; class empty",
            answer.reasons["edge1"],
        )
        self.assertTrue(release_steps.unchanged(answer))

    def test_the_sentence_is_not_printed_one_commit_after_the_tag(self) -> None:
        self.repo.git("update-ref", release_cut.MAIN_TIP_REF, self.c3)
        answers = FakeAnswers(
            Spec(3, reviews=GOOD_REVIEWS).payloads(release_gate.REPOSITORY, self.c3)
        )
        answer = release_steps.parse_split(self.printed(self.c3, answers))
        self.assertEqual(
            "routine: 1 commit(s) since its tag, each merged and approved; class empty",
            answer.reasons["edge1"],
        )
        self.assertFalse(release_steps.unchanged(answer))


class ReadRetryTests(Quiet):
    """An unreadable read of the other runs is tried three times in all, ten seconds apart."""

    def test_an_unreadable_read_is_tried_again_and_then_answers(self) -> None:
        world = World()
        run = world.merge()
        world.fail_reads = 2
        answer = release_steps.overlap_problem(
            world, world.env(run), REPOSITORY, DAY, world.clock.pause()
        )
        self.assertIsNone(answer)
        self.assertEqual(2 * release_steps.READ_RETRY_SECONDS, world.clock.now)
        self.assertEqual(2, world.clock.sleeps)

    def test_an_unreadable_read_on_every_try_is_a_red_refusal_that_says_nothing_was_delivered(
        self,
    ) -> None:
        world = World()
        run = world.merge()
        world.fail_reads = release_steps.READ_ATTEMPTS
        with self.assertRaises(release_steps.StepRefused) as caught:
            release_steps.overlap_problem(
                world, world.env(run), REPOSITORY, DAY, world.clock.pause()
            )
        self.assertIn("nothing is delivered", str(caught.exception))
        self.assertIn("the next push carries the merge", str(caught.exception))
        self.assertEqual(release_steps.READ_ATTEMPTS - 1, world.clock.sleeps)

    def test_the_retry_is_three_tries_in_all(self) -> None:
        self.assertEqual(3, release_steps.READ_ATTEMPTS)
        self.assertEqual(10, release_steps.READ_RETRY_SECONDS)


# The merges of the burst, the first of them held. Every order of their steps is walked, and that
# walk grows fast with each merge: this is the largest burst whose walk runs in test time.
BURST_MERGES = 2


class BurstTests(Quiet):
    """A burst of merges during one delivery, in every order the enabled steps can take.

    The claims walked here, for every order of the burst's steps (the merges, each run's reads,
    answers, deliveries, cuts, owner approvals and follow-ons, and any failure they can have):
    no two deliveries run at once; no run ends green on an unreadable read; every run finishes;
    and main's tip is tagged when no failure happened, and once the backstop has run when one did.
    """

    def burst(self) -> World:
        world = World()
        world.merge_budget = BURST_MERGES
        world.merge(hold=True)
        return world

    def test_every_order_of_the_burst_is_checked(self) -> None:
        ended, broken, visited = every_order(self.burst())
        self.assertGreater(len(ended), 4, "the orders were not enumerated")
        self.assertEqual([], broken[:5], f"{len(broken)} problems reached")
        unfinished = [order for order, end in ended if not all(r.finished() for r in end.runs)]
        self.assertEqual([], unfinished[:3], "a run was left unfinished")
        # The walk must reach the cases that matter: a refused run, a follow-on that starts a
        # release, a run whose every host was already at its target, and each failure.
        self.assertTrue(any(r.decide == "refused" for _, e in ended for r in e.runs))
        self.assertTrue(any(e.dispatched for _, e in ended))
        self.assertTrue(any(r.changes == "no" for _, e in ended for r in e.runs))
        self.assertTrue(any(r.decide == "red" for _, e in ended for r in e.runs))
        self.assertTrue(any(r.deliver == "failed" for _, e in ended for r in e.runs))
        self.assertTrue(any(r.follow == "lost" for _, e in ended for r in e.runs))
        self.assertTrue(any(r.approve == "failed" for _, e in ended for r in e.runs))
        # With no failure, main's tip is tagged by the time the burst ends.
        lost_without_failure = [
            order for order, end in ended if not failed(end) and not tagged(end, end.tip)
        ]
        self.assertEqual([], lost_without_failure[:3], "a merge was lost with no failure")
        # Each failure that ends untagged must be tagged once the backstop has run after it: the
        # backstop walk shares one memo, since the states it reaches overlap.
        memo: dict[tuple[object, ...], tuple[int, int, int]] = {}
        not_carried = 0
        seen_failures: set[tuple[object, ...]] = set()
        for _, end in ended:
            if not failed(end) or tagged(end, end.tip) or end.key() in seen_failures:
                continue
            seen_failures.add(end.key())
            _, untagged, bad = bad_endings(backstop_of(end), memo)
            not_carried += untagged + bad
        self.assertTrue(seen_failures, "no failure order needs the backstop")
        self.assertEqual(0, not_carried, f"{len(seen_failures)} failure worlds checked")
        self.assertGreater(visited, len(ended))


def bad_endings(
    state: World, memo: dict[tuple[object, ...], tuple[int, int, int]]
) -> tuple[int, int, int]:
    """Count the bad endings reached from ``state``: (untagged with no failure, untagged, broken).

    Each state is judged once, and ``memo`` keeps the answer, so walks that reach the same states
    share their work. A state is a function of its key, so the memo is exact.
    """
    key = state.key()
    if key in memo:
        return memo[key]
    broken = len(violations(state))
    steps = state.enabled()
    if not steps:
        untagged = 0 if tagged(state, state.tip) else 1
        result = (0 if failed(state) else untagged, untagged, broken)
    else:
        total = [broken, 0, 0]
        for _label, verb, number in steps:
            child = copy.deepcopy(state)
            child.step(verb, number)
            sub = bad_endings(child, memo)
            total = [total[0] + sub[0], total[1] + sub[1], total[2] + sub[2]]
        result = (total[0], total[1], total[2])
    memo[key] = result
    return result


# ---- mx1: the steps' own lock, proved on its own --------------------------------------------

ALWAYS_TAG = f"mx1={'mx1/2026.12.01.1'}@{SHA}"
ROUTINE_MX1 = GOOD_SPLIT.replace(
    "routine_hosts=app1,edge1", "routine_hosts=app1,edge1,mx1"
).replace("reason_app1=", "reason_mx1=routine: the owner merged it\nreason_app1=")
LATER_MX1 = GOOD_SPLIT.replace("later_hosts=db1", "later_hosts=db1,mx1").replace(
    "reason_db1=", "reason_mx1=later: x\nreason_db1="
)
AT_TARGET_HELD = "\n".join(
    [
        "routine_hosts=app1,edge1",
        "later_hosts=none",
        "held_hosts=mx1",
        f"held_tags={ALWAYS_TAG}",
        "reason_app1=routine: already at the target, nothing to read; class empty",
        "reason_edge1=routine: already at the target, nothing to read; class empty",
        "reason_mx1=held: already at the target, nothing to read; class proof; "
        "every change to this host waits for the owner",
    ]
)
COMMITS_HELD = AT_TARGET_HELD.replace(
    "reason_mx1=held: already at the target, nothing to read; class proof;",
    "reason_mx1=held: 2 commit(s) since its tag; who merged them was not read; class proof;",
)
OTHER_HELD_AT_TARGET = (
    AT_TARGET_HELD.replace("held_hosts=mx1", "held_hosts=ops1")
    .replace(f"held_tags={ALWAYS_TAG}", "held_tags=ops1=ops1/2026.12.01.1@" + SHA)
    .replace("reason_mx1=", "reason_ops1=")
)


def _refused_by_steps(text: str) -> bool:
    try:
        release_steps.parse_split(text)
    except release_steps.StepRefused:
        return True
    return False


def _cut_env(settled: str, held: str) -> dict[str, str]:
    return {
        "TARGET": SHA,
        "REPOSITORY": REPOSITORY,
        "TAG_TOKEN": "app-token",
        "GH_TOKEN": "read-token",
        "SETTLED_ROUTINE": settled,
        "HELD_HOSTS": held,
    }


def _mx1_probe_cut_refused() -> str | None:
    # The gate was bypassed: mx1 settled and not held. Refused before any read.
    fake = FakeRunner()
    try:
        release_steps.cut(_cut_env("mx1 app1", "ops1"), fake)
    except release_steps.StepRefused:
        return None if not fake.calls else "the routine cut read the tags of mx1"
    return "the routine cut tagged an always-held host"


def _mx1_probe_others_tagged() -> str | None:
    # A clean held mx1 is among the settled ones: the other host is tagged, mx1 is not.
    fake = FakeRunner()
    try:
        code = release_steps.cut(_cut_env("mx1 app1", "mx1"), fake)
    except release_steps.StepRefused as error:
        return f"the routine cut was refused: {error}"
    if code != 0:
        return f"the routine cut exited {code}"
    if "ref=refs/tags/app1/2026.12.12.1" not in fake.created:
        return "app1 was not tagged"
    if any("mx1/" in created for created in fake.created):
        return "mx1 was tagged by the routine cut"
    return None


def _mx1_probe_lone_clean_held() -> str | None:
    # Only a clean held mx1 settled: nothing is tagged and the run stays green.
    fake = FakeRunner()
    try:
        code = release_steps.cut(_cut_env("mx1", "mx1"), fake)
    except release_steps.StepRefused as error:
        return f"the routine cut was refused: {error}"
    if code != 0 or fake.created:
        return f"the routine cut tagged or failed (exit {code}): {fake.created}"
    return None


def _probe(label: str, check: Callable[[], str | None]) -> tuple[str, Callable[[], str | None]]:
    return label, check


STEPS_PROBES: list[tuple[str, Callable[[], str | None]]] = [
    _probe(
        "an always-held host in the routine list is refused",
        lambda: (
            None
            if _refused_by_steps(ROUTINE_MX1)
            else "an always-held host in the routine list was accepted"
        ),
    ),
    _probe(
        "an always-held host in the later list is refused",
        lambda: (
            None
            if _refused_by_steps(LATER_MX1)
            else "an always-held host in the later list was accepted"
        ),
    ),
    _probe(
        "the routine cut refuses an always-held host that is settled but not held",
        _mx1_probe_cut_refused,
    ),
    _probe(
        "the routine cut tags the other settled host, not a held always-held host",
        _mx1_probe_others_tagged,
    ),
    _probe(
        "a lone clean always-held host that is held is no routine tag",
        _mx1_probe_lone_clean_held,
    ),
    _probe(
        "an always-held host held at its target is unchanged",
        lambda: (
            None
            if release_steps.unchanged(release_steps.parse_split(AT_TARGET_HELD))
            else "held mx1 at its target made the run a change"
        ),
    ),
    _probe(
        "an always-held host with commits since its tag is a change",
        lambda: (
            None
            if not release_steps.unchanged(release_steps.parse_split(COMMITS_HELD))
            else "held mx1 with commits since its tag was called unchanged"
        ),
    ),
    _probe(
        "a held host that is not always-held is a change, even at its target",
        lambda: (
            None
            if not release_steps.unchanged(release_steps.parse_split(OTHER_HELD_AT_TARGET))
            else "a held host outside the always-held list was called unchanged"
        ),
    ),
]

# Each broken mechanism, and the probes that must turn red under it: the steps' list is emptied,
# or its at-target sentence match accepts anything.
STEPS_MECHANISMS: dict[str, Callable[[], AbstractContextManager[object]]] = {
    "the steps' own list of always-held hosts": lambda: mock.patch.object(
        release_steps, "ALWAYS_HELD_HOSTS", frozenset()
    ),
    "the at-target sentence of a held host is matched": lambda: mock.patch.object(
        release_steps, "held_at_target_reason", lambda reason: True
    ),
}
MECHANISM_PROBES: dict[str, list[str]] = {
    "the steps' own list of always-held hosts": [
        "an always-held host in the routine list is refused",
        "an always-held host in the later list is refused",
        "the routine cut refuses an always-held host that is settled but not held",
        "an always-held host held at its target is unchanged",
    ],
    "the at-target sentence of a held host is matched": [
        "an always-held host with commits since its tag is a change",
    ],
}


class AlwaysHeldLock(unittest.TestCase):
    """mx1 is held, never routine or later. The gate holds it; this is release_steps' own lock."""

    def test_every_probe_is_right_on_the_real_code(self) -> None:
        for label, check in STEPS_PROBES:
            with self.subTest(label):
                self.assertIsNone(check())

    def test_each_broken_steps_mechanism_turns_its_probes_red(self) -> None:
        probes = dict(STEPS_PROBES)
        for mechanism, patch in STEPS_MECHANISMS.items():
            for label in MECHANISM_PROBES[mechanism]:
                with self.subTest(mechanism=mechanism, probe=label), patch():
                    self.assertIsNotNone(probes[label](), f"breaking {mechanism!r} left it green")

    def test_the_gate_and_the_steps_hold_the_same_always_held_and_barred_hosts(self) -> None:
        self.assertEqual(release_gate.ALWAYS_HELD_HOSTS, release_steps.ALWAYS_HELD_HOSTS)
        self.assertEqual(release_gate.OWNER_WAIT_DETAIL, release_steps.OWNER_WAIT_DETAIL)
        # No host is barred in the committed code: micros1 is enrolled and mx1 is held by
        # ALWAYS_HELD_HOSTS. No other test needs a real host barred: they patch in a made-up one.
        self.assertEqual(release_gate.NEVER_HOSTS, release_steps.NEVER_HOSTS)
        self.assertEqual(release_steps.NEVER_HOSTS, frozenset())


if __name__ == "__main__":
    unittest.main()
