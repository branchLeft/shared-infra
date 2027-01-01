#!/usr/bin/env python3
"""Pin tests: a push to main skips a check only when the merge queue ran that same check.

Four ``ci.yml`` jobs ask the ``queue-proof`` action whether the merge queue already passed the
pushed commit, and skip their steps when it did. These tests run the action's own script against
a stand-in ``gh``, and read ``ci.yml`` for which jobs skip and how.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

import yaml

import ci_skip

ROOT = Path(__file__).resolve().parent.parent
ACTION = ROOT / ".github" / "actions" / "queue-proof" / "action.yml"
CI = ROOT / ".github" / "workflows" / "ci.yml"
WORKFLOW = ".github/workflows/ci.yml"
SHA = "a" * 40
GUARD = "steps.proof.outputs.tested != 'true'"
PROVED_JOBS = {
    "typecheck",
    "hetzner-typecheck",
    "hetzner-host-typecheck",
    "hetzner-provision-checks",
}


def queue_run(**changes: object) -> dict[str, object]:
    run: dict[str, object] = {
        "path": WORKFLOW,
        "event": "merge_group",
        "head_sha": SHA,
        "head_branch": "gh-readonly-queue/main/pr-1-abc",
        "status": "completed",
        "conclusion": "success",
    }
    run.update(changes)
    return run


def judged(runs: list[dict[str, object]] | None) -> str:
    """Run the action's script with a ``gh`` that answers ``runs``, or fails when None."""
    step = yaml.safe_load(ACTION.read_text(encoding="utf-8"))["runs"]["steps"][0]
    with tempfile.TemporaryDirectory() as temp:
        fake = Path(temp) / "gh"
        answer = Path(temp) / "answer.json"
        if runs is None:
            fake.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        else:
            answer.write_text(
                json.dumps({"total_count": len(runs), "workflow_runs": runs}), encoding="utf-8"
            )
            fake.write_text(f"#!/bin/sh\ncat '{answer}'\n", encoding="utf-8")
        fake.chmod(0o755)
        output = Path(temp) / "output"
        output.touch()
        environment = dict(os.environ)
        environment.update(
            PATH=f"{temp}{os.pathsep}{environment['PATH']}",
            RUNNER_TEMP=temp,
            GITHUB_OUTPUT=str(output),
            REPO="owner/repo",
            SHA=SHA,
            WORKFLOW=WORKFLOW,
        )
        subprocess.run(
            ["bash", "-eo", "pipefail", "-c", step["run"]],
            cwd=ROOT,
            env=environment,
            check=True,
            capture_output=True,
        )
        lines = output.read_text(encoding="utf-8").splitlines()
    return next(line.removeprefix("tested=") for line in lines if line.startswith("tested="))


def jobs() -> dict[str, Any]:
    loaded: dict[str, Any] = yaml.safe_load(CI.read_text(encoding="utf-8"))["jobs"]
    return loaded


def proof_index(job: dict[str, Any]) -> int | None:
    for index, step in enumerate(job.get("steps", [])):
        if step.get("uses") == "./.github/actions/queue-proof":
            return index
    return None


class QueueProofActionTests(unittest.TestCase):
    def test_the_script_is_reached_only_on_a_push(self) -> None:
        step = yaml.safe_load(ACTION.read_text(encoding="utf-8"))["runs"]["steps"][0]
        self.assertEqual("github.event_name == 'push'", step["if"])

    def test_a_green_queue_run_of_this_commit_proves_it(self) -> None:
        self.assertEqual("true", judged([queue_run()]))

    def test_anything_short_of_that_leaves_the_steps_to_run(self) -> None:
        cases: dict[str, list[dict[str, object]] | None] = {
            "gh fails": None,
            "no run": [],
            "failed run": [queue_run(conclusion="failure")],
            "run still going": [queue_run(status="in_progress", conclusion=None)],
            "another commit": [queue_run(head_sha="b" * 40)],
            "a push run, not the queue's": [queue_run(event="push", head_branch="main")],
            "another workflow": [queue_run(path=".github/workflows/other.yml")],
        }
        for name, runs in cases.items():
            with self.subTest(case=name):
                self.assertEqual("false", judged(runs))


class ProvedJobTests(unittest.TestCase):
    def test_only_the_named_jobs_skip_on_the_proof(self) -> None:
        found = {key for key, job in jobs().items() if proof_index(job) is not None}
        self.assertEqual(PROVED_JOBS, found)

    def test_a_proved_job_never_skips_steps_on_a_queue_entry(self) -> None:
        # The proof is of the run. A job that can skip its own steps on a queue entry
        # (ci_skip.UNITS) may have passed there without running them.
        self.assertEqual(set(), PROVED_JOBS - set(ci_skip.ALWAYS_RUN))

    def test_every_step_after_the_proof_is_guarded_and_the_job_is_not(self) -> None:
        for key in sorted(PROVED_JOBS):
            job = jobs()[key]
            at = proof_index(job)
            assert at is not None
            with self.subTest(job=key):
                steps = job["steps"]
                self.assertEqual(1, at, "only Checkout may come before the proof")
                self.assertTrue(steps[0]["uses"].startswith("actions/checkout@"))
                self.assertEqual("proof", steps[at]["id"])
                self.assertEqual({"workflow": WORKFLOW}, steps[at]["with"])
                self.assertEqual({GUARD}, {step.get("if") for step in steps[at + 1 :]})
                # The only allowed need is the changeset gate. It has no `if` and is
                # ALWAYS_RUN in ci_skip, so it runs on every merge-queue entry and
                # these jobs are never skipped there by a skipped gate; a red gate
                # fails the queue run anyway.
                self.assertEqual(["changeset-gate"], job.get("needs"))
                self.assertEqual("read", job["permissions"]["actions"])


if __name__ == "__main__":
    unittest.main()
