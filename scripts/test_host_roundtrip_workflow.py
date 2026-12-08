"""Pin tests for .github/workflows/host-roundtrip.yml, read as parsed YAML.

The workflow runs a host playbook in containers on a hosted runner, nightly and on demand, and
gates nothing. Its shape is the control: two triggers and no other, a read-only token, no secret,
no environment, one job on a hosted runner with a time limit, one run at a time, every action
pinned by a full commit id, no input interpolated into a script, and a red job for a leftover.
Each loosening has a test that makes it and expects it found.
"""

from __future__ import annotations

import pathlib
import re
import unittest

from test_workflow_concurrency import load

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
WORKFLOW = WORKFLOWS / "host-roundtrip.yml"
TOOL = ROOT / "ansible" / "tools" / "host_roundtrip.py"
SUMMARY = ROOT / "ansible" / "tools" / "host_roundtrip_summary.py"

JOB = "round-trip"
INPUTS = {"host", "older", "newer"}
PIN = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
CRON = re.compile(r"^(\d{1,2}) (\d{1,2}) \* \* \*$")
MAX_MINUTES = 60
HOSTED_PIN = "ubuntu-24.04"


def text() -> str:
    return WORKFLOW.read_text(encoding="utf-8")


def parsed(source: str) -> dict:
    data = load(source)
    assert isinstance(data, dict)
    return data


def other_crons() -> set[str]:
    """Every cron of every other workflow, as written."""
    found: set[str] = set()
    for path in sorted(WORKFLOWS.glob("*.y*ml")):
        if path != WORKFLOW:
            found |= set(
                re.findall(r"cron:\s*'([^']+)'", path.read_text(encoding="utf-8"))
            )
    return found


def problems(source: str, crons: set[str] | None = None) -> list[str]:
    """Every way the workflow is looser than the shape it is pinned to."""
    found: list[str] = []
    data = parsed(source)
    crons = other_crons() if crons is None else crons
    triggers = data.get("on")
    if not isinstance(triggers, dict) or set(triggers) != {
        "schedule",
        "workflow_dispatch",
    }:
        found.append(
            f"triggers are {sorted(triggers) if isinstance(triggers, dict) else triggers}"
        )
        return found
    schedule = triggers["schedule"]
    if not isinstance(schedule, list) or len(schedule) != 1:
        found.append("not exactly one scheduled time")
    else:
        cron = str(schedule[0].get("cron"))
        match = CRON.match(cron)
        if match is None:
            found.append(f"the schedule {cron!r} is not one daily time")
        elif match.group(1) == "0":
            found.append("the schedule is on the hour")
        if cron in crons:
            found.append(f"the schedule {cron!r} is another workflow's")
    dispatch = triggers["workflow_dispatch"]
    given = dispatch.get("inputs") if isinstance(dispatch, dict) else None
    if not isinstance(given, dict) or set(given) != INPUTS:
        found.append("the dispatch inputs are not host, older and newer")
    if data.get("permissions") != {"contents": "read"}:
        found.append("the token is not read-only contents")
    jobs = data.get("jobs", {})
    if list(jobs) != [JOB]:
        found.append(f"jobs are {list(jobs)}")
        return found
    job = jobs[JOB]
    if job.get("concurrency") != {
        "group": "host-roundtrip",
        "cancel-in-progress": False,
    }:
        found.append("the concurrency is not one group that never cancels")
    if "concurrency" in data:
        found.append("a top-level group would be shared across runs")
    if "permissions" in job:
        found.append("the job sets its own permissions")
    if "environment" in job or "environment" in data:
        found.append("it holds an environment")
    if job.get("runs-on") != HOSTED_PIN:
        found.append(
            f"it does not run on the hosted {HOSTED_PIN}: {job.get('runs-on')!r}"
        )
    minutes = job.get("timeout-minutes")
    if not isinstance(minutes, int) or not 0 < minutes <= MAX_MINUTES:
        found.append("no timeout of at most an hour")
    if "continue-on-error" in source or "if: failure()" in source:
        found.append("a failure could be hidden from the job")
    for pattern, why in (
        (r"secrets\.", "it reads a secret"),
        (r"github\.token|GH_TOKEN|GITHUB_TOKEN", "it uses a token"),
        (r"self-hosted", "it runs on a self-hosted runner"),
        (r"--privileged", "it runs a privileged container"),
        (r"\bssh\b|ansible-playbook -i", "it could reach a host"),
    ):
        if re.search(pattern, source):
            found.append(why)
    steps = job.get("steps", [])
    for step in steps:
        uses = step.get("uses")
        if uses is not None and PIN.match(str(uses)) is None:
            found.append(f"{uses} is not pinned by a full commit id")
        if "${{" in str(step.get("run", "")):
            found.append(
                f"step {step.get('name')!r} interpolates an expression into a script"
            )
    runs = [str(step.get("run", "")) for step in steps]
    if not any("host_roundtrip.py" in run and "--out" in run for run in runs):
        found.append("it does not run the round-trip tool with --out")
    summary = [
        step
        for step in steps
        if "host_roundtrip_summary.py" in str(step.get("run", ""))
    ]
    if len(summary) != 1 or summary[0].get("if") != "always()":
        found.append("the summary step is not one step that always runs")
    if "GITHUB_STEP_SUMMARY" not in "".join(runs):
        found.append("nothing writes the job summary")
    return found


class WorkflowShapeTest(unittest.TestCase):
    def test_the_real_workflow_has_no_problem(self) -> None:
        self.assertEqual(problems(text()), [])

    def test_the_tool_and_the_summary_it_runs_exist(self) -> None:
        self.assertTrue(TOOL.is_file())
        self.assertTrue(SUMMARY.is_file())

    def test_the_runner_pin_is_the_one_the_other_ansible_workflows_hold(self) -> None:
        self.assertIn(f"runs-on: {HOSTED_PIN}\n", text())

    def test_the_schedule_is_a_quiet_minute_no_other_workflow_holds(self) -> None:
        cron = parsed(text())["on"]["schedule"][0]["cron"]
        self.assertNotIn(cron, other_crons())
        self.assertNotEqual(cron.split()[0], "0")

    def loosen(self, old: str, new: str) -> list[str]:
        source = text()
        self.assertIn(old, source, f"the sabotage anchor {old!r} is gone")
        return problems(source.replace(old, new, 1))

    def test_each_loosening_is_found(self) -> None:
        cases = {
            "a pull_request trigger": (
                "on:\n",
                "on:\n  pull_request:\n    branches: [main]\n",
            ),
            "a push trigger": ("on:\n", "on:\n  push:\n    branches: [main]\n"),
            "a write token": (
                "permissions:\n  contents: read\n",
                "permissions:\n  contents: write\n",
            ),
            "a secret": (
                "    timeout-minutes: 45\n",
                "    timeout-minutes: 45\n    env:\n      T: ${{ secrets.X }}\n",
            ),
            "an environment": (
                "    timeout-minutes: 45\n",
                "    timeout-minutes: 45\n    environment: production\n",
            ),
            "no time limit": ("    timeout-minutes: 45\n", ""),
            "a two hour limit": ("timeout-minutes: 45", "timeout-minutes: 120"),
            "a self-hosted runner": ("runs-on: ubuntu-24.04", "runs-on: self-hosted"),
            "another hosted image": ("runs-on: ubuntu-24.04", "runs-on: ubuntu-latest"),
            "an action by tag": (
                "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
                "actions/checkout@v7",
            ),
            "a cancelling group": (
                "cancel-in-progress: false",
                "cancel-in-progress: true",
            ),
            "a failure that does not fail the job": (
                "    timeout-minutes: 45\n",
                "    timeout-minutes: 45\n    continue-on-error: true\n",
            ),
            "an input in a script": ('--host "$HOST"', '--host "${{ inputs.host }}"'),
            "a summary that can be skipped": ("        if: always()\n", ""),
            "a schedule on the hour": ("'27 1 * * *'", "'0 1 * * *'"),
            "another workflow's time": ("'27 1 * * *'", "'41 2 * * *'"),
            "a second input missing": ("      newer:\n", "      newest:\n"),
        }
        for name, (old, new) in cases.items():
            with self.subTest(name):
                self.assertNotEqual(self.loosen(old, new), [], f"{name} went unseen")

    def test_a_job_that_cannot_reach_a_host_names_no_ssh(self) -> None:
        self.assertNotRegex(text(), r"\bssh\b")


if __name__ == "__main__":
    unittest.main()
