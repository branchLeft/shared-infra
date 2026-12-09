"""Pin tests for .github/workflows/host-roundtrip.yml, read as parsed YAML.

The workflow runs a host playbook in containers on a hosted runner, nightly and on demand, and
gates nothing. Its shape is the control: two triggers and no other, a read-only token, no secret,
no environment, hosted runners with a time limit, a group of its own for every run so none is
replaced, one matrix leg for each scenario file found at run time by a typed script (never a list
kept here), fail-fast off, every action pinned by a full commit id, no input interpolated into a
script, and a red leg for a leftover.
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
FIND_JOB = "scenarios"
GROUP = "${{ github.workflow }}-${{ github.run_id }}"
MATRIX_HOSTS = "${{ fromJSON(needs.scenarios.outputs.hosts) }}"
FIND_RUN = "python3 ansible/tools/host_roundtrip_matrix.py"
SCENARIOS = ROOT / "ansible" / "tools" / "host_roundtrip_scenarios"
INPUTS = {"host", "older", "newer"}
# What can mask a tool's exit status in a script: a pipe, a list, a background job, `set +e`.
MASKING = re.compile(r"\|\||\||;|&|\bset\s+\+e\b|\bexit\s+0\b|\btrue\b")
GIT_VERB = re.compile(r"\bgit\s+(?:-\S+\s+)*([\w-]+)")
READ_ONLY_GIT = {"rev-parse", "log"}
OTHER_WRITERS = re.compile(r"\bgh\s|\bcurl\b|\bwget\b")
HEX_ID = "[0-9a-f]{7,40}"
PIN = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
CRON = re.compile(r"^(\d{1,2}) (\d{1,2}) \* \* \*$")
MAX_MINUTES = 60
HOSTED_PIN = "ubuntu-24.04"
LEG_MINUTES = 45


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
            found |= set(re.findall(r"cron:\s*'([^']+)'", path.read_text(encoding="utf-8")))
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
        found.append(f"triggers are {sorted(triggers) if isinstance(triggers, dict) else triggers}")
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
    host_input = dispatch["inputs"].get("host") if isinstance(given, dict) else None
    if not isinstance(host_input, dict) or "default" in host_input:
        found.append("the dispatch host has a default, which is a host kept by hand")
    jobs = data.get("jobs", {})
    if list(jobs) != [FIND_JOB, JOB]:
        found.append(f"jobs are {list(jobs)}")
        return found
    job = jobs[JOB]
    if data.get("concurrency") != {"group": GROUP, "cancel-in-progress": False}:
        found.append("the concurrency is not one group for each run that never cancels")
    if any("concurrency" in jobs[name] for name in jobs):
        found.append("a job group would be shared by the legs or by runs of the workflow")
    found += matrix_problems(jobs[FIND_JOB], job, source)
    for name, each in jobs.items():
        if "permissions" in each:
            found.append(f"the job {name} sets its own permissions")
        if "environment" in each or "environment" in data:
            found.append("it holds an environment")
        if each.get("runs-on") != HOSTED_PIN:
            found.append(f"it does not run on the hosted {HOSTED_PIN}: {each.get('runs-on')!r}")
        minutes = each.get("timeout-minutes")
        if not isinstance(minutes, int) or not 0 < minutes <= MAX_MINUTES:
            found.append(f"no timeout of at most an hour on {name}")
    if job.get("timeout-minutes") != LEG_MINUTES:
        found.append(f"a leg is not bounded to {LEG_MINUTES} minutes")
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
    every_step = [*jobs[FIND_JOB].get("steps", []), *steps]
    for step in every_step:
        uses = step.get("uses")
        if uses is not None and PIN.match(str(uses)) is None:
            found.append(f"{uses} is not pinned by a full commit id")
        if "${{" in str(step.get("run", "")):
            found.append(f"step {step.get('name')!r} interpolates an expression into a script")
    runs = [str(step.get("run", "")) for step in steps]
    found += exit_problems(job, data, steps)
    found += script_problems(every_step)
    if not any("host_roundtrip.py" in run and "--out" in run for run in runs):
        found.append("it does not run the round-trip tool with --out")
    summary = [step for step in steps if "host_roundtrip_summary.py" in str(step.get("run", ""))]
    if len(summary) != 1 or summary[0].get("if") != "always()":
        found.append("the summary step is not one step that always runs")
    if len(summary) == 1 and (
        '--older "$OLDER" --newer "$NEWER"' not in str(summary[0].get("run", ""))
        or (summary[0].get("env") or {})
        != {
            "OLDER": "${{ steps.pair.outputs.older }}",
            "NEWER": "${{ steps.pair.outputs.newer }}",
        }
    ):
        found.append("the leg's summary is not given the pair the leg ran")
    if "GITHUB_STEP_SUMMARY" not in "".join(runs):
        found.append("nothing writes the job summary")
    return found


def matrix_problems(find: dict, leg: dict, source: str) -> list[str]:
    """The legs are every scenario file found at run time, by the script, never a list kept here."""
    found: list[str] = []
    if leg.get("needs") != FIND_JOB:
        found.append("the legs do not wait for the job that finds the scenarios")
    if leg.get("strategy") != {"fail-fast": False, "matrix": {"host": MATRIX_HOSTS}}:
        found.append("the legs are not one matrix over the found scenarios, with fail-fast off")
    if find.get("outputs") != {"hosts": "${{ steps.find.outputs.hosts }}"}:
        found.append("the found scenarios are not the output of the find step")
    finders = [step for step in find.get("steps", []) if step.get("id") == "find"]
    if len(finders) != 1 or str(finders[0].get("run", "")).strip() != FIND_RUN:
        found.append("the scenarios are not found by the typed script alone")
    elif finders[0].get("env") != {
        "EVENT_NAME": "${{ github.event_name }}",
        "HOST": "${{ inputs.host }}",
    }:
        found.append("the find step is not given the event and the host input, and nothing else")
    for scenario in sorted(SCENARIOS.glob("*.yml")):
        if re.search(rf"\b{re.escape(scenario.stem.split('.')[0])}\b", source):
            found.append(f"the scenario {scenario.stem} is named in the workflow")
    if "HOST: ${{ matrix.host }}" not in source:
        found.append("the tool is not run for the leg's host")
    return found


def exit_problems(job: dict, data: dict, steps: list[dict]) -> list[str]:
    """Every way the tool's exit status could fail to fail the job."""
    found: list[str] = []
    if "defaults" in data or "defaults" in job:
        found.append("a default shell or directory could change how the tool's exit is read")
    tool = [step for step in steps if "host_roundtrip.py" in str(step.get("run", ""))]
    if len(tool) != 1:
        return [*found, "it does not run the tool in exactly one step"]
    step = tool[0]
    for key in ("continue-on-error", "if", "shell"):
        if key in step:
            found.append(f"the tool step sets {key}")
    if job.get("continue-on-error") is not None:
        found.append("the job sets continue-on-error")
    if MASKING.search(str(step.get("run", ""))):
        found.append("the tool step pipes, chains or ends the tool in a way that masks its exit")
    return found


def script_problems(steps: list[dict]) -> list[str]:
    """What the scripts may not do: take a commit on trust, keep a credential, write to the repo."""
    found: list[str] = []
    for step in steps:
        if str(step.get("uses", "")).startswith("actions/checkout@") and (
            (step.get("with") or {}).get("persist-credentials") is not False
        ):
            found.append("checkout keeps its credentials in the clone")
    pair = [step for step in steps if step.get("id") == "pair"]
    pair_run = str(pair[0].get("run", "")) if len(pair) == 1 else ""
    if f"id='^{HEX_ID}$'" not in pair_run or "=~ $id" not in pair_run:
        found.append("the commits are not checked as hex ids")
    if 'for commit in "$older" "$newer"; do' not in pair_run or "exit 2" not in pair_run:
        found.append("both commits of the pair are not checked before use")
    for step in steps:
        run = str(step.get("run", ""))
        for verb in GIT_VERB.findall(run):
            if verb not in READ_ONLY_GIT:
                found.append(f"a script runs `git {verb}`")
        if OTHER_WRITERS.search(run):
            found.append("a script could write to the repository through gh, curl or wget")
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
            "|| true on the tool": (
                '--out "$RUNNER_TEMP/roundtrip-out"\n',
                '--out "$RUNNER_TEMP/roundtrip-out" || true\n',
            ),
            "a pipe after the tool": (
                '--out "$RUNNER_TEMP/roundtrip-out"\n',
                '--out "$RUNNER_TEMP/roundtrip-out" | tee "$RUNNER_TEMP/log"\n',
            ),
            "continue-on-error on the tool step": (
                "      - name: Round trip\n",
                "      - name: Round trip\n        continue-on-error: true\n",
            ),
            "continue-on-error on the job": (
                "    timeout-minutes: 45\n",
                "    timeout-minutes: 45\n    continue-on-error: true\n",
            ),
            "set +e before the tool": (
                '"$RUNNER_TEMP/ansible-venv/bin/python" ansible/tools/host_roundtrip.py\n',
                'set +e; "$RUNNER_TEMP/ansible-venv/bin/python" ansible/tools/host_roundtrip.py\n',
            ),
            "no hex check of the commits": ("id='^[0-9a-f]{7,40}$'", "id='.*'"),
            "no loop over both commits": (
                'for commit in "$older" "$newer"; do',
                "for commit in; do",
            ),
            "credentials kept by checkout": (
                "          persist-credentials: false\n",
                "",
            ),
            "a git push": (
                '          echo "newer=$newer" >> "$GITHUB_OUTPUT"\n',
                '          echo "newer=$newer" >> "$GITHUB_OUTPUT"\n          git push origin HEAD\n',
            ),
            "a git commit": (
                '          echo "newer=$newer" >> "$GITHUB_OUTPUT"\n',
                '          echo "newer=$newer" >> "$GITHUB_OUTPUT"\n          git commit -am y\n',
            ),
            "a shared group on the legs": (
                "    timeout-minutes: 45\n",
                (
                    "    timeout-minutes: 45\n    concurrency:\n      group: host-roundtrip\n"
                    "      cancel-in-progress: false\n"
                ),
            ),
            "a shared top-level group": (
                "group: ${{ github.workflow }}-${{ github.run_id }}",
                "group: host-roundtrip",
            ),
            "fail-fast on": ("fail-fast: false", "fail-fast: true"),
            "a host list kept by hand": (
                "host: ${{ fromJSON(needs.scenarios.outputs.hosts) }}",
                "host: [micros1]",
            ),
            "legs that do not wait for the finder": ("    needs: scenarios\n", ""),
            "scenarios found by anything but the script": (
                FIND_RUN,
                'echo \'hosts=["micros1"]\' >> "$GITHUB_OUTPUT"',
            ),
            "a default host on dispatch": (
                "        required: true\n        type: string\n",
                "        required: false\n        default: micros1\n        type: string\n",
            ),
            "a leg that runs one fixed host": (
                "HOST: ${{ matrix.host }}",
                "HOST: other",
            ),
            "a summary that does not name the pair": (
                'result.json" --older "$OLDER" --newer "$NEWER"',
                'result.json"',
            ),
            "a self-hosted runner on a leg": (
                "runs-on: ubuntu-24.04\n    # The first playbook",
                "runs-on: self-hosted\n    # The first playbook",
            ),
            "a leg over its bound": ("timeout-minutes: 45", "timeout-minutes: 50"),
            "a scenario named in a comment": (
                "# The nightly run covers every scenario",
                "# The nightly run covers app1 and every scenario",
            ),
            "a write through gh": (
                '          echo "newer=$newer" >> "$GITHUB_OUTPUT"\n',
                '          echo "newer=$newer" >> "$GITHUB_OUTPUT"\n          gh api -X POST repos/o/r/issues\n',
            ),
        }
        for name, (old, new) in cases.items():
            with self.subTest(name):
                self.assertNotEqual(self.loosen(old, new), [], f"{name} went unseen")

    def test_a_job_that_cannot_reach_a_host_names_no_ssh(self) -> None:
        self.assertNotRegex(text(), r"\bssh\b")


if __name__ == "__main__":
    unittest.main()
