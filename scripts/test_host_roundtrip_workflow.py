"""Pin tests for .github/workflows/host-roundtrip.yml, read as parsed YAML.

The workflow runs a host playbook in containers on a hosted runner, nightly and on demand, and
gates nothing. Its shape is the control: two triggers and no other, a read-only token (which the
pair-choosing step alone may pass on, to read the public records of earlier runs), no secret,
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
TALLY_JOB = "tally"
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
PICK_TOOL = ROOT / "ansible" / "tools" / "host_roundtrip_pick.py"
# The one place the job's own read-only token is used: the step that chooses the pair reads the
# public records of earlier scheduled runs with it. It is the token the job already holds; the
# workflow's permissions stay `contents: read`.
TOKEN_LINE = "          GITHUB_TOKEN: ${{ github.token }}\n"
PICK_ENV = {
    "HOST": "${{ matrix.host }}",
    "OLDER": "${{ inputs.older }}",
    "NEWER": "${{ inputs.newer }}",
    "LEG": "${{ strategy.job-index }}",
    "GITHUB_TOKEN": "${{ github.token }}",
}
PICK_RUN = (
    '"$RUNNER_TEMP/ansible-venv/bin/python" ansible/tools/host_roundtrip_pick.py '
    '--host "$HOST" --older="$OLDER" --newer="$NEWER" '
    '--record "$RUNNER_TEMP/proof/pick-$LEG.json" '
    '--proof "$RUNNER_TEMP/proof/proof-$LEG.json"'
)
# The one condition the tool step and the closing steps may carry: a host with no pair starts no
# container and has already written its own proof.
HAS_PAIR = "steps.pair.outputs.outcome != 'none'"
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
    host_input = dispatch["inputs"].get("host") if isinstance(given, dict) else None
    if (
        not isinstance(host_input, dict)
        or host_input.get("default") != ""
        or host_input.get("required") is not False
    ):
        found.append(
            "the dispatch host is not optional with an empty default (empty runs all)"
        )
    jobs = data.get("jobs", {})
    if list(jobs) != [FIND_JOB, JOB, TALLY_JOB]:
        found.append(f"jobs are {list(jobs)}")
        return found
    job = jobs[JOB]
    if data.get("concurrency") != {"group": GROUP, "cancel-in-progress": False}:
        found.append("the concurrency is not one group for each run that never cancels")
    if any("concurrency" in jobs[name] for name in jobs):
        found.append(
            "a job group would be shared by the legs or by runs of the workflow"
        )
    found += matrix_problems(jobs[FIND_JOB], job, source)
    found += tally_problems(jobs[TALLY_JOB])
    if "if" in job or "if" in jobs[FIND_JOB]:
        found.append("a condition on the finder or the legs could skip legs")
    for name, each in jobs.items():
        if "permissions" in each:
            found.append(f"the job {name} sets its own permissions")
        if "environment" in each or "environment" in data:
            found.append("it holds an environment")
        if each.get("runs-on") != HOSTED_PIN:
            found.append(
                f"it does not run on the hosted {HOSTED_PIN}: {each.get('runs-on')!r}"
            )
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
        if re.search(pattern, source.replace(TOKEN_LINE, "", 1)):
            found.append(why)
    steps = job.get("steps", [])
    every_step = [
        *jobs[FIND_JOB].get("steps", []),
        *steps,
        *jobs[TALLY_JOB].get("steps", []),
    ]
    for step in every_step:
        uses = step.get("uses")
        if uses is not None and PIN.match(str(uses)) is None:
            found.append(f"{uses} is not pinned by a full commit id")
        if "${{" in str(step.get("run", "")):
            found.append(
                f"step {step.get('name')!r} interpolates an expression into a script"
            )
    runs = [str(step.get("run", "")) for step in steps]
    found += exit_problems(job, data, steps)
    found += script_problems(every_step)
    if not any("host_roundtrip.py" in run and "--out" in run for run in runs):
        found.append("it does not run the round-trip tool with --out")
    found += leg_closing_problems(steps)
    found += health_compare_problems(steps)
    if "GITHUB_STEP_SUMMARY" not in "".join(runs):
        found.append("nothing writes the job summary")
    return found


PAIR_ENV = {
    "OLDER": "${{ steps.pair.outputs.older }}",
    "NEWER": "${{ steps.pair.outputs.newer }}",
}
MARK_ENV = {**PAIR_ENV, "LEG": "${{ strategy.job-index }}"}
MARK_IF = f"always() && {HAS_PAIR}"
MARK_ARGS = '--annotate --proof "$RUNNER_TEMP/proof/proof-$LEG.json"'
UPLOAD_WITH = {
    "name": "proof-${{ strategy.job-index }}",
    "path": "${{ runner.temp }}/proof/",
    "if-no-files-found": "error",
    "retention-days": 1,
}
DOWNLOAD_WITH = {
    "pattern": "proof-*",
    "path": "${{ runner.temp }}/proofs",
    "merge-multiple": True,
}
HEALTH_LOG_PIPE = '| tee -a "$GITHUB_STEP_SUMMARY"'
TALLY_RUN = 'python3 ansible/tools/host_roundtrip_tally.py "$RUNNER_TEMP/proofs" "$LEGS" >> "$GITHUB_STEP_SUMMARY"'


def leg_closing_problems(steps: list[dict]) -> list[str]:
    """What closes a leg: its summary, the notice and proof for a leg that proved nothing."""
    found: list[str] = []
    names = [str(step.get("name")) for step in steps]

    def of(text: str) -> list[dict]:
        return [step for step in steps if text in str(step.get("run", ""))]

    summary = [
        s for s in of("host_roundtrip_summary.py") if "--annotate" not in s["run"]
    ]
    if len(summary) != 1 or summary[0].get("if") != MARK_IF:
        found.append("the summary step is not one step that always runs for a leg with a pair")
    elif (
        '--older "$OLDER" --newer "$NEWER"' not in summary[0]["run"]
        or (summary[0].get("env") or {}) != PAIR_ENV
    ):
        found.append("the leg's summary is not given the pair the leg ran")
    elif MASKING.search(summary[0]["run"]):
        found.append("the leg's summary step could mask its own exit")
    mark = of("--annotate")
    if len(mark) != 1 or mark[0].get("if") != MARK_IF:
        found.append(
            "the notice for a leg that proved nothing is not one step that always runs "
            "for a leg with a pair"
        )
    elif (
        MARK_ARGS not in mark[0]["run"]
        or (mark[0].get("env") or {}) != MARK_ENV
        or MASKING.search(mark[0]["run"])
    ):
        found.append(
            "the notice step is not given the pair and the leg, or could mask a failure"
        )
    upload = [
        s
        for s in steps
        if str(s.get("uses", "")).startswith("actions/upload-artifact@")
    ]
    if (
        len(upload) != 1
        or upload[0].get("if") != "always()"
        or upload[0].get("with") != UPLOAD_WITH
    ):
        found.append("the proof of each leg is not kept by one step that always runs")
    if len(summary) == len(mark) == len(upload) == 1:
        tool = [
            i
            for i, s in enumerate(steps)
            if "host_roundtrip.py" in str(s.get("run", ""))
        ]
        order = [steps.index(summary[0]), steps.index(mark[0]), steps.index(upload[0])]
        if not tool or order != sorted(order) or order[0] <= tool[0]:
            found.append(
                f"the closing steps do not follow the tool step in order: {names}"
            )
    return found


def health_compare_problems(steps: list[dict]) -> list[str]:
    """The leg compares its host's health list with its container, after the round trip, always."""
    found: list[str] = []
    compare = [s for s in steps if "health_lists.py" in str(s.get("run", ""))]
    if len(compare) != 1:
        return ["the leg does not compare its host's health list in exactly one step"]
    step = compare[0]
    run = str(step.get("run", ""))
    if "check" not in run.split() or "--if-present" not in run.split():
        found.append("the health list step does not check with --if-present")
    if "--units" not in run or '--host "$HOST"' not in run:
        found.append("the health list step does not name its host and its units.json")
    if step.get("if") != f"always() && {HAS_PAIR}":
        found.append("the health list step does not run whatever the round trip found")
    tool = [i for i, s in enumerate(steps) if "host_roundtrip.py" in str(s.get("run", ""))]
    if not tool or steps.index(step) <= tool[0]:
        found.append("the health list step does not follow the round trip")
    rest = run
    if "set -o pipefail\n" not in run:
        found.append(
            "the health list step does not set pipefail, so a red would not fail it"
        )
    else:
        rest = rest.replace("set -o pipefail\n", "", 1)
    if HEALTH_LOG_PIPE not in run:
        found.append(
            "the health list step's text does not also reach the job log (tee -a)"
        )
    else:
        rest = rest.replace(HEALTH_LOG_PIPE, "", 1)
    if "--round-trip" not in run.split() or "${{ steps.roundtrip.outcome }}" not in str(
        step.get("env", {})
    ):
        found.append("the health list step is not given the round trip's outcome")
    if tool and steps[tool[0]].get("id") != "roundtrip":
        found.append(
            "the round trip step has no id roundtrip for the health list step to read"
        )
    if MASKING.search(rest):
        found.append("the health list step could mask its own exit")
    return found


def tally_problems(tally: dict) -> list[str]:
    """The last job only counts: it runs whatever the legs did and holds no power over them."""
    found: list[str] = []
    if tally.get("needs") != [FIND_JOB, JOB] or tally.get("if") != "always()":
        found.append("the count does not wait for every leg and run whatever they did")
    steps = tally.get("steps", [])
    download = [
        s
        for s in steps
        if str(s.get("uses", "")).startswith("actions/download-artifact@")
    ]
    if len(download) != 1 or download[0].get("with") != DOWNLOAD_WITH:
        found.append("the count does not collect every leg's proof")
    count = [s for s in steps if "host_roundtrip_tally.py" in str(s.get("run", ""))]
    if (
        len(count) != 1
        or str(count[0].get("run", "")).strip() != TALLY_RUN
        or (count[0].get("env") or {})
        != {"LEGS": "${{ needs.scenarios.outputs.hosts }}"}
    ):
        found.append(
            "the count is not given the legs the matrix started, or could be masked"
        )
    return found


def matrix_problems(find: dict, leg: dict, source: str) -> list[str]:
    """The legs are every scenario file found at run time, by the script, never a list kept here."""
    found: list[str] = []
    if leg.get("needs") != FIND_JOB:
        found.append("the legs do not wait for the job that finds the scenarios")
    if leg.get("strategy") != {"fail-fast": False, "matrix": {"host": MATRIX_HOSTS}}:
        found.append(
            "the legs are not one matrix over the found scenarios, with fail-fast off"
        )
    if find.get("outputs") != {"hosts": "${{ steps.find.outputs.hosts }}"}:
        found.append("the found scenarios are not the output of the find step")
    finders = [step for step in find.get("steps", []) if step.get("id") == "find"]
    if len(finders) != 1 or str(finders[0].get("run", "")).strip() != FIND_RUN:
        found.append("the scenarios are not found by the typed script alone")
    elif finders[0].get("env") != {
        "EVENT_NAME": "${{ github.event_name }}",
        "HOST": "${{ inputs.host }}",
    }:
        found.append(
            "the find step is not given the event and the host input, and nothing else"
        )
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
        found.append(
            "a default shell or directory could change how the tool's exit is read"
        )
    tool = [step for step in steps if "host_roundtrip.py" in str(step.get("run", ""))]
    if len(tool) != 1:
        return [*found, "it does not run the tool in exactly one step"]
    step = tool[0]
    for key in ("continue-on-error", "if", "shell"):
        if key in step and not (key == "if" and step[key] == HAS_PAIR):
            found.append(f"the tool step sets {key}")
    if job.get("continue-on-error") is not None:
        found.append("the job sets continue-on-error")
    if MASKING.search(str(step.get("run", ""))):
        found.append(
            "the tool step pipes, chains or ends the tool in a way that masks its exit"
        )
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
    if (
        len(pair) != 1
        or " ".join(str(pair[0].get("run", "")).split()) != PICK_RUN
        or pair[0].get("env") != PICK_ENV
        or "if" in pair[0]
        or "continue-on-error" in pair[0]
    ):
        found.append(
            "the pair is not chosen by the typed tool alone, given the host, the two inputs "
            "as option values, the leg and the job's token, and nothing else"
        )
    elif TOKEN_LINE not in text():
        found.append("the pair step does not hold the job's token")
    if sum(1 for step in steps if "github.token" in str(step.get("env", ""))) > 1:
        found.append("the job's token is given to more than the step that chooses the pair")
    for step in steps:
        run = str(step.get("run", ""))
        for verb in GIT_VERB.findall(run):
            if verb not in READ_ONLY_GIT:
                found.append(f"a script runs `git {verb}`")
        if OTHER_WRITERS.search(run):
            found.append(
                "a script could write to the repository through gh, curl or wget"
            )
    return found


class WorkflowShapeTest(unittest.TestCase):
    def test_the_real_workflow_has_no_problem(self) -> None:
        self.assertEqual(problems(text()), [])

    def test_the_tool_and_the_summary_it_runs_exist(self) -> None:
        self.assertTrue(TOOL.is_file())
        self.assertTrue(SUMMARY.is_file())
        self.assertTrue(PICK_TOOL.is_file())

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
            "a summary that can be skipped": (
                "      - name: Say what was left, in the job summary\n"
                f"        if: {MARK_IF}\n",
                "      - name: Say what was left, in the job summary\n",
            ),
            "a summary step that masks its exit": (
                '--newer "$NEWER"\n          >> "$GITHUB_STEP_SUMMARY"\n',
                '--newer "$NEWER"\n          >> "$GITHUB_STEP_SUMMARY" || true\n',
            ),
            "a summary step that ends in a list": (
                '--newer "$NEWER"\n          >> "$GITHUB_STEP_SUMMARY"\n',
                '--newer "$NEWER"\n          >> "$GITHUB_STEP_SUMMARY"; exit 0\n',
            ),
            "the health list outcome not passed": (
                "          ROUNDTRIP: ${{ steps.roundtrip.outcome }}\n",
                "",
            ),
            "the round trip step without its id": ("        id: roundtrip\n", ""),
            "pipefail gone from the health list step": (
                "          set -o pipefail\n",
                "",
            ),
            "the health list text kept from the job log": (
                ' | tee -a "$GITHUB_STEP_SUMMARY"',
                ' >> "$GITHUB_STEP_SUMMARY"',
            ),
            "a schedule on the hour": ("'27 16 * * *'", "'0 16 * * *'"),
            "another workflow's time": ("'27 16 * * *'", "'20 17 * * *'"),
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
            "a commit given as a bare argument, so a dash could make it an option": (
                '--older="$OLDER" --newer="$NEWER"',
                '--older "$OLDER" --newer "$NEWER"',
            ),
            "a pair chosen by anything but the typed tool": (
                'bin/python" ansible/tools/host_roundtrip_pick.py',
                'bin/python" ansible/tools/other.py',
            ),
            "no record of the pair for the count": (
                '          --record "$RUNNER_TEMP/proof/pick-$LEG.json"\n', ""
            ),
            "the token given to the tool step": (
                "      - name: Round trip\n        id: roundtrip\n        if: steps.pair.outputs.outcome != 'none'\n        env:\n",
                (
                    "      - name: Round trip\n        id: roundtrip\n        if: steps.pair.outputs.outcome != 'none'\n        env:\n"
                    "          GITHUB_TOKEN: ${{ github.token }}\n"
                ),
            ),
            "a token anywhere but the pair step": (
                "    timeout-minutes: 45\n",
                "    timeout-minutes: 45\n    env:\n      T: ${{ github.token }}\n",
            ),
            "a second permission": (
                "permissions:\n  contents: read\n",
                "permissions:\n  contents: read\n  actions: read\n",
            ),
            "a condition that could skip the tool for a leg with a pair": (
                "        if: steps.pair.outputs.outcome != 'none'\n        env:\n          HOST: ${{ matrix.host }}\n          OLDER: ${{ steps.pair.outputs.older }}",
                "        if: github.event_name == 'schedule'\n        env:\n          HOST: ${{ matrix.host }}\n          OLDER: ${{ steps.pair.outputs.older }}",
            ),
            "the summary run for a host with no pair": (
                "        if: always() && steps.pair.outputs.outcome != 'none'\n        env:\n          OLDER: ${{ steps.pair.outputs.older }}\n          NEWER: ${{ steps.pair.outputs.newer }}\n        run: >-\n          \"$RUNNER_TEMP/ansible-venv/bin/python\" ansible/tools/host_roundtrip_summary.py\n          \"$RUNNER_TEMP/roundtrip-out/result.json\" --older \"$OLDER\" --newer \"$NEWER\"\n          >>",
                "        if: always()\n        env:\n          OLDER: ${{ steps.pair.outputs.older }}\n          NEWER: ${{ steps.pair.outputs.newer }}\n        run: >-\n          \"$RUNNER_TEMP/ansible-venv/bin/python\" ansible/tools/host_roundtrip_summary.py\n          \"$RUNNER_TEMP/roundtrip-out/result.json\" --older \"$OLDER\" --newer \"$NEWER\"\n          >>",
            ),
            "credentials kept by checkout": (
                "          persist-credentials: false\n",
                "",
            ),
            "a git push before the tool": (
                '        run: >-\n          "$RUNNER_TEMP/ansible-venv/bin/python" ansible/tools/host_roundtrip_pick.py',
                '        run: |\n          git push origin HEAD\n          "$RUNNER_TEMP/ansible-venv/bin/python" ansible/tools/host_roundtrip_pick.py',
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
                "        required: false\n        default: ''\n        type: string\n",
                "        required: false\n        default: micros1\n        type: string\n",
            ),
            "a required host on dispatch": (
                "        required: false\n        default: ''\n        type: string\n",
                "        required: true\n        type: string\n",
            ),
            "a leg skipped when the host is empty": (
                "    needs: scenarios\n",
                "    needs: scenarios\n    if: inputs.host != ''\n",
            ),
            "a finder that can be skipped": (
                "    name: Find the scenarios to round trip\n",
                "    name: Find the scenarios to round trip\n    if: github.event_name == 'schedule'\n",
            ),
            "a failure replaced by a notice": (
                '--out "$RUNNER_TEMP/roundtrip-out"\n',
                '--out "$RUNNER_TEMP/roundtrip-out" || echo "::notice::nothing proven"\n',
            ),
            "a notice step that masks its exit": (
                '--annotate --proof "$RUNNER_TEMP/proof/proof-$LEG.json"',
                '--annotate --proof "$RUNNER_TEMP/proof/proof-$LEG.json" || true',
            ),
            "no notice for a leg that proved nothing": ("--annotate ", ""),
            "a notice step that can be skipped": (
                f"      - name: Mark a leg that proved nothing\n        if: {MARK_IF}\n",
                "      - name: Mark a leg that proved nothing\n",
            ),
            "a proof that is not kept": (
                "      - name: Keep what the leg proved for the count\n        if: always()\n",
                "      - name: Keep what the leg proved for the count\n",
            ),
            "a proof named alike for every leg": (
                "name: proof-${{ strategy.job-index }}",
                "name: proof",
            ),
            "a count that does not run when a leg failed": (
                "    needs: [scenarios, round-trip]\n    if: always()\n",
                "    needs: [scenarios, round-trip]\n",
            ),
            "a count of no legs": (
                '"$RUNNER_TEMP/proofs" "$LEGS"',
                '"$RUNNER_TEMP/proofs" "[]"',
            ),
            "a count that hides its own failure": (
                '"$LEGS"\n          >> "$GITHUB_STEP_SUMMARY"',
                '"$LEGS" || true\n          >> "$GITHUB_STEP_SUMMARY"',
            ),
            "a download by tag": (
                "download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2",
                "download-artifact@v8",
            ),
            "a count that needs no leg": (
                "    needs: [scenarios, round-trip]\n",
                "    needs: [scenarios]\n",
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
                '        run: >-\n          "$RUNNER_TEMP/ansible-venv/bin/python" ansible/tools/host_roundtrip_pick.py',
                '        run: |\n          gh api -X POST repos/o/r/issues\n          "$RUNNER_TEMP/ansible-venv/bin/python" ansible/tools/host_roundtrip_pick.py',
            ),
        }
        for name, (old, new) in cases.items():
            with self.subTest(name):
                self.assertNotEqual(self.loosen(old, new), [], f"{name} went unseen")

    def test_a_job_that_cannot_reach_a_host_names_no_ssh(self) -> None:
        self.assertNotRegex(text(), r"\bssh\b")


if __name__ == "__main__":
    unittest.main()
