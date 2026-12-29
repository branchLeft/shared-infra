"""The order and the gate of the Ansible workflow, and the schedules the CI work depends on.
ci_select.py chooses shards; these tests hold the workflow to that choice.
Reasons: ansible/checks/test_ci_gate_order.md.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from ruamel.yaml import YAML
from shard_results import BLOCKING_PREFIX

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"

# The jobs that restore the tool environment and so carry the same install steps.
TOOL_JOBS = ("quick-lint", "lint", "shard")

# The steps that build or restore the tool environment. The quick gate copies these from the
# full lint, so a test holds the copy equal to the original and the two cannot drift.
ENVIRONMENT_STEPS = (
    "Name the Python the tool environment is built with",
    "Restore the tool environment",
    "Create the tool environment",
    "Install the pinned pip",
    "Install the pinned tools",
    "Check the installed set and list the collections",
)

# The commands the quick gate runs, written once here and compared with the full lint's own.
YAMLLINT_STEP = "yamllint every YAML file under ansible/"
SELECT_TESTS_COMMAND = (
    '"$RUNNER_TEMP/ansible-venv/bin/python" -m unittest discover -b -s ansible/checks'
    ' -p "test_ci_select.py"'
)

# Every step the full lint ran before the quick gate was added. The full lint keeps all of
# them and still gates the merge, so removing or renaming one must be a decision in a diff to
# this list and not a silent loss. A step added to the lint later is not listed here.
LINT_STEPS_THAT_STILL_RUN = (
    *ENVIRONMENT_STEPS,
    "Check the pins and the update route",
    YAMLLINT_STEP,
    "ansible-lint at the production profile",
    "Type-check the harness, the checks and the tools",
    "Lint the harness, the checks and the tools",
    "Check the harness, checks and tools formatting",
    "Test the harness",
    "Test the checks",
    "Test the tools",
    "Check each role's own program in files/",
    "Check each role's own library modules",
    "Run every role's unit tests",
)

# Legs of the full lint, run at once so the job takes as long as the longest: static (cheap
# checks), checks (harness and most checks), slow (run_check_tests.py's SLOW_MODULES and the
# tools), units (every role's unit tests).
LINT_LEGS = ["static", "checks", "slow", "units", "heavy"]
LINT_LEG_STEPS = {
    "static": (
        "Check the pins and the update route",
        "ansible-lint at the production profile",
        "Type-check the harness, the checks and the tools",
        "Lint the harness, the checks and the tools",
        "Check the harness, checks and tools formatting",
        "Check each role's own program in files/",
        "Check each role's own library modules",
        "Type-check the typed_module pattern",
        "Lint the typed_module pattern",
        "Check the typed_module pattern's formatting",
    ),
    "checks": ("Test the harness", "Test the checks"),
    "slow": ("Test the slow checks", "Test the tools"),
    "units": (
        "Install age for the role unit tests",
        "Run every role's unit tests",
        "Run the typed_module pattern's unit tests",
    ),
    "heavy": ("Run the heavy role unit tests",),
}

# One row per outcome the gate must settle, as (what it shows, the values that differ from a run
# in which every job succeeded, the exit status the gate script must end with). OK is that run.
OK = {
    "DISCOVER": "success",
    "ANSIBLE": "true",
    "BLOCKING": "true",
    "QUICK": "success",
    "LINT": "success",
    "BLOCKING_RESULT": "success",
    "EVENT": "pull_request",
}
# What the shard job's condition must say about the merge queue, and the one event it is keyed on.
QUEUE_SKIP = "github.event_name != 'merge_group'"
GATE_TABLE: tuple[tuple[str, dict[str, str], int], ...] = (
    ("every job succeeded", {}, 0),
    ("the quick gate failed", {"QUICK": "failure"}, 1),
    ("the quick gate was skipped", {"QUICK": "skipped"}, 1),
    ("the quick gate was cancelled", {"QUICK": "cancelled"}, 1),
    ("the quick gate passed and the full lint failed", {"LINT": "failure"}, 1),
    ("the quick gate passed and the full lint was skipped", {"LINT": "skipped"}, 1),
    ("the quick gate passed and the full lint was cancelled", {"LINT": "cancelled"}, 1),
    (
        "the lint failed and the shards were skipped",
        {"LINT": "failure", "BLOCKING_RESULT": "skipped"},
        1,
    ),
    ("a chosen shard failed", {"BLOCKING_RESULT": "failure"}, 1),
    ("a chosen shard was skipped", {"BLOCKING_RESULT": "skipped"}, 1),
    ("discover failed", {"DISCOVER": "failure"}, 1),
    ("discover did not say whether inputs changed", {"ANSIBLE": ""}, 1),
    ("discover did not say whether shards are needed", {"BLOCKING": ""}, 1),
    (
        "no Ansible input changed",
        {"ANSIBLE": "false", "QUICK": "skipped", "LINT": "skipped", "BLOCKING_RESULT": "skipped"},
        0,
    ),
    ("no shard was needed", {"BLOCKING": "false", "BLOCKING_RESULT": "skipped"}, 0),
    (
        "no shard was needed and the full lint failed",
        {"BLOCKING": "false", "BLOCKING_RESULT": "skipped", "LINT": "failure"},
        1,
    ),
    (
        "no shard was needed and the quick gate failed",
        {"BLOCKING": "false", "BLOCKING_RESULT": "skipped", "QUICK": "failure"},
        1,
    ),
    ("a chosen shard was cancelled", {"BLOCKING_RESULT": "cancelled"}, 1),
    # The merge queue skips the container shards on purpose, because the pull request already
    # passed them; the lint and the quick gate still decide the queue's result.
    (
        "queue: lint passed and the shards were skipped",
        {"EVENT": "merge_group", "BLOCKING_RESULT": "skipped"},
        0,
    ),
    (
        "queue: the full lint failed and the shards were skipped",
        {"EVENT": "merge_group", "BLOCKING_RESULT": "skipped", "LINT": "failure"},
        1,
    ),
    (
        "queue: the quick gate failed and the shards were skipped",
        {"EVENT": "merge_group", "BLOCKING_RESULT": "skipped", "QUICK": "failure"},
        1,
    ),
    (
        "queue: the quick gate was skipped and the shards were skipped",
        {"EVENT": "merge_group", "BLOCKING_RESULT": "skipped", "QUICK": "skipped"},
        1,
    ),
    (
        "queue: discover failed",
        {"EVENT": "merge_group", "BLOCKING_RESULT": "skipped", "DISCOVER": "failure"},
        1,
    ),
    (
        "queue: a shard that ran and failed",
        {"EVENT": "merge_group", "BLOCKING_RESULT": "failure"},
        1,
    ),
    (
        "queue: a shard that was cancelled",
        {"EVENT": "merge_group", "BLOCKING_RESULT": "cancelled"},
        1,
    ),
    ("queue: a shard that ran and passed", {"EVENT": "merge_group"}, 0),
    (
        "queue: no Ansible input changed",
        {
            "EVENT": "merge_group",
            "ANSIBLE": "false",
            "QUICK": "skipped",
            "LINT": "skipped",
            "BLOCKING_RESULT": "skipped",
        },
        0,
    ),
    # Only the queue may skip a chosen shard, and the event name decides it, never a result.
    ("pull request: the shards were skipped", {"BLOCKING_RESULT": "skipped"}, 1),
    ("schedule: the shards were skipped", {"EVENT": "schedule", "BLOCKING_RESULT": "skipped"}, 1),
    (
        "manual run: the shards were skipped",
        {"EVENT": "workflow_dispatch", "BLOCKING_RESULT": "skipped"},
        1,
    ),
    ("no event name: the shards were skipped", {"EVENT": "", "BLOCKING_RESULT": "skipped"}, 1),
)


def load(path: Path) -> object:
    """Return a YAML file's document."""
    return YAML(typ="safe").load(path.read_text(encoding="utf-8"))


ANSIBLE_WORKFLOW = load(WORKFLOWS / "ansible.yml")


def get(node: object, *path: str | int) -> object:
    """Walk a loaded document by keys and indexes; None when any step is missing."""
    for step in path:
        if isinstance(node, dict) and isinstance(step, str):
            node = node.get(step)
        elif isinstance(node, list) and isinstance(step, int) and -len(node) <= step < len(node):
            node = node[step]
        else:
            return None
    return node


def keys(node: object) -> set[str]:
    """Return the keys of a mapping, or an empty set."""
    return {str(key) for key in node} if isinstance(node, dict) else set()


def items(node: object) -> list[object]:
    """Return the elements of a list, or an empty list."""
    return list(node) if isinstance(node, list) else []


def needs(job: object) -> set[str]:
    """Return the job keys a job waits for."""
    value = get(job, "needs")
    return {value} if isinstance(value, str) else {str(entry) for entry in items(value)}


def script(job: object) -> str:
    """Return the text of every run step of a job."""
    return "\n".join(str(get(step, "run") or "") for step in items(get(job, "steps")))


def run_gate(gate_script: str, values: dict[str, str]) -> int:
    """Run the gate's script under bash with the given needs and return its exit status.

    Raises:
        AssertionError: if there is no bash to run it with.
    """
    environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), **OK, **values}
    bash = shutil.which("bash")
    if bash is None:
        message = "bash is needed to run the gate's script"
        raise AssertionError(message)
    done = subprocess.run(  # noqa: S603 - the workflow's own gate script, run with fixed values
        [bash, "-c", gate_script],
        env=environment,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    return done.returncode


def without_the_lint_refusal(gate_script: str) -> str:
    """Return the gate's script with the block that refuses a lint that did not succeed cut out."""
    return re.sub(
        r'if \[ "\$LINT" != "success" \]; then\n.*?\n\s*fi\n', "", gate_script, flags=re.S
    )


def only_job(workflow: object) -> object:
    """Return the one job of a workflow."""
    jobs = get(workflow, "jobs")
    return next(iter(jobs.values())) if isinstance(jobs, dict) else None


class AnsibleWorkflowOrderTest(unittest.TestCase):
    workflow = load(WORKFLOWS / "ansible.yml")

    def job(self, name: str) -> object:
        return get(self.workflow, "jobs", name)

    def test_the_jobs_the_rest_of_this_file_reads_exist(self) -> None:
        # A control: an empty read would make every test below pass.
        self.assertLessEqual(
            {
                "discover",
                "quick-lint",
                "lint",
                "shard",
                "roles",
                "report",
                "daily-summary",
            },
            keys(get(self.workflow, "jobs")),
        )

    def test_the_shards_wait_for_the_quick_gate_and_not_for_the_full_lint(self) -> None:
        self.assertEqual({"discover", "quick-lint"}, needs(self.job("shard")))

    def test_the_full_lint_stands_directly_before_the_shards(self) -> None:
        # test_run_role_unit_tests.py reads the text between the lint job and the shard job, so
        # nothing may stand between them, and the quick gate stands before the lint.
        jobs = get(self.workflow, "jobs")
        order = [str(name) for name in jobs] if isinstance(jobs, dict) else []
        self.assertEqual(order.index("lint") + 1, order.index("shard"))
        self.assertLess(order.index("quick-lint"), order.index("lint"))

    def test_the_quick_gate_waits_only_for_discover_and_runs_when_the_lint_does(self) -> None:
        quick, lint = self.job("quick-lint"), self.job("lint")
        self.assertEqual({"discover"}, needs(quick))
        self.assertEqual({"discover"}, needs(lint))
        self.assertEqual("needs.discover.outputs.ansible == 'true'", str(get(quick, "if")).strip())
        self.assertEqual(get(lint, "if"), get(quick, "if"))
        self.assertEqual(get(lint, "runs-on"), get(quick, "runs-on"))
        self.assertLessEqual(int(str(get(quick, "timeout-minutes"))), 10)

    def test_the_quick_gate_builds_its_environment_the_way_the_lint_does(self) -> None:
        # The copy is held equal to the original, step for step, so the two cannot drift.
        for name in ENVIRONMENT_STEPS:
            quick = [
                s for s in items(get(self.job("quick-lint"), "steps")) if get(s, "name") == name
            ]
            lint = [s for s in items(get(self.job("lint"), "steps")) if get(s, "name") == name]
            with self.subTest(step=name):
                self.assertEqual(1, len(quick))
                self.assertEqual(1, len(lint))
                self.assertEqual(lint[0], quick[0])

    def test_the_quick_gate_runs_yamllint_and_the_ci_select_tests_unconditionally(self) -> None:
        quick = items(get(self.job("quick-lint"), "steps"))
        lint = items(get(self.job("lint"), "steps"))
        yamllint = [s for s in quick if get(s, "name") == YAMLLINT_STEP]
        lint_yamllint = [s for s in lint if get(s, "name") == YAMLLINT_STEP]
        self.assertEqual(1, len(yamllint))
        self.assertEqual(lint_yamllint, yamllint, "the same command as the full lint's")
        selection = [s for s in quick if get(s, "run") == SELECT_TESTS_COMMAND]
        self.assertEqual(1, len(selection))
        self.assertTrue((ROOT / "ansible" / "checks" / "test_ci_select.py").is_file())
        for step in (yamllint[0], selection[0]):
            with self.subTest(step=get(step, "name")):
                self.assertIsNone(get(step, "if"))
                self.assertIsNone(get(step, "continue-on-error"))
        self.assertIsNone(get(self.job("quick-lint"), "continue-on-error"))
        for step in quick:
            self.assertNotIn("|| true", str(get(step, "run") or ""))

    def test_the_full_lint_keeps_every_step_it_had_and_none_may_fail_silently(self) -> None:
        lint = self.job("lint")
        names = [str(get(step, "name")) for step in items(get(lint, "steps"))]
        self.assertEqual([], [name for name in LINT_STEPS_THAT_STILL_RUN if name not in names])
        self.assertEqual(len(names), len(set(names)))
        self.assertIsNone(get(lint, "continue-on-error"))
        for step in items(get(lint, "steps")):
            self.assertIsNone(get(step, "continue-on-error"), get(step, "name"))

    def test_the_full_lint_runs_as_parallel_legs_and_no_step_is_left_with_no_leg(self) -> None:
        # The lint job is a matrix; a step's `if: matrix.part == '<leg>'` must name a leg the matrix
        # has, or the step is skipped in every leg while the job stays green. Each leg holds a step,
        # and a step with no condition (the environment steps and yamllint) runs in every leg.
        lint = self.job("lint")
        legs = get(lint, "strategy", "matrix", "part")
        self.assertEqual(LINT_LEGS, [str(leg) for leg in items(legs)])
        self.assertEqual(False, get(lint, "strategy", "fail-fast"))
        named: dict[str, list[str]] = {leg: [] for leg in LINT_LEGS}
        for step in items(get(lint, "steps")):
            condition = get(step, "if")
            if condition is None or "matrix.part" not in str(condition):
                continue
            found = re.fullmatch(r"matrix\.part == '([a-z]+)'", str(condition).strip())
            self.assertIsNotNone(found, f"{get(step, 'name')}: {condition}")
            if found is not None:
                self.assertIn(found.group(1), named, f"{get(step, 'name')} names no leg")
                named.setdefault(found.group(1), []).append(str(get(step, "name")))
        for leg, steps in named.items():
            with self.subTest(leg=leg):
                self.assertNotEqual([], steps, f"the {leg} leg holds no step of its own")
        for name in ENVIRONMENT_STEPS:
            matching = [s for s in items(get(lint, "steps")) if get(s, "name") == name]
            self.assertEqual(1, len(matching))
            self.assertNotIn("matrix.part", str(get(matching[0], "if")), name)
        for leg, expected in LINT_LEG_STEPS.items():
            with self.subTest(leg=leg, kind="steps"):
                self.assertEqual(list(expected), named[leg])

    def test_the_full_lint_keeps_a_timeout_with_headroom_over_a_leg_under_ten_minutes(self) -> None:
        # The owner's ruling (rerun-si771: make the step faster, do not accept longer runs)
        # sets two bounds. The legs are meant to finish in under ten minutes, so the limit must
        # leave headroom above ten. A limit above 15 would hide a leg that creeps back up.
        limit = int(str(get(self.job("lint"), "timeout-minutes")))
        self.assertGreater(limit, 10, "the ruling rerun-si771 needs headroom over a ten-minute leg")
        self.assertLessEqual(limit, 15, "the ruling rerun-si771 forbids raising the limit above 15")

    def test_the_shard_job_runs_only_when_discover_chose_some_shards(self) -> None:
        condition = str(get(self.job("shard"), "if"))
        self.assertIn("needs.discover.outputs.blocking == 'true'", condition)
        self.assertIn("needs.discover.outputs.ansible == 'true'", condition)
        self.assertEqual(
            "${{ fromJSON(needs.discover.outputs.blocking_matrix) }}",
            get(self.job("shard"), "strategy", "matrix"),
        )

    def test_discover_publishes_the_choice(self) -> None:
        outputs = keys(get(self.job("discover"), "outputs"))
        self.assertEqual(
            {"ansible", "matrix", "shards", "blocking", "blocking_matrix", "slots"}, set(outputs)
        )

    def test_each_shard_takes_its_runner_slot_from_the_slots_discover_printed(self) -> None:
        self.assertEqual(
            "${{ steps.slots.outputs.slots }}", get(self.job("discover"), "outputs", "slots")
        )
        self.assertEqual(
            {
                "group": "molecule-slot-"
                "${{ fromJSON(needs.discover.outputs.slots)[strategy.job-index] }}",
                "queue": "max",
            },
            get(self.job("shard"), "concurrency"),
        )

    def test_the_entry_that_stands_for_no_shard_is_refused(self) -> None:
        refusal = get(self.job("shard"), "steps", 0)
        self.assertIn("matrix.kind != 'role'", str(get(refusal, "if")))
        self.assertIn("exit 1", str(get(refusal, "run")))

    def test_no_container_job_may_fail_without_failing_the_gate(self) -> None:
        # There is one kind of container job, and it is not allowed to continue on error.
        self.assertEqual(False, get(self.job("shard"), "strategy", "fail-fast"))
        self.assertIsNone(get(self.job("shard"), "continue-on-error"))

    def test_the_shard_jobs_are_named_the_way_the_readers_of_the_results_expect(self) -> None:
        # shard_results.py reads the shard id from the job name; a rename here silently
        # empties the report, the daily issue and the pass counter.
        self.assertEqual(f"{BLOCKING_PREFIX}${{{{ matrix.name }}}}", get(self.job("shard"), "name"))

    def test_the_gate_needs_every_job_but_the_reports(self) -> None:
        gate = self.job("roles")
        self.assertEqual({"discover", "quick-lint", "lint", "shard"}, needs(gate))
        self.assertEqual("always()", str(get(gate, "if")).strip())
        self.assertIn('[ "$QUICK" != "success" ]', script(gate))
        self.assertIn('[ "$LINT" != "success" ]', script(gate))
        self.assertIn('[ "$BLOCKING_RESULT" != "success" ]', script(gate))

    def test_the_gate_reads_each_result_from_the_job_it_names(self) -> None:
        env = get(self.job("roles"), "steps", 0, "env")
        self.assertEqual("${{ needs.quick-lint.result }}", get(env, "QUICK"))
        self.assertEqual("${{ needs.lint.result }}", get(env, "LINT"))
        self.assertEqual("${{ needs.shard.result }}", get(env, "BLOCKING_RESULT"))
        self.assertEqual("${{ needs.discover.result }}", get(env, "DISCOVER"))

    def test_the_quick_gate_is_refused_after_discover_and_before_the_lint(self) -> None:
        text = script(self.job("roles"))
        self.assertLess(
            text.index('[ "$ANSIBLE" = "false" ]'), text.index('[ "$QUICK" != "success" ]')
        )
        self.assertLess(
            text.index('[ "$QUICK" != "success" ]'), text.index('[ "$LINT" != "success" ]')
        )
        self.assertLess(
            text.index('[ "$LINT" != "success" ]'), text.index('[ "$BLOCKING" = "false" ]')
        )

    def test_the_gate_settles_every_outcome_the_way_the_table_says(self) -> None:
        # The gate's own script, run under bash. The row that matters most is the full lint failing
        # after the quick gate passed: only the shards no longer wait for the full lint, and a merge
        # must still need it.
        gate_script = str(get(self.job("roles"), "steps", 0, "run"))
        for label, values, expected in GATE_TABLE:
            with self.subTest(row=label):
                self.assertEqual(expected, run_gate(gate_script, values))

    def test_the_gate_table_sees_the_full_lint_refusal_being_removed(self) -> None:
        # The control of the table above: the same script with the refusal of a lint that did not
        # succeed cut out lets that run through, so the table can tell the refusal is there.
        gate_script = str(get(self.job("roles"), "steps", 0, "run"))
        cut = without_the_lint_refusal(gate_script)
        self.assertNotEqual(gate_script, cut)
        self.assertNotIn('[ "$LINT" != "success" ]', cut)
        self.assertEqual(1, run_gate(gate_script, {"LINT": "failure"}))
        self.assertEqual(0, run_gate(cut, {"LINT": "failure"}))

    def test_every_container_shard_job_skips_in_the_merge_queue_by_the_event_name(self) -> None:
        # A container shard is any job that runs the harness. Its condition names the event, not
        # a result, and the pull request keeps the condition it had.
        jobs = get(self.workflow, "jobs")
        shard_jobs = [
            str(name)
            for name, job in (jobs.items() if isinstance(jobs, dict) else [])
            if "run_harness.py" in script(job)
        ]
        self.assertEqual(["shard"], shard_jobs, "a control: the harness runs in one job")
        for name in shard_jobs:
            condition = str(get(self.job(name), "if"))
            with self.subTest(job=name):
                self.assertIn(QUEUE_SKIP, condition)
                self.assertIn("needs.discover.outputs.ansible == 'true'", condition)
                self.assertNotIn("result", condition)
                self.assertNotIn("pull_request", condition)

    def test_the_lint_jobs_and_discover_run_in_the_merge_queue(self) -> None:
        for name in ("discover", "quick-lint", "lint", "roles"):
            condition = str(get(self.job(name), "if") or "")
            with self.subTest(job=name):
                self.assertNotIn("merge_group", condition)
                self.assertNotIn("github.event_name", condition)
                for step in items(get(self.job(name), "steps")):
                    self.assertNotIn("merge_group", str(get(step, "if") or ""))

    def test_the_gate_is_told_the_event_name_and_never_a_job_result_in_its_place(self) -> None:
        env = get(self.job("roles"), "steps", 0, "env")
        self.assertEqual("${{ github.event_name }}", get(env, "EVENT"))

    def test_the_gate_table_sees_the_queue_skip_being_widened_to_every_event(self) -> None:
        # The control of the rows above: with the event test cut out, the gate takes a skipped
        # shard from a pull request, and the table's rows for that case turn red.
        gate_script = str(get(self.job("roles"), "steps", 0, "run"))
        needle = '[ "$EVENT" = "merge_group" ] && '
        self.assertIn(needle, gate_script)
        widened = gate_script.replace(needle, "")
        self.assertEqual(1, run_gate(gate_script, {"BLOCKING_RESULT": "skipped"}))
        self.assertEqual(0, run_gate(widened, {"BLOCKING_RESULT": "skipped"}))

    def test_a_shard_job_that_did_not_succeed_fails_the_gate_when_shards_were_chosen(self) -> None:
        text = script(self.job("roles"))
        self.assertLess(
            text.index('[ "$BLOCKING" = "false" ]'),
            text.index('[ "$BLOCKING_RESULT" != "success" ]'),
        )
        self.assertIn('[ "$BLOCKING" != "true" ]', text)

    def test_the_merge_queue_triggers_the_workflow(self) -> None:
        self.assertLessEqual(
            {"merge_group", "pull_request", "push"}, keys(get(self.workflow, "on"))
        )

    def test_the_full_sweep_is_scheduled_daily_off_the_hour(self) -> None:
        # Drift in an external image or collection shows in no diff; only a sweep finds it.
        # One schedule only: every scheduled run is the daily sweep, which the pass counter reads.
        schedule = items(get(self.workflow, "on", "schedule"))
        self.assertEqual(1, len(schedule))
        fields = str(get(schedule[0], "cron")).split()
        self.assertEqual(5, len(fields))
        self.assertEqual(["*", "*", "*"], fields[2:], "the sweep runs every day")
        self.assertTrue(fields[0].isdigit() and fields[1].isdigit())
        self.assertNotIn(fields[0], ("0", "30"), "the minute is off the hour and the half hour")

    def test_every_tool_job_restores_the_tool_environment_from_a_pinned_cache(
        self,
    ) -> None:
        for name in TOOL_JOBS:
            steps = items(get(self.job(name), "steps"))
            caches = [step for step in steps if "actions/cache@" in str(get(step, "uses"))]
            with self.subTest(job=name):
                self.assertEqual(1, len(caches))
                self.assertRegex(str(get(caches[0], "uses")), r"^actions/cache@[0-9a-f]{40}$")
                key = str(get(caches[0], "with", "key"))
                self.assertIn("hashFiles('ansible/requirements.txt'", key)
                self.assertIn("ansible/checks/pip-requirements.txt", key)
                self.assertIn("steps.python.outputs.version", key)
                self.assertIn("ansible-venv", str(get(caches[0], "with", "path")))

    def test_the_installs_run_only_when_the_cache_missed(self) -> None:
        for name in TOOL_JOBS:
            for step in items(get(self.job(name), "steps")):
                text = str(get(step, "run") or "")
                if "python3 -m venv" in text or 'pip" install' in text:
                    with self.subTest(job=name, step=get(step, "name")):
                        self.assertEqual("steps.venv.outputs.cache-hit != 'true'", get(step, "if"))

    def test_the_environment_is_checked_whether_it_was_built_or_restored(self) -> None:
        for name in TOOL_JOBS:
            checks = [
                step
                for step in items(get(self.job(name), "steps"))
                if 'pip" check' in str(get(step, "run") or "")
            ]
            with self.subTest(job=name):
                self.assertEqual(1, len(checks))
                self.assertIsNone(get(checks[0], "if"))

    def test_a_push_to_main_runs_no_lint(self) -> None:
        text = str(get(self.job("discover"), "steps", 1, "run"))
        push = text[text.index("push)") :]
        self.assertIn('echo "ansible=false"', push[: push.index(";;")])


SUMMARY_PERMISSIONS = {"contents": "read", "actions": "read", "issues": "write"}
SUMMARY_CONDITION = "always() && github.event_name == 'schedule' && needs.roles.result == 'failure'"
# The only jobs that may grant issues: write, each as file:job. The CrowdSec pin check opens or
# updates one issue with its own token and writes nothing else. The daily summary of a red
# scheduled run files its one day's issue through daily_red_issue.py and writes nothing else.
# The drift caller grants no issues: write (its reusable workflow opens no issue since v1.9.0),
# so it is not listed.
ISSUE_WRITE_ALLOWLIST = frozenset(
    {"crowdsec-hub-pin-check.yml:check-hub-pin", "ansible.yml:daily-summary"}
)
# What a step of this workflow must never contain: nothing here starts, wakes or prompts an
# agent, or dispatches another workflow. The summary of a red daily run is read by a person.
FORBIDDEN_IN_STEPS = (
    "claude",
    "anthropic",
    "gh workflow run",
    "repository_dispatch",
    "createDispatchEvent",
    "--assignee",
    "--add-assignee",
)
TRIGGERS = {"pull_request", "push", "merge_group", "schedule", "workflow_dispatch"}


def summary_job_problems(job: object) -> list[str]:
    """Return what is wrong with the daily summary job; empty when it is as intended."""
    found = []
    condition = " ".join(str(get(job, "if")).split())
    if condition != SUMMARY_CONDITION:
        found.append("it is not limited to the scheduled run with a red required check")
    if needs(job) != {"roles"}:
        found.append("it does not need exactly the gate job")
    if get(job, "permissions") != SUMMARY_PERMISSIONS:
        found.append("its permissions are not exactly read contents and actions, write issues")
    return found


def grants_issue_write(permissions: object) -> bool:
    """Return whether a permissions block grants write on issues (write-all does too)."""
    if permissions == "write-all":
        return True
    return isinstance(permissions, dict) and permissions.get("issues") == "write"


def issue_writers(workflows: Path) -> list[str]:
    """Return 'file:place' for every workflow file place that grants issues: write."""
    found = []
    for path in sorted(workflows.glob("*.yml")):
        document = load(path)
        if grants_issue_write(get(document, "permissions")):
            found.append(f"{path.name}:workflow")
        jobs = get(document, "jobs")
        for name, job in jobs.items() if isinstance(jobs, dict) else []:
            if grants_issue_write(get(job, "permissions")):
                found.append(f"{path.name}:{name}")
    return found


class AnsibleIssueAndReportJobsTest(unittest.TestCase):
    workflow = ANSIBLE_WORKFLOW

    def job(self, name: str) -> object:
        return get(self.workflow, "jobs", name)

    def test_no_job_of_the_ansible_workflow_can_write_and_the_summary_job_is_scheduled_red_only(
        self,
    ) -> None:
        self.assertEqual({"contents": "read"}, get(self.workflow, "permissions"))
        self.assertEqual([], summary_job_problems(self.job("daily-summary")))
        jobs = get(self.workflow, "jobs")
        for name in jobs if isinstance(jobs, dict) else []:
            if name == "daily-summary":
                continue  # its one write is the issue of a red scheduled run, pinned above
            with self.subTest(job=name):
                permissions = get(self.job(str(name)), "permissions")
                granted = permissions.values() if isinstance(permissions, dict) else []
                self.assertNotIn("write", set(granted))

    def test_the_summary_job_check_sees_it_run_on_a_pull_request(self) -> None:
        # The control of the test above: the same job with its condition widened to a pull
        # request, or with a wider permission, is found.
        job = self.job("daily-summary")
        widened = dict(job) if isinstance(job, dict) else {}
        widened["if"] = "always() && github.event_name == 'pull_request'"
        self.assertIn(
            "it is not limited to the scheduled run with a red required check",
            summary_job_problems(widened),
        )
        wider = dict(job) if isinstance(job, dict) else {}
        wider["permissions"] = {**SUMMARY_PERMISSIONS, "contents": "write"}
        self.assertIn(
            "its permissions are not exactly read contents and actions, write issues",
            summary_job_problems(wider),
        )

    def test_no_workflow_grants_issues_write_except_the_allowlisted_crowdsec_check(self) -> None:
        # A workflow's own token files an issue in this repository, outside the one place issues
        # live. The drift caller is not on the list: a grant there is found here as well.
        writers = issue_writers(WORKFLOWS)
        self.assertEqual(
            [],
            [entry for entry in writers if entry not in ISSUE_WRITE_ALLOWLIST],
        )

    def test_the_issue_write_scan_sees_a_job_a_workflow_and_write_all(self) -> None:
        # The control of the test above, on files made here: each way of granting the write is found
        # and a read-only workflow is not.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "job.yml").write_text(
                "jobs:\n  a:\n    permissions:\n      issues: write\n", encoding="utf-8"
            )
            (root / "top.yml").write_text("permissions:\n  issues: write\njobs: {}\n", "utf-8")
            (root / "all.yml").write_text("permissions: write-all\njobs: {}\n", "utf-8")
            (root / "read.yml").write_text(
                "permissions:\n  issues: read\njobs:\n  a:\n"
                "    permissions:\n      contents: read\n",
                "utf-8",
            )
            self.assertEqual(
                ["all.yml:workflow", "job.yml:a", "top.yml:workflow"], issue_writers(root)
            )

    def test_the_report_job_only_reads_and_never_fails_the_run_for_a_red_shard(self) -> None:
        report = self.job("report")
        self.assertEqual({"contents": "read", "actions": "read"}, get(report, "permissions"))
        self.assertEqual({"discover", "shard"}, needs(report))
        self.assertIn("github.event_name != 'merge_group'", str(get(report, "if")))
        self.assertIn("always()", str(get(report, "if")))
        self.assertIn(
            "shard_results.py report --run-id", script(report), "it writes the step summary"
        )
        self.assertIn("$GITHUB_STEP_SUMMARY", script(report))

    def test_nothing_in_the_workflow_starts_wakes_or_prompts_an_agent(self) -> None:
        self.assertLessEqual(keys(get(self.workflow, "on")), TRIGGERS)
        jobs = get(self.workflow, "jobs")
        for name, job in jobs.items() if isinstance(jobs, dict) else []:
            for step in items(get(job, "steps")):
                text = f"{get(step, 'run') or ''} {get(step, 'uses') or ''}".lower()
                for word in FORBIDDEN_IN_STEPS:
                    with self.subTest(job=name, step=get(step, "name"), word=word):
                        self.assertNotIn(word.lower(), text)

    def test_the_summary_is_written_and_the_day_s_issue_filed_by_the_one_program_and_nothing_else(
        self,
    ) -> None:
        text = script(self.job("daily-summary"))
        self.assertEqual(2, text.count("daily_red_issue.py"))
        self.assertIn("--summary", text)
        self.assertIn('>> "$GITHUB_STEP_SUMMARY"', text)
        self.assertIn("daily_red_issue.py --run-id", text)
        self.assertNotIn("gh issue", text)
        self.assertNotIn("@", text)
        self.assertEqual(
            "${{ github.token }}", get(self.job("daily-summary"), "steps", 1, "env", "GITHUB_TOKEN")
        )


# Stand-ins for gh and curl, first on PATH, so the report step runs for real with no network.
# Each call is logged as its argument list; gh answers an issue list with the number the test set.
GH_SHIM = """#!/usr/bin/env python3
import json
import os
import sys

with open(os.environ["SHIM_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps(sys.argv[1:]) + "\\n")
if sys.argv[1:3] == ["issue", "list"]:
    sys.stdout.write(os.environ.get("SHIM_OPEN_ISSUE", ""))
"""
CURL_SHIM = """#!/usr/bin/env python3
import sys

if "version.crowdsec.net" in " ".join(sys.argv[1:]):
    print('{"name": "v1.7.0"}')
elif "auth.docker.io" in " ".join(sys.argv[1:]):
    print('{"token": "test"}')
elif "--head" in sys.argv:
    print("Docker-Content-Digest: sha256:" + "b" * 64)
else:
    sys.exit(22)
"""
PIN_DIGEST = "sha256:" + "a" * 64
ISSUE_LABEL = "crowdsec-pin-stale"


class CrowdsecPinCheckTest(unittest.TestCase):
    workflow = load(WORKFLOWS / "crowdsec-hub-pin-check.yml")

    def step(self, name_part: str) -> object:
        steps = [
            step
            for step in items(get(only_job(self.workflow), "steps"))
            if name_part in str(get(step, "name"))
        ]
        self.assertEqual(1, len(steps), name_part)
        return steps[0]

    def run_step(self, name_part: str, open_issue: str) -> tuple[int, list[list[str]], str]:
        """Run one step's script in a scratch repository and return its status, calls and body."""
        bash = shutil.which("bash")
        self.assertIsNotNone(bash, "bash is needed to run the step")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            compose = root / "hetzner" / "edge" / "stack" / "compose.yml"
            compose.parent.mkdir(parents=True)
            compose.write_text(
                "services:\n  crowdsec:\n"
                f"    image: docker.io/crowdsecurity/crowdsec:v1.6.0@{PIN_DIGEST}\n",
                encoding="utf-8",
            )
            shims = root / "bin"
            shims.mkdir()
            for name, source in (("gh", GH_SHIM), ("curl", CURL_SHIM)):
                (shims / name).write_text(source, encoding="utf-8")
                (shims / name).chmod(0o755)
            runner = root / "runner"
            runner.mkdir()
            log = root / "calls.log"
            environment = {
                "PATH": f"{shims}{os.pathsep}{os.environ.get('PATH', '')}",
                "SHIM_LOG": str(log),
                "SHIM_OPEN_ISSUE": open_issue,
                "GH_TOKEN": "test-token",
                "REPOSITORY": "branchLeft/shared-infra",
                "LABEL": ISSUE_LABEL,
                "RUN_URL": "https://example.invalid/run/1",
                "RUNNER_TEMP": str(runner),
            }
            done = subprocess.run(  # noqa: S603 - the workflow's own step, run with fixed values
                [str(bash), "-c", str(get(self.step(name_part), "run"))],
                cwd=root,
                env=environment,
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            calls = (
                [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
                if log.exists()
                else []
            )
            body = runner / "pin-issue-body.md"
            text = body.read_text(encoding="utf-8") if body.exists() else ""
            self.assertEqual(0, done.returncode, done.stderr)
            return done.returncode, calls, text

    def test_the_workflow_token_reads_and_files_an_issue_and_nothing_else(self) -> None:
        self.assertEqual(
            {"contents": "read", "issues": "write"}, get(only_job(self.workflow), "permissions")
        )
        self.assertIsNone(get(only_job(self.workflow), "environment"))

    def test_nothing_in_the_workflow_uses_an_app_key_or_a_pull_request_token(self) -> None:
        text = (WORKFLOWS / "crowdsec-hub-pin-check.yml").read_text(encoding="utf-8")
        for word in ("create-github-app-token", "RELEASE_APP", "pull-requests", "gh pr "):
            with self.subTest(word=word):
                self.assertNotIn(word, text)

    def test_the_report_step_runs_only_for_a_stale_pin_and_closes_nothing_else(self) -> None:
        self.assertEqual(
            "steps.check.outputs.status == '1'", get(self.step("Report the stale pin"), "if")
        )
        self.assertEqual(
            "steps.check.outputs.status == '0'", get(self.step("Close the pin issue"), "if")
        )

    def test_values_reach_the_shell_through_env_not_inside_the_script(self) -> None:
        for step in items(get(only_job(self.workflow), "steps")):
            if get(step, "run") is not None:
                with self.subTest(step=get(step, "name")):
                    self.assertNotIn("${{", str(get(step, "run")))

    def test_a_stale_pin_with_no_open_issue_opens_one_that_names_the_pin(self) -> None:
        status, calls, body = self.run_step("Report the stale pin", open_issue="")
        self.assertEqual(0, status)
        verbs = {tuple(call[:2]) for call in calls}
        self.assertIn(("issue", "create"), verbs)
        self.assertNotIn(("issue", "edit"), verbs)
        create = [call for call in calls if call[:2] == ["issue", "create"]][0]
        self.assertIn(ISSUE_LABEL, create)
        self.assertIn("CrowdSec image pin is behind upstream", create)
        new_digest = "sha256:" + "b" * 64
        for expected in ("line 3", "`v1.6.0`", f"`{PIN_DIGEST}`", "`v1.7.0`", f"`{new_digest}`"):
            with self.subTest(expected=expected):
                self.assertIn(expected, body)

    def test_a_stale_pin_with_an_open_issue_updates_that_issue(self) -> None:
        status, calls, _ = self.run_step("Report the stale pin", open_issue="7")
        self.assertEqual(0, status)
        verbs = {tuple(call[:2]) for call in calls}
        self.assertIn(("issue", "edit"), verbs)
        self.assertNotIn(("issue", "create"), verbs)
        edit = [call for call in calls if call[:2] == ["issue", "edit"]]
        self.assertEqual(["issue", "edit", "7"], edit[0][:3])

    def test_a_current_pin_with_an_open_issue_closes_it(self) -> None:
        status, calls, _ = self.run_step("Close the pin issue", open_issue="7")
        self.assertEqual(0, status)
        close = [call for call in calls if call[:2] == ["issue", "close"]]
        self.assertEqual(1, len(close))
        self.assertEqual("7", close[0][2])

    def test_a_current_pin_with_no_open_issue_writes_nothing(self) -> None:
        status, calls, _ = self.run_step("Close the pin issue", open_issue="")
        self.assertEqual(0, status)
        writes = [call for call in calls if call[:1] == ["issue"] and call[1] != "list"]
        self.assertEqual([], writes)

    def test_a_check_that_could_not_run_still_goes_red(self) -> None:
        text = script(only_job(self.workflow))
        self.assertIn('[ "$status" -gt 1 ]', text)
        self.assertIn('exit "$status"', text)


class EnvironmentProbeTest(unittest.TestCase):
    workflow = load(WORKFLOWS / "ansible-environment-probe.yml")

    def test_the_probe_is_scheduled(self) -> None:
        self.assertTrue(get(self.workflow, "on", "schedule"))

    def test_the_probe_reads_with_a_read_only_token(self) -> None:
        permissions = get(self.workflow, "permissions")
        self.assertEqual({"contents", "actions"}, keys(permissions))
        for name in keys(permissions):
            self.assertEqual("read", get(permissions, name), name)

    def test_the_probe_judges_the_environment_with_the_delivery_check(self) -> None:
        text = " ".join(script(only_job(self.workflow)).split())
        self.assertIn("check_delivery.py environment", text)
        self.assertIn("environments/ansible-hosts/deployment-branch-policies", text)
        self.assertIn("environments/ansible-hosts/deployment_protection_rules", text)
        self.assertIn('--protection-rules "$RUNNER_TEMP/protection-rules.json"', text)


class DependabotCadenceTest(unittest.TestCase):
    updates = items(get(load(ROOT / ".github" / "dependabot.yml"), "updates"))

    def test_every_ecosystem_runs_monthly(self) -> None:
        self.assertTrue(self.updates)
        for entry in self.updates:
            with self.subTest(entry=get(entry, "package-ecosystem"), at=get(entry, "directory")):
                self.assertEqual("monthly", get(entry, "schedule", "interval"))

    def test_the_groups_the_ecosystems_share_are_kept(self) -> None:
        grouped = {
            str(get(entry, "package-ecosystem")) for entry in self.updates if get(entry, "groups")
        }
        self.assertLessEqual({"npm", "uv", "github-actions"}, grouped)


if __name__ == "__main__":
    unittest.main()
