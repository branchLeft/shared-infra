"""The list of blocking container tests, the split it drives, and what the gate does with it.

Each test's name states the rule it holds; the reasons are in ansible/checks/blocking_shards.md.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import ModuleType

import blocking_shards
import ci_select
from ci_select import NO_SHARD
from test_ci_gate_order import (
    ANSIBLE_WORKFLOW,
    WORKFLOWS,
    get,
    items,
    keys,
    load,
    run_gate,
    script,
)

ROOT = Path(__file__).resolve().parents[2]
LIST_SHARDS = ROOT / "ansible" / "harness" / "list_shards.py"

# The lock-out roles: the ones whose break can cut the operator or the pipeline off a host.
# Their shards are blocking and stay blocking. Taking one off the list is a decision for the
# owner, so it needs an owner-approved edit to THIS test as well as to the list. A shard of
# one of these paths (a new scenario included) must be on the list.
LOCKOUT_PATHS = (
    "ansible/roles/pull_trigger",
    "ansible/roles/ci_jump",
    "ansible/roles/breakglass_mint_host",
    "ansible/roles/host_baseline",
    "ansible/roles/tunnel_account",
    "ansible/roles/edge_firewall",
    "ansible/roles/egress_nat",
    "ansible/roles/deploy_tooling",
    "ansible/roles/ci_login",
    "ansible/roles/ci_step_login",
    "ansible/roles/owner_login_keys",
)
# The lock-out paths that have no directory in this tree yet, and may be absent. None now: every
# lock-out role is merged, so a path that goes missing is a failure.
NOT_MERGED_YET: tuple[str, ...] = ()

FULL_RUN_EVENTS = ("schedule", "workflow_dispatch")
EVENTS = ("pull_request", "merge_group", *FULL_RUN_EVENTS)
RESULTS = ("success", "failure", "cancelled", "skipped")
ONE_SHARD = {
    "name": "ansible/roles/example",
    "path": "ansible/roles/example",
    "scenario": "default",
    "kind": "role",
}


def real_shards() -> list[dict[str, str]]:
    """Return the shards of the real tree, listed by the program the workflow runs.

    Raises:
        AssertionError: if list_shards.py cannot be loaded.
    """
    spec = importlib.util.spec_from_file_location("list_shards_for_blocking", LIST_SHARDS)
    if spec is None or spec.loader is None:
        message = "list_shards.py cannot be loaded"
        raise AssertionError(message)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    listed: list[dict[str, str]] = module.shards(ROOT)
    return listed


def expected_to_pass(event: str, result: str) -> bool:
    """Say whether the required check passes, written out by rule and not by the code's route.

    A selected shard decides on every event. Only the merge queue may skip it.
    """
    if event == "merge_group":
        return result in ("success", "skipped")
    return result == "success"


def gate_exit(event: str, result: str) -> int:
    """Return the exit status of the workflow's gate script for one selected shard."""
    selected = blocking_shards.selected_from(
        "matrix=" + json.dumps({"include": [ONE_SHARD]}, separators=(",", ":"))
    )
    gate_script = str(get(ANSIBLE_WORKFLOW, "jobs", "roles", "steps", 0, "run"))
    return run_gate(
        gate_script,
        {
            "EVENT": event,
            "BLOCKING": "true" if selected else "false",
            "BLOCKING_RESULT": result,
        },
    )


class TheListTest(unittest.TestCase):
    listed = blocking_shards.read_list()
    shards = real_shards()
    names = [shard["name"] for shard in shards]

    def test_the_list_names_only_shards_that_exist_once_each_in_order(self) -> None:
        self.assertEqual([], blocking_shards.problems(self.listed, self.names))

    def test_the_list_file_has_the_one_key_and_nothing_else(self) -> None:
        document = json.loads(blocking_shards.LIST_FILE.read_text(encoding="utf-8"))
        self.assertEqual({"blocking"}, set(document))

    def test_every_shard_of_a_lockout_role_is_on_the_list(self) -> None:
        # Removing one is a decision for the owner: it needs an owner-approved edit to
        # LOCKOUT_PATHS in this test as well as to the list.
        for path in LOCKOUT_PATHS:
            shards = [shard["name"] for shard in self.shards if shard["path"] == path]
            with self.subTest(role=path):
                if not shards:
                    self.assertIn(path, NOT_MERGED_YET, f"{path} has no shard in this tree")
                for name in shards:
                    self.assertIn(
                        name,
                        self.listed,
                        f"{name} is a lock-out role shard and stays blocking: taking it off "
                        "needs an owner-approved edit to LOCKOUT_PATHS in this test as well "
                        "as to the list",
                    )

    def test_every_one_of_the_eleven_lockout_roles_exists_here(self) -> None:
        # A control: an emptied LOCKOUT_PATHS, or a tree read that found nothing, would pass
        # the test above.
        present = {shard["path"] for shard in self.shards} & set(LOCKOUT_PATHS)
        self.assertEqual(11, len(present))
        self.assertEqual(11, len(LOCKOUT_PATHS))


class ProblemsTest(unittest.TestCase):
    KNOWN = ("a", "b", "c")

    def test_an_unknown_id_is_found(self) -> None:
        self.assertEqual(["unknown shard id: 'z'"], blocking_shards.problems(["z"], self.KNOWN))

    def test_a_duplicate_is_found(self) -> None:
        self.assertIn("duplicate shard id: 'a'", blocking_shards.problems(["a", "a"], self.KNOWN))

    def test_an_unsorted_list_is_found(self) -> None:
        self.assertEqual(
            ["the list is not sorted (plain string order)"],
            blocking_shards.problems(["b", "a"], self.KNOWN),
        )

    def test_a_clean_list_has_no_problem(self) -> None:
        self.assertEqual([], blocking_shards.problems(["a", "c"], self.KNOWN))


class ReadListTest(unittest.TestCase):
    def read(self, text: str) -> list[str]:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "list.json"
            path.write_text(text, encoding="utf-8")
            return blocking_shards.read_list(path)

    def refused(self, text: str) -> None:
        with self.assertRaises(blocking_shards.ListError):
            self.read(text)

    def test_an_unknown_key_is_refused(self) -> None:
        self.refused('{"blocking": [], "advisory": []}')

    def test_a_missing_key_is_refused(self) -> None:
        self.refused("{}")

    def test_a_list_of_something_else_is_refused(self) -> None:
        self.refused('{"blocking": [1]}')
        self.refused('{"blocking": "a"}')

    def test_something_that_is_not_json_is_refused(self) -> None:
        self.refused("blocking: [a]")

    def test_a_good_file_is_read_in_order(self) -> None:
        self.assertEqual(["a", "b"], self.read('{"blocking": ["a", "b"]}'))


class SplitTest(unittest.TestCase):
    SELECTED = [
        {"name": "x", "path": "p/x", "scenario": "default", "kind": "role"},
        {"name": "y", "path": "p/y", "scenario": "default", "kind": "role"},
    ]

    def names(self, shards: Sequence[Mapping[str, str]]) -> list[str]:
        return [shard["name"] for shard in shards]

    def test_an_empty_side_is_one_entry_that_stands_for_no_shard(self) -> None:
        lines = blocking_shards.matrix_lines("blocking", [])
        self.assertEqual("blocking=false", lines[0])
        self.assertEqual({"include": [NO_SHARD]}, json.loads(lines[1].split("=", 1)[1]))

    def test_the_selection_is_read_without_the_no_shard_entry(self) -> None:
        none = "shards=false\nmatrix=" + json.dumps({"include": [NO_SHARD]})
        self.assertEqual([], blocking_shards.selected_from(none))
        some = "shards=true\nmatrix=" + json.dumps({"include": self.SELECTED})
        self.assertEqual(["x", "y"], self.names(blocking_shards.selected_from(some)))

    def test_a_selection_with_no_matrix_is_refused(self) -> None:
        with self.assertRaises(blocking_shards.ListError):
            blocking_shards.selected_from("shards=true\n")

    def run_split(self, listed: list[str], event: str) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            (base / "list.json").write_text(json.dumps({"blocking": listed}), encoding="utf-8")
            (base / "all.json").write_text(json.dumps({"include": self.SELECTED}), encoding="utf-8")
            (base / "sel.txt").write_text(
                "shards=true\nmatrix=" + json.dumps({"include": self.SELECTED}), encoding="utf-8"
            )
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = blocking_shards.main(
                    [
                        "split",
                        "--event",
                        event,
                        "--all-file",
                        str(base / "all.json"),
                        "--selection-file",
                        str(base / "sel.txt"),
                        "--list-file",
                        str(base / "list.json"),
                    ]
                )
            return code, out.getvalue()

    def test_a_pull_request_runs_the_listed_shards_and_every_other_event_runs_all(self) -> None:
        for event in EVENTS:
            with self.subTest(event=event):
                code, out = self.run_split(["x"], event)
                self.assertEqual(0, code)
                lines = dict(line.split("=", 1) for line in out.splitlines())
                names = [e["name"] for e in json.loads(lines["blocking_matrix"])["include"]]
                self.assertEqual(["x"] if event == "pull_request" else ["x", "y"], names)
                self.assertEqual("true", lines["blocking"])
                self.assertEqual({"blocking", "blocking_matrix"}, set(lines))

    def test_a_pull_request_with_no_listed_shard_selected_runs_none(self) -> None:
        _, out = self.run_split([], "pull_request")
        self.assertIn("blocking=false", out)
        self.assertIn(NO_SHARD["name"], out)

    def test_the_command_refuses_a_list_that_names_an_unknown_shard(self) -> None:
        code, out = self.run_split(["x", "zzz"], "pull_request")
        self.assertEqual(1, code)
        self.assertEqual("", out, "a refused list must print no output for the job to use")


class LockoutGapTest(unittest.TestCase):
    """A selected lock-out role runs every one of its listed scenarios, or the split fails."""

    EVERY = [
        {"name": "r", "path": "ansible/roles/r", "scenario": "default", "kind": "role"},
        {"name": "r (a)", "path": "ansible/roles/r", "scenario": "a", "kind": "role"},
        {"name": "s", "path": "ansible/roles/s", "scenario": "default", "kind": "role"},
        {"name": "t", "path": "ansible/roles/t", "scenario": "default", "kind": "role"},
    ]
    LISTED = ["r", "r (a)", "s"]

    def gaps(self, *chosen: str) -> list[str]:
        selected = [shard for shard in self.EVERY if shard["name"] in chosen]
        return blocking_shards.lockout_gaps(self.LISTED, self.EVERY, selected)

    def test_a_selected_role_with_a_listed_scenario_left_out_is_a_gap(self) -> None:
        self.assertEqual(["r (a)"], self.gaps("r"))
        self.assertEqual(["r"], self.gaps("r (a)"))

    def test_the_whole_role_selected_is_no_gap(self) -> None:
        self.assertEqual([], self.gaps("r", "r (a)"))
        self.assertEqual([], self.gaps("s"))

    def test_a_role_that_is_not_selected_is_no_gap(self) -> None:
        self.assertEqual([], self.gaps("t"))
        self.assertEqual([], self.gaps())

    def test_the_command_fails_and_names_the_shard_left_out(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            (base / "list.json").write_text(json.dumps({"blocking": self.LISTED}), "utf-8")
            (base / "all.json").write_text(json.dumps({"include": self.EVERY}), "utf-8")
            only_r = [self.EVERY[0]]
            (base / "sel.txt").write_text("matrix=" + json.dumps({"include": only_r}), "utf-8")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = blocking_shards.main(
                    [
                        "split",
                        "--event",
                        "pull_request",
                        "--all-file",
                        str(base / "all.json"),
                        "--selection-file",
                        str(base / "sel.txt"),
                        "--list-file",
                        str(base / "list.json"),
                    ]
                )
        self.assertEqual(1, code)
        self.assertEqual("", out.getvalue(), "a refused split must print no output")
        self.assertIn("r (a) is a lock-out shard of a role that is selected", err.getvalue())


def pull_request_outputs(module: ModuleType, changed: str, event: str) -> dict[str, str]:
    """Return what the discover job's split step would output for one changed file, real tree.

    Raises:
        AssertionError: The split refused the tree.
    """
    every = real_shards()
    selected = ci_select.gate_shards(event, [changed], every, ROOT)
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        (base / "all.json").write_text(json.dumps({"include": every}), encoding="utf-8")
        (base / "sel.txt").write_text(
            "matrix=" + json.dumps({"include": selected or [NO_SHARD]}), encoding="utf-8"
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = module.main(
                [
                    "split",
                    "--event",
                    event,
                    "--all-file",
                    str(base / "all.json"),
                    "--selection-file",
                    str(base / "sel.txt"),
                    "--list-file",
                    str(blocking_shards.LIST_FILE),
                ]
            )
    if code != 0:
        message = "the split refused the real tree"
        raise AssertionError(message)
    return dict(line.split("=", 1) for line in out.getvalue().splitlines())


def matrix_names(outputs: Mapping[str, str], label: str) -> list[str]:
    """Return the shard names of one matrix output of the command."""
    return [entry["name"] for entry in json.loads(outputs[f"{label}_matrix"])["include"]]


class PullRequestRunsLockoutShardsTest(unittest.TestCase):
    """On the real tree: selection, then the split, as the discover job runs them."""

    CHANGE = "/tasks/main.yml"

    def lockout_names(self, module: ModuleType, role: str) -> list[str]:
        outputs = pull_request_outputs(module, role + self.CHANGE, "pull_request")
        return matrix_names(outputs, "blocking")

    def test_a_change_to_each_lockout_role_runs_every_scenario_of_it(self) -> None:
        for role in LOCKOUT_PATHS:
            with self.subTest(role=role):
                own = {s["name"] for s in real_shards() if s["path"] == role}
                self.assertLessEqual(own, set(self.lockout_names(blocking_shards, role)))

    def test_a_change_to_another_role_runs_no_shard_that_is_not_listed(self) -> None:
        listed = set(blocking_shards.read_list())
        change = "ansible/roles/backup_worker" + self.CHANGE
        outputs = pull_request_outputs(blocking_shards, change, "pull_request")
        running = set(matrix_names(outputs, "blocking")) - {NO_SHARD["name"]}
        self.assertLessEqual(running, listed)
        self.assertNotIn("ansible/roles/backup_worker", running)

    def test_the_nightly_and_manual_runs_still_run_every_shard(self) -> None:
        every = [shard["name"] for shard in real_shards()]
        for event in FULL_RUN_EVENTS:
            with self.subTest(event=event):
                outputs = pull_request_outputs(blocking_shards, "README.md", event)
                self.assertEqual(every, matrix_names(outputs, "blocking"))

    def test_sabotage_a_filter_that_drops_the_lockout_shards_is_seen(self) -> None:
        source = Path(blocking_shards.__file__).read_text(encoding="utf-8")
        marker = 'if shard["name"] in listed]'
        self.assertEqual(1, source.count(marker))
        mutant = ModuleType("blocking_shards_mutant")
        mutant.__file__ = blocking_shards.__file__
        broken = source.replace(marker, 'if shard["name"] not in listed]')
        exec(compile(broken, "mutant", "exec"), mutant.__dict__)  # noqa: S102 - our own source
        role = "ansible/roles/egress_nat"
        self.assertIn(role, self.lockout_names(blocking_shards, role))
        self.assertNotIn(role, self.lockout_names(mutant, role))


ROLE_WORKFLOW = load(WORKFLOWS / "ansible-role.yml")


class OnDemandRoleRunTest(unittest.TestCase):
    def role(self, name: str) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "all.json"
            path.write_text(json.dumps({"include": real_shards()}), encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = blocking_shards.main(["role", "--all-file", str(path), "--role", name])
            return code, out.getvalue()

    def test_a_named_role_runs_every_scenario_of_it_and_no_other(self) -> None:
        code, out = self.role("ci_jump")
        self.assertEqual(0, code)
        outputs = dict(line.split("=", 1) for line in out.splitlines())
        want = [s["name"] for s in real_shards() if s["path"] == "ansible/roles/ci_jump"]
        self.assertEqual(want, matrix_names(outputs, "role"))

    def test_a_name_that_is_no_role_is_refused(self) -> None:
        for name in ("", "no_such_role", "../role_skeleton"):
            with self.subTest(name=name):
                self.assertEqual((1, ""), self.role(name))

    def test_it_runs_only_by_hand_and_is_no_required_check_or_sweep(self) -> None:
        self.assertEqual({"workflow_dispatch"}, keys(get(ROLE_WORKFLOW, "on")))
        for job in keys(get(ROLE_WORKFLOW, "jobs")):
            name = str(get(ROLE_WORKFLOW, "jobs", job, "name"))
            self.assertNotEqual(get(ANSIBLE_WORKFLOW, "jobs", "roles", "name"), name)

    def test_it_runs_the_harness_as_the_gate_does(self) -> None:
        def harness(workflow: object) -> str:
            steps = items(get(workflow, "jobs", "shard", "steps"))
            return next(
                str(get(step, "run"))
                for step in steps
                if "run_harness.py" in str(get(step, "run")) and get(step, "env")
            )

        self.assertEqual(harness(ANSIBLE_WORKFLOW), harness(ROLE_WORKFLOW))


class TruthTableTest(unittest.TestCase):
    def test_the_required_check_follows_the_selection_for_every_event_and_result(self) -> None:
        # event x the selected shard's result, through the real gate.
        for event in EVENTS:
            for result in RESULTS:
                with self.subTest(event=event, result=result):
                    want = 0 if expected_to_pass(event, result) else 1
                    self.assertEqual(want, gate_exit(event, result))

    def test_the_table_has_a_row_that_fails_and_a_row_that_passes(self) -> None:
        # A control: a gate that always passes, or always fails, would not be told apart above.
        outcomes = {gate_exit("pull_request", result) == 0 for result in RESULTS}
        self.assertEqual({True, False}, outcomes)

    def test_a_failed_selected_shard_fails_the_gate_on_a_pull_request(self) -> None:
        self.assertEqual(1, gate_exit("pull_request", "failure"))
        self.assertEqual(1, gate_exit("pull_request", "cancelled"))

    def test_a_failure_in_a_full_run_fails(self) -> None:
        for event in FULL_RUN_EVENTS:
            self.assertEqual(1, gate_exit(event, "failure"), event)


class TheWorkflowHasNoAdvisoryTierTest(unittest.TestCase):
    def test_no_job_of_the_workflow_is_an_advisory_job(self) -> None:
        for name in sorted(keys(get(ANSIBLE_WORKFLOW, "jobs"))):
            with self.subTest(job=name):
                self.assertNotIn("advisory", str(name).lower())
                self.assertNotIn(
                    "advisory", str(get(ANSIBLE_WORKFLOW, "jobs", name, "name")).lower()
                )

    def test_discover_passes_on_no_advisory_output(self) -> None:
        outputs = get(ANSIBLE_WORKFLOW, "jobs", "discover", "outputs")
        self.assertEqual([], [key for key in keys(outputs) if "advisory" in key])

    def test_the_split_step_runs_the_register_check_on_the_selection(self) -> None:
        step = next(
            step
            for step in items(get(ANSIBLE_WORKFLOW, "jobs", "discover", "steps"))
            if get(step, "id") == "split"
        )
        run = str(get(step, "run"))
        self.assertIn("blocking_shards.py split", run)
        self.assertIn('--selection-file "$RUNNER_TEMP/selection.txt"', run)
        self.assertNotIn("summary", run)

    def test_the_gate_reads_no_advisory_result(self) -> None:
        gate = get(ANSIBLE_WORKFLOW, "jobs", "roles")
        self.assertNotIn("advisory", script(gate).lower().replace("no blocking shard", ""))
        self.assertNotIn("shard-advisory", str(get(gate, "needs")))
        self.assertNotIn("advisory", str(get(gate, "steps", 0, "env")))


if __name__ == "__main__":
    unittest.main()
