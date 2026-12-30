#!/usr/bin/env python3
"""Pin tests for the stack-rollback dispatch of .github/workflows/ci.yml.

A dispatch from main names one stack and one commit. The checks read ci.yml as parsed YAML, and
run the one step that picks the stack, so what is pinned is what GitHub would run. Each check
that matters has a sabotage case: a broken copy of the workflow must be reported.
"""

from __future__ import annotations

import os
import pathlib
import re
import subprocess
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
CI = ROOT / ".github" / "workflows" / "ci.yml"
MD = ROOT / ".github" / "workflows" / "ci.md"
PREVIEW = ROOT / ".github" / "workflows" / "tenants-preview.yml"

STACKS = [
    "mail",
    "hetzner_network",
    "hetzner_estate",
    "hetzner_dns",
    "hetzner_tenants",
    "hetzner_release_records",
    "hetzner_media",
    "hetzner_promotion_ledger",
]
PLAN_OF = {
    "mail": "mail-plan",
    "hetzner_network": "hetzner-network-plan",
    "hetzner_estate": "hetzner-estate-plan",
    "hetzner_dns": "hetzner-dns-plan",
    "hetzner_tenants": "hetzner-tenants-plan",
    "hetzner_release_records": "hetzner-release-records-plan",
    "hetzner_media": "hetzner-media-plan",
    "hetzner_promotion_ledger": "hetzner-promotion-ledger-plan",
}
APPLY_OF = {plan: plan.replace("-plan", "-apply") for plan in PLAN_OF.values()}
EVENT_OPERAND = "contains(fromJSON('[\"push\", \"workflow_dispatch\"]'), github.event_name)"
MAIN_OPERAND = "github.ref == 'refs/heads/main'"
NAMED = "${{ inputs.commit || github.sha }}"
DEPLOY_ORDER_PIN_V2_7_0 = "69b39a6faf679eb22ad4204415994a258373ab96"
PIN_SUFFIX = "# v2.7.0"


def load(text: str) -> dict:
    """The workflow, parsed. YAML 1.1 reads the bare key `on` as True; it is renamed back."""
    parsed = yaml.safe_load(text)
    return {("on" if key is True else key): value for key, value in parsed.items()}


def and_operands(condition: str) -> list[str]:
    """Split an `if:` on `&&` outside parentheses and quotes, after folding its whitespace."""
    flat = " ".join(condition.split())
    operands, current, depth, quote, i = [], "", 0, "", 0
    while i < len(flat):
        char = flat[i]
        if quote:
            quote = "" if char == quote else quote
        elif char in "'\"":
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif depth == 0 and flat.startswith("&&", i):
            operands.append(current.strip())
            current, i = "", i + 2
            continue
        current += char
        i += 1
    operands.append(current.strip())
    return operands


def or_outside_quotes(condition: str) -> bool:
    quote = ""
    for i, char in enumerate(condition):
        if quote:
            quote = "" if char == quote else quote
        elif char in "'\"":
            quote = char
        elif condition.startswith("||", i):
            return True
    return False


def all_steps(workflow: dict):
    for name, job in workflow["jobs"].items():
        for step in job.get("steps", []):
            yield name, step


def deploy_order_steps(workflow: dict):
    return [
        (name, step)
        for name, step in all_steps(workflow)
        if str(step.get("uses", "")).split("@", 1)[0].endswith("/actions/deploy-order")
    ]


def pick_step(workflow: dict) -> dict:
    return next(step for step in workflow["jobs"]["changes"]["steps"] if step.get("id") == "pick")


def run_pick(run: str, stack: str) -> tuple[int, dict[str, str]]:
    """Run the pick step's script for one stack; return its exit code and the outputs it wrote."""
    with tempfile.TemporaryDirectory() as tmp:
        script = pathlib.Path(tmp) / "pick.sh"
        output = pathlib.Path(tmp) / "output"
        script.write_text(run, encoding="utf-8")
        output.write_text("", encoding="utf-8")
        env = {**os.environ, "STACK": stack, "GITHUB_OUTPUT": str(output)}
        done = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True, check=False)
        written = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines() if "=" in line)
        return done.returncode, written


def chosen_stacks(workflow: dict, stack: str) -> set[str]:
    """The changes outputs that read true for a dispatch of `stack`: filter || pick, with the filter
    skipped on a dispatch (its outputs empty), so the pick value is what reads through."""
    code, picked = run_pick(pick_step(workflow)["run"], stack)
    if code != 0:
        return set()
    outputs = workflow["jobs"]["changes"]["outputs"]
    chosen = set()
    for name in STACKS:
        expression = outputs[name]
        if expression != f"${{{{ steps.filter.outputs.{name} || steps.pick.outputs.{name} }}}}":
            raise AssertionError(f"changes output {name} is not filter || pick: {expression}")
        if picked.get(name) == "true":
            chosen.add(name)
    return chosen


def dispatch_ok(workflow: dict) -> list[str]:
    """Every problem with the stack selection: one stack per dispatch, and no bogus stack."""
    found = []
    for stack in STACKS:
        selected = chosen_stacks(workflow, stack)
        if selected != {stack}:
            found.append(f"dispatch of {stack} selects {sorted(selected)}")
    code, _ = run_pick(pick_step(workflow)["run"], "not_a_stack")
    if code == 0:
        found.append("the pick step accepts a stack it does not know")
    return found


def checkout_violations(workflow: dict) -> list[str]:
    found = []
    for job in [*PLAN_OF.values(), *APPLY_OF.values()]:
        checkouts = [s for s in workflow["jobs"][job]["steps"] if str(s.get("uses", "")).startswith("actions/checkout@")]
        if len(checkouts) != 1:
            found.append(f"{job}: expected one checkout, found {len(checkouts)}")
        for step in checkouts:
            if (step.get("with") or {}).get("ref") != NAMED:
                found.append(f"{job}: checkout does not check out the named commit")
    return found


def deploy_order_violations(workflow: dict) -> list[str]:
    found = []
    steps = deploy_order_steps(workflow)
    if len(steps) != 16:
        found.append(f"expected 16 deploy-order steps (8 plans, 8 applies), found {len(steps)}")
    for name, step in steps:
        given = step.get("with") or {}
        if given.get("commit") != "${{ inputs.commit }}":
            found.append(f"{name}: deploy-order does not receive commit")
        if given.get("allow-older-commit") != "${{ inputs.allow-older-commit }}":
            found.append(f"{name}: deploy-order does not receive allow-older-commit")
    for stack, plan in PLAN_OF.items():
        apply = APPLY_OF[plan]
        plan_order = [s for s in deploy_order_steps({"jobs": {plan: _job(workflow, plan)}})]
        apply_order = [s for s in deploy_order_steps({"jobs": {apply: _job(workflow, apply)}})]
        if len(plan_order) != 1 or len(apply_order) != 1:
            found.append(f"{stack}: the plan and the apply each need one deploy-order step")
            continue
        if plan_order[0][1]["with"]["job-name"] != _job(workflow, apply)["name"]:
            found.append(f"{stack}: the plan's deploy-order job-name is not the apply job's name")
    return found


def _job(workflow: dict, name: str) -> dict:
    return workflow["jobs"][name]


def run_input_violations(workflow: dict) -> list[str]:
    return [
        f"{name}: a run script reads inputs.*"
        for name, step in all_steps(workflow)
        if "inputs." in str(step.get("run", ""))
    ]


def condition_violations(workflow: dict) -> list[str]:
    found = []
    for job in [*PLAN_OF.values(), *APPLY_OF.values()]:
        condition = str(_job(workflow, job).get("if", ""))
        operands = and_operands(condition)
        if EVENT_OPERAND not in operands:
            found.append(f"{job}: the event operand is not push or a dispatch")
        if MAIN_OPERAND not in operands:
            found.append(f"{job}: the job does not require main")
        if or_outside_quotes(condition):
            found.append(f"{job}: an || is outside quotes")
    return found


def dispatch_skip_violations(workflow: dict) -> list[str]:
    """A root check job runs on a dispatch only for a stack whose plan needs it."""
    found = []
    needs_of = {stack: set(_job(workflow, plan).get("needs", [])) for stack, plan in PLAN_OF.items()}
    for name, job in workflow["jobs"].items():
        condition = str(job.get("if", ""))
        if name == "changes" or "workflow_dispatch" not in condition or job.get("needs"):
            continue
        if name in PLAN_OF.values() or name in APPLY_OF.values():
            continue
        allowed = set(re.findall(r"inputs\.stack == '([a-z_]+)'", condition))
        needed = {stack for stack, needs in needs_of.items() if name in needs}
        if allowed != needed:
            found.append(f"{name}: a dispatch runs it for {sorted(allowed)}, its plans need {sorted(needed)}")
    return found


class DispatchInputTests(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load(CI.read_text(encoding="utf-8"))
        self.inputs = self.doc["on"]["workflow_dispatch"]["inputs"]

    def test_stack_is_a_required_choice_of_the_eight(self) -> None:
        self.assertEqual(self.inputs["stack"]["type"], "choice")
        self.assertTrue(self.inputs["stack"]["required"])
        self.assertEqual(self.inputs["stack"]["options"], STACKS)

    def test_commit_is_a_required_string_with_its_description(self) -> None:
        self.assertEqual(self.inputs["commit"]["type"], "string")
        self.assertTrue(self.inputs["commit"]["required"])
        self.assertEqual(self.inputs["commit"]["description"], "Full sha of the commit on main to deploy.")

    def test_allow_older_commit_is_a_boolean_that_defaults_to_false(self) -> None:
        flag = self.inputs["allow-older-commit"]
        self.assertEqual(flag["type"], "boolean")
        self.assertIs(flag["default"], False)
        self.assertFalse(flag["required"])
        self.assertEqual(flag["description"], "Allow a commit older than the head of main (a rollback).")

    def test_the_choices_are_the_changes_outputs_and_the_stacks_of_the_apply_names(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("cancel_superseded", ROOT / "scripts" / "cancel-superseded-waiting.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        changes = sorted(self.doc["jobs"]["changes"]["outputs"])
        apply_stacks = sorted(stack for _, stack in module.STACK_OF_APPLY)
        self.assertEqual(sorted(self.inputs["stack"]["options"]), changes)
        self.assertEqual(sorted(self.inputs["stack"]["options"]), apply_stacks)


class ConditionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load(CI.read_text(encoding="utf-8"))

    def test_every_plan_and_apply_allows_only_a_push_or_a_dispatch_from_main(self) -> None:
        self.assertEqual(condition_violations(self.doc), [])

    def test_the_change_detector_runs_for_a_push_to_main_or_a_dispatch(self) -> None:
        condition = self.doc["jobs"]["changes"]["if"]
        self.assertIn("github.event_name == 'workflow_dispatch'", condition)
        self.assertIn("github.event_name == 'push' && github.ref == 'refs/heads/main'", condition)

    def test_a_dispatch_from_another_ref_is_refused_before_anything_else_in_changes(self) -> None:
        first = self.doc["jobs"]["changes"]["steps"][0]
        self.assertEqual(first["name"], "Refuse a dispatch from any branch but main")
        self.assertEqual(first["if"], "github.event_name == 'workflow_dispatch' && github.ref != 'refs/heads/main'")

    def test_each_root_check_runs_on_a_dispatch_only_for_a_stack_that_needs_it(self) -> None:
        self.assertEqual(dispatch_skip_violations(self.doc), [])


class CheckoutTests(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load(CI.read_text(encoding="utf-8"))

    def test_every_plan_and_apply_checks_out_the_named_commit(self) -> None:
        self.assertEqual(checkout_violations(self.doc), [])

    def test_every_plan_and_apply_checks_head_against_the_named_commit_before_it_runs_code(self) -> None:
        for plan in PLAN_OF.values():
            steps = [s["name"] for s in _job(self.doc, plan)["steps"]]
            self.assertLess(steps.index("Checkout"), steps.index("Refuse a checkout that is not the commit named"))
            self.assertEqual(steps.index("Refuse a checkout that is not the commit named"), steps.index("Checkout") + 1)
        for apply in APPLY_OF.values():
            steps = [s["name"] for s in _job(self.doc, apply)["steps"]]
            self.assertEqual(steps.index("Refuse a checkout that is not the commit named"), steps.index("Checkout") + 1)

    def test_the_head_check_names_the_same_commit_as_the_checkout(self) -> None:
        for job in [*PLAN_OF.values(), *APPLY_OF.values()]:
            step = next(s for s in _job(self.doc, job)["steps"] if s.get("name") == "Refuse a checkout that is not the commit named")
            self.assertEqual(step["env"]["EXPECTED"], NAMED)
            self.assertEqual(step["run"], 'test "$(git rev-parse HEAD)" = "${EXPECTED}"')


class DeployOrderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load(CI.read_text(encoding="utf-8"))
        self.text = CI.read_text(encoding="utf-8")

    def test_the_inputs_reach_every_deploy_order_step(self) -> None:
        self.assertEqual(deploy_order_violations(self.doc), [])

    def test_a_plan_deploy_order_step_runs_only_on_a_dispatch_and_names_the_apply_job(self) -> None:
        for plan in PLAN_OF.values():
            step = _job(self.doc, plan)["steps"][0]
            self.assertEqual(step["if"], "github.event_name == 'workflow_dispatch'", plan)
            self.assertEqual(step["with"]["job-name"], _job(self.doc, APPLY_OF[plan])["name"], plan)

    def test_the_pin_has_moved_to_a_release_that_reads_the_new_inputs(self) -> None:
        # Fails while the pin is v2.7.0, which predates `commit` and `allow-older-commit`: the
        # inputs would be ignored, so this change cannot merge before the pin moves.
        pinned = [step["uses"] for _, step in deploy_order_steps(self.doc)]
        for uses in pinned:
            self.assertNotIn(DEPLOY_ORDER_PIN_V2_7_0, uses, f"deploy-order is still {uses}; move the pin first")
            self.assertNotIn(PIN_SUFFIX, uses)


class StackSelectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load(CI.read_text(encoding="utf-8"))

    def test_a_dispatch_selects_exactly_one_stack(self) -> None:
        self.assertEqual(dispatch_ok(self.doc), [])

    def test_the_pick_step_runs_only_on_a_dispatch(self) -> None:
        self.assertEqual(pick_step(self.doc)["if"], "github.event_name == 'workflow_dispatch'")


class TextTests(unittest.TestCase):
    def test_no_input_is_read_by_a_run_script(self) -> None:
        self.assertEqual(run_input_violations(load(CI.read_text(encoding="utf-8"))), [])

    def test_ci_md_gives_the_command_and_the_three_limits(self) -> None:
        text = " ".join(MD.read_text(encoding="utf-8").split())
        self.assertIn(
            "gh workflow run ci.yml --ref main -f stack=<stack> -f commit=<sha> -f allow-older-commit=true",
            text,
        )
        self.assertIn("read the plan closely", text.lower())
        self.assertIn("Ansible releases do not use this", text)
        self.assertIn("`ci_deploy_approve.py` does not approve a dispatch run", text)
        self.assertIn("A dispatch cancels older push runs of the same stack", text)
        self.assertIn("`tenants-preview.yml` applies the head of `main`", text)

    def test_tenants_preview_is_its_own_dispatch_and_takes_no_commit(self) -> None:
        preview = load(PREVIEW.read_text(encoding="utf-8"))
        self.assertEqual(list(preview["on"]), ["workflow_dispatch"])
        self.assertNotIn("commit", (preview["on"]["workflow_dispatch"] or {}).get("inputs", {}))


class SabotageTests(unittest.TestCase):
    """Each check must report a broken copy of the workflow; the real one reports nothing."""

    def setUp(self) -> None:
        self.text = CI.read_text(encoding="utf-8")

    def _mutant(self, old: str, new: str) -> dict:
        self.assertIn(old, self.text, f"sabotage anchor missing: {old[:60]!r}")
        return load(self.text.replace(old, new, 1))

    def test_a_checkout_that_ignores_the_named_commit_is_reported(self) -> None:
        mutant = self._mutant("          ref: ${{ inputs.commit || github.sha }}\n", "")
        self.assertNotEqual(checkout_violations(mutant), [])

    def test_a_deploy_order_step_without_the_inputs_is_reported(self) -> None:
        mutant = self._mutant("          commit: ${{ inputs.commit }}\n", "")
        self.assertNotEqual(deploy_order_violations(mutant), [])

    def test_an_input_read_by_a_run_script_is_reported(self) -> None:
        mutant = self._mutant('          set -eu\n          case "${STACK}"', '          set -eu\n          echo "${{ inputs.commit }}"\n          case "${STACK}"')
        self.assertNotEqual(run_input_violations(mutant), [])

    def test_a_pick_step_that_selects_every_stack_is_reported(self) -> None:
        mutant = self._mutant(
            'if [ "${name}" = "${STACK}" ]; then value=true; else value=false; fi',
            "value=true",
        )
        self.assertNotEqual(dispatch_ok(mutant), [])


if __name__ == "__main__":
    unittest.main()
