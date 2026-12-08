#!/usr/bin/env python3
"""Pin tests for .github/workflows/pulumi-drift-check.yml, read as parsed YAML.

Each stack's drift job holds what its plan job in ci.yml holds and nothing more, and writes
nothing. See test_pulumi_drift_check_workflow.comments.md, block 1.
"""

from __future__ import annotations

import copy
import pathlib
import re
import unittest
from typing import Any

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
DRIFT = WORKFLOWS / "pulumi-drift-check.yml"
CI = WORKFLOWS / "ci.yml"
ANSIBLE_DRIFT = WORKFLOWS / "ansible-drift-check.yml"

# The drift job of each stack, the plan and apply jobs of ci.yml it is pinned to.
STACKS = {
    "mail": ("mail-plan", "mail-apply"),
    "network": ("hetzner-network-plan", "hetzner-network-apply"),
    "estate": ("hetzner-estate-plan", "hetzner-estate-apply"),
    "dns": ("hetzner-dns-plan", "hetzner-dns-apply"),
    "tenants": ("hetzner-tenants-plan", "hetzner-tenants-apply"),
}
MAIN_ONLY = "github.ref == 'refs/heads/main'"
FULL_SHA = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
# What must never run in a drift job: each writes state, config or a resource.
FORBIDDEN_COMMANDS = (
    "pulumi up",
    "pulumi destroy",
    "pulumi refresh",
    "pulumi import",
    "pulumi cancel",
    "pulumi state",
    "pulumi stack init",
    "pulumi stack import",
    "pulumi stack rm",
    "pulumi config set",
    "pulumi login",
    "gh issue",
    "gh workflow",
    "gh api",
)

Mapping = dict[str, Any]


def load(text: str) -> Mapping:
    """The workflow, parsed. YAML 1.1 reads the bare key `on` as `True`; it is renamed back."""
    parsed = yaml.safe_load(text)
    assert isinstance(parsed, dict)  # noqa: S101
    return {("on" if key is True else str(key)): value for key, value in parsed.items()}


def run_text(job: Mapping) -> str:
    return "\n".join(str(step.get("run", "")) for step in job["steps"])


def problems(drift: Mapping, ci: Mapping) -> list[str]:
    """Every way the drift workflow is looser than the ci.yml jobs it is pinned to."""
    found: list[str] = []
    jobs = drift["jobs"]
    if sorted(jobs) != sorted([*STACKS, "overview"]):
        found.append(f"jobs are {sorted(jobs)}")
    triggers = drift["on"]
    if sorted(triggers) != ["schedule", "workflow_dispatch"]:
        found.append(f"triggers are {sorted(triggers)}")
    if drift.get("permissions") != {"contents": "read", "packages": "read"}:
        found.append("the default token is not read-only contents and packages")
    if "concurrency" in drift:
        found.append("a top-level concurrency group would queue the stack jobs on one another")
    for stack, (plan_name, apply_name) in STACKS.items():
        if stack not in jobs:
            continue
        job, plan, apply = jobs[stack], ci["jobs"][plan_name], ci["jobs"][apply_name]
        where = f"job {stack}"
        if job.get("environment") != plan["environment"]:
            found.append(f"{where}: environment is not the plan job's {plan['environment']}")
        if job.get("env") != plan["env"]:
            found.append(f"{where}: env is not the plan job's, credential for credential")
        if job.get("defaults") != plan["defaults"]:
            found.append(f"{where}: working directory is not the plan job's")
        if job.get("concurrency") != {**apply["concurrency"], "cancel-in-progress": False}:
            found.append(f"{where}: concurrency is not the apply job's group, never cancelling")
        if job.get("concurrency", {}).get("cancel-in-progress") is not False:
            found.append(f"{where}: concurrency may cancel")
        if job.get("permissions") != {"contents": "read", "packages": "read"}:
            found.append(f"{where}: permissions are not read-only contents and packages")
        condition = " ".join(str(job.get("if", "")).split())
        if MAIN_ONLY not in [part.strip() for part in condition.split("&&")] or "||" in condition:
            found.append(f"{where}: not limited to main")
        text = run_text(job)
        for command in FORBIDDEN_COMMANDS:
            if command in text:
                found.append(f"{where}: runs `{command}`")
        # The first preview of each step must refresh. The only second one is the plan saved
        # without a refresh, after a refused first, which writes no state either.
        previews = [
            str(step["run"]).replace("\\\n", " ").split("pulumi preview", 2)[1]
            for step in job["steps"]
            if "pulumi preview" in str(step.get("run", ""))
        ]
        if len(previews) != 2 or any("--refresh" not in first for first in previews):
            found.append(f"{where}: a pulumi preview without --refresh")
        install = [s for s in job["steps"] if s.get("name") == "Install Pulumi CLI"]
        plan_install = [s for s in plan["steps"] if s.get("name") == "Install Pulumi CLI"]
        if install != plan_install:
            found.append(f"{where}: Pulumi CLI is not the plan job's pinned version")
        gate = [s for s in job["steps"] if s.get("id") == "noop"]
        plan_gate = [s for s in plan["steps"] if s.get("id") == "noop"]
        if len(gate) != 1 or gate[0]["uses"] != plan_gate[0]["uses"]:
            found.append(f"{where}: plan-has-changes is not the plan job's pinned action")
        for step in job["steps"]:
            uses = step.get("uses")
            if uses is not None and not FULL_SHA.match(uses):
                found.append(f"{where}: {uses} is not pinned by a full commit id")
        if not job.get("timeout-minutes"):
            found.append(f"{where}: no timeout")
    overview = jobs.get("overview", {})
    if overview.get("permissions") != {"contents": "read"}:
        found.append("overview: permissions are not read-only contents")
    if "environment" in overview or "secrets." in yaml.safe_dump(overview):
        found.append("overview: holds an environment or a secret")
    if sorted(overview.get("needs", [])) != sorted(STACKS):
        found.append("overview: does not need every stack job")
    if "always()" not in str(overview.get("if", "")):
        found.append("overview: does not run after a failed stack job")
    for name, job in jobs.items():
        if "issues" in (job.get("permissions") or {}):
            found.append(f"job {name}: has an issues permission")
        for step in job.get("steps", []):
            uses = step.get("uses")
            if uses is not None and not FULL_SHA.match(uses):
                found.append(f"job {name}: {uses} is not pinned by a full commit id")
    return found


def parsed() -> tuple[Mapping, Mapping]:
    return load(DRIFT.read_text(encoding="utf-8")), load(CI.read_text(encoding="utf-8"))


class DriftWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.drift, self.ci = parsed()

    def test_it_has_no_problem(self) -> None:
        self.assertEqual(problems(self.drift, self.ci), [])

    def test_it_runs_nightly_at_a_minute_the_ansible_check_does_not(self) -> None:
        mine = self.drift["on"]["schedule"]
        theirs = load(ANSIBLE_DRIFT.read_text(encoding="utf-8"))["on"]["schedule"]
        self.assertEqual(len(mine), 1)
        fields = mine[0]["cron"].split()
        self.assertEqual(fields[2:], ["*", "*", "*"])
        self.assertNotEqual(mine[0]["cron"], theirs[0]["cron"])
        self.assertNotEqual(fields[1], theirs[0]["cron"].split()[1])

    def test_no_stack_job_names_an_apply_environment(self) -> None:
        for stack in STACKS:
            environment = str(self.drift["jobs"][stack]["environment"])
            with self.subTest(stack=stack):
                self.assertTrue(environment.endswith("-plan"), environment)
                self.assertNotIn("production", environment)

    def test_every_stack_with_a_plan_job_but_release_records_is_covered(self) -> None:
        plans = sorted(name for name in self.ci["jobs"] if name.endswith("-plan"))
        covered = sorted(plan for plan, _ in STACKS.values())
        self.assertEqual(sorted(set(plans) - set(covered)), ["hetzner-release-records-plan"])

    def test_the_apply_group_it_shares_is_a_plain_literal(self) -> None:
        for stack, (_, apply_name) in STACKS.items():
            group = self.drift["jobs"][stack]["concurrency"]["group"]
            with self.subTest(stack=stack):
                self.assertNotIn("${{", group)
                self.assertEqual(group, self.ci["jobs"][apply_name]["concurrency"]["group"])


class SabotageTests(unittest.TestCase):
    """The control of the pins above: each loosening is found by the problem it names."""

    def setUp(self) -> None:
        self.drift, self.ci = parsed()

    def mutate(self, change: Any) -> list[str]:
        drift = copy.deepcopy(self.drift)
        change(drift)
        return problems(drift, self.ci)

    def assertFound(self, change: Any, fragment: str) -> None:
        self.assertTrue(any(fragment in line for line in self.mutate(change)), fragment)

    def test_an_apply_environment(self) -> None:
        self.assertFound(lambda d: d["jobs"]["mail"].update(environment="production-mail"), "environment is not")

    def test_a_credential_the_plan_job_lacks(self) -> None:
        self.assertFound(lambda d: d["jobs"]["dns"]["env"].update(EXTRA="${{ secrets.X }}"), "credential for credential")

    def test_a_missing_credential(self) -> None:
        self.assertFound(lambda d: d["jobs"]["estate"]["env"].pop("HCLOUD_TOKEN"), "credential for credential")

    def test_a_group_of_another_stack(self) -> None:
        self.assertFound(
            lambda d: d["jobs"]["tenants"]["concurrency"].update(group="pulumi-hetzner-dns-deploy"),
            "concurrency is not the apply job's group",
        )

    def test_a_cancelling_group(self) -> None:
        self.assertFound(
            lambda d: d["jobs"]["network"]["concurrency"].update({"cancel-in-progress": True}),
            "may cancel",
        )

    def test_an_issue_permission(self) -> None:
        self.assertFound(lambda d: d["jobs"]["overview"]["permissions"].update(issues="write"), "issues permission")

    def test_a_write_permission_on_a_stack_job(self) -> None:
        self.assertFound(lambda d: d["jobs"]["mail"]["permissions"].update(actions="write"), "permissions are not")

    def test_an_unpinned_action(self) -> None:
        self.assertFound(
            lambda d: d["jobs"]["mail"]["steps"][0].update(uses="actions/checkout@v7"),
            "not pinned by a full commit id",
        )

    def test_a_preview_without_refresh(self) -> None:
        def change(d: Mapping) -> None:
            step = next(s for s in d["jobs"]["mail"]["steps"] if s.get("id") == "preview")
            step["run"] = "pulumi preview --stack production --json > preview.json"

        self.assertFound(change, "without --refresh")

    def test_an_apply_step(self) -> None:
        def change(d: Mapping) -> None:
            d["jobs"]["mail"]["steps"].append({"name": "Apply", "run": "pulumi up --stack production --yes"})

        self.assertFound(change, "runs `pulumi up`")

    def test_a_stack_init(self) -> None:
        def change(d: Mapping) -> None:
            d["jobs"]["mail"]["steps"].append({"name": "Open", "run": "pulumi stack init production"})

        self.assertFound(change, "runs `pulumi stack init`")

    def test_a_job_that_runs_off_main(self) -> None:
        self.assertFound(lambda d: d["jobs"]["dns"].update({"if": "true"}), "not limited to main")

    def test_a_trigger_from_a_push(self) -> None:
        self.assertFound(lambda d: d["on"].update(push={"branches": ["main"]}), "triggers are")

    def test_a_top_level_group(self) -> None:
        self.assertFound(lambda d: d.update(concurrency={"group": "x"}), "top-level concurrency")

    def test_an_overview_that_skips_a_stack(self) -> None:
        self.assertFound(lambda d: d["jobs"]["overview"].update(needs=["mail"]), "every stack job")

    def test_an_overview_that_does_not_run_after_a_failure(self) -> None:
        self.assertFound(lambda d: d["jobs"]["overview"].pop("if"), "after a failed stack job")

    def test_a_changed_pulumi_version(self) -> None:
        def change(d: Mapping) -> None:
            step = next(s for s in d["jobs"]["mail"]["steps"] if s.get("name") == "Install Pulumi CLI")
            step["with"] = {"pulumi-version": "3.0.0"}

        self.assertFound(change, "Pulumi CLI is not")


if __name__ == "__main__":
    unittest.main()
