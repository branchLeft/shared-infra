#!/usr/bin/env python3
"""Pin tests for .github/workflows/pulumi-drift-check.yml, read as parsed YAML.

Each stack's drift job holds what its plan job in ci.yml holds and nothing more, and writes
nothing. See test_pulumi_drift_check_workflow.comments.md, block 1.
"""

from __future__ import annotations

import copy
import os
import pathlib
import re
import unittest
from typing import Any

import yaml

import pulumi_drift_verdict as verdict

ROOT =pathlib.Path(__file__).resolve().parent.parent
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
    "media": ("hetzner-media-plan", "hetzner-media-apply"),
}
# The one drift job that may run `pulumi config set`: the media plan job sets the stack's
# configuration the same way, on the runner's stack file only. Every other job is refused it.
CONFIG_SET_JOB = "media"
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


def sets_config(step: Mapping) -> bool:
    """Whether the step writes the stack's configuration."""
    return "pulumi config set" in str(step.get("run", ""))


def secret_entries(env: Mapping | None) -> set[tuple[str, str]]:
    """The (name, secret reference) entries of one env mapping."""
    return {(name, str(value)) for name, value in (env or {}).items() if "secrets." in str(value)}


def pulumi_steps(job: Mapping) -> list[Mapping]:
    """The steps that run the pulumi CLI."""
    return [step for step in job["steps"] if "pulumi " in str(step.get("run", ""))]


def env_holding(job: Mapping, name: str) -> dict:
    """The env mapping of the first pulumi step of the job that sets NAME."""
    for step in pulumi_steps(job):
        if name in (step.get("env") or {}):
            return step["env"]
    raise KeyError(name)


def job_groups(workflow: Mapping) -> set[str]:
    """Every job-level concurrency group of a workflow."""
    return {
        str(job["concurrency"]["group"])
        for job in workflow["jobs"].values()
        if isinstance(job.get("concurrency"), dict)
    }


def other_groups() -> set[str]:
    """The groups of every job that can apply or change a stack's state: ci.yml's jobs and the
    two tenants dispatch workflows'. No drift job may be in any of them."""
    groups = job_groups(load(CI.read_text(encoding="utf-8")))
    for name in ("tenants-preview.yml", "tenants-state-rewrap.yml"):
        groups |= job_groups(load((WORKFLOWS / name).read_text(encoding="utf-8")))
    return groups


def problems(drift: Mapping, ci: Mapping, others: set[str] | None = None) -> list[str]:
    """Every way the drift workflow is looser than the ci.yml jobs it is pinned to."""
    found: list[str] = []
    others = other_groups() if others is None else others
    jobs = drift["jobs"]
    if sorted(jobs) != sorted([*STACKS, "guard", "overview"]):
        found.append(f"jobs are {sorted(jobs)}")
    own = [str(job["concurrency"]["group"]) for name, job in jobs.items() if name in STACKS and "concurrency" in job]
    if len(set(own)) != len(own):
        found.append("two drift jobs share a concurrency group")
    guard = jobs.get("guard", {})
    if guard.get("permissions") != {"contents": "read", "actions": "read"}:
        found.append("guard: permissions are not read-only contents and actions")
    if "environment" in guard or "secrets." in yaml.safe_dump(guard).replace("github.token", ""):
        found.append("guard: holds an environment or a secret")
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
        # Each pulumi step must hold the plan's credential set, and the job itself none at job level. A
        # credential the plan gives only to its configuration steps goes to no other step here either.
        plain, setting = (
            set().union(*(secret_entries(s.get("env")) for s in pulumi_steps(plan) if sets_config(s) is kind))
            for kind in (False, True)
        )
        if secret_entries(job.get("env")) != secret_entries(plan.get("env")) or any(
            secret_entries(step.get("env")) != (plain | setting if sets_config(step) else plain)
            for step in pulumi_steps(job)
        ):
            found.append(f"{where}: pulumi steps do not hold the plan job's credentials, credential for credential")
        if {k: v for k, v in (job.get("env") or {}).items() if "secrets." not in str(v)} != {
            k: v for k, v in (plan.get("env") or {}).items() if "secrets." not in str(v)
        }:
            found.append(f"{where}: job env (non-secret) is not the plan job's")
        if job.get("defaults") != plan["defaults"]:
            found.append(f"{where}: working directory is not the plan job's")
        # GitHub keeps one pending run per group and replaces an older pending run with a newer
        # one, so a check in an apply's group could cancel a pending apply. Its group is its own.
        concurrency = job.get("concurrency", {})
        if concurrency != {"group": f"pulumi-drift-{stack}", "cancel-in-progress": False}:
            found.append(f"{where}: concurrency is not its own group pulumi-drift-{stack}, never cancelling")
        if str(concurrency.get("group")) in others or concurrency.get("group") == apply["concurrency"]["group"]:
            found.append(f"{where}: shares an apply group, so it could cancel a pending apply")
        if f"needs.guard.outputs.{stack} == 'proceed'" not in str(job.get("if", "")) or job.get("needs") != ["guard"]:
            found.append(f"{where}: does not wait for the guard's proceed")
        if job.get("permissions") != {"contents": "read", "packages": "read"}:
            found.append(f"{where}: permissions are not read-only contents and packages")
        condition = " ".join(str(job.get("if", "")).split())
        if MAIN_ONLY not in [part.strip() for part in condition.split("&&")] or "||" in condition:
            found.append(f"{where}: not limited to main")
        text = run_text(job)
        for command in FORBIDDEN_COMMANDS:
            if command == "pulumi config set" and stack == CONFIG_SET_JOB:
                continue
            if command in text:
                found.append(f"{where}: runs `{command}`")
        if stack == CONFIG_SET_JOB:
            # Its configuration is written to the stack named production, and nothing else.
            if "pulumi config set" not in text:
                found.append(f"{where}: sets no configuration, which its program reads")
            for line in text.splitlines():
                if "pulumi config set" in line and "--stack production" not in line:
                    found.append(f"{where}: pulumi config set names no stack production")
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
    if sorted(overview.get("needs", [])) != sorted([*STACKS, "guard"]):
        found.append("overview: does not need every stack job and the guard")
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


SCRIPT_IN_RUN = re.compile(r"python3 -I (\S*pulumi_drift_verdict\.py)")
FILE_FLAG = re.compile(r"--(preview|filtered|out|plan) (\S+)")
CHECK_STACK = re.compile(r"check --stack (\S+)")
SAVE_PLAN = re.compile(r"--save-plan (\S+)")


def plan_flag_problems(drift: Mapping) -> list[str]:
    """Each stack whose outputs another stack reads (verdict.CONSUMED_OUTPUTS) is judged with its saved plan:
    its check passes --plan, and its job writes that file with --save-plan, always with --refresh: a plan saved
    without one cannot name an output that changed at the supplier. A stack nobody reads passes none."""
    found: list[str] = []
    for name, job in drift["jobs"].items():
        runs = [s["run"] for s in job.get("steps", []) if isinstance(s.get("run"), str)]
        saving = [line for run in runs for line in run.splitlines() if "--save-plan" in line]
        saved = {m for run in runs for m in SAVE_PLAN.findall(run)}
        for run in runs:
            for stack in CHECK_STACK.findall(run):
                passed = [m for m in FILE_FLAG.findall(run) if m[0] == "plan"]
                if stack in verdict.CONSUMED_OUTPUTS:
                    if [value for _flag, value in passed] != ["preview-plan.json"]:
                        found.append(f"{name}: check --stack {stack} does not pass --plan preview-plan.json")
                    elif "preview-plan.json" not in saved:
                        found.append(f"{name}: --plan preview-plan.json is never written by --save-plan")
                    elif any("--refresh" not in line for line in saving):
                        found.append(f"{name}: a plan is saved without --refresh, though the verdict reads its outputs")
                elif passed:
                    found.append(f"{name}: check --stack {stack} passes --plan, though no other stack reads it")
    return found


def script_problems(drift: Mapping) -> list[str]:
    """Each script a run step calls must exist, resolved from the step's working directory (its
    own, else the job's defaults, else the repository root). Each file a verdict flag names must
    be a plain file name in that directory: the step that writes it and the step that reads it
    run in the same folder."""
    found: list[str] = []
    for name, job in drift["jobs"].items():
        job_dir = ((job.get("defaults") or {}).get("run") or {}).get("working-directory", ".")
        for step in job.get("steps", []):
            run = step.get("run")
            if not isinstance(run, str):
                continue
            where = step.get("working-directory", job_dir)
            for script in SCRIPT_IN_RUN.findall(run):
                resolved = os.path.normpath(os.path.join(where, script))
                if not (ROOT / resolved).is_file():
                    found.append(f"{name}: {script} run from {where} is not {resolved}")
            for flag, value in FILE_FLAG.findall(run):
                if "/" in value:
                    found.append(f"{name}: --{flag} {value} is not a plain file in {where}")
    return found


def plan_input_problems(drift: Mapping) -> list[str]:
    """The plan-has-changes step of each job reads the copy its own job's filter step wrote:
    the same folder as the job's, and the same file name."""
    found: list[str] = []
    for name, job in drift["jobs"].items():
        job_dir = ((job.get("defaults") or {}).get("run") or {}).get("working-directory", ".")
        written = {m[1] for s in job.get("steps", []) if isinstance(s.get("run"), str) for m in FILE_FLAG.findall(s["run"]) if m[0] == "out"}
        for step in job.get("steps", []):
            if "plan-has-changes" not in str(step.get("uses", "")):
                continue
            inputs = step.get("with", {})
            if os.path.normpath(inputs.get("working-directory", ".")) != os.path.normpath(job_dir):
                found.append(f"{name}: plan-has-changes working-directory is not {job_dir}")
            if inputs.get("preview-json") not in written:
                found.append(f"{name}: plan-has-changes reads {inputs.get('preview-json')}, which no filter step writes")
    return found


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
        # The promotion-ledger plan is exempt, for the reason release-records' is: its plan writes the
        # stack's config values, can run `stack init`, and holds the bucket administrator's key.
        # The media plan is covered: its drift job reads the salt and never runs `stack init`.
        self.assertEqual(
            sorted(set(plans) - set(covered)),
            ["hetzner-promotion-ledger-plan", "hetzner-release-records-plan"],
        )

    def test_each_drift_group_is_its_own_plain_literal_and_no_apply_group(self) -> None:
        groups = other_groups()
        # The control: the sets read here hold the groups the applies and the tenants state
        # changes use, so "not in them" is a statement about something.
        for apply_group in (
            "pulumi-mail-deploy",
            "pulumi-hetzner-network-deploy",
            "pulumi-hetzner-estate-deploy",
            "pulumi-hetzner-dns-deploy",
            "pulumi-hetzner-tenants-deploy",
        ):
            self.assertIn(apply_group, groups)
        for stack, (_, apply_name) in STACKS.items():
            group = self.drift["jobs"][stack]["concurrency"]["group"]
            with self.subTest(stack=stack):
                self.assertEqual(group, f"pulumi-drift-{stack}")
                self.assertNotIn("${{", group)
                self.assertNotIn(group, groups)
                self.assertNotEqual(group, self.ci["jobs"][apply_name]["concurrency"]["group"])

    def test_the_guard_is_the_first_thing_every_stack_job_waits_for(self) -> None:
        for stack in STACKS:
            with self.subTest(stack=stack):
                self.assertEqual(self.drift["jobs"][stack]["needs"], ["guard"])

    def test_the_guard_watches_the_apply_jobs_by_the_names_ci_gives_them(self) -> None:
        # A job renamed in ci.yml would otherwise leave the guard waiting for a name that
        # no longer exists, and every stack would read as nothing in flight.
        for stack, (_, apply_name) in STACKS.items():
            with self.subTest(stack=stack):
                self.assertEqual(verdict.APPLY_JOB_NAMES[stack], self.ci["jobs"][apply_name]["name"])
        preview = load((WORKFLOWS / "tenants-preview.yml").read_text(encoding="utf-8"))
        rewrap = load((WORKFLOWS / "tenants-state-rewrap.yml").read_text(encoding="utf-8"))
        self.assertEqual(verdict.APPLY_JOB_NAMES["tenants"], preview["jobs"]["apply"]["name"])
        self.assertEqual(verdict.REWRAP_JOB_NAME, rewrap["jobs"]["rewrap"]["name"])
        names = {w.workflow for stack in STACKS for w in verdict.watches(stack)}
        self.assertEqual(names, {"ci.yml", "tenants-preview.yml", "tenants-state-rewrap.yml"})

    def test_the_script_is_owned_by_the_owner(self) -> None:
        rows = [
            line.split()
            for line in (ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8").splitlines()
            if line.startswith("/scripts/pulumi_drift_verdict.py")
        ]
        self.assertEqual(rows, [["/scripts/pulumi_drift_verdict.py", "@branchLeft/branchleft-admin"]])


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

    def test_the_bucket_key_in_a_media_step_that_sets_no_configuration(self) -> None:
        name = "MEDIA_BUCKET_ADMIN_SECRET_ACCESS_KEY"

        def change(d: Mapping) -> None:
            preview = next(s for s in d["jobs"]["media"]["steps"] if s.get("id") == "preview")
            preview["env"][name] = f"${{{{ secrets.{name} }}}}"

        self.assertFound(change, "job media: pulumi steps do not hold the plan job's credentials")

    def test_a_missing_credential(self) -> None:
        self.assertFound(lambda d: env_holding(d["jobs"]["estate"], "HCLOUD_TOKEN").pop("HCLOUD_TOKEN"), "credential for credential")

    def test_a_drift_job_put_back_in_its_apply_group(self) -> None:
        # The loosening the reviewer found: in an apply's group a check replaces a pending
        # apply. Each stack is put back in turn, and the tenants group is also the group of the
        # two tenants dispatch workflows.
        for stack, (_, apply_name) in STACKS.items():
            group = self.ci["jobs"][apply_name]["concurrency"]["group"]
            with self.subTest(stack=stack):
                self.assertFound(
                    lambda d, s=stack, g=group: d["jobs"][s]["concurrency"].update(group=g),
                    "shares an apply group, so it could cancel a pending apply",
                )

    def test_a_drift_job_in_a_tenants_dispatch_workflows_group_only(self) -> None:
        # With ci.yml's groups left out, the tenants group alone must still be refused, so the
        # two dispatch workflows' groups are read, not only ci.yml's.
        drift = copy.deepcopy(self.drift)
        drift["jobs"]["mail"]["concurrency"]["group"] = "pulumi-hetzner-tenants-deploy"
        found = problems(drift, self.ci, {"pulumi-hetzner-tenants-deploy"})
        self.assertTrue(any("shares an apply group" in line for line in found), found)

    def test_two_drift_jobs_in_one_group(self) -> None:
        self.assertFound(
            lambda d: d["jobs"]["tenants"]["concurrency"].update(group="pulumi-drift-dns"),
            "two drift jobs share a concurrency group",
        )

    def test_a_stack_job_that_does_not_wait_for_the_guard(self) -> None:
        self.assertFound(lambda d: d["jobs"]["estate"].pop("needs"), "does not wait for the guard")

    def test_a_guard_with_a_write_permission_or_an_environment(self) -> None:
        self.assertFound(lambda d: d["jobs"]["guard"]["permissions"].update(issues="write"), "guard: permissions")
        self.assertFound(lambda d: d["jobs"]["guard"].update(environment="mail-plan"), "guard: holds")

    def test_a_cancelling_group(self) -> None:
        self.assertFound(
            lambda d: d["jobs"]["network"]["concurrency"].update({"cancel-in-progress": True}),
            "never cancelling",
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

    def test_the_stacks_other_stacks_read_are_judged_with_their_saved_plan(self) -> None:
        self.assertEqual(plan_flag_problems(self.drift), [])

    def test_a_consumed_stack_judged_without_its_plan(self) -> None:
        mutated = copy.deepcopy(self.drift)
        step = next(s for s in mutated["jobs"]["network"]["steps"] if "check --stack network" in str(s.get("run", "")))
        step["run"] = step["run"].replace("--plan preview-plan.json ", "")
        self.assertTrue(any(p.startswith("network: check --stack network") for p in plan_flag_problems(mutated)))

    def test_a_consumed_stack_whose_plan_can_be_saved_without_a_refresh(self) -> None:
        for name in ("network", "estate"):
            with self.subTest(stack=name):
                mutated = copy.deepcopy(self.drift)
                step = next(s for s in mutated["jobs"][name]["steps"] if "--save-plan" in str(s.get("run", "")))
                step["run"] += " \\\n  || pulumi preview --stack production --save-plan preview-plan.json > /dev/null"
                self.assertEqual(
                    plan_flag_problems(mutated),
                    [f"{name}: a plan is saved without --refresh, though the verdict reads its outputs"],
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

    def test_a_stack_init_in_the_media_job(self) -> None:
        def change(d: Mapping) -> None:
            d["jobs"]["media"]["steps"].append({"name": "Open", "run": "pulumi stack init production"})

        self.assertFound(change, "job media: runs `pulumi stack init`")

    def test_a_config_set_in_any_other_job(self) -> None:
        def change(d: Mapping) -> None:
            d["jobs"]["mail"]["steps"].append({"name": "Set", "run": "pulumi config set --stack production x y"})

        self.assertFound(change, "job mail: runs `pulumi config set`")

    def test_the_media_job_in_the_production_environment(self) -> None:
        self.assertFound(lambda d: d["jobs"]["media"].update(environment="production"), "job media: environment is not")

    def test_media_dropped_from_the_overview(self) -> None:
        self.assertFound(
            lambda d: d["jobs"]["overview"].update(needs=[s for s in d["jobs"]["overview"]["needs"] if s != "media"]),
            "every stack job and the guard",
        )

    def test_a_job_that_runs_off_main(self) -> None:
        self.assertFound(lambda d: d["jobs"]["dns"].update({"if": "true"}), "not limited to main")

    def test_a_trigger_from_a_push(self) -> None:
        self.assertFound(lambda d: d["on"].update(push={"branches": ["main"]}), "triggers are")

    def test_a_top_level_group(self) -> None:
        self.assertFound(lambda d: d.update(concurrency={"group": "x"}), "top-level concurrency")

    def test_an_overview_that_skips_a_stack(self) -> None:
        self.assertFound(lambda d: d["jobs"]["overview"].update(needs=["mail"]), "every stack job and the guard")

    def test_an_overview_that_does_not_run_after_a_failure(self) -> None:
        self.assertFound(lambda d: d["jobs"]["overview"].pop("if"), "after a failed stack job")

    def test_a_changed_pulumi_version(self) -> None:
        def change(d: Mapping) -> None:
            step = next(s for s in d["jobs"]["mail"]["steps"] if s.get("name") == "Install Pulumi CLI")
            step["with"] = {"pulumi-version": "3.0.0"}

        self.assertFound(change, "Pulumi CLI is not")


class DriftPathTests(unittest.TestCase):
    def setUp(self) -> None:
        self.drift, _ = parsed()

    def test_every_script_a_run_step_calls_exists_from_its_working_directory(self) -> None:
        self.assertEqual(script_problems(self.drift), [])

    def test_each_stack_judge_and_its_copy_share_the_job_folder(self) -> None:
        self.assertEqual(plan_input_problems(self.drift), [])

    def test_a_script_path_one_folder_short_is_found(self) -> None:
        mine = copy.deepcopy(self.drift)
        step = next(s for s in mine["jobs"]["estate"]["steps"] if s.get("name") == "Take the refresh steps out of the preview")
        step["run"] = step["run"].replace("../../scripts/", "../scripts/")
        self.assertNotEqual(script_problems(mine), [])


if __name__ == "__main__":
    unittest.main()
