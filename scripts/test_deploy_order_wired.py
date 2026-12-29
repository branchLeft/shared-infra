#!/usr/bin/env python3
"""Every job that runs `pulumi up` refuses to deploy over a newer commit.

Reads every workflow under .github/workflows as parsed YAML. For each job with a step that
runs `pulumi up`, the deploy-order step must be the job's first step, name the job by its
displayed `name:`, and the job must hold both read scopes the action needs. The tenants apply
exists in two workflows under one name, so both must be listed for it.
"""

from __future__ import annotations

import copy
import pathlib
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
ACTION = "branchLeft/github-workflows/.github/actions/deploy-order@"
TENANTS_NAME = "Apply (hetzner tenants, pulumi up)"
TENANTS_WORKFLOWS = {"ci.yml", "tenants-preview.yml"}
READ_SCOPES = ("actions", "contents")

Mapping = dict[str, object]


def parse(text: str) -> Mapping:
    parsed = yaml.safe_load(text)
    assert isinstance(parsed, dict)  # noqa: S101
    return parsed


def load_all(root: pathlib.Path) -> dict[str, Mapping]:
    return {p.name: parse(p.read_text(encoding="utf-8")) for p in sorted((root / ".github" / "workflows").glob("*.yml"))}


def pulumi_up_jobs(workflow: Mapping) -> list[tuple[str, Mapping]]:
    jobs = workflow.get("jobs")
    assert isinstance(jobs, dict)  # noqa: S101
    found = []
    for job_id, job in jobs.items():
        steps = job.get("steps", []) if isinstance(job, dict) else []
        if any("pulumi up" in str(step.get("run", "")) for step in steps if isinstance(step, dict)):
            found.append((job_id, job))
    return found


def violations(workflows: dict[str, Mapping]) -> list[str]:
    """Each problem, naming the workflow and job it is in. Empty when every apply is wired."""
    problems: list[str] = []
    for file_name, workflow in workflows.items():
        for job_id, job in pulumi_up_jobs(workflow):
            where = f"{file_name}: job {job_id!r} ({job.get('name')!r})"
            steps = job.get("steps", [])
            first = steps[0] if steps else {}
            uses = str(first.get("uses", "")) if isinstance(first, dict) else ""
            if not uses.startswith(ACTION):
                problems.append(f"{where}: the deploy-order step is not the first step")
                continue
            with_ = first.get("with") or {}
            if with_.get("job-name") != job.get("name"):
                problems.append(f"{where}: deploy-order job-name {with_.get('job-name')!r} is not the job's name")
            perms = job.get("permissions")
            if not isinstance(perms, dict) or any(perms.get(scope) != "read" for scope in READ_SCOPES):
                problems.append(f"{where}: job lacks actions: read and contents: read")
            if job.get("name") == TENANTS_NAME:
                listed = {line.strip() for line in str(with_.get("workflows", "")).splitlines() if line.strip()}
                if listed != TENANTS_WORKFLOWS:
                    problems.append(f"{where}: workflows {sorted(listed)} must be {sorted(TENANTS_WORKFLOWS)}")
    return problems


class DeployOrderWired(unittest.TestCase):
    def test_every_pulumi_up_job_is_wired(self) -> None:
        workflows = load_all(ROOT)
        found = sum(len(pulumi_up_jobs(w)) for w in workflows.values())
        self.assertEqual(found, 9, "expected eight ci.yml apply jobs and the tenants-preview apply")
        self.assertEqual([], violations(workflows))

    def test_sabotage_removing_one_step_names_that_job(self) -> None:
        workflows = copy.deepcopy(load_all(ROOT))
        ci = workflows["ci.yml"]
        jobs = ci["jobs"]
        assert isinstance(jobs, dict)  # noqa: S101
        jobs["mail-apply"]["steps"] = [s for s in jobs["mail-apply"]["steps"] if "deploy-order" not in str(s.get("uses", ""))]
        problems = violations(workflows)
        self.assertTrue(any("'mail-apply'" in p and "not the first step" in p for p in problems), problems)
        self.assertFalse(any("hetzner-dns-apply" in p for p in problems), problems)


if __name__ == "__main__":
    unittest.main()
