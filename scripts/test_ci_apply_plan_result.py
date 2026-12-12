#!/usr/bin/env python3
"""Pin the gate on every ci.yml apply job whose plan can run after skipped jobs.

A job with no status function in its `if` runs only when every job in its
`needs` chain succeeded. A plan that carries a status function (`!failure()`,
`always()`) can run after an upstream stack was skipped; its apply then sees
the skip through the chain and is skipped too, though the plan succeeded and
reported changes. Such an apply must therefore carry its own status function
and check the plan's result, so a skipped or failed plan can never start it.
"""

from __future__ import annotations

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
CI_YML = ROOT / ".github" / "workflows" / "ci.yml"
# The applies behind a plan that can run after skipped stacks, pinned by name.
KNOWN_GATED_APPLIES = ("hetzner-estate-apply", "hetzner-tenants-apply", "hetzner-release-records-apply")

JOB_KEY = re.compile(r"^  ([A-Za-z0-9_-]+):[ \t]*$", re.M)
# The status functions that replace GitHub's implicit success() gate.
STATUS_FUNCTIONS = ("failure()", "always()", "cancelled()")


def jobs_text(text: str) -> dict[str, str]:
    """Each top-level job's block, keyed by job id, in file order."""
    jobs = text.split("\njobs:\n", 1)[1]
    matches = list(JOB_KEY.finditer(jobs))
    blocks: dict[str, str] = {}
    for i, match in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(jobs)
        blocks[match.group(1)] = jobs[match.start() : end]
    return blocks


def job_if(block: str) -> str:
    """The job-level `if:` as one line, folded `>-` lines joined by spaces."""
    parts: list[str] = []
    capturing = False
    for line in block.splitlines()[1:]:
        if line.startswith("    if:"):
            capturing = True
            parts.append(line[len("    if:") :])
        elif capturing and line.startswith("      "):
            parts.append(line)
        elif capturing:
            break
    return " ".join(" ".join(parts).split())


def job_needs(block: str) -> list[str]:
    """The job ids in the job-level `needs:`, inline or multi-line."""
    match = re.search(r"^    needs:\s*\[(.*?)\]", block, re.M | re.S)
    if match is None:
        return []
    return [name.strip() for name in match.group(1).split(",") if name.strip()]


def has_status_function(condition: str) -> bool:
    return any(function in condition for function in STATUS_FUNCTIONS)


def plan_can_run_after_skips(plan_block: str) -> bool:
    """A plan with a status function can run after an upstream skip."""
    return has_status_function(job_if(plan_block))


def required_clauses(plan: str) -> tuple[str, ...]:
    """What an apply gated on `plan` must say in its `if`, each clause alone."""
    return (
        "github.event_name == 'push'",
        "github.ref == 'refs/heads/main'",
        f"needs.{plan}.result == 'success'",
        f"needs.{plan}.outputs.has_changes != 'false'",
        "!failure()",
        "!cancelled()",
    )


def violations(text: str) -> list[str]:
    blocks = jobs_text(text)
    found: list[str] = []
    applies = [name for name in blocks if name.endswith("-apply")]
    if not applies:
        return ["no apply jobs found in ci.yml"]
    for apply in applies:
        needs = job_needs(blocks[apply])
        if len(needs) != 1 or not needs[0].endswith("-plan") or needs[0] not in blocks:
            found.append(f"{apply}: needs must be exactly one plan job, found {needs}")
            continue
        plan = needs[0]
        if not plan_can_run_after_skips(blocks[plan]):
            # The plan waits on its needs as success, so a skipped upstream
            # skips it too and the apply is never reached with a success plan.
            continue
        condition = job_if(blocks[apply])
        if not has_status_function(condition):
            found.append(f"{apply}: plan {plan} can run after skipped jobs, but the apply has no status function")
        for clause in required_clauses(plan):
            if clause not in condition:
                found.append(f"{apply}: its if lacks {clause!r}")
    return found


class ApplyPlanResultTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = CI_YML.read_text(encoding="utf-8")

    def test_applies_behind_a_skippable_plan_check_the_plan_result(self) -> None:
        self.assertEqual(violations(self.text), [])

    def test_the_scan_covers_the_known_applies(self) -> None:
        blocks = jobs_text(self.text)
        for apply in (
            "mail-apply",
            "hetzner-network-apply",
            "hetzner-estate-apply",
            "hetzner-dns-apply",
            "hetzner-tenants-apply",
            "hetzner-release-records-apply",
        ):
            self.assertIn(apply, blocks)

    def test_a_skipped_or_failed_plan_cannot_start_an_apply(self) -> None:
        # Unconditional for the three applies that need it: a plan-side change
        # must not exempt them from the status function and the plan-result check.
        blocks = jobs_text(self.text)
        for apply in KNOWN_GATED_APPLIES:
            plan = job_needs(blocks[apply])[0]
            condition = job_if(blocks[apply])
            self.assertTrue(has_status_function(condition), apply)
            for clause in required_clauses(plan):
                self.assertIn(clause, condition, apply)


if __name__ == "__main__":
    unittest.main()
