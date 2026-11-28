#!/usr/bin/env python3
"""Pin test: every `Install Pulumi CLI` step names one exact Pulumi CLI version.

pulumi/actions is pinned by commit, but without `with: pulumi-version` the CLI it downloads is
whatever release resolves that day, so a plan or apply can change with no change in this repo
(branchLeft/workspace#2406). This test reads every workflow under .github/workflows and fails
when a step installs the CLI without the input, or when the input is not one exact version, or
when two steps name different versions. Dependabot does not bump this string; the version is
decided by the owner and changed here in one place per workflow.
"""

from __future__ import annotations

import pathlib
import re
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
STEP_NAME = "Install Pulumi CLI"
EXACT_VERSION = re.compile(r"^\d+\.\d+\.\d+$")


def install_steps(text: str) -> list[dict[str, object]]:
    """Return every step named `Install Pulumi CLI` in every job of one workflow's text."""
    parsed = yaml.safe_load(text)
    found: list[dict[str, object]] = []
    jobs = parsed.get("jobs", {}) if isinstance(parsed, dict) else {}
    for job in jobs.values():
        if not isinstance(job, dict):
            continue
        for step in job.get("steps", []):
            if isinstance(step, dict) and step.get("name") == STEP_NAME:
                found.append(step)
    return found


def pinned_version(step: dict[str, object]) -> str | None:
    """Return the step's `pulumi-version` input, or None when it has none."""
    with_block = step.get("with")
    if not isinstance(with_block, dict):
        return None
    value = with_block.get("pulumi-version")
    return str(value) if value is not None else None


def problems(text: str) -> list[str]:
    """Return one line per install step in this text that is not pinned to an exact version."""
    out: list[str] = []
    for step in install_steps(text):
        version = pinned_version(step)
        if version is None:
            out.append("no pulumi-version input")
        elif not EXACT_VERSION.match(version):
            out.append(f"pulumi-version is not one exact version: {version!r}")
    return out


def versions_across(paths: list[pathlib.Path]) -> set[str]:
    """Return every pinned version named by an install step across the given workflow files."""
    names: set[str] = set()
    for path in paths:
        for step in install_steps(path.read_text(encoding="utf-8")):
            version = pinned_version(step)
            if version is not None:
                names.add(version)
    return names


class PulumiCliPinTest(unittest.TestCase):
    def setUp(self) -> None:
        self.workflows = sorted(WORKFLOWS.glob("*.yml"))

    def test_every_install_step_names_one_exact_version(self) -> None:
        for path in self.workflows:
            with self.subTest(workflow=path.name):
                self.assertEqual(problems(path.read_text(encoding="utf-8")), [])

    def test_all_workflows_name_the_same_version(self) -> None:
        self.assertEqual(len(versions_across(self.workflows)), 1)

    def test_a_step_without_the_input_is_refused(self) -> None:
        sabotaged = (
            "jobs:\n  plan:\n    steps:\n"
            "      - name: Install Pulumi CLI\n"
            "        uses: pulumi/actions@96c7761824268174e0d2a4e8c7d75671eebd24a7 # v7.1.0\n"
        )
        self.assertEqual(problems(sabotaged), ["no pulumi-version input"])

    def test_a_range_is_refused(self) -> None:
        sabotaged = (
            "jobs:\n  plan:\n    steps:\n"
            "      - name: Install Pulumi CLI\n"
            "        uses: pulumi/actions@96c7761824268174e0d2a4e8c7d75671eebd24a7 # v7.1.0\n"
            "        with:\n          pulumi-version: \"3.x\"\n"
        )
        self.assertEqual(len(problems(sabotaged)), 1)


if __name__ == "__main__":
    unittest.main()
