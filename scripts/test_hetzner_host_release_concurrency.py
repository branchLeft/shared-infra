#!/usr/bin/env python3
"""Pin tests for hetzner-host-release.yml: no cut-tag run waits in a shared group.

A job-level group shared by every push lets a later run replace a queued cut, which drops a
release. The cut-tag job therefore takes no group of its own; the workflow's top-level group is
keyed on the run id, so every run is its own group. Sabotage tests show the old shared group is
refused.
"""

from __future__ import annotations

import copy
import pathlib
import unittest
from typing import Any

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "hetzner-host-release.yml"
RUN_KEY = "${{ github.run_id }}"


def problems(data: dict[str, Any]) -> list[str]:
    found: list[str] = []
    top = data.get("concurrency")
    if not isinstance(top, dict) or RUN_KEY not in str(top.get("group", "")):
        found.append(f"top-level group must be keyed on the run id, found {top!r}")
    elif top.get("cancel-in-progress") is not False:
        found.append("top-level group must never cancel")
    jobs = data.get("jobs", {})
    cut = jobs.get("cut-tag", {})
    if "concurrency" in cut:
        found.append(f"cut-tag must take no job-level group, found {cut['concurrency']!r}")
    release = jobs.get("release-pr", {}).get("concurrency", {})
    if release.get("cancel-in-progress") is not False:
        found.append("release-pr must never cancel")
    return found


def load() -> dict[str, Any]:
    data = yaml.safe_load(WORKFLOW.read_text())
    if not isinstance(data, dict):
        raise TypeError("workflow is not a mapping")
    return data


class RealWorkflowTests(unittest.TestCase):
    def test_the_real_workflow_has_no_shared_cut_group(self) -> None:
        self.assertEqual(problems(load()), [])


class SharedCutGroupSabotageTests(unittest.TestCase):
    """The old shared key, put back into a copy, goes red."""

    def test_the_old_shared_cut_group_is_red(self) -> None:
        data = copy.deepcopy(load())
        data["jobs"]["cut-tag"]["concurrency"] = {
            "group": "hetzner-host-release-cut",
            "cancel-in-progress": False,
        }
        self.assertTrue(any("cut-tag must take no job-level group" in item for item in problems(data)))

    def test_a_cancelling_top_level_group_is_red(self) -> None:
        data = copy.deepcopy(load())
        data["concurrency"]["cancel-in-progress"] = True
        self.assertTrue(any("never cancel" in item for item in problems(data)))


if __name__ == "__main__":
    unittest.main()
