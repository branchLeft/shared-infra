"""Pin tests: the edge limit test workflow is hand-started, approved, serial and time-limited.

The workflow is .github/workflows/edge-limit-test.yml. Read as text, stdlib only.
"""

from __future__ import annotations

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "edge-limit-test.yml"


def _text() -> str:
    return WORKFLOW.read_text(encoding="utf-8")


def _code() -> str:
    """The workflow without its comment lines, so prose cannot satisfy or trip a check."""
    return "\n".join(line for line in _text().splitlines() if not line.lstrip().startswith("#"))


class EdgeLimitTestWorkflow(unittest.TestCase):
    def test_started_only_by_hand(self) -> None:
        text = _text()
        triggers = re.findall(r"^on:\n((?:  .*\n|\n)*?)^\S", text + "\n", re.MULTILINE)
        self.assertEqual(len(triggers), 1)
        self.assertRegex(triggers[0], r"^  workflow_dispatch:\s*$", msg="only workflow_dispatch")
        self.assertNotIn("push:", text)
        self.assertNotIn("pull_request", text)
        self.assertNotIn("schedule:", text)

    def test_job_names_its_own_environment(self) -> None:
        self.assertRegex(
            _text(),
            r"(?m)^    environment: edge-limit-test\s*$",
            msg="the job must name the edge-limit-test environment (approval gate)",
        )

    def test_time_limit_is_set(self) -> None:
        self.assertRegex(
            _text(),
            r"(?m)^    timeout-minutes: 12\s*$",
            msg="the job needs its time limit (sender cap plus two minutes)",
        )

    def test_one_run_at_a_time_fixed_group(self) -> None:
        text = _text()
        self.assertRegex(
            text,
            r"(?m)^    concurrency:\n      group: edge-limit-test\n"
            r"      cancel-in-progress: false\s*$",
            msg="the job holds one fixed group that never cancels",
        )

    def test_runs_only_the_sender_and_passes_no_secret(self) -> None:
        text = _code()
        self.assertNotIn("secrets.", text)
        runs = re.findall(r"^\s+(?:- )?run: (.*)$", text, re.MULTILINE)
        self.assertEqual(runs, ["python3 ansible/tools/edge_limit_sender.py edge"])
        self.assertNotIn("upload", text)


if __name__ == "__main__":
    unittest.main()
