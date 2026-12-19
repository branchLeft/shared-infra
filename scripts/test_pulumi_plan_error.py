"""Tests for pulumi_plan_error.py: a failed plan's error diagnostics, shown masked.

A plan job's `pulumi preview` writes its JSON to preview.json, so the engine's text never reaches
the log. The step after a failed preview prints only the masked first lines of each error
diagnostic (the masking is pulumi_drift_verdict's). These tests pin that no made-up secret, address,
host or mail address is ever printed, and that every plan job runs the step.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import pulumi_plan_error as plan_error  # noqa: E402

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
SCRIPT = SCRIPTS / "pulumi_plan_error.py"
THROWS_PREVIEW = SCRIPTS / "pulumi_drift_fixtures" / "throws" / "preview.json"
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
TENANTS_PREVIEW = ROOT / ".github" / "workflows" / "tenants-preview.yml"

# Made-up values. None is a real key, address, host or mailbox; none may be printed.
MADE_UP_KEY = "Hk9Qz2Lm7Xv4Rt1Wb8Nc3Yp"
MADE_UP_ADDRESS = "203.0.113.7"
MADE_UP_IPV6 = "2001:db8::1"
MADE_UP_HOST = "plan-probe.example.test"
MADE_UP_MAIL = "ops@example.test"
MADE_UP_VALUES = (MADE_UP_KEY, MADE_UP_ADDRESS, MADE_UP_IPV6, MADE_UP_HOST, MADE_UP_MAIL)

LEAKY_MESSAGE = (
    "error: passphrase check failed for stack production\n"
    f"  key {MADE_UP_KEY} was rejected by the secrets provider\n"
    f"  contacted {MADE_UP_ADDRESS} and [{MADE_UP_IPV6}] for {MADE_UP_HOST}\n"
    f"  notify {MADE_UP_MAIL} or see https://{MADE_UP_HOST}/state?token={MADE_UP_KEY}\n"
)

PLAN_JOBS = (
    "mail-plan",
    "hetzner-network-plan",
    "hetzner-estate-plan",
    "hetzner-dns-plan",
    "hetzner-tenants-plan",
    "hetzner-release-records-plan",
)
SHOW_STEP = "Show why the preview failed"


def job_block(text: str, job: str) -> str:
    jobs = text.split("\njobs:\n", 1)[1]
    keys = list(re.finditer(r"^  ([A-Za-z0-9_-]+):[ \t]*$", jobs, re.M))
    for i, match in enumerate(keys):
        if match.group(1) == job:
            end = keys[i + 1].start() if i + 1 < len(keys) else len(jobs)
            return jobs[match.start() : end]
    raise AssertionError(f"job {job!r} not found")


def preview_and_next(job: str) -> str:
    """The text from the preview step's `id: preview` to the step after the show step."""
    start = job.index("      - name: Preview the plan\n        id: preview\n")
    return job[start:]


def error_preview(message: str) -> dict[str, object]:
    return {"diagnostics": [{"severity": "error", "message": message}]}


class MaskingTest(unittest.TestCase):
    def test_no_made_up_secret_address_host_or_mail_is_printed(self) -> None:
        lines = plan_error.masked_error_lines(error_preview(LEAKY_MESSAGE))
        self.assertTrue(lines, "a readable error must show something")
        shown = "\n".join(lines)
        for value in MADE_UP_VALUES:
            with self.subTest(value=value):
                self.assertNotIn(value, shown)

    def test_the_first_line_of_the_error_is_kept(self) -> None:
        lines = plan_error.masked_error_lines(error_preview(LEAKY_MESSAGE))
        self.assertEqual(lines[0], "error: passphrase check failed for stack production")

    def test_real_recorded_failure_shows_its_first_lines_without_escape_codes(self) -> None:
        preview = json.loads(THROWS_PREVIEW.read_text(encoding="utf-8"))
        lines = plan_error.masked_error_lines(preview)
        self.assertTrue(lines)
        self.assertIn("error: Running program", lines[0])
        for line in lines:
            with self.subTest(line=line):
                self.assertNotIn("\x1b", line)
                self.assertLessEqual(len(line), 200)

    def test_at_most_ten_lines_of_at_most_200_characters(self) -> None:
        long_lines = "\n".join(f"line {n} " + "x" * 400 for n in range(30))
        preview = {"diagnostics": [{"severity": "error", "message": long_lines} for _ in range(5)]}
        lines = plan_error.masked_error_lines(preview)
        self.assertEqual(len(lines), 10)
        for line in lines:
            self.assertLessEqual(len(line), 200)

    def test_every_error_diagnostic_is_shown_and_warnings_are_not(self) -> None:
        preview = {
            "diagnostics": [
                {"severity": "warning", "message": "a warning line"},
                {"severity": "error", "message": "first error"},
                {"severity": "error", "message": "second error"},
            ]
        }
        self.assertEqual(plan_error.masked_error_lines(preview), ["first error", "second error"])

    def test_no_error_diagnostic_gives_no_lines(self) -> None:
        self.assertEqual(plan_error.masked_error_lines({"diagnostics": []}), [])
        self.assertEqual(plan_error.masked_error_lines(None), [])
        self.assertEqual(plan_error.masked_error_lines({"diagnostics": "not a list"}), [])


class CommandTest(unittest.TestCase):
    def run_command(self, preview_path: Path) -> tuple[subprocess.CompletedProcess[str], str]:
        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / "summary.md"
            env = dict(os.environ, GITHUB_STEP_SUMMARY=str(summary))
            result = subprocess.run(
                [sys.executable, str(SCRIPT), str(preview_path), "Preview the plan"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            return result, summary.read_text(encoding="utf-8") if summary.exists() else ""

    def test_log_and_job_summary_show_the_masked_reason_and_no_secret(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "preview.json"
            path.write_text(json.dumps(error_preview(LEAKY_MESSAGE)), encoding="utf-8")
            result, summary = self.run_command(path)
        self.assertEqual(result.returncode, 0)
        self.assertIn("error: passphrase check failed for stack production", result.stdout)
        self.assertIn("error: passphrase check failed for stack production", summary)
        for value in MADE_UP_VALUES:
            with self.subTest(value=value):
                self.assertNotIn(value, result.stdout + result.stderr + summary)

    def test_unreadable_preview_names_the_step(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result, summary = self.run_command(Path(tmp) / "missing.json")
        self.assertEqual(result.returncode, 0)
        expected = "the plan failed and gave no readable reason (step: Preview the plan)"
        self.assertIn(expected, result.stdout)
        self.assertIn(expected, summary)


class PlanJobsTest(unittest.TestCase):
    def test_every_plan_job_shows_the_masked_reason_after_its_preview(self) -> None:
        ci = CI_WORKFLOW.read_text(encoding="utf-8")
        for job in PLAN_JOBS:
            with self.subTest(job=job):
                block = preview_and_next(job_block(ci, job))
                self.assertRegex(
                    block,
                    r"        id: preview\n(?:        env:\n(?:          .*\n)+)?"
                    r"        run: pulumi preview --stack production --json > preview\.json\n\n"
                    r"(?:      #.*\n)+"
                    rf"      - name: {SHOW_STEP}\n        if: failure\(\) && steps\.preview\.outcome == 'failure'\n",
                )

    def test_the_tenants_preview_plan_job_shows_the_masked_reason_too(self) -> None:
        text = TENANTS_PREVIEW.read_text(encoding="utf-8")
        self.assertRegex(text, rf"      - name: {SHOW_STEP}\n        if: failure\(\) && steps\.preview\.outcome == 'failure'\n")

    def test_the_show_step_condition_holds_a_status_function_so_it_runs_after_a_failure(self) -> None:
        # Without failure(), always() or !cancelled() a step gets an implicit success() and is
        # skipped once the preview has failed, which is the one case it exists for.
        ci = CI_WORKFLOW.read_text(encoding="utf-8")
        for name, text in (("ci.yml", ci), ("tenants-preview.yml", TENANTS_PREVIEW.read_text(encoding="utf-8"))):
            for match in re.finditer(rf"      - name: {SHOW_STEP}\n        if: (.*)\n", text):
                condition = match.group(1)
                with self.subTest(file=name, condition=condition):
                    self.assertTrue(
                        any(fn in condition for fn in ("failure()", "always()", "!cancelled()")),
                        "the show step's if: has no status function, so GitHub skips it after a failed preview",
                    )
                    self.assertIn("steps.preview.outcome == 'failure'", condition)
        self.assertEqual(ci.count(f"name: {SHOW_STEP}"), len(PLAN_JOBS))

    def test_the_show_step_removes_the_raw_preview_so_the_summary_dump_prints_nothing_raw(self) -> None:
        ci = CI_WORKFLOW.read_text(encoding="utf-8")
        for job in PLAN_JOBS:
            with self.subTest(job=job):
                block = job_block(ci, job)
                self.assertIn(
                    'pulumi_plan_error.py" preview.json "Preview the plan"\n          rm -f preview.json', block
                )


if __name__ == "__main__":
    unittest.main()
