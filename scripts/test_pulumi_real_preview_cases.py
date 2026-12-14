"""Tests for pulumi_real_preview_cases.py: the parts that need no Pulumi run.

The recording itself runs only in the pulumi-real-preview job of ci.yml. These tests pin what it
depends on: the commands it repeats from the drift check, the versions it pins to hetzner's lock,
the cases and their expected verdicts, the refusal, and the state fingerprint.
"""

from __future__ import annotations

import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import pulumi_real_preview_cases as cases  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "pulumi-drift-check.yml"
HETZNER_LOCK = ROOT / "hetzner" / "pnpm-lock.yaml"


class RefusalTest(unittest.TestCase):
    def test_names_of_set_refused_variables_are_returned_and_values_never(self) -> None:
        environ = {"AWS_ACCESS_KEY_ID": "AKIA-not-printed", "PATH": "/usr/bin"}
        self.assertEqual(cases.refused_variables(environ), ["AWS_ACCESS_KEY_ID"])

    def test_no_refused_variable_set_means_no_refusal(self) -> None:
        self.assertEqual(cases.refused_variables({"PATH": "/usr/bin"}), [])

    def test_each_refused_name_is_refused(self) -> None:
        for name in ("HCLOUD_TOKEN", "AWS_ACCESS_KEY_ID", "PULUMI_ACCESS_TOKEN", "PULUMI_BACKEND_URL"):
            with self.subTest(name=name):
                self.assertEqual(cases.refused_variables({name: "x"}), [name])


class PinnedCommandsTest(unittest.TestCase):
    def test_the_drift_check_still_has_the_commands_the_recording_repeats(self) -> None:
        cases.check_pinned_commands(WORKFLOW)

    def test_a_workflow_without_the_preview_command_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            workflow = Path(scratch) / "pulumi-drift-check.yml"
            workflow.write_text("jobs: {}\n", encoding="utf-8")
            with self.assertRaises(cases.Abort):
                cases.check_pinned_commands(workflow)

    def test_the_pinned_versions_are_the_hetzner_lock_pins(self) -> None:
        lock = HETZNER_LOCK.read_text(encoding="utf-8")
        self.assertIn(f"'@pulumi/pulumi@{cases.PULUMI_VERSION}':", lock)
        self.assertIn(f"typescript@{cases.TYPESCRIPT_VERSION}:", lock)

    def test_the_recorder_checks_out_the_plan_has_changes_revision_the_drift_check_uses(self) -> None:
        # Every `uses:` of plan-has-changes in the drift check names one revision, and the recording job
        # checks out the same one: if the two were bumped apart, the recording would judge with another script.
        drift = WORKFLOW.read_text(encoding="utf-8")
        uses = set(re.findall(r"plan-has-changes@([0-9a-f]{40})", drift))
        self.assertEqual(len(uses), 1)
        recorder = re.search(
            r"Checkout plan-has-changes at the drift check's pinned revision.*?ref: ([0-9a-f]{40})",
            (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"),
            re.DOTALL,
        )
        self.assertIsNotNone(recorder)
        self.assertEqual({recorder.group(1)}, uses)

    def test_the_pulumi_version_is_the_drift_check_action_pin(self) -> None:
        self.assertIn(f"pulumi-version: '{cases.PULUMI_VERSION}'", (ROOT / ".github/workflows/ci.yml").read_text())


class CasesTest(unittest.TestCase):
    def test_every_case_the_task_names_is_there_once(self) -> None:
        names = [case.name for case in cases.CASES]
        self.assertEqual(
            names,
            ["unchanged", "update", "create", "delete", "replace", "output_only", "throws", "behind_back"],
        )
        self.assertEqual(len(set(names)), len(names))

    def test_each_case_names_a_verdict_the_script_knows(self) -> None:
        known = {"CLEAN", "DRIFT", "UNREADABLE"}
        for case in cases.CASES:
            with self.subTest(case=case.name):
                self.assertIn(case.expected, known)

    def test_each_case_only_sets_keys_the_program_reads(self) -> None:
        for case in cases.CASES:
            for key, _ in case.config:
                with self.subTest(case=case.name, key=key):
                    self.assertIn(key, cases.CONFIG_KEYS)

    def test_the_template_program_exists_beside_the_script(self) -> None:
        self.assertTrue((ROOT / "scripts" / "pulumi_real_preview" / "index.ts").is_file())


class FreshDirectoryTest(unittest.TestCase):
    def test_a_file_a_previous_case_left_is_gone_before_the_next_case(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            run = Path(scratch) / "run"
            run.mkdir()
            (run / "has-changes.txt").write_text("has_changes=true\n", encoding="utf-8")
            cases.fresh_directory(run)
            self.assertTrue(run.is_dir())
            self.assertEqual(list(run.iterdir()), [])


class StateFingerprintTest(unittest.TestCase):
    def test_the_manifest_is_left_out_of_the_fingerprint(self) -> None:
        with_manifest = '{"deployment":{"manifest":{"time":"a"},"resources":[]}}'
        without = '{"deployment":{"manifest":{"time":"b"},"resources":[]}}'
        self.assertEqual(cases.state_fingerprint(with_manifest), cases.state_fingerprint(without))

    def test_key_order_does_not_change_the_fingerprint(self) -> None:
        self.assertEqual(cases.state_fingerprint('{"a":1,"b":2}'), cases.state_fingerprint('{"b":2,"a":1}'))

    def test_a_resource_change_changes_the_fingerprint(self) -> None:
        self.assertNotEqual(
            cases.state_fingerprint('{"deployment":{"resources":[1]}}'),
            cases.state_fingerprint('{"deployment":{"resources":[2]}}'),
        )

    def test_text_that_is_no_export_has_no_fingerprint(self) -> None:
        self.assertEqual(cases.state_fingerprint(""), "")
        self.assertEqual(cases.state_fingerprint("not json"), "")
        self.assertEqual(cases.state_fingerprint("[1, 2]"), "")


class ReadPairsTest(unittest.TestCase):
    def test_each_line_is_a_key_and_its_value_split_at_the_first_equals(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "out.txt"
            path.write_text("verdict=DRIFT\nreason=a=b\n", encoding="utf-8")
            self.assertEqual(cases.read_pairs(path), {"verdict": "DRIFT", "reason": "a=b"})

    def test_a_missing_file_reads_as_no_pairs(self) -> None:
        self.assertEqual(cases.read_pairs(Path("/nonexistent/none.txt")), {})


if __name__ == "__main__":
    unittest.main()
