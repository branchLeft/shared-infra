"""Tests for ansible/checks/run_role_unit_tests.py, the one home for running role unit tests.

See test_run_role_unit_tests.comments.md, block 1.
"""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ansible" / "checks" / "run_role_unit_tests.py"
WORKFLOW = ROOT / ".github" / "workflows" / "ansible.yml"

PASSING = (
    "import unittest\n\n\n"
    "class Passing(unittest.TestCase):\n"
    "    def test_passes(self) -> None:\n"
    "        self.assertTrue(True)\n"
)
FAILING = (
    "import unittest\n\n\n"
    "class Failing(unittest.TestCase):\n"
    "    def test_broken_assertion(self) -> None:\n"
    "        self.assertEqual(1, 2)\n"
)
NO_TESTS = "import unittest\n"
LIBRARY_PASSING = (
    "import unittest\n\n"
    "from helper import NAME\n"
    "from mod import VALUE\n\n\n"
    "class Library(unittest.TestCase):\n"
    "    def test_imports_library_and_files(self) -> None:\n"
    "        self.assertEqual(2, VALUE)\n"
    '        self.assertEqual("helper", NAME)\n'
)
LIBRARY_FAILING = (
    "import unittest\n\n"
    "from mod import VALUE\n\n\n"
    "class Library(unittest.TestCase):\n"
    "    def test_library_value(self) -> None:\n"
    "        self.assertEqual(3, VALUE)\n"
)
SKIPPING = (
    "import unittest\n\n\n"
    "class Skipping(unittest.TestCase):\n"
    "    @unittest.skip('not yet')\n"
    "    def test_skipped(self) -> None:\n"
    "        self.assertTrue(False)\n"
)
PARTIALLY_SKIPPING = (
    "import unittest\n\n\n"
    "class Partly(unittest.TestCase):\n"
    "    def test_passes(self) -> None:\n"
    "        self.assertTrue(True)\n\n"
    "    @unittest.skip('not yet')\n"
    "    def test_skipped(self) -> None:\n"
    "        self.assertTrue(False)\n"
)
EXPECTED_FAILURE = (
    "import unittest\n\n\n"
    "class Expected(unittest.TestCase):\n"
    "    @unittest.expectedFailure\n"
    "    def test_known_broken(self) -> None:\n"
    "        self.assertEqual(1, 2)\n"
)


def sleeping(seconds: float) -> str:
    """A suite whose one test takes the given time, to show how roles overlap and are timed."""
    return (
        "import time\nimport unittest\n\n\n"
        "class Sleeping(unittest.TestCase):\n"
        "    def test_sleeps(self) -> None:\n"
        f"        time.sleep({seconds})\n"
        "        self.assertTrue(True)\n"
    )


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def role_with_test(ansible: Path, name: str, text: str) -> Path:
    role = ansible / "roles" / name
    write(role / "tests" / "unit" / "test_role.py", text)
    return role


def fake_python(directory: Path, lines: list[str]) -> Path:
    """An interpreter that prints the given lines and exits 0, for summaries no real run prints."""
    path = directory / "fake-python"
    body = "".join(f"printf '%s\\n' {shlex.quote(line)}\n" for line in lines)
    write(path, f"#!/bin/sh\n{body}exit 0\n")
    path.chmod(0o755)
    return path


def run_script(ansible: Path, python: str = sys.executable) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHON": python}
    return subprocess.run(  # noqa: S603 - the fixed script in this repository, run with this suite's interpreter
        [str(SCRIPT), str(ansible)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


class RoleUnitTestScript(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ansible = Path(self.tmp.name) / "ansible"
        (self.ansible / "roles").mkdir(parents=True)

    def assert_red(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(1, result.returncode, result.stdout + result.stderr)

    def run_with_summary(self, lines: list[str]) -> subprocess.CompletedProcess[str]:
        role_with_test(self.ansible, "shimmed", PASSING)
        python = fake_python(Path(self.tmp.name), lines)
        return run_script(self.ansible, str(python))

    def test_empty_discovery_fails(self) -> None:
        result = run_script(self.ansible)
        self.assert_red(result)
        self.assertIn("has a tests/unit directory", result.stdout)

    def test_a_tree_with_no_roles_directory_fails(self) -> None:
        bare = Path(self.tmp.name) / "bare"
        bare.mkdir()
        self.assert_red(run_script(bare))

    def test_a_zero_test_directory_fails(self) -> None:
        (self.ansible / "roles" / "empty" / "tests" / "unit").mkdir(parents=True)
        result = run_script(self.ansible)
        self.assert_red(result)
        self.assertIn("holds no test_*.py", result.stdout)

    def test_a_tests_unit_that_is_a_file_fails(self) -> None:
        write(self.ansible / "roles" / "filey" / "tests" / "unit", "not a directory\n")
        result = run_script(self.ansible)
        self.assert_red(result)
        self.assertIn("is not a directory", result.stdout)

    def test_a_suite_that_runs_no_test_fails(self) -> None:
        role_with_test(self.ansible, "hollow", NO_TESTS)
        result = run_script(self.ansible)
        self.assert_red(result)
        self.assertIn("hollow:", result.stdout)

    def test_a_new_role_is_run_with_no_edit_to_the_script(self) -> None:
        role_with_test(self.ansible, "alpha", PASSING)
        role_with_test(self.ansible, "beta", PASSING)
        result = run_script(self.ansible)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("alpha: 1 unit tests passed", result.stdout)
        self.assertIn("beta: 1 unit tests passed", result.stdout)
        self.assertIn("Ran the unit tests of 2 role(s)", result.stdout)

    def test_a_failing_test_fails_the_gate_and_is_named(self) -> None:
        role_with_test(self.ansible, "alpha", PASSING)
        role_with_test(self.ansible, "gamma", FAILING)
        result = run_script(self.ansible)
        self.assert_red(result)
        self.assertIn("test_broken_assertion", result.stdout)
        self.assertIn("gamma: unit tests failed", result.stdout)

    def test_a_fully_skipped_suite_fails_and_is_named(self) -> None:
        role_with_test(self.ansible, "skipper", SKIPPING)
        result = run_script(self.ansible)
        self.assert_red(result)
        self.assertIn("skipper: unit suites skipped or expected-failed", result.stdout)

    def test_a_partly_skipped_suite_fails_and_is_named(self) -> None:
        role_with_test(self.ansible, "partly", PARTIALLY_SKIPPING)
        result = run_script(self.ansible)
        self.assert_red(result)
        self.assertIn("partly: unit suites skipped or expected-failed", result.stdout)

    def test_an_expected_failure_fails_and_is_named(self) -> None:
        role_with_test(self.ansible, "expected", EXPECTED_FAILURE)
        result = run_script(self.ansible)
        self.assert_red(result)
        self.assertIn("expected: unit suites skipped or expected-failed", result.stdout)

    def test_exit_zero_with_no_result_line_after_the_ran_line_fails(self) -> None:
        result = self.run_with_summary(["Ran 3 tests in 0.001s"])
        self.assert_red(result)
        self.assertIn("no OK or FAILED result line", result.stdout)

    def test_a_skip_is_caught_when_a_stray_ok_line_follows_the_summary(self) -> None:
        result = self.run_with_summary(["Ran 1 test in 0.000s", "", "OK (skipped=1)", "OK"])
        self.assert_red(result)
        self.assertIn("shimmed: unit suites skipped or expected-failed", result.stdout)

    def test_a_failed_summary_with_a_stray_ok_line_after_it_fails(self) -> None:
        result = self.run_with_summary(["Ran 1 test in 0.000s", "", "FAILED (failures=1)", "OK"])
        self.assert_red(result)
        self.assertIn("shimmed: unit suites reported FAILED", result.stdout)

    def test_a_zero_run_followed_by_ok_fails(self) -> None:
        result = self.run_with_summary(["Ran 0 tests in 0.000s", "", "OK"])
        self.assert_red(result)
        self.assertIn("shimmed: the unit suites ran zero tests", result.stdout)

    def test_no_ran_line_at_all_fails(self) -> None:
        result = self.run_with_summary(["OK"])
        self.assert_red(result)
        self.assertIn("no unittest summary", result.stdout)

    def test_a_result_line_that_is_not_ok_or_failed_fails(self) -> None:
        result = self.run_with_summary(["Ran 1 test in 0.000s", "", "OKAY"])
        self.assert_red(result)
        self.assertIn("no OK or FAILED result line", result.stdout)

    def test_a_role_library_and_its_files_are_on_the_path(self) -> None:
        role = role_with_test(self.ansible, "typed", LIBRARY_PASSING)
        write(role / "library" / "mod.py", "VALUE = 2\n")
        write(role / "files" / "helper.py", 'NAME = "helper"\n')
        result = run_script(self.ansible)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)

    def test_a_failing_test_in_a_role_with_a_library_fails(self) -> None:
        role = role_with_test(self.ansible, "typed", LIBRARY_FAILING)
        write(role / "library" / "mod.py", "VALUE = 2\n")
        result = run_script(self.ansible)
        self.assert_red(result)
        self.assertIn("test_library_value", result.stdout)

    def test_roles_overlap_in_time(self) -> None:
        role_with_test(self.ansible, "one", sleeping(1.0))
        role_with_test(self.ansible, "two", sleeping(1.0))
        started = time.monotonic()
        result = run_script(self.ansible)
        elapsed = time.monotonic() - started
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        # Run one after the other, two 1s suites take over 2s; side by side they take about 1s.
        self.assertLess(elapsed, 1.8, result.stdout)

    def test_each_roles_log_is_printed_whole_and_in_role_order(self) -> None:
        role_with_test(self.ansible, "alpha", sleeping(0.3))
        role_with_test(self.ansible, "beta", sleeping(0.0))
        result = run_script(self.ansible)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        out = result.stdout
        alpha_start = out.index("::group::alpha unit tests")
        beta_start = out.index("::group::beta unit tests")
        alpha_verdict = out.index("alpha: 1 unit tests passed")
        self.assertLess(alpha_start, alpha_verdict)
        self.assertLess(alpha_verdict, beta_start)
        self.assertIn("::endgroup::", out[alpha_verdict:beta_start])

    def test_role_seconds_are_printed_slowest_first(self) -> None:
        role_with_test(self.ansible, "quick", sleeping(0.0))
        role_with_test(self.ansible, "slow", sleeping(0.8))
        result = run_script(self.ansible)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("Role seconds, slowest first:", result.stdout)
        tail = result.stdout[result.stdout.index("Role seconds, slowest first:") :]
        self.assertLess(tail.index("slow "), tail.index("quick "))

    def test_an_unset_python_aborts_and_names_the_variable(self) -> None:
        role_with_test(self.ansible, "alpha", PASSING)
        env = {key: value for key, value in os.environ.items() if key != "PYTHON"}
        result = subprocess.run(  # noqa: S603 - the fixed script in this repository
            [str(SCRIPT), str(self.ansible)],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertNotEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("PYTHON must name the interpreter", result.stderr)

    def test_a_wrong_argument_count_exits_2_with_usage(self) -> None:
        result = subprocess.run(  # noqa: S603 - the fixed script in this repository
            [str(SCRIPT)],
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHON": sys.executable},
            check=False,
        )
        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertIn("usage: run_role_unit_tests.py", result.stderr)


class EveryRoleInOnePart(unittest.TestCase):
    """The two parts of the role unit tests are every role exactly once (the lint job runs them
    in two legs). Imports the runner, as test_run_check_tests.py imports its runner."""

    def setUp(self) -> None:
        import run_role_unit_tests as rrut

        self.rrut = rrut
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ansible = Path(self.tmp.name) / "ansible"
        self.units = [
            role_with_test(self.ansible, name, PASSING) / "tests" / "unit"
            for name in ("alpha", "beta", "control_plane", "deploy_tooling")
        ]

    def test_every_role_of_the_real_tree_is_in_exactly_one_part(self) -> None:
        units = self.rrut.discover(str(ROOT / "ansible"))
        self.assertGreater(len(units), 0)
        self.assertEqual([], self.rrut.split_problems(units, self.rrut.split(units)))

    def test_the_heavy_names_are_roles_that_exist(self) -> None:
        names = {unit.parent.parent.name for unit in self.rrut.discover(str(ROOT / "ansible"))}
        self.assertEqual([], sorted(self.rrut.HEAVY_ROLES - names))

    def test_the_two_parts_are_the_heavy_names_and_the_rest(self) -> None:
        parts = self.rrut.split(self.units)
        self.assertEqual(
            ["control_plane", "deploy_tooling"],
            sorted(unit.parent.parent.name for unit in parts["heavy"]),
        )
        self.assertEqual(
            ["alpha", "beta"], sorted(unit.parent.parent.name for unit in parts["light"])
        )

    def test_a_role_omitted_from_both_parts_is_red(self) -> None:
        parts = self.rrut.split(self.units)
        parts["light"] = [unit for unit in parts["light"] if unit.parent.parent.name != "beta"]
        self.assertEqual(
            ["beta runs in 0 parts, not one"], self.rrut.split_problems(self.units, parts)
        )

    def test_a_role_in_both_parts_is_red(self) -> None:
        parts = self.rrut.split(self.units)
        parts["light"] = parts["light"] + [self.units[2]]
        self.assertEqual(
            ["control_plane runs in 2 parts, not one"],
            self.rrut.split_problems(self.units, parts),
        )

    def test_an_unknown_part_name_fails_the_run(self) -> None:
        result = subprocess.run(  # noqa: S603 - the fixed script in this repository
            [str(SCRIPT), str(self.ansible)],
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHON": sys.executable, "ROLE_UNIT_PART": "middling"},
            check=False,
        )
        self.assertEqual(1, result.returncode, result.stdout + result.stderr)
        self.assertIn("ROLE_UNIT_PART must be one of light, heavy", result.stderr)

    def test_a_part_runs_only_its_roles(self) -> None:
        result = subprocess.run(  # noqa: S603 - the fixed script in this repository
            [str(SCRIPT), str(self.ansible)],
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHON": sys.executable, "ROLE_UNIT_PART": "heavy"},
            check=False,
        )
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("control_plane: 1 unit tests passed", result.stdout)
        self.assertIn("deploy_tooling: 1 unit tests passed", result.stdout)
        self.assertNotIn("alpha", result.stdout)
        self.assertIn("Ran the unit tests of 2 role(s)", result.stdout)


class WorkflowCallsTheScript(unittest.TestCase):
    def setUp(self) -> None:
        self.text = WORKFLOW.read_text(encoding="utf-8")
        self.lint = self.text.split("\n  lint:\n", 1)[1].split("\n  shard:\n", 1)[0]

    def test_the_lint_job_calls_the_script_once_per_part(self) -> None:
        # Two legs, one call each: light (the units leg) and heavy.
        self.assertEqual(2, self.lint.count("ansible/checks/run_role_unit_tests.py"))
        self.assertEqual(2, self.text.count("ansible/checks/run_role_unit_tests.py"))

    def test_each_part_is_run_by_its_own_leg(self) -> None:
        self.assertIn("ROLE_UNIT_PART: light", self.lint)
        self.assertIn("ROLE_UNIT_PART: heavy", self.lint)

    def test_no_second_unittest_run_reaches_the_role_tests(self) -> None:
        lines = self.text.splitlines()
        offending = [line for line in lines if "unittest" in line and "tests/unit" in line]
        self.assertEqual([], offending)


if __name__ == "__main__":
    unittest.main()
