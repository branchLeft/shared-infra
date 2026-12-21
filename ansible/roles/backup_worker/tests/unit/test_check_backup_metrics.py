"""Unit tests for files/check_backup_metrics.py: each runbook bound, and the exit code."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

ROLE = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("check_backup_metrics", ROLE / "files" / "check_backup_metrics.py")
assert SPEC is not None and SPEC.loader is not None
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)

NOW = 1_800_000_000.0


def prom(success: float = NOW - 60, wait: float = 0.01, hold: float = 0.2, aborts: float = 0) -> str:
    return (
        f'backup_worker_last_success_timestamp_seconds{{tenant="blog"}} {success}\n'
        f'backup_worker_lock_wait_seconds{{tenant="blog"}} {wait}\n'
        f'backup_worker_lock_hold_seconds{{tenant="blog"}} {hold}\n'
        f'backup_worker_lock_aborts_total{{tenant="blog"}} {aborts}\n'
    )


class EvaluateTests(unittest.TestCase):
    def run_check(self, text: str) -> list[str]:
        return checker.evaluate(checker.parse_series(text), NOW)

    def test_fresh_run_within_every_bound_passes(self) -> None:
        self.assertEqual(self.run_check(prom()), [])

    def test_zero_aborts_is_the_normal_answer_not_a_failure(self) -> None:
        self.assertEqual(self.run_check(prom(aborts=0)), [])

    def test_aborts_are_reported_not_judged(self) -> None:
        self.assertEqual(self.run_check(prom(aborts=3)), [])

    def test_success_older_than_bound_fails(self) -> None:
        problems = self.run_check(prom(success=NOW - checker.MAX_SUCCESS_AGE_SECONDS - 1))
        self.assertEqual(len(problems), 1)
        self.assertIn("success age", problems[0])

    def test_success_exactly_at_bound_passes(self) -> None:
        self.assertEqual(self.run_check(prom(success=NOW - checker.MAX_SUCCESS_AGE_SECONDS)), [])

    def test_lock_wait_over_one_second_fails(self) -> None:
        problems = self.run_check(prom(wait=1.5))
        self.assertTrue(any("lock wait" in p for p in problems))

    def test_lock_wait_exactly_one_second_passes(self) -> None:
        self.assertEqual(self.run_check(prom(wait=1.0)), [])

    def test_lock_hold_at_or_over_point_six_fails(self) -> None:
        self.assertTrue(any("lock hold" in p for p in self.run_check(prom(hold=0.6))))
        self.assertTrue(any("lock hold" in p for p in self.run_check(prom(hold=0.7))))

    def test_each_missing_series_is_named(self) -> None:
        for name in checker.REQUIRED:
            lines = [ln for ln in prom().splitlines() if not ln.startswith(name)]
            problems = self.run_check("\n".join(lines))
            self.assertEqual(problems, [f"missing series: {name}"])

    def test_a_bad_value_line_is_skipped_so_its_series_counts_as_missing(self) -> None:
        text = prom().replace(f"{checker.LOCK_HOLD}{{tenant=\"blog\"}} 0.2", f"{checker.LOCK_HOLD}{{tenant=\"blog\"}} nope")
        self.assertEqual(self.run_check(text), [f"missing series: {checker.LOCK_HOLD}"])


class MainTests(unittest.TestCase):
    def test_exit_zero_on_pass_and_one_on_breach(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "backup_worker.prom").write_text(prom(), encoding="utf-8")
            self.assertEqual(checker.main(["--dir", str(directory)], now=NOW), 0)
            (directory / "backup_worker_lock.prom").write_text(prom(wait=5.0), encoding="utf-8")
            self.assertEqual(checker.main(["--dir", str(directory)], now=NOW), 1)

    def test_missing_directory_fails(self) -> None:
        self.assertEqual(checker.main(["--dir", "/nonexistent-backup-worker-dir"], now=NOW), 1)

    def test_empty_directory_names_every_series_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(checker.main(["--dir", tmp], now=NOW), 1)


if __name__ == "__main__":
    unittest.main()
