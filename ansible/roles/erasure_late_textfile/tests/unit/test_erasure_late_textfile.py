"""Unit tests for the erasure waiting reader: what it writes, what it refuses, and what it leaves.

The console is a fake runner. The reader is loaded from files/ and run in a temporary
directory, so these tests need no Docker and no host. Each refusal must leave the file exactly as
it was, must never write a zero count, and must print neither the console's answer nor a secret.
"""

import importlib.util
import io
import subprocess
import tempfile
import unittest
from collections.abc import Callable, Sequence
from contextlib import redirect_stderr
from pathlib import Path
from types import ModuleType

ROLE = Path(__file__).resolve().parents[2]
PROGRAM = ROLE / "files" / "branchleft_erasure_late_textfile.py"
UNIT_DIR = ROLE / "files"
ROLE_VARS = ROLE / "vars" / "main.yml"

# Made for the test run; not a real secret. It must never appear in any output.
THROWAWAY = "THROWAWAY-secret-0123456789"  # noqa: S105
NOW = 1_798_000_000
OLDEST = 1_796_000_000
Runner = Callable[[Sequence[str]], "subprocess.CompletedProcess[str]"]


def load_program() -> ModuleType:
    spec = importlib.util.spec_from_file_location("branchleft_erasure_late_textfile", PROGRAM)
    if spec is None or spec.loader is None:
        raise ImportError(str(PROGRAM))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


program = load_program()


def answer(stdout: str, returncode: int = 0) -> "subprocess.CompletedProcess[str]":
    return subprocess.CompletedProcess(
        args=[], returncode=returncode, stdout=stdout, stderr=THROWAWAY
    )


def fake_runner(stdout: str, returncode: int = 0) -> Runner:
    def run(argv: Sequence[str]) -> "subprocess.CompletedProcess[str]":
        return answer(stdout, returncode)

    return run


def timing_out(argv: Sequence[str]) -> "subprocess.CompletedProcess[str]":
    raise subprocess.TimeoutExpired(cmd=list(argv), timeout=20)


def missing_program(argv: Sequence[str]) -> "subprocess.CompletedProcess[str]":
    raise FileNotFoundError(argv[0])


class ReaderTests(unittest.TestCase):
    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.output = Path(self._dir.name) / "branchleft_erasure_waiting.prom"

    def run_main(self, run: Runner) -> tuple[int, str]:
        err = io.StringIO()
        with redirect_stderr(err):
            code = program.main(
                ["--output", str(self.output)],
                run=run,
                clock=lambda: float(NOW),
            )
        return code, err.getvalue()

    def test_waiting_with_an_oldest_writes_count_and_oldest(self) -> None:
        code, _ = self.run_main(fake_runner(f'{{"waiting": 3, "oldest_requested_at": {OLDEST}}}\n'))
        self.assertEqual(code, 0)
        text = self.output.read_text(encoding="utf-8")
        self.assertIn("branchleft_erasure_waiting 3\n", text)
        self.assertIn(f"branchleft_erasure_oldest_requested_timestamp_seconds {OLDEST}\n", text)
        self.assertIn(f"branchleft_erasure_waiting_last_success_timestamp_seconds {NOW}\n", text)

    def test_nothing_waiting_writes_zero_and_no_oldest(self) -> None:
        code, _ = self.run_main(fake_runner('{"waiting": 0}\n'))
        self.assertEqual(code, 0)
        text = self.output.read_text(encoding="utf-8")
        self.assertIn("branchleft_erasure_waiting 0\n", text)
        self.assertNotIn("oldest_requested_timestamp_seconds ", text)

    def test_timeout_writes_nothing_and_keeps_the_old_file(self) -> None:
        self.output.write_text("OLD-FILE\n", encoding="utf-8")
        code, err = self.run_main(timing_out)
        self.assertEqual(code, 1)
        self.assertEqual(self.output.read_text(encoding="utf-8"), "OLD-FILE\n")
        self.assertNotIn(THROWAWAY, err)

    def test_missing_container_writes_nothing(self) -> None:
        code, _ = self.run_main(missing_program)
        self.assertEqual(code, 1)
        self.assertFalse(self.output.exists())

    def test_nonzero_exit_writes_nothing_and_never_zero(self) -> None:
        self.output.write_text("OLD-FILE\n", encoding="utf-8")
        code, err = self.run_main(fake_runner('{"waiting": 0}\n', returncode=1))
        self.assertEqual(code, 1)
        self.assertEqual(self.output.read_text(encoding="utf-8"), "OLD-FILE\n")
        self.assertNotIn(THROWAWAY, err)

    def test_refusals_never_write_a_zero(self) -> None:
        bad_outputs = [
            "",
            "\n",
            "not json\n",
            '{"waiting": 3, "oldest_requested_at": 1}\nextra line\n',
            '{"waiting": 3}\n',
            f'{{"waiting": 0, "oldest_requested_at": {OLDEST}}}\n',
            '{"waiting": -1}\n',
            '{"waiting": true}\n',
            '{"waiting": "3"}\n',
            f'{{"waiting": 2, "oldest_requested_at": {OLDEST}, "name": "x"}}\n',
            '["list"]\n',
            f'{{"waiting": 3, "oldest_requested_at": {OLDEST}}}',
        ]
        for bad in bad_outputs:
            with self.subTest(output=bad):
                if self.output.exists():
                    self.output.unlink()
                code, err = self.run_main(fake_runner(bad))
                self.assertEqual(code, 1)
                self.assertFalse(self.output.exists())
                self.assertNotIn(THROWAWAY, err)


class UnitAgreementTests(unittest.TestCase):
    def test_units_and_switch_names_match_vars(self) -> None:
        text = ROLE_VARS.read_text(encoding="utf-8")
        self.assertIn(
            "erasure_late_textfile_service: branchleft-erasure-late-textfile.service", text
        )
        self.assertIn("erasure_late_textfile_timer: branchleft-erasure-late-textfile.timer", text)
        self.assertTrue((UNIT_DIR / "branchleft-erasure-late-textfile.service").is_file())
        self.assertTrue((UNIT_DIR / "branchleft-erasure-late-textfile.timer").is_file())
        self.assertIn("branchleft_erasure_late_switch", text)
        self.assertIn(
            "--container control-plane-console-1",
            (UNIT_DIR / "branchleft-erasure-late-textfile.service").read_text(encoding="utf-8"),
        )


if __name__ == "__main__":
    unittest.main()
