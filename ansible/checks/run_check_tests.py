"""Run the unit tests of ansible/checks in one of two parts, two worker processes at a time.

See run_check_tests.comments.md, block 1.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

CHECKS = Path(__file__).resolve().parent

# The modules that run in the `slow` leg, chosen so the two legs take about the same time. The
# slow part is these modules, and the `main` part is every other module. Times are from the
# GitHub logs of three green runs (the "Slowest test durations" and the "Ran N tests" lines) and
# from timing a module alone here: test_check_host_roles 179 s serial, the longest module of
# `main`. test_ci_select (141 tests, 58 s serial here, with the slowest single test of `main`
# at 28 to 54 s in CI) moved to `slow` on 2026-12-30, when the `checks` leg was cancelled at
# its 15 minute limit in a merge queue run (52748111795). Moving a module between the parts changes only which leg runs it;
# test_run_check_tests.py holds that nothing is left out.
SLOW_MODULES: tuple[str, ...] = (
    "test_check_secret_no_log",
    "test_return_never_record",
    "test_check_host_roles",
    "test_ci_select",
)

PARTS = ("main", "slow")

# The most tests of one module that one worker process runs. A module with more is cut into
# slices so that its tests spread over the cores; the cut costs one more import of the module
# per slice and nothing else.
SLICE_SIZE = 8

# The slowest tests printed after a run.
DURATIONS = 10

JOBS_VARIABLE = "CHECK_TESTS_JOBS"

# See run_check_tests.comments.md, block 2.
DEFAULT_JOBS = 2


def all_modules(directory: Path = CHECKS) -> list[str]:
    """Every test module file name in `directory`, sorted."""
    return sorted(path.name for path in directory.glob("test_*.py"))


def modules_of(part: str, directory: Path = CHECKS) -> list[str]:
    """The test module file names that `part` runs; raises ValueError for a part not in PARTS.

    Raises:
        ValueError: `part` is not one of PARTS.
    """
    if part not in PARTS:
        message = f"part must be one of {PARTS}, not {part!r}"
        raise ValueError(message)
    slow = {f"{name}.py" for name in SLOW_MODULES}
    return [name for name in all_modules(directory) if (name in slow) == (part == "slow")]


def build_suite(part: str, directory: Path = CHECKS) -> unittest.TestSuite:
    """The tests of `part`: one `discover` per module file, as `discover -p <file>` does."""
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for name in modules_of(part, directory):
        suite.addTests(loader.discover(str(directory), pattern=name))
    return suite


def flatten(suite: unittest.TestSuite) -> list[unittest.TestCase]:
    """Every test case in `suite`, in the order a serial run would run them."""
    cases: list[unittest.TestCase] = []
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            cases.extend(flatten(item))
        else:
            cases.append(item)
    return cases


def is_load_failure(case: unittest.TestCase) -> bool:
    """Whether `case` is the stand-in unittest makes for a module that failed to import."""
    return type(case).__name__ == "_FailedTest"


def slices(test_ids: Iterable[str], size: int = SLICE_SIZE) -> list[list[str]]:
    """The test ids cut into slices of one module and at most `size` tests, largest first.

    Every id is in exactly one slice.
    """
    by_module: dict[str, list[str]] = {}
    for test_id in test_ids:
        by_module.setdefault(test_id.split(".", 1)[0], []).append(test_id)
    cut: list[list[str]] = []
    for ids in by_module.values():
        count = -(-len(ids) // size)
        width = -(-len(ids) // count)
        cut.extend(ids[start : start + width] for start in range(0, len(ids), width))
    return sorted(cut, key=len, reverse=True)


def jobs_from(environment: dict[str, str]) -> int:
    """The number of worker processes: CHECK_TESTS_JOBS, else DEFAULT_JOBS or the cores if fewer."""
    raw = environment.get(JOBS_VARIABLE, "")
    if raw:
        try:
            return max(1, int(raw))
        except ValueError:
            return 1
    return max(1, min(DEFAULT_JOBS, os.cpu_count() or 1))


@dataclass
class SliceResult:
    """What one worker process reported."""

    ran: int
    failed: bool
    durations: list[tuple[float, str]]
    output: str


def run_worker(directory: Path, ids_file: Path, result_file: Path) -> int:
    """Run the tests named in `ids_file` and write the outcome to `result_file`."""
    sys.path.insert(0, str(directory))
    ids = json.loads(ids_file.read_text(encoding="utf-8"))
    suite = unittest.TestLoader().loadTestsFromNames(ids)
    runner = unittest.TextTestRunner(buffer=True, durations=10, verbosity=1)
    result = runner.run(suite)
    durations = [[float(seconds), str(name)] for name, seconds in result.collectedDurations]
    outcome = {"ran": result.testsRun, "ok": result.wasSuccessful(), "durations": durations}
    result_file.write_text(json.dumps(outcome), encoding="utf-8")
    return 0 if result.wasSuccessful() else 1


def run_slice(directory: Path, ids: list[str], scratch: Path, number: int) -> SliceResult:
    """Run one slice in its own process and read back what it reported."""
    ids_file = scratch / f"{number}.ids.json"
    result_file = scratch / f"{number}.result.json"
    ids_file.write_text(json.dumps(ids), encoding="utf-8")
    command = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--worker",
        str(directory),
        str(ids_file),
        str(result_file),
    ]
    done = subprocess.run(  # noqa: S603 - this interpreter, over this repository's own tests
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    output = done.stdout.rstrip("\n")
    try:
        outcome = json.loads(result_file.read_text(encoding="utf-8"))
        ran = int(outcome["ran"])
        ok = bool(outcome["ok"])
        durations = [(float(seconds), str(name)) for seconds, name in outcome["durations"]]
    except (OSError, ValueError, KeyError, TypeError):
        return SliceResult(
            0, True, [], f"{output}\nthe worker wrote no result (exit {done.returncode})."
        )
    failed = done.returncode != 0 or not ok or ran != len(ids)
    if ran != len(ids):
        output += f"\nthe worker ran {ran} of its {len(ids)} tests."
    return SliceResult(ran, failed, durations, output)


def run_parallel(directory: Path, test_ids: list[str], jobs: int) -> tuple[int, bool, list[str]]:
    """Run `test_ids` over `jobs` processes; returns the tests run, whether any slice failed,
    and the printed output of the failed slices."""
    cut = slices(test_ids)
    slowest: list[tuple[float, str]] = []
    ran = 0
    failed = False
    report: list[str] = []
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(max_workers=jobs) as pool:
        scratch = Path(tmp)
        futures = [
            pool.submit(run_slice, directory, ids, scratch, number)
            for number, ids in enumerate(cut)
        ]
        for future in futures:
            result = future.result()
            ran += result.ran
            slowest.extend(result.durations)
            if result.failed:
                failed = True
                report.append(result.output)
    print("Slowest test durations")
    print("-" * 70)
    for seconds, name in sorted(slowest, reverse=True)[:DURATIONS]:
        print(f"{seconds:.3f}s    {name}")
    return ran, failed, report


def main(argv: list[str]) -> int:
    if len(argv) == 4 and argv[0] == "--worker":
        return run_worker(Path(argv[1]), Path(argv[2]), Path(argv[3]))
    if len(argv) != 1 or argv[0] not in PARTS:
        print(f"usage: run_check_tests.py {'|'.join(PARTS)}", file=sys.stderr)
        return 2
    sys.path.insert(0, str(CHECKS))
    suite = build_suite(argv[0], CHECKS)
    if suite.countTestCases() == 0:
        print(f"the {argv[0]} part holds no tests, so nothing was checked", file=sys.stderr)
        return 1
    jobs = jobs_from(dict(os.environ))
    if jobs == 1:
        runner = unittest.TextTestRunner(buffer=True, durations=10, verbosity=1)
        return 0 if runner.run(suite).wasSuccessful() else 1

    started = time.monotonic()
    cases = flatten(suite)
    broken = unittest.TestSuite(case for case in cases if is_load_failure(case))
    test_ids = [case.id() for case in cases if not is_load_failure(case)]
    expected = len(cases)
    if expected != suite.countTestCases():
        print("the tests collected do not add up, so nothing was checked", file=sys.stderr)
        return 1
    # A module that failed to import is one failed test of its own. It is reported here, in
    # this process, and never handed to a worker that could not load it either.
    failed = False
    ran = 0
    if broken.countTestCases():
        result = unittest.TextTestRunner(buffer=True, verbosity=1).run(broken)
        ran += result.testsRun
        failed = failed or not result.wasSuccessful()
    more, worker_failed, report = run_parallel(CHECKS, test_ids, jobs)
    ran += more
    failed = failed or worker_failed
    for output in report:
        print(output)
    print("-" * 70)
    print(f"Ran {ran} tests in {time.monotonic() - started:.3f}s over {jobs} processes")
    if ran != expected:
        print(f"FAILED: {expected} tests were collected and {ran} ran.")
        return 1
    print("FAILED" if failed else "OK")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
