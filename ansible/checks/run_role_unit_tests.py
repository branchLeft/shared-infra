#!/usr/bin/env python3
"""Runs the unit tests of every Ansible role that ships a tests/unit directory.

See run_role_unit_tests.comments.md, block 1.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SUMMARY = re.compile(r"Ran ([0-9]+) tests? in [0-9.]+s")
RESULT = re.compile(r"(OK|FAILED)( \(.*\))?")

# The lint job runs the roles in two legs: `light` (every role not named here) and `heavy` (the
# roles named here, the ones whose suites took longest in a run on main). ROLE_UNIT_PART names
# the leg; unset, every role runs, as before. Every role is in exactly one part (split_problems).
HEAVY_ROLES = frozenset(
    {
        "broker_deploy",
        "ci_jump",
        "control_plane",
        "control_plane_db",
        "db_t1",
        "deploy_tooling",
        "demo1_build",
        "edge_stack",
        "mail_collector",
        "pull_trigger",
        "ring_controller_host",
        "storage_gateway",
    }
)
PARTS = ("light", "heavy")


def discover(ansible_dir: str) -> list[Path]:
    """The tests/unit directory of every role, in name order; a role's dot-directory is skipped."""
    roles = Path(ansible_dir, "roles")
    try:
        names = sorted(entry.name for entry in roles.iterdir())
    except OSError:
        return []
    units: list[Path] = []
    for name in names:
        if name.startswith("."):
            continue
        unit = roles / name / "tests" / "unit"
        if os.path.lexists(unit):
            units.append(unit)
    return units


def split(units: list[Path]) -> dict[str, list[Path]]:
    """The roles of each part: `heavy` is HEAVY_ROLES, and `light` is every other role."""
    return {
        "light": [unit for unit in units if unit.parent.parent.name not in HEAVY_ROLES],
        "heavy": [unit for unit in units if unit.parent.parent.name in HEAVY_ROLES],
    }


def split_problems(units: list[Path], parts: dict[str, list[Path]]) -> list[str]:
    """Each role that runs in other than exactly one part; empty when the split is whole."""
    counted = Counter(unit.parent.parent.name for part in parts.values() for unit in part)
    return [
        f"{unit.parent.parent.name} runs in {counted[unit.parent.parent.name]} parts, not one"
        for unit in units
        if counted[unit.parent.parent.name] != 1
    ]


def run_suites(role: Path, python: str) -> tuple[int, str]:
    """Runs the role's unittest discovery and returns its exit status and its output."""
    env = {**os.environ, "PYTHONPATH": "files:library"}
    command = [python, "-m", "unittest", "discover", "-b", "-s", "tests/unit", "-p", "test_*.py"]
    try:
        done = subprocess.run(  # noqa: S603 - the interpreter named by PYTHON, over the repository's own suites
            command,
            cwd=role,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        return 127, f"{python}: command not found"
    return done.returncode, done.stdout.rstrip("\n")


def summarise(name: str, status: int, output: str) -> tuple[bool, str]:
    """Reads the unittest summary; returns whether the role passed, and the line that says why."""
    lines = output.split("\n")
    ran_index = -1
    ran = ""
    for index, line in enumerate(lines):
        match = SUMMARY.fullmatch(line)
        if match is not None:
            ran_index = index
            ran = match.group(1)
    # The summary is the last Ran line, then the one result line after it. Lines before it
    # are test output and are not read as a result.
    after = [line for line in lines[ran_index + 1 :] if line != ""]
    result_line = after[0] if after else ""
    extra_line = after[1] if len(after) > 1 else ""

    if status != 0:
        return False, f"{name}: unit tests failed (exit {status})."
    if ran_index < 0:
        return (
            False,
            f"{name}: no unittest summary (a 'Ran N tests in X.XXXs' line) was printed, "
            "so the run is unknown.",
        )
    if int(ran) == 0:
        return False, f"{name}: the unit suites ran zero tests."
    if RESULT.fullmatch(result_line) is None:
        return (
            False,
            f"{name}: no OK or FAILED result line follows the Ran line, so the outcome is unknown.",
        )
    if "skipped=" in result_line or "expected failures=" in result_line:
        return (
            False,
            f"{name}: unit suites skipped or expected-failed a test, "
            "so it does not count as passed (a control suite may not skip).",
        )
    if result_line.startswith("FAILED"):
        return False, f"{name}: unit suites reported FAILED."
    if extra_line:
        return (
            False,
            f"{name}: output follows the unittest result line, so the summary is not trusted.",
        )
    return True, f"{name}: {ran} unit tests passed."


def run_role(unit: Path, python: str) -> tuple[bool, str, float]:
    """Runs one role's unit suites; returns whether the role failed, its log, and its seconds.

    The log is returned, not printed, so the caller can print the logs in role order.
    """
    role = unit.parent.parent
    name = role.name
    started = time.monotonic()
    log = [f"::group::{name} unit tests"]
    if not unit.is_dir():
        log.append(f"{name}: tests/unit is not a directory, so its tests would not run.")
        log.append("::endgroup::")
        return True, "\n".join(log), time.monotonic() - started
    if not sorted(unit.glob("test_*.py")):
        log.append(f"{name}: tests/unit holds no test_*.py, so nothing would be tested.")
        log.append("::endgroup::")
        return True, "\n".join(log), time.monotonic() - started
    status, output = run_suites(role, python)
    log.append(output)
    passed, message = summarise(name, status, output)
    log.append(message)
    log.append("::endgroup::")
    return not passed, "\n".join(log), time.monotonic() - started


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: run_role_unit_tests.py <ansible-dir>", file=sys.stderr)
        return 2
    ansible_dir = argv[0]
    python = os.environ.get("PYTHON", "")
    if not python:
        print(
            "run_role_unit_tests.py: PYTHON: PYTHON must name the interpreter that runs the tests",
            file=sys.stderr,
        )
        return 1

    started = time.monotonic()
    units = discover(ansible_dir)
    if not units:
        print(
            f"No role under {ansible_dir}/roles has a tests/unit directory, "
            "so no role unit test would run."
        )
        return 1
    parts = split(units)
    problems = split_problems(units, parts)
    if problems:
        print("run_role_unit_tests.py: the parts are not every role exactly once:")
        for problem in problems:
            print(f"  {problem}")
        return 1
    part = os.environ.get("ROLE_UNIT_PART", "")
    if part:
        if part not in PARTS:
            print(
                f"run_role_unit_tests.py: ROLE_UNIT_PART must be one of {', '.join(PARTS)}, "
                f"not {part!r}",
                file=sys.stderr,
            )
            return 1
        units = parts[part]
        if not units:
            print(f"No role runs in the {part} part, so no role unit test would run.")
            return 1

    # The roles run side by side, so the step takes as long as its slowest role and not the sum
    # of them all. Each role keeps its own log, and the logs are printed in role order once the
    # roles have finished, so the output reads the same as a serial run. A role's verdict is its
    # own.
    failed = 0
    seconds: list[tuple[float, str]] = []
    with ThreadPoolExecutor(max_workers=len(units)) as pool:
        results = [pool.submit(run_role, unit, python) for unit in units]
        for unit, result in zip(units, results, strict=True):
            role_failed, log, role_seconds = result.result()
            print(log)
            seconds.append((role_seconds, unit.parent.parent.name))
            if role_failed:
                failed += 1
    # Where the step's time went: the slowest role is the one that sets the step's length.
    print("Role seconds, slowest first:")
    for role_seconds, name in sorted(seconds, reverse=True):
        print(f"  {name} {role_seconds:.2f}s")
    if failed:
        print(f"{failed} role unit suite(s) failed or did not run.")
        return 1
    print(f"Ran the unit tests of {len(units)} role(s) in {int(time.monotonic() - started)}s.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
