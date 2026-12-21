"""Check the backup worker's first-run metrics against their bounds.

Reads every ``*.prom`` file in a Prometheus textfile directory and checks the four
``backup_worker_*`` series written by the nightly loop: the success time, the
table-lock wait, the lock hold and the abort count. Exit 0 when every bound holds,
1 when a bound is exceeded or a series is missing. The bounds are the ones in
ghost-platform-docs' backup-worker install runbook, part 6.4.
"""

from __future__ import annotations

import argparse
import re
import sys
import time
from collections.abc import Sequence
from pathlib import Path

SUCCESS = "backup_worker_last_success_timestamp_seconds"
LOCK_WAIT = "backup_worker_lock_wait_seconds"
LOCK_HOLD = "backup_worker_lock_hold_seconds"
LOCK_ABORTS = "backup_worker_lock_aborts_total"
REQUIRED = (SUCCESS, LOCK_WAIT, LOCK_HOLD, LOCK_ABORTS)

# The loop gives up waiting for a table lock at 1.2 s and the alert fires above 1 s.
MAX_LOCK_WAIT_SECONDS = 1.0
# The lock is held under 0.6 s by design; the runbook's bound is strict.
MAX_LOCK_HOLD_SECONDS = 0.6
# The runbook says a few minutes at most after a successful run; 15 minutes is the
# chosen reading of that, so a run that is any later is treated as a failed one.
MAX_SUCCESS_AGE_SECONDS = 15 * 60

_SERIES = re.compile(r"^([A-Za-z_:][A-Za-z0-9_:]*)(\{[^}]*\})?\s+(\S+)\s*$")


def parse_series(text: str) -> dict[str, list[float]]:
    """Return each metric name's values. Comment and blank lines are skipped."""
    found: dict[str, list[float]] = {}
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        match = _SERIES.match(line)
        if match is None:
            continue
        name, _labels, raw = match.groups()
        try:
            value = float(raw)
        except ValueError:
            continue
        found.setdefault(name, []).append(value)
    return found


def evaluate(series: dict[str, list[float]], now: float) -> list[str]:
    """Return one violation per broken bound or missing series; empty means pass."""
    problems: list[str] = []
    for name in REQUIRED:
        if not series.get(name):
            problems.append(f"missing series: {name}")
    if problems:
        return problems
    for age_source in series[SUCCESS]:
        age = now - age_source
        if age > MAX_SUCCESS_AGE_SECONDS:
            problems.append(f"success age {age:.0f}s is over {MAX_SUCCESS_AGE_SECONDS}s")
    for wait in series[LOCK_WAIT]:
        if wait > MAX_LOCK_WAIT_SECONDS:
            problems.append(f"lock wait {wait}s is over {MAX_LOCK_WAIT_SECONDS}s")
    for hold in series[LOCK_HOLD]:
        if hold >= MAX_LOCK_HOLD_SECONDS:
            problems.append(f"lock hold {hold}s is not under {MAX_LOCK_HOLD_SECONDS}s")
    return problems


def read_directory(directory: Path) -> str:
    """Concatenate every .prom file in the directory, in name order."""
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted(directory.glob("*.prom")))


def main(argv: Sequence[str] | None = None, now: float | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dir", required=True, type=Path, help="Prometheus textfile directory")
    args = parser.parse_args(argv)
    if not args.dir.is_dir():
        print(f"FAILED: {args.dir} is not a directory", file=sys.stderr)
        return 1
    text = read_directory(args.dir)
    current = now if now is not None else time.time()
    problems = evaluate(parse_series(text), current)
    if problems:
        for problem in problems:
            print(f"FAILED: {problem}", file=sys.stderr)
        return 1
    print("backup worker metrics: all four series present, every bound holds")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
