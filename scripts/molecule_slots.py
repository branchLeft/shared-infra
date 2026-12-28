"""Print the runner slot of each Molecule shard of a run, as a JSON list read by job index.

Every shard of every run holds one slot while it runs, and a slot holds one shard, so all runs
together never have more than SLOTS shards on runners. The pool of 20 is shared by the whole
organisation: the rest is left for deploys and the other checks. A run starts at a slot picked from
its run number, so small runs do not all queue on slot 0.
"""

from __future__ import annotations

import json
import os
import sys

# Chosen by replaying recorded jobs: fewer slots delay pull requests much more than they help deploys.
SLOTS = 14
# GitHub's limit on the jobs of one matrix, so every job index has an entry.
MATRIX_LIMIT = 256


def slots(run_number: int) -> list[int]:
    """Return the slot of each job index: consecutive slots from the run's own start."""
    if run_number < 1:
        message = f"the run number {run_number} is not positive"
        raise ValueError(message)
    # The stride is coprime with SLOTS, so runs that follow each other start well apart.
    start = run_number * 5
    return [(start + index) % SLOTS for index in range(MATRIX_LIMIT)]


def main() -> int:
    """Print `slots=<json list>`, the line a step appends to GITHUB_OUTPUT."""
    print(f"slots={json.dumps(slots(int(os.environ['GITHUB_RUN_NUMBER'])), separators=(',', ':'))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
