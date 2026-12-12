# ruff: noqa: TRY003, DOC501
"""Name the host scenarios a round-trip run covers, for the workflow's matrix.

A scheduled run covers every scenario file under `host_roundtrip_scenarios/` (`NAME.yml`, never
`NAME.prepare.yml`), found when the run starts, so a scenario added to the repository is covered
the next night with no list to keep. A dispatched run with no host named covers every scenario,
as the schedule does; one that names a host covers that scenario only, and a name that is not a
scenario is refused before any leg starts. There is never a silent single default. It prints
`hosts=["a","b"]` to the file GitHub names in GITHUB_OUTPUT (or to standard output when there is
none). Standard library only.
Usage: host_roundtrip_matrix.py   (reads EVENT_NAME and HOST from the environment)
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

SCENARIO_DIR: Final = Path(__file__).resolve().parent / "host_roundtrip_scenarios"
# The same name host_roundtrip.py accepts for --host: a file stem with no dot, so a
# `NAME.prepare.yml` play is never taken for a scenario.
HOST_NAME: Final = re.compile(r"[a-z][a-z0-9]*\Z")
SCHEDULE: Final = "schedule"
DISPATCH: Final = "workflow_dispatch"


class MatrixError(Exception):
    """The run cannot say which scenarios to cover; it is refused, never guessed."""


def scenarios(directory: Path = SCENARIO_DIR) -> list[str]:
    """Return the name of every scenario file in the directory, sorted."""
    return sorted(
        path.stem
        for path in directory.glob("*.yml")
        if path.is_file() and HOST_NAME.fullmatch(path.stem) is not None
    )


def choose(event: str, host: str, found: Sequence[str]) -> list[str]:
    """Return the scenarios a run of this event covers, or raise MatrixError."""
    if not found:
        raise MatrixError("no scenario file was found, so nothing would be round-tripped")
    if event == SCHEDULE:
        return list(found)
    if event == DISPATCH:
        if host == "":
            return list(found)
        if host not in found:
            raise MatrixError("the host named is not a scenario under host_roundtrip_scenarios")
        return [host]
    raise MatrixError(f"the event {event!r} is not one this workflow is run by")


def main(env: Mapping[str, str], directory: Path = SCENARIO_DIR) -> int:
    """Write the chosen scenarios as `hosts=[...]`; return 0, or 2 when the run is refused."""
    try:
        hosts = choose(env.get("EVENT_NAME", ""), env.get("HOST", ""), scenarios(directory))
    except MatrixError as error:
        sys.stderr.write(f"::error::{error}\n")
        return 2
    line = f"hosts={json.dumps(hosts, separators=(',', ':'))}\n"
    target = env.get("GITHUB_OUTPUT")
    if target:
        with Path(target).open("a", encoding="utf-8") as output:
            output.write(line)
    else:
        sys.stdout.write(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(os.environ))
