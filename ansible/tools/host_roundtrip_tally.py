# ruff: noqa: TRY003, DOC501
"""Say how many legs of a round-trip run proved something, for the run's job summary.

Each leg writes one small proof file (host_roundtrip_summary.py --proof) and uploads it; this
reads them all and prints "N of M legs proved something" where M is the number of legs the run
started. A leg proves something only if it found a leftover or returned clean; a pair that
changed nothing on the host, a result not proven, no result and a result not understood do not.
A night where no leg proved anything is said in one prominent line. It then says, for each host,
which pair its leg ran and why that pair was chosen (host_roundtrip_pick.py's record, one file per
leg). A host is named there by its scenario file's name, which is in this public repository, with
commit ids and fixed words only; a leg is never named anywhere else, and the count never changes
whether a run is red: that is each leg's own status.
Exit 0 whatever it counted, 2 for the wrong arguments. Standard library only.
Usage: host_roundtrip_tally.py PROOF_DIR LEGS_JSON   (LEGS_JSON is the list the matrix ran)
"""

from __future__ import annotations

import json
import os
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Final

import host_roundtrip_choice as choice
import host_roundtrip_summary as summary

HEADING: Final = "## Round trip of the host playbooks: what the legs proved tonight"
UNREADABLE: Final = "unreadable"
WORDS: Final = {
    summary.STAND_CLEAN: "returned clean, with no difference from the control",
    summary.STAND_LEFTOVER: "found a leftover",
    summary.STAND_NOTHING_CHANGED: "had a pair that changed nothing on the host, so proved nothing",
    summary.STAND_NOT_PROVEN: "ended not proven",
    summary.STAND_NO_RESULT: "left no result",
    summary.STAND_NOT_UNDERSTOOD: "left a result this summary did not understand",
    summary.STAND_NO_PAIR: "had no pair that changes the host and is not tested already",
    UNREADABLE: "left a proof file that could not be read",
}
PAIRS_HEADING: Final = "### Which pair each host ran, and why"
LEFTOVER_HEADING: Final = "### Left something behind on an earlier night"


def legs_started(text: str) -> int | None:
    """Return how many legs the matrix started, from its JSON list, or None when it is not one."""
    try:
        loaded = json.loads(text)
    except ValueError:
        return None
    if isinstance(loaded, list) and all(isinstance(item, str) for item in loaded):
        return len(loaded)
    return None


def read_proof(path: Path) -> str:
    """Return the standing a proof file records, or UNREADABLE when it is not a proof."""
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return UNREADABLE
    if not isinstance(loaded, dict):
        return UNREADABLE
    standing, proved = loaded.get("standing"), loaded.get("proved")
    if standing not in summary.STANDINGS or proved is not (standing in summary.PROVING):
        return UNREADABLE
    return str(standing)


def tally(directory: Path, legs: int | None) -> tuple[int, Counter[str]]:
    """Return (legs that proved something, a count of every proof file by what it recorded)."""
    standings = Counter(read_proof(path) for path in sorted(directory.glob("proof-*.json")))
    proved = sum(standings[name] for name in summary.PROVING)
    return proved, standings


def read_picks(directory: Path, repository: str) -> tuple[list[choice.Choice], int]:
    """Return (the records the legs wrote, how many pick files could not be read), by host. A
    record that links a run of any other repository is one that could not be read."""
    picks: list[choice.Choice] = []
    unreadable = 0
    for path in sorted(directory.glob("pick-*.json")):
        found = choice.read(path, repository)
        if found is None:
            unreadable += 1
        else:
            picks.append(found)
    return sorted(picks, key=lambda each: each.host), unreadable


def pick_lines(picks: Sequence[choice.Choice], unreadable: int) -> list[str]:
    """The section that says, for each host, which pair ran and why it was chosen."""
    if not picks and not unreadable:
        return []
    lines = [PAIRS_HEADING, ""]
    lines += [
        f"- `{each.host}`: `{choice.pair_text(each)}`: {choice.describe(each)}" for each in picks
    ]
    if unreadable:
        lines.append(f"- {unreadable} left a pick file that could not be read")
    return [*lines, ""]


def leftover_lines(picks: Sequence[choice.Choice]) -> list[str]:
    """One line for each leftover the legs read in the earlier nights' runs. The line only says
    what was found: it does not change a leg's result or the run's."""
    found = [(each.host, left) for each in picks for left in each.leftovers]
    if not found:
        return []
    return [
        LEFTOVER_HEADING,
        "",
        *(
            f"- `{host}`: `{left.older[:8]} -> {left.newer[:8]}` [run]({left.run}): "
            "left something behind; not re-run, the commits are fixed"
            for host, left in found
        ),
        "",
    ]


def render(
    proved: int,
    standings: Counter[str],
    legs: int | None,
    picks: Sequence[choice.Choice] = (),
    unreadable: int = 0,
) -> str:
    """The run's tally as Markdown: the headline, the warning if nothing was proven, the counts,
    then which pair each host ran."""
    files = sum(standings.values())
    if legs is None:
        headline = f"**{proved} legs proved something** (the number of legs is not known)."
    else:
        headline = f"**{proved} of {legs} legs proved something.**"
    lines = [HEADING, "", headline, ""]
    if proved == 0:
        lines += [
            "> [!WARNING]",
            "> **No leg proved anything tonight.** A green run here says nothing about whether a",
            "> host playbook returns clean; each leg's own summary says why.",
            "",
        ]
    for name, words in WORDS.items():
        if standings[name]:
            lines.append(f"- {standings[name]} {words}")
    if legs is not None and files < legs:
        lines.append(f"- {legs - files} left no proof file (the leg stopped before it wrote one)")
    if legs is not None and files > legs:
        lines.append(f"- {files - legs} more proof files than legs (not counted twice)")
    if legs == 0:
        lines.append("- no leg ran, so nothing was proven")
    lines.append("")
    lines += pick_lines(picks, unreadable)
    lines += leftover_lines(picks)
    return "\n".join(lines)


def main(argv: Sequence[str]) -> int:
    """Print the tally for a directory of proof files; return 0, or 2 for the wrong arguments."""
    if len(argv) != 2:
        sys.stderr.write("usage: host_roundtrip_tally.py PROOF_DIR LEGS_JSON\n")
        return 2
    legs = legs_started(argv[1])
    proved, standings = tally(Path(argv[0]), legs)
    if legs is not None:
        proved = min(proved, legs)
    picks, unreadable = read_picks(Path(argv[0]), os.environ.get("GITHUB_REPOSITORY", ""))
    sys.stdout.write(render(proved, standings, legs, picks, unreadable))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
