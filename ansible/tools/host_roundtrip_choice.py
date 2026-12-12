# ruff: noqa: TRY003, DOC501
"""What a leg of the nightly round trip chose to run, and the plain words that say why.

`host_roundtrip_pick.py` chooses one commit pair for a host and writes this record; the job that
counts the legs reads it back and prints, for each host, which pair ran and why it was chosen.
Both sides share this module so the words are in one place. The record carries only a host name
(the scenario file's name, which is in this public repository), full commit ids, small counts,
fixed words and GitHub run links that match one exact shape, so the printed text can never carry a
value. Standard library only, because the
counting job runs without the tool environment.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

SCHEMA: Final = 1
HOST_NAME: Final = re.compile(r"[a-z][a-z0-9]*\Z")
COMMIT: Final = re.compile(r"[0-9a-f]{40}\Z")

# What one adjacent pair of the first-parent history is, for one host.
CHANGES: Final = "changes"
EMPTY: Final = "empty"
REFUSED: Final = "refused"
TOO_OLD: Final = "too old"
TESTED: Final = "tested"
# Gave a verdict on an earlier night (clean, changed nothing or left something behind).
# Two earlier tries gave none.
TRIED: Final = "tried"
# Landed before the oldest night read, so whether an earlier night tested it is not known.
BEYOND: Final = "beyond"
STATUSES: Final = (CHANGES, EMPTY, REFUSED, TOO_OLD, TESTED, TRIED, BEYOND)
# Why a pair was passed over, in the words the summary uses.
PASSED_OVER: Final = {
    EMPTY: "changed nothing the host applies",
    REFUSED: "refused by the reach reader before a container would start",
    TOO_OLD: "older than the scenario can apply",
    TESTED: "already tested on an earlier night",
    TRIED: "tried twice before without a verdict",
    BEYOND: "landed before the nights read, so not known to be untested",
}

# What the leg ran.
OUTCOME_PAIR: Final = "pair"
OUTCOME_NONE: Final = "none"
OUTCOME_EXPLICIT: Final = "explicit"
OUTCOMES: Final = (OUTCOME_PAIR, OUTCOME_NONE, OUTCOME_EXPLICIT)

# Whether the earlier nights' results could be read.
HISTORY_READ: Final = "read"
HISTORY_PARTLY: Final = "partly read"
HISTORY_UNREAD: Final = "not read"
HISTORY_UNUSED: Final = "not used"
HISTORIES: Final = (HISTORY_READ, HISTORY_PARTLY, HISTORY_UNREAD, HISTORY_UNUSED)
HISTORY_WORDS: Final = {
    HISTORY_PARTLY: (
        "earlier nights' results were only partly readable, so a pair tested then may repeat"
    ),
    HISTORY_UNREAD: "earlier nights' results could not be read, so a pair tested then may repeat",
}
MAX_COUNT: Final = 100_000
MAX_LEFTOVERS: Final = 100
RUN_URL: Final = re.compile(
    r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/actions/runs/[0-9]+\Z"
)


@dataclass(frozen=True)
class Leftover:
    """A pair an earlier night's leg found it left something behind, and the run that found it."""

    older: str
    newer: str
    run: str

    def record(self) -> dict[str, str]:
        """The record the counting job reads."""
        return {"older": self.older, "newer": self.newer, "run": self.run}


@dataclass(frozen=True)
class Choice:
    """The pair a host's leg runs, or that it has none, and the pairs passed over on the way."""

    host: str
    outcome: str
    older: str = ""
    newer: str = ""
    passed_over: Mapping[str, int] = field(default_factory=dict)
    scanned: int = 0
    history: str = HISTORY_UNUSED
    # Every leftover the earlier nights read named, for the counting job to print.
    leftovers: tuple[Leftover, ...] = ()

    @property
    def has_pair(self) -> bool:
        """Whether the leg has a pair to run."""
        return self.outcome != OUTCOME_NONE

    def record(self) -> dict[str, object]:
        """The record the counting job reads."""
        return {
            "schema": SCHEMA,
            "host": self.host,
            "outcome": self.outcome,
            "older": self.older,
            "newer": self.newer,
            "passed_over": {k: v for k, v in sorted(self.passed_over.items()) if v},
            "scanned": self.scanned,
            "history": self.history,
            "leftovers": [each.record() for each in self.leftovers],
        }


def passed_over_words(passed: Mapping[str, int]) -> str:
    """`2 changed nothing the host applies, 1 already proven ...`, or empty when none."""
    return ", ".join(f"{passed[s]} {PASSED_OVER[s]}" for s in PASSED_OVER if passed.get(s))


def describe(choice: Choice) -> str:
    """One plain sentence: which pair ran, or that none did, and why."""
    passed = passed_over_words(choice.passed_over)
    history = HISTORY_WORDS.get(choice.history, "")
    if choice.outcome == OUTCOME_EXPLICIT:
        text = "the pair was named by whoever started the run, so nothing was chosen"
    elif choice.outcome == OUTCOME_PAIR:
        text = (
            "the newest pair whose newer commit changes a role this host applies, that the "
            "round trip can run, and that no earlier night tested"
        )
        if passed:
            text += f"; passed over {sum(choice.passed_over.values())} newer: {passed}"
    else:
        text = (
            f"no pair to run: of the {choice.scanned} newest pairs read, "
            f"{passed or 'none changed what this host applies'}"
        )
    return f"{text} ({history})" if history else text


def pair_text(choice: Choice) -> str:
    """The pair as `older -> newer` in eight-character ids, or `no pair`."""
    if not choice.has_pair:
        return "no pair"
    return f"{choice.older[:8]} -> {choice.newer[:8]}"


def count(value: object) -> int | None:
    """A small non-negative whole number, or None."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_COUNT:
        return None
    return value


def parse_leftovers(value: object) -> tuple[Leftover, ...] | None:
    """The leftovers a record names, or None when they are not exactly what `record` writes."""
    if not isinstance(value, list) or len(value) > MAX_LEFTOVERS:
        return None
    found: list[Leftover] = []
    for each in value:
        if not isinstance(each, dict) or set(each) != {"older", "newer", "run"}:
            return None
        older, newer, run = each["older"], each["newer"], each["run"]
        if (
            not all(isinstance(v, str) for v in (older, newer, run))
            or COMMIT.fullmatch(older) is None
            or COMMIT.fullmatch(newer) is None
            or RUN_URL.fullmatch(run) is None
        ):
            return None
        found.append(Leftover(older, newer, run))
    return tuple(found)


def parse(loaded: object) -> Choice | None:
    """Read a record back; anything that is not exactly what `record` writes is None."""
    if not isinstance(loaded, dict) or loaded.get("schema") != SCHEMA:
        return None
    host, outcome, history = loaded.get("host"), loaded.get("outcome"), loaded.get("history")
    older, newer = loaded.get("older"), loaded.get("newer")
    passed, scanned = loaded.get("passed_over"), count(loaded.get("scanned"))
    leftovers = parse_leftovers(loaded.get("leftovers", []))
    if (
        not isinstance(host, str)
        or HOST_NAME.fullmatch(host) is None
        or outcome not in OUTCOMES
        or history not in HISTORIES
        or scanned is None
        or not isinstance(passed, dict)
        or not isinstance(older, str)
        or not isinstance(newer, str)
        or leftovers is None
    ):
        return None
    counts: dict[str, int] = {}
    for key, value in passed.items():
        number = count(value)
        if key not in PASSED_OVER or number is None:
            return None
        counts[key] = number
    ids_ok = all(COMMIT.fullmatch(v) for v in (older, newer))
    if (outcome == OUTCOME_NONE) == ids_ok or (outcome == OUTCOME_NONE and (older or newer)):
        return None
    return Choice(host, outcome, older, newer, counts, scanned, history, leftovers)


def read(path: Path) -> Choice | None:
    """Read a record file, or None when it cannot be read or is not a record."""
    try:
        return parse(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return None


def write(path: Path, choice: Choice) -> None:
    """Write the record file the counting job reads."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(choice.record(), sort_keys=True) + "\n", encoding="utf-8")
