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
REPOSITORY: Final = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
RUN_NUMBER: Final = re.compile(r"[0-9]+\Z")


def run_link_ok(run: str, repository: str) -> bool:
    """Whether `run` is the link of a run of this repository and of nothing else."""
    prefix = f"https://github.com/{repository}/actions/runs/"
    return (
        REPOSITORY.fullmatch(repository) is not None
        and run.startswith(prefix)
        and RUN_NUMBER.fullmatch(run[len(prefix) :]) is not None
    )


@dataclass(frozen=True)
class Coverage:
    """How many pairs that change the host were seen, and how many are left untested.

    One pair is tested a night, so most of the pairs that change a host are never tested; this is
    said per host so that nobody reads a green night as covering the releases. `since_last_night`
    says what was counted: the pairs after the tip of last night's run, or (when that is not
    known) the newest `pairs` pairs.
    """

    changing: int
    untested: int
    since_last_night: bool
    pairs: int

    def record(self) -> dict[str, object]:
        """The record the counting job reads."""
        return {
            "changing": self.changing,
            "untested": self.untested,
            "since_last_night": self.since_last_night,
            "pairs": self.pairs,
        }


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
    coverage: Coverage | None = None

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
            "coverage": None if self.coverage is None else self.coverage.record(),
        }


def passed_over_words(passed: Mapping[str, int]) -> str:
    """`2 changed nothing the host applies, 1 already proven ...`, or empty when none."""
    return ", ".join(f"{passed[s]} {PASSED_OVER[s]}" for s in PASSED_OVER if passed.get(s))


def coverage_words(found: Coverage) -> str:
    """`6 pairs that change this host since last night's run, 5 not tested`."""
    where = "since last night's run" if found.since_last_night else f"in the newest {found.pairs}"
    noun = "pair" if found.changing == 1 else "pairs"
    return f"{found.changing} {noun} that change this host {where}, {found.untested} not tested"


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
    if choice.coverage is not None:
        text += f"; {coverage_words(choice.coverage)}"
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


def parse_coverage(value: object) -> Coverage | None | bool:
    """The coverage a record names, None for no coverage, or False when it is not exactly what
    `record` writes."""
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != {
        "changing",
        "untested",
        "since_last_night",
        "pairs",
    }:
        return False
    changing, untested = count(value["changing"]), count(value["untested"])
    pairs, since = count(value["pairs"]), value["since_last_night"]
    if (
        changing is None
        or untested is None
        or pairs is None
        or not isinstance(since, bool)
        or untested > changing
    ):
        return False
    return Coverage(changing, untested, since, pairs)


def parse_leftovers(value: object, repository: str) -> tuple[Leftover, ...] | None:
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
            or not run_link_ok(run, repository)
        ):
            return None
        found.append(Leftover(older, newer, run))
    return tuple(found)


def parse(loaded: object, repository: str) -> Choice | None:
    """Read a record back; anything that is not exactly what `record` writes is None. The links of
    the leftovers it names must be runs of `repository`."""
    if not isinstance(loaded, dict) or loaded.get("schema") != SCHEMA:
        return None
    host, outcome, history = loaded.get("host"), loaded.get("outcome"), loaded.get("history")
    older, newer = loaded.get("older"), loaded.get("newer")
    passed, scanned = loaded.get("passed_over"), count(loaded.get("scanned"))
    leftovers = parse_leftovers(loaded.get("leftovers", []), repository)
    coverage = parse_coverage(loaded.get("coverage"))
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
        or isinstance(coverage, bool)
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
    return Choice(host, outcome, older, newer, counts, scanned, history, leftovers, coverage)


def read(path: Path, repository: str) -> Choice | None:
    """Read a record file, or None when it cannot be read or is not a record."""
    try:
        return parse(json.loads(path.read_text(encoding="utf-8")), repository)
    except (OSError, ValueError):
        return None


def write(path: Path, choice: Choice) -> None:
    """Write the record file the counting job reads."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(choice.record(), sort_keys=True) + "\n", encoding="utf-8")
