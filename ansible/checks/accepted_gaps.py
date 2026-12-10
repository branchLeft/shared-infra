"""Name the hosts whose return the repository accepts as unproven, and keep them out of the count.

See accepted_gaps.md. Standard library and release_cut only.
"""

from __future__ import annotations

import json
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path

from release_cut import Delivered

REPO_ROOT = Path(__file__).resolve().parents[2]
GAPS_PATH = REPO_ROOT / "ansible" / "checks" / "accepted_gaps.json"
README_PATH = REPO_ROOT / "ansible" / "tools" / "README.md"
SCHEMA = 1
SECTION = "no_automatic_return"
FIELDS = ("route", "gap", "covered", "later", "reason")
# The README fields a reader must find on a host's line, in the words of the entry.
README_FIELDS = ("gap", "covered", "later", "reason")
README_HEADING = "Accepted gaps"
HOST_NAME = re.compile(r"[a-z0-9]+", re.ASCII)
HEADING = re.compile(r"(#{1,6})[ \t]+(.*)")
BULLET = re.compile(r"- `([a-z0-9]+)`: (.*)", re.ASCII)


class GapsError(ValueError):
    """The accepted-gaps list is missing, malformed or contradicts itself."""


@dataclass(frozen=True)
class Entry:
    """One host with no automatic return: what is covered instead, and why."""

    route: str
    gap: str
    covered: str
    later: str
    reason: str


@dataclass(frozen=True)
class Gaps:
    """The hosts the return route does not cover, each with its own entry."""

    no_return: Mapping[str, Entry]


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    found: dict[str, object] = {}
    for key, value in pairs:
        if key in found:
            message = f"the key {key!r} is given twice"
            raise GapsError(message)
        found[key] = value
    return found


def _entry(host: str, value: object) -> Entry:
    if not isinstance(value, dict) or set(value) != set(FIELDS):
        message = f"{host!r}: an entry holds exactly the fields {list(FIELDS)}"
        raise GapsError(message)
    for name in FIELDS:
        text = value[name]
        if not isinstance(text, str) or not text.strip():
            message = f"{host!r}: the field {name!r} must say something (a reason is required)"
            raise GapsError(message)
    return Entry(**{name: str(value[name]) for name in FIELDS})


def load_gaps(text: str) -> Gaps:
    """Read the accepted-gaps list.

    Raises:
        GapsError: the text is not the list, a key is given twice, or a host has no complete entry.
    """
    try:
        document = json.loads(text, object_pairs_hook=_no_duplicates)
    except GapsError:
        raise
    except ValueError as error:
        message = f"not JSON: {error}"
        raise GapsError(message) from error
    if not isinstance(document, dict) or set(document) != {"schema", SECTION}:
        message = f"not an object with the keys 'schema' and {SECTION!r}"
        raise GapsError(message)
    if document["schema"] != SCHEMA:
        message = f"not schema {SCHEMA}"
        raise GapsError(message)
    section = document[SECTION]
    if not isinstance(section, dict):
        message = f"{SECTION!r} is not an object"
        raise GapsError(message)
    found: dict[str, Entry] = {}
    for host, value in section.items():
        if HOST_NAME.fullmatch(host) is None:
            message = f"{host!r} is not a host name"
            raise GapsError(message)
        found[host] = _entry(host, value)
    return Gaps(found)


def read_gaps(path: Path = GAPS_PATH) -> Gaps:
    """Read the accepted-gaps list from ``path``.

    Raises:
        GapsError: the file cannot be read, or load_gaps refuses it.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        message = f"{path.name} cannot be read"
        raise GapsError(message) from error
    return load_gaps(text)


def route_problems(gaps: Gaps, delivered: Delivered) -> list[str]:
    """Name each entry whose host is not delivered, or whose route is not the delivered one."""
    found: list[str] = []
    for host, entry in sorted(gaps.no_return.items()):
        route = delivered.routes.get(host)
        if route is None:
            found.append(f"{host} has an entry but is not a delivered host")
        elif route != entry.route:
            found.append(
                f"{host}: the entry says route {entry.route}, delivered_hosts.json {route}"
            )
    return found


def return_candidates(delivered: Delivered, gaps: Gaps) -> frozenset[str]:
    """Return the delivered hosts that may be counted as return-proven: those with no entry."""
    return frozenset(delivered.routes) - frozenset(gaps.no_return)


def counted_problems(counted: Collection[str], gaps: Gaps) -> list[str]:
    """Name each host in ``counted`` that the list says has no automatic return.

    Whatever counts hosts as return-proven passes its set through here and fails on any answer.
    """
    return [
        f"{host} is counted as return-proven but has an accepted gap: {gaps.no_return[host].gap}"
        for host in sorted(counted)
        if host in gaps.no_return
    ]


def _squash(text: str) -> str:
    return " ".join(text.split())


def readme_section(text: str) -> list[str]:
    """Return the lines of the README section headed ``Accepted gaps``, heading excluded.

    Raises:
        GapsError: the heading is not there exactly once.
    """
    lines = text.splitlines()
    starts = [
        (number, len(match.group(1)))
        for number, line in enumerate(lines)
        if (match := HEADING.fullmatch(line)) and match.group(2).strip() == README_HEADING
    ]
    if len(starts) != 1:
        message = (
            f"the README must have exactly one heading {README_HEADING!r}, found {len(starts)}"
        )
        raise GapsError(message)
    start, level = starts[0]
    body: list[str] = []
    for line in lines[start + 1 :]:
        match = HEADING.fullmatch(line)
        if match and len(match.group(1)) <= level:
            break
        body.append(line)
    return body


def readme_bullets(section: list[str]) -> dict[str, str]:
    """Return host to the text of its bullet, continuation lines joined, whitespace squashed."""
    found: dict[str, str] = {}
    current: str | None = None
    for line in section:
        match = BULLET.fullmatch(line)
        if match:
            current = match.group(1)
            found[current] = match.group(2)
        elif current is not None and line.startswith("  ") and line.strip():
            found[current] += " " + line.strip()
        else:
            current = None
    return {host: _squash(text) for host, text in found.items()}


def readme_problems(gaps: Gaps, text: str) -> list[str]:
    """Name each disagreement between the README section and the list.

    A host on one side and not the other, and any field of an entry the README line does not say
    in the entry's own words, are each named.
    """
    try:
        bullets = readme_bullets(readme_section(text))
    except GapsError as error:
        return [str(error)]
    found = [
        f"{host} is in the README section but has no entry in accepted_gaps.json"
        for host in sorted(set(bullets) - set(gaps.no_return))
    ]
    found += [
        f"{host} has an entry but no line in the README section {README_HEADING!r}"
        for host in sorted(set(gaps.no_return) - set(bullets))
    ]
    for host in sorted(set(gaps.no_return) & set(bullets)):
        entry = gaps.no_return[host]
        found += [
            f"{host}: the README line does not say the {name!r} of its entry"
            for name in README_FIELDS
            if _squash(getattr(entry, name)) not in bullets[host]
        ]
    return found
