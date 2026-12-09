# ruff: noqa: TRY003, DOC501
"""Print the job summary of a round trip, in plain words, from its result.json.

The repository is public, so the summary names what was left behind by name only: a path, a unit,
a package, an account. It never prints a value (a mode, an owner, a size, a digest, a link target),
a host name or an address. Anything it cannot read it says it could not read, and does not echo.
Standard library only. Usage: host_roundtrip_summary.py RESULT_JSON
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

MAX_NAMES: Final = 50
MAX_NAME_LENGTH: Final = 200
MAX_REASON_LENGTH: Final = 200
LEFT_BEHIND: Final = re.compile(r"^left behind: (?P<name>.+?) = ", re.DOTALL)
MISSING: Final = re.compile(r"^missing after return: (?P<name>.+?) \(control has ", re.DOTALL)
DIFFERS: Final = re.compile(r"^differs: (?P<name>.+?): returned ", re.DOTALL)
KINDS: Final = {
    "file": "path",
    "unit": "systemd unit",
    "package": "package",
    "user": "account",
    "group": "group",
}
WORDS: Final = {
    "left behind": "Left behind by the newer release, and not removed by the return",
    "missing after return": "Removed by the return, though the control still has it",
    "differs": "Present on both sides, with different content or state",
}
UNREADABLE: Final = "an entry this summary could not read (the job log has it)"
# The four verdicts the tool prints, spelt as it spells them. Any other string is not understood.
CLEAN: Final = "clean"
CLEAN_NOTHING_CHANGED: Final = "clean (newer release changed nothing on this host)"
LEFTOVER: Final = "leftover"
NOT_PROVEN: Final = "not proven"
VERDICTS: Final = (CLEAN, CLEAN_NOTHING_CHANGED, LEFTOVER, NOT_PROVEN)
NOT_UNDERSTOOD: Final = "result not understood"


def clean(text: str, limit: int) -> str:
    """One line of printable text with no backtick, so it cannot break out of a code span."""
    one_line = " ".join(text.replace("`", "'").split())
    return one_line if len(one_line) <= limit else one_line[: limit - 3] + "..."


def named(line: str) -> tuple[str, str]:
    """Return (how it differs, the name) for one difference line, or (how, UNREADABLE)."""
    for how, pattern in (
        ("left behind", LEFT_BEHIND),
        ("missing after return", MISSING),
        ("differs", DIFFERS),
    ):
        found = pattern.match(line)
        if found:
            return how, describe(found.group("name"))
    return "differs", UNREADABLE


def describe(name: str) -> str:
    """Return `kind NAME` for a state name such as `file:/etc/x` or `unit:x.service`."""
    kind, _, rest = name.partition(":")
    label = KINDS.get(kind)
    if label is None or not rest:
        return UNREADABLE
    return f"{label} `{clean(rest, MAX_NAME_LENGTH)}`"


def strings(value: object) -> list[str]:
    """Return the strings of a JSON list, or an empty list for anything else."""
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def difference_lines(result: Mapping[str, object]) -> list[str]:
    """The leftover section, grouped by how each name differs, never longer than MAX_NAMES."""
    groups: dict[str, list[str]] = {how: [] for how in WORDS}
    for line in strings(result.get("differences")):
        how, what = named(line)
        groups[how].append(what)
    lines: list[str] = []
    shown = 0
    for how, items in groups.items():
        if not items:
            continue
        lines.append(f"{WORDS[how]}:")
        for item in items:
            if shown == MAX_NAMES:
                break
            lines.append(f"- {item}")
            shown += 1
        lines.append("")
    total = sum(len(items) for items in groups.values())
    if total > shown:
        lines.append(f"and {total - shown} more (the job log has all of them)")
        lines.append("")
    return lines


def understood(result: Mapping[str, object]) -> bool:
    """Return True when the result carries one of the four verdicts the tool prints."""
    return result.get("verdict") in VERDICTS


def verdict_lines(verdict: str, result: Mapping[str, object]) -> list[str]:
    """What the verdict means, in plain words, for one of the known verdicts."""
    if verdict == LEFTOVER:
        return [
            "The returned container is not the same as one that only ever had the older commit.",
            "",
            *difference_lines(result),
        ]
    if verdict == NOT_PROVEN:
        reason = str(result.get("reason") or "no reason was recorded")
        first = reason.splitlines()[0] if reason.splitlines() else reason
        return [
            "Nothing was proven. The first line of the reason:",
            "",
            f"> {clean(first, MAX_REASON_LENGTH)}",
            "",
            "The job log has the rest.",
            "",
        ]
    if verdict == CLEAN_NOTHING_CHANGED:
        return [
            "The pair changed nothing on this host, so nothing was proven tonight.",
            "A pair that changes a task is the one that says whether a return is clean.",
            "",
        ]
    return ["The returned container matched the control on every captured name.", ""]


def render(result: Mapping[str, object]) -> str:
    """The summary, as Markdown, for a result read from result.json."""
    lines = ["## Round trip of a host playbook, in containers", ""]
    verdict = result.get("verdict")
    if not isinstance(verdict, str) or verdict not in VERDICTS:
        lines += [
            f"Result: **{NOT_UNDERSTOOD}**",
            "",
            "The result file has a verdict this summary does not know, so it says nothing about",
            "the host playbook. The job log has the tool's own output.",
            "",
        ]
        return "\n".join(lines) + "\n"
    older, newer = result.get("older"), result.get("newer")
    pair = f"{str(older)[:8]} -> {str(newer)[:8]} -> {str(older)[:8]}"
    lines.append(f"Result: **{verdict}**")
    lines.append(f"Commits: older -> newer -> older again: `{clean(pair, 60)}`")
    lines.append(f"Complete captures compared: {result.get('captures_compared', 0)} of 4")
    lines.append("")
    lines += verdict_lines(verdict, result)
    roles = result.get("roles_skipped")
    skipped = [clean(name, 80) for name in roles] if isinstance(roles, dict) else []
    if skipped:
        names = ", ".join(f"`{name}`" for name in skipped)
        lines.append(f"Roles the container could not run, so not proven: {names}")
        lines.append("")
    lines.append(
        "A result describes a playbook applied in containers, not a machine. "
        "What a container cannot prove is in ansible/tools/README.md."
    )
    return "\n".join(lines) + "\n"


def missing(why: str) -> str:
    """The summary when there is no result to read: the run stopped before it wrote one."""
    return (
        "## Round trip of a host playbook, in containers\n\n"
        f"Result: **no result** ({why}).\n\n"
        "The tool refused or stopped before it wrote its result. The job log says why.\n"
    )


def main(argv: Sequence[str]) -> int:
    """Print the summary of the result file named on the command line.

    Exit 0 for a result with a known verdict (the job's own status is the tool's), 1 for no
    result or one it does not understand, 2 for the wrong arguments.
    """
    if len(argv) != 1:
        sys.stderr.write("usage: host_roundtrip_summary.py RESULT_JSON\n")
        return 2
    path = Path(argv[0])
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        sys.stdout.write(missing("no result file"))
        return 1
    except (OSError, ValueError):
        sys.stdout.write(missing("the result file could not be read"))
        return 1
    if not isinstance(loaded, dict):
        sys.stdout.write(missing("the result file is not a result"))
        return 1
    sys.stdout.write(render(loaded))
    return 0 if understood(loaded) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
