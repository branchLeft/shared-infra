# ruff: noqa: TRY003, DOC501
"""Print the job summary of a round trip, in plain words, from its result.json.

The repository is public, so the summary names what was left behind by name only: a path, a unit,
a package, an account, a Docker container, image, volume or network. It never prints a value (a
mode, an owner, a size, a digest, a link target, what a Docker object holds), a host name or an
address. Anything it cannot read it says it could not read, in a red alert, and does not echo.
Standard library only.

Usage: host_roundtrip_summary.py RESULT_JSON [--older ID --newer ID] [--annotate] [--proof PATH]
  --older, --newer  the pair the leg ran, named when the result does not carry it.
  --annotate        print only workflow notices: one for a leg that proved nothing (a pair that
                    changed nothing on the host; the leg stays green, a failure is never
                    replaced by it), and, with --older and --newer as full ids, one naming the
                    pair of a leg that returned clean or changed nothing, which a later night's
                    host_roundtrip_pick.py reads so the same pair is not run again.
  --proof PATH      write what the leg proved (one standing, and whether it proved something)
                    for the job that counts the legs.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import ipaddress
import json
import math
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

MAX_NAMES: Final = 50
MAX_NAME_LENGTH: Final = 200
MAX_REASON_LENGTH: Final = 300
MAX_REASON_LINES: Final = 40
MAX_CLASS_LENGTH: Final = 80
MAX_FIELDS: Final = 8
MAX_CANARY_REASON_LENGTH: Final = 400
COMMIT: Final = re.compile(r"[0-9a-f]{7,40}\Z")
ADDRESS: Final = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
# An IPv6 address in any textual form is found as a candidate (a run of hex digits, colons and
# dots with a colon in it, not part of a longer word) and kept only if `ipaddress` accepts it, so
# a MAC address, a time, a colon-separated digest and a `::` in a C++ or Ansible name are left
# alone. A zone (`%eth0`) goes with the address; a bracketed address goes with its brackets and
# port.
IPV6_CANDIDATE: Final = re.compile(
    r"(?<![\w:.])(?P<open>\[)?(?P<body>[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*)"
    r"(?P<zone>%[A-Za-z0-9_.~-]+)?(?P<close>\](?::\d{1,5})?)?(?![\w])"
)
# A key, a token or a digest in the tool's output: a long run of base64 letters (mixed case, so an
# identifier with underscores is not taken for one) or of hex digits. A `/` ends a run, so a path
# stays readable.
LONG_VALUE: Final = re.compile(
    r"(?=[A-Za-z0-9+=]*[A-Z])(?=[A-Za-z0-9+=]*[a-z])[A-Za-z0-9+=]{32,}|[0-9a-f]{32,}"
)
UNKNOWN_PAIR: Final = "not known"
LEFT_BEHIND: Final = re.compile(r"^left behind: (?P<name>.+?) = ", re.DOTALL)
MISSING: Final = re.compile(r"^missing after return: (?P<name>.+?) \(control has ", re.DOTALL)
DIFFERS: Final = re.compile(r"^differs: (?P<name>.+?): returned ", re.DOTALL)
# The field names the tool appends to a Docker difference: names of fields, never their values.
FIELDS: Final = re.compile(r"; fields that differ: (?P<fields>[a-z_, ]+)$")
FIELD: Final = re.compile(r"[a-z][a-z_]{0,29}\Z")
KINDS: Final = {
    "file": "path",
    "unit": "systemd unit",
    "package": "package",
    "user": "account",
    "group": "group",
    "container": "Docker container",
    "image": "Docker image",
    "volume": "Docker volume",
    "network": "Docker network",
    "compose": "Docker compose project",
    "docker": "Docker layer",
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
# What the tool says of the Docker layer: counts and a fixed phrase, no name and no value.
LAYER: Final = re.compile(
    r"present, compared by name: (\d+ (container|image|volume|network|compose)(, )?)+"
    r"|absent on both sides \(no Docker daemon in the container\)"
    r"|present on one side only"
    r"|not read"
)
BLIND: Final = re.compile(r"^blind to (?P<boundary>.+?): (?P<name>.+?) was planted and not named")
HEADING: Final = "## Round trip of a host playbook, in containers"
HEADING_NOTHING: Final = f"{HEADING}: nothing proven tonight"
# What a leg stood at, for its heading, its notice and the count of legs that proved something.
STAND_CLEAN: Final = "clean"
STAND_LEFTOVER: Final = "leftover"
STAND_NOTHING_CHANGED: Final = "nothing changed"
STAND_NOT_PROVEN: Final = "not proven"
STAND_NO_RESULT: Final = "no result"
STAND_NOT_UNDERSTOOD: Final = "not understood"
# The leg found no pair to run (host_roundtrip_pick.py), so no container was started.
STAND_NO_PAIR: Final = "no pair"
STANDINGS: Final = (
    STAND_CLEAN,
    STAND_LEFTOVER,
    STAND_NOTHING_CHANGED,
    STAND_NOT_PROVEN,
    STAND_NO_RESULT,
    STAND_NOT_UNDERSTOOD,
    STAND_NO_PAIR,
)
# A leg that returned clean, whose pair changed nothing, or that found a leftover names its pair in
# a notice that GitHub keeps on the job; a later night's host_roundtrip_pick.py reads it. A clean
# or empty pair is not run again. A leftover pair is not proven: it is run again on every second
# night until it is fixed (the next night it rests, so other releases are tested).
TESTED_TITLE: Final = "Round trip pair tested"
TESTED_STANDINGS: Final = (STAND_CLEAN, STAND_NOTHING_CHANGED, STAND_LEFTOVER)
FULL_COMMIT: Final = re.compile(r"[0-9a-f]{40}\Z")
# Only a clean return and a leftover the comparison named prove something.
PROVING: Final = (STAND_CLEAN, STAND_LEFTOVER)
NOTICE: Final = (
    "::notice title=Nothing proven tonight::The pair changed nothing on this host, so this leg "
    "proved nothing. The leg stays green."
)
# The classes the tool gives a result (host_roundtrip_guard.py) and the plain words for each.
CLASS_NONE: Final = "none"
CLASS_WORDS: Final = {
    "leftover": "a leftover, which is a fact the comparison named",
    "not proven": "not proven, so the comparison did not finish or was not shown able to see one",
    "infrastructure": "the runner or a service it reached stopped the run before it finished",
}
KIND_WORDS: Final = {
    "disk": "the runner ran short of disk",
    "image pull": "pulling the container image failed or took too long",
    "docker daemon": "the Docker daemon did not answer",
    "download refused by the server": "a download was refused by the server it came from",
    "package mirror": "the package mirror failed",
    "registry reply": "the image registry gave a reply that could not be used",
}
CLASS_RULE: Final = (
    "The class is a label for whoever decides what to do about it. The run is red; "
    "nothing is excused."
)


def ipv6_and_tail(body: str) -> tuple[str, str] | None:
    """Split `body` into an IPv6 address and what trails it (a full stop or colon of the prose).

    None if it is not an address. There must be a hex digit in it, so a bare `::` is left alone.
    """
    cuts = (
        (0, 1) if body.endswith(".") or (body.endswith(":") and not body.endswith("::")) else (0,)
    )
    for cut in cuts:
        address, tail = body[: len(body) - cut], body[len(body) - cut :]
        if not any(c in "0123456789abcdefABCDEF" for c in address):
            continue
        try:
            ipaddress.IPv6Address(address)
        except ValueError:
            continue
        return address, tail
    return None


def hide_ipv6(match: re.Match[str]) -> str:
    """Replace one IPv6 candidate with a marker, or leave it as it was if it is not an address."""
    split = ipv6_and_tail(match.group("body"))
    if split is None:
        return match.group(0)
    opened, closed = match.group("open"), match.group("close")
    if opened and closed and not split[1]:
        return "[address]"
    return f"{opened or ''}[address]{split[1]}{closed or ''}"


def redact(text: str, result: Mapping[str, object]) -> str:
    """Hide an address (IPv4 or IPv6), a long encoded value and the scenario's name from a line.

    It hides: an IPv4 or IPv6 address in any textual form (compressed, bracketed with a port, with
    a zone), a run of 32 or more letters and digits that is mixed case or hexadecimal, and the
    scenario's own name as a whole word. It does not hide a host name, a short key or a MAC
    address. The tool prints reasons with no value in them; this is the second lock, because the
    repository is public.
    """
    text = IPV6_CANDIDATE.sub(hide_ipv6, text)
    text = LONG_VALUE.sub("[long value]", ADDRESS.sub("[address]", text))
    host = result.get("host")
    if isinstance(host, str) and host:
        text = re.sub(rf"(?<![A-Za-z0-9_]){re.escape(host)}(?![A-Za-z0-9_])", "[host]", text)
    return text


def clean(text: str, limit: int) -> str:
    """One line of printable text with no backtick, so it cannot break out of a code span."""
    one_line = " ".join(text.replace("`", "'").split())
    return one_line if len(one_line) <= limit else one_line[: limit - 3] + "..."


def fields_of(line: str) -> str:
    """Return ` (differs in: a, b)` for the field names the tool appended, or an empty string."""
    found = FIELDS.search(line)
    if found is None:
        return ""
    names = [word for word in found.group("fields").split(", ") if FIELD.fullmatch(word)]
    return f" (differs in: {', '.join(names[:MAX_FIELDS])})" if names else ""


def named(line: str) -> tuple[str, str, bool]:
    """Return (how it differs, the name, whether it could be read) for one difference line."""
    for how, pattern in (
        ("left behind", LEFT_BEHIND),
        ("missing after return", MISSING),
        ("differs", DIFFERS),
    ):
        found = pattern.match(line)
        if found:
            what = describe(found.group("name"))
            if what is None:
                return how, UNREADABLE, False
            return how, what + (fields_of(line) if how == "differs" else ""), True
    return "differs", UNREADABLE, False


def describe(name: str) -> str | None:
    """Return `kind NAME` for a state name such as `file:/etc/x`, or None for a kind not known."""
    kind, _, rest = name.partition(":")
    label = KINDS.get(kind)
    if label is None or not rest:
        return None
    return f"{label} `{clean(rest, MAX_NAME_LENGTH)}`"


def strings(value: object) -> list[str]:
    """Return the strings of a JSON list, or an empty list for anything else."""
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def count(value: object) -> int | None:
    """Return a JSON number that is a whole number, or None for anything else."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def red(*sentences: str) -> list[str]:
    """A red alert (GitHub renders a CAUTION block red) saying what the summary could not read."""
    return ["> [!CAUTION]", *(f"> {sentence}" for sentence in sentences), ""]


def difference_lines(result: Mapping[str, object]) -> list[str]:
    """The leftover section, grouped by how each name differs, never longer than MAX_NAMES.

    An entry of a kind this summary does not know is never dropped: it is listed as unreadable
    and the section opens with a red alert counting them.
    """
    groups: dict[str, list[str]] = {how: [] for how in WORDS}
    unread = 0
    entries = strings(result.get("differences"))
    for line in entries:
        how, what, readable = named(line)
        groups[how].append(what)
        unread += 0 if readable else 1
    lines: list[str] = []
    if not entries:
        lines += red("The verdict is leftover but the result lists no name. The job log has it.")
    if unread:
        lines += red(
            f"{unread} of {len(entries)} entries are of a kind this summary does not know,"
            " so it cannot say what they are. The job log has each of them."
        )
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


def canary_object(result: Mapping[str, object]) -> Mapping[str, object] | None:
    """Return the `canaries` object of the result when the run planted canaries, else None."""
    canaries = result.get("canaries")
    if isinstance(canaries, dict) and canaries.get("required") is True:
        return canaries
    return None


def canary_trouble(result: Mapping[str, object]) -> bool:
    """Return True when the comparison was shown blind: a canary not seen, or a pass that failed."""
    canaries = canary_object(result)
    if canaries is None:
        return False
    planted, seen = count(canaries.get("planted")), count(canaries.get("seen"))
    return bool(
        canaries.get("blind") or canaries.get("failure") or planted is None or planted != seen
    )


def canary_lines(result: Mapping[str, object]) -> list[str]:
    """What the canaries showed: how many were planted and seen, and which boundaries were blind."""
    canaries = canary_object(result)
    if canaries is None:
        return []
    planted, seen = count(canaries.get("planted")), count(canaries.get("seen"))
    lines = [
        "Canaries are known leftovers planted after the return, to show a comparison can see one.",
        f"Canaries planted: {planted if planted is not None else 'unknown'}, "
        f"seen: {seen if seen is not None else 'unknown'}.",
    ]
    reason = canaries.get("reason")
    if isinstance(reason, str) and reason.strip():
        lines.append("Why the canaries do not show the comparison can see a leftover:")
        lines.append(f"> {clean(reason, MAX_CANARY_REASON_LENGTH)}")
    blind = canaries.get("blind")
    if isinstance(blind, list) and blind:
        lines.append("The comparison was blind to these, so a clean there would mean nothing:")
        for entry in blind[:MAX_NAMES]:
            if isinstance(entry, dict):
                boundary, name = (
                    clean(str(entry.get("boundary")), 80),
                    clean(str(entry.get("name")), 80),
                )
                lines.append(f"- {boundary}: `{name}`")
    if canaries.get("failure"):
        lines.append("The canary pass failed, so the comparison was not shown able to see one.")
    notes = strings(canaries.get("notes"))
    if notes:
        lines.append(f"The tool made {len(notes)} canary note(s); the job log has them.")
    return [*lines, ""]


def layer_line(result: Mapping[str, object]) -> str:
    """The Docker layer in the tool's own fixed words, or a statement that it was not read."""
    layer = result.get("docker_layer", "not read")
    if isinstance(layer, str) and LAYER.fullmatch(layer):
        return f"Docker layer: {layer}"
    return "Docker layer: not understood (the job log has it)"


def explain(reason: str) -> str | None:
    """Say in plain words what a not-proven reason means, or None for one that is not known."""
    blind = BLIND.match(reason)
    if blind:
        return (
            "The comparison was blind to a canary it was shown "
            f"(`{clean(blind.group('boundary'), 80)}`: `{clean(blind.group('name'), 80)}`), "
            "so a clean answer would have meant nothing."
        )
    if reason.startswith("package world moved: "):
        return (
            "The package repository changed between the two containers, so the control holds "
            "a newer package than the returned container; the release was not shown to leave it."
        )
    if "was not quiet" in reason:
        return "A container did not go quiet before it was captured, so it was not read as it was."
    if "had not settled" in reason:
        return "systemd in a container had not finished starting, so nothing was captured."
    if "canary" in reason or "planting" in reason:
        return (
            "The canary pass could not be done, so the comparison was not shown able to see "
            "a leftover."
        )
    if "skipped role" in reason:
        return "The newer release changes a role the container cannot run."
    return None


def understood(result: Mapping[str, object]) -> bool:
    """Return True when the verdict is one the tool prints and the result agrees with it.

    A clean verdict that lists a difference, or that has a canary not seen, contradicts itself.
    """
    verdict = result.get("verdict")
    if verdict not in VERDICTS:
        return False
    if verdict in (CLEAN, CLEAN_NOTHING_CHANGED):
        return (
            not strings(result.get("differences"))
            and not canary_trouble(result)
            and class_value(result) is None
        )
    return True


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
        reason_lines = reason.splitlines() or [reason]
        plain = explain(reason_lines[0])
        shown = [
            clean(redact(line, result), MAX_REASON_LENGTH)
            for line in reason_lines[:MAX_REASON_LINES]
        ]
        more = len(reason_lines) - len(shown)
        return [
            "Nothing was proven." + (f" {plain}" if plain else ""),
            "The reason, as the tool printed it:",
            "",
            "```text",
            *shown,
            "```",
            *([f"and {more} more lines (the job log has them)"] if more > 0 else []),
            "",
        ]
    if verdict == CLEAN_NOTHING_CHANGED:
        return [
            "The pair changed nothing on this host, so nothing was proven tonight.",
            "A pair that changes a task is the one that says whether a return is clean.",
            "",
        ]
    return [
        "The returned container had no difference from the control in what this capture reads.",
        "",
    ]


def number(value: object) -> float | None:
    """Return a JSON number that is finite and not negative, or None for anything else."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value) if math.isfinite(value) and value >= 0 else None


def class_value(result: Mapping[str, object]) -> str | None:
    """Return the failure class the result names when it names one other than `none`."""
    value = result.get("failure_class")
    if value is None or value == CLASS_NONE:
        return None
    return value if isinstance(value, str) else repr(value)


def class_lines(result: Mapping[str, object]) -> list[str]:
    """The failure class and its kind in plain words, with the rule that it excuses nothing.

    A class this summary does not know is shown as the tool wrote it, never dropped.
    """
    value = class_value(result)
    if value is None:
        return []
    shown = clean(value, MAX_CLASS_LENGTH)
    meaning = CLASS_WORDS.get(value)
    line = f"Failure class: **{shown}**" + (
        f" ({meaning})" if meaning else " (a class this summary does not know, shown as written)"
    )
    lines = [line]
    if value == "infrastructure":
        kind = result.get("infrastructure")
        if isinstance(kind, str) and kind:
            plain = KIND_WORDS.get(kind)
            lines.append(
                f"Kind of trouble: **{clean(kind, MAX_CLASS_LENGTH)}**"
                + (
                    f" ({plain})"
                    if plain
                    else " (a kind this summary does not know, shown as written)"
                )
            )
        else:
            lines.append("Kind of trouble: not given")
    return [*lines, CLASS_RULE, ""]


def resource_lines(result: Mapping[str, object]) -> list[str]:
    """The runner's disk and the image pull, as numbers the tool measured."""
    lines: list[str] = []
    resources = result.get("resources")
    if isinstance(resources, dict):
        lowest, floor = (
            number(resources.get("lowest_disk_free_mib")),
            number(resources.get("floor_mib")),
        )
        if lowest is not None:
            watched = f"the floor was {floor:g} MiB" if floor else "the floor was not watched"
            lines.append(f"Runner disk: lowest free {lowest:g} MiB ({watched}).")
    pull = result.get("image_pull")
    if isinstance(pull, dict):
        seconds = number(pull.get("seconds"))
        if seconds is not None:
            present = pull.get("was_present")
            how = "the image was already there" if present is True else "the image was pulled"
            lines.append(f"Image pull: {seconds:g} seconds ({how}).")
    return [*lines, ""] if lines else []


def ran(result: Mapping[str, object], pair: tuple[str, str] | None) -> str:
    """The pair this leg ran: from the result, else the one the workflow chose, else unknown."""
    text = pair_text(result.get("older"), result.get("newer"))
    if text == UNKNOWN_PAIR and pair is not None:
        return pair_text(*pair)
    return text


def pair_text(older: object, newer: object) -> str:
    """The pair as `older -> newer -> older` from commit ids only; anything else is unknown."""
    if (
        isinstance(older, str)
        and isinstance(newer, str)
        and COMMIT.fullmatch(older)
        and COMMIT.fullmatch(newer)
    ):
        return f"{older[:8]} -> {newer[:8]} -> {older[:8]}"
    return UNKNOWN_PAIR


def proved(verdict: str) -> str:
    """One plain line: what the leg proved that night."""
    return {
        CLEAN: "the return left no difference from the control in what was captured.",
        LEFTOVER: "a leftover was found.",
    }.get(verdict, "nothing.")


def standing(result: Mapping[str, object] | None) -> str:
    """What the leg stood at: one of STANDINGS, `no result` when there is no result to read."""
    if result is None:
        return STAND_NO_RESULT
    if not understood(result):
        return STAND_NOT_UNDERSTOOD
    return {
        CLEAN: STAND_CLEAN,
        LEFTOVER: STAND_LEFTOVER,
        CLEAN_NOTHING_CHANGED: STAND_NOTHING_CHANGED,
    }.get(str(result.get("verdict")), STAND_NOT_PROVEN)


def render(result: Mapping[str, object], pair: tuple[str, str] | None = None) -> str:
    """The summary, as Markdown, for a result read from result.json."""
    stood = standing(result)
    lines = [HEADING if stood in PROVING else HEADING_NOTHING, ""]
    verdict = result.get("verdict")
    if not isinstance(verdict, str) or stood == STAND_NOT_UNDERSTOOD:
        written = class_value(result)
        lines += [
            f"Result: **{NOT_UNDERSTOOD}**",
            "Proved that night: nothing.",
            *(
                [f"Failure class as written: **{clean(written, MAX_CLASS_LENGTH)}**"]
                if written
                else []
            ),
            f"Commits: older -> newer -> older again: `{ran(result, pair)}`",
            "",
            *red(
                "The result file has a verdict this summary does not know, or one that its own",
                "lists contradict, so it says nothing about the host playbook.",
                "The job log has the tool's own output.",
            ),
        ]
        return "\n".join(lines) + "\n"
    lines.append(f"Result: **{verdict}**")
    lines.append(f"Proved that night: {proved(verdict)}")
    lines.append(f"Commits: older -> newer -> older again: `{ran(result, pair)}`")
    lines.append(f"Complete captures compared: {result.get('captures_compared', 0)} of 4")
    lines.append(layer_line(result))
    lines += resource_lines(result) or [""]
    lines += class_lines(result)
    lines += verdict_lines(verdict, result)
    lines += canary_lines(result)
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


def missing(why: str, pair: tuple[str, str] | None = None) -> str:
    """The summary when there is no result to read: the run stopped before it wrote one."""
    named_pair = pair_text(*pair) if pair is not None else UNKNOWN_PAIR
    return (
        f"{HEADING_NOTHING}\n\n"
        f"Result: **no result** ({why}).\n"
        "Proved that night: nothing.\n"
        f"Commits: older -> newer -> older again: `{named_pair}`\n\n"
        "The tool refused or stopped before it wrote its result. The job log says why.\n"
    )


def commit_id(text: str) -> str:
    """An argparse type: a commit id, or empty (the pair step did not run)."""
    if text and not COMMIT.fullmatch(text):
        raise argparse.ArgumentTypeError("not a commit id")
    return text


def parser() -> argparse.ArgumentParser:
    """The command line."""
    found = argparse.ArgumentParser(prog="host_roundtrip_summary.py", add_help=False)
    found.add_argument("result", type=Path)
    found.add_argument("--older", type=commit_id, default="")
    found.add_argument("--newer", type=commit_id, default="")
    found.add_argument("--annotate", action="store_true")
    found.add_argument("--proof", type=Path)
    return found


def arguments(argv: Sequence[str]) -> argparse.Namespace | None:
    """Return the parsed command line, or None when it is malformed (argparse's own text muted)."""
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            found = parser().parse_args(list(argv))
    except SystemExit:
        return None
    if bool(found.older) != bool(found.newer):
        return None
    return found


def load(path: Path) -> tuple[dict[str, object] | None, str]:
    """Return (the result, ``) or (None, why there is none)."""
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None, "no result file"
    except (OSError, ValueError):
        return None, "the result file could not be read"
    if not isinstance(loaded, dict):
        return None, "the result file is not a result"
    return loaded, ""


def tested_notice(stood: str, older: str, newer: str) -> str:
    """The notice that names the pair this leg proved, or nothing when the ids are not full."""
    if not (FULL_COMMIT.fullmatch(older) and FULL_COMMIT.fullmatch(newer)):
        return ""
    return f"::notice title={TESTED_TITLE}::standing={stood} older={older} newer={newer}\n"


def write_proof(path: Path, stood: str) -> None:
    """Write what the leg stood at and whether that proved something, for the leg count."""
    path.parent.mkdir(parents=True, exist_ok=True)
    body = {"standing": stood, "proved": stood in PROVING}
    path.write_text(json.dumps(body, sort_keys=True) + "\n", encoding="utf-8")


def main(argv: Sequence[str]) -> int:
    """Print the summary of the result file named on the command line.

    Exit 0 for a result with a known verdict (the job's own status is the tool's), 1 for no
    result or one it does not understand, 2 for the wrong arguments. With --annotate only the
    notice for a leg that proved nothing is printed; with --proof the standing is written too.
    """
    options = arguments(argv)
    if options is None:
        sys.stderr.write(
            "usage: host_roundtrip_summary.py RESULT_JSON [--older ID --newer ID] "
            "[--annotate] [--proof PATH]\n"
        )
        return 2
    pair = (options.older, options.newer) if options.older else None
    loaded, why = load(options.result)
    stood = standing(loaded)
    if options.proof is not None:
        write_proof(options.proof, stood)
    if options.annotate:
        if stood == STAND_NOTHING_CHANGED:
            sys.stdout.write(NOTICE + "\n")
        if stood in TESTED_STANDINGS and pair is not None:
            sys.stdout.write(tested_notice(stood, *pair))
    elif loaded is None:
        sys.stdout.write(missing(why, pair))
    else:
        sys.stdout.write(render(loaded, pair))
    return 0 if loaded is not None and understood(loaded) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
