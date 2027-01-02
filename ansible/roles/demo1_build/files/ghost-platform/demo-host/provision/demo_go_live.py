#!/usr/bin/env python3
"""The demo host's go-live step: refuse to open the demo to visitors while any
test stand-in is loaded by the broker, while any slot's rendered configuration
names no production verdict source, or while the clock is unsynchronised.

Usage: demo_go_live.py --broker-url URL --caddyfile SRC --install DEST

"Opening" means placing the rendered Caddyfile where the edge reads it. The
check runs first and nothing is written on a refusal. See demo_go_live.md.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.request
from typing import Callable, Sequence

from render_demo_edge import DEMO_EDGE_ADDR, render_slot_snippet, write_generated_file
from render_slot_sudoers import SLOT_NAMES

STATUS_TIMEOUT_SECONDS = 5

# The live Caddyfile's mode: 0644, as the role's candidate copy is (_open.yml), so uid 65532 can read it.
LIVE_CADDYFILE_MODE = 0o644

# The broker's per-slot answer to "does this slot's rendered configuration name
# the production verdict source" (services/broker/src/verdictSourceReport.ts).
# Only a JSON `true` passes.
VERDICT_KEY = "productionVerdictSource"


class GoLiveRefused(Exception):
    """The demo must not be opened; the message says why, in one line."""


# With --own-trial-only the production verdict source is not required; every other
# check still runs over every slot, and the finished configuration must route no slot
# but the ones named: one to seven different slots of the table, or `none` (a front door
# that refuses every trial request).
OWN_TRIAL_FLAG = "--own-trial-only"
OWN_TRIAL_NONE = "none"
OWN_TRIAL_MAX_SLOTS = 7
# The gate's address, as render_demo_site.GATE_UPSTREAM: the only reverse proxy the
# configuration may name outside a slot snippet.
GATE_UPSTREAM = f"{DEMO_EDGE_ADDR}:8080"


def fetch_status(broker_url: str, slot: str) -> object:
    url = f"{broker_url.rstrip('/')}/status/{slot}"
    with urllib.request.urlopen(url, timeout=STATUS_TIMEOUT_SECONDS) as response:  # noqa: S310
        return json.loads(response.read())


def clock_is_synchronised() -> bool:
    """True only when `timedatectl` runs, exits 0 and prints exactly `yes`.
    A missing or hung `timedatectl` is "not synchronised", never an error
    that could be mistaken for a pass."""
    try:
        result = subprocess.run(
            ["timedatectl", "show", "-p", "NTPSynchronized", "--value"],
            capture_output=True, text=True, timeout=10, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0 and result.stdout.strip() == "yes"

def _clean(name: str) -> str:
    """A broker-supplied name made safe to echo: every character that is not
    printable (newline, carriage return, other control and line-separator
    characters) is written as a \\xNN escape, so a name cannot start a line."""
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in name)


def _read_status(
    broker_url: str,
    slot: str,
    fetch: Callable[[str, str], object],
    reasons: list[str],
) -> dict | None:
    """One slot's status as an object, or None after adding the reason it could
    not be read as one to `reasons`. A slot is never skipped without a reason."""
    try:
        status = fetch(broker_url, slot)
    except Exception as error:  # any failure to read is a refusal
        reasons.append(f"slot {slot}: broker status unreadable ({type(error).__name__})")
        return None
    if not isinstance(status, dict):
        reasons.append(f"slot {slot}: broker status is not an object")
        return None
    return status


def verdict_source_reasons(slot: str, status: dict) -> list[str]:
    """Why one slot's status does not show a production verdict source, or an
    empty list when it does. Fails closed: the field must be present and exactly
    `true`; absent, `false`, a string and `1` are each a refusal, so a broker
    that does not report it cannot let a demo with no scanner open."""
    if VERDICT_KEY not in status:
        return [f"slot {slot}: broker status carries no {VERDICT_KEY}"]
    if status[VERDICT_KEY] is not True:
        return [f"slot {slot}: no production verdict source is rendered (uploads would scan nothing)"]
    return []


def check_verdict_source(
    broker_url: str,
    slots: Sequence[str] = SLOT_NAMES,
    fetch: Callable[[str, str], object] = None,  # type: ignore[assignment]
) -> None:
    """Refuses unless every slot's status reports a production verdict source.
    This is the check the go-live step and the checkpoint evidence share
    (`demo_verdict_evidence.py`). Every offending slot is named in one refusal."""
    fetch = fetch or fetch_status
    if not slots:
        raise GoLiveRefused("no slots to check, so nothing was verified")
    reasons: list[str] = []
    for slot in slots:
        status = _read_status(broker_url, slot, fetch, reasons)
        if status is None:
            continue
        reasons.extend(verdict_source_reasons(slot, status))
    if reasons:
        raise GoLiveRefused("; ".join(reasons))


def check_seams(
    broker_url: str,
    slots: Sequence[str] = SLOT_NAMES,
    fetch: Callable[[str, str], object] = None,  # type: ignore[assignment]
    *,
    require_verdict: bool = True,
) -> None:
    """Refuses unless every slot's status reports both seam lists present and
    empty, and a production verdict source. Fails closed: an unreachable
    broker, a body that is not an object, or a list or the verdict field that
    is missing is a refusal, never an assumption of clean. Every offending
    slot is reported in the one refusal, so a single run names every stand-in.
    With `require_verdict=False` (the own-trial door only) the verdict source
    is not checked; nothing else is relaxed."""
    fetch = fetch or fetch_status
    reasons: list[str] = []
    if not slots:
        raise GoLiveRefused("no slots to check, so nothing was verified")
    for slot in slots:
        status = _read_status(broker_url, slot, fetch, reasons)
        if status is None:
            continue
        for key, why in (("notReal", "test stand-in loaded"), ("interim", "interim module loaded")):
            names = status.get(key)
            if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
                reasons.append(f"slot {slot}: broker status carries no usable {key} list")
            elif names:
                reasons.append(f"slot {slot}: {why}: {', '.join(_clean(n) for n in sorted(names))}")
        if require_verdict:
            reasons.extend(verdict_source_reasons(slot, status))
    if reasons:
        raise GoLiveRefused("; ".join(reasons))


_SNIPPET_HEADER = re.compile(r"\(slot(\d+)-upstream\) \{")
_SLOT_IMPORT = re.compile(r"import slot(\d+)-upstream")
_FRONT_MATCH = re.compile(r"@frontSlot(\d+) header X-Demo-Slot (\d+)")
_SLOT_WORD = re.compile(r"slot\d|demo[-_]slot", re.IGNORECASE)
# Lines that name a slot without routing one: a per-slot host matcher and its handle,
# the front door's handle, and the removal or copy of the trial header.
_NO_ROUTE = re.compile(
    r"@slot\d+ host \S+"
    r"|handle @(?:frontSlot|slot)\d+ \{"
    r"|request_header -X[-_]Demo[-_]Slot"
    r"|copy_headers X-Demo-Slot"
)
# The directives the renderers write outside a slot snippet (render_demo_site: the
# gate's routes, the refusals, the policy, the per-slot host matcher and the front
# door). A directive named elsewhere is refused by name.
RENDERED_DIRECTIVES = frozenset({
    "abort", "admin", "copy_headers", "defer", "dns", "forward_auth", "handle", "handle_errors",
    "header", "import", "max_size", "method", "not", "path", "path_regexp", "propagation_delay", "redir",
    "request_body", "request_header", "respond", "reverse_proxy", "route", "set", "tls", "uri", "vars_regexp",
})
# The one `set` the renderer writes: a request's own body, put back after it was read.
SET_BODY = "set {http.request.body}"
ENV_PLACEHOLDER = "{$"


def _unplaced(number: int, why: str) -> GoLiveRefused:
    return GoLiveRefused(f"the configuration cannot be read: line {number} {why}")


def _read_outside_snippet(number: int, line: str, routed: set[str]) -> None:
    """One line outside every slot snippet. It is a route, a line that routes nothing,
    or a refusal naming what it is. Nothing here lets a line reach a slot unread."""
    if ENV_PLACEHOLDER in line:
        raise _unplaced(number, "holds an environment placeholder, which is not read")
    if line in ("{", "}") or _NO_ROUTE.fullmatch(line):
        return
    if line.startswith("@frontSlot"):
        match = _FRONT_MATCH.fullmatch(line)
        if match is None:
            raise _unplaced(number, "is a front-door match in a form the reader does not place")
        named, value = match.group(1), match.group(2)
        if named != value or named not in SLOT_NAMES:
            raise _unplaced(number, f"matches slot {named} on the header value {value}")
        routed.add(named)
        return
    if line.startswith("import "):
        imported = _SLOT_IMPORT.fullmatch(line)
        if imported is None:
            raise _unplaced(number, f"imports {line.split()[1]}, which is not a slot upstream")
        if imported.group(1) not in SLOT_NAMES:
            raise _unplaced(number, f"imports slot{imported.group(1)}-upstream, not in the slot table")
        routed.add(imported.group(1))
        return
    first = line.split()[0]
    if not (line.startswith((">", "+", "@", "*.")) or first in RENDERED_DIRECTIVES):
        raise _unplaced(number, f"names directive {first}, which the renderer does not write")
    if first == "set" and line != SET_BODY:
        raise _unplaced(number, "sets a request body to something other than itself")
    if first in ("reverse_proxy", "forward_auth"):
        args = line.split()
        target = args[1] if len(args) > 1 else ""
        if target != GATE_UPSTREAM:
            raise _unplaced(number, f"{first} to {target or 'nothing'} is not the gate's address")
    if _SLOT_WORD.search(line):
        raise _unplaced(number, "names a slot or the trial header in a form the reader does not place")


def routed_slots(caddyfile: str) -> frozenset[str]:
    """The slots the finished configuration routes, read from its text. Every slot
    snippet must be exactly what render_slot_snippet writes for its slot (comments
    included), so a snippet cannot point at another slot's ports. Outside the
    snippets a line may hold only the forms the renderers write: a route is an
    `import slotN-upstream`, or a front-door match `@frontSlotN header X-Demo-Slot N`
    whose header value is the same N. A line naming another directive, an
    environment placeholder, a reverse proxy or forward_auth to anything but the gate,
    or a slot or trial header in another form is refused with its line number (never
    its text), as is any unbalanced brace. Comments outside the snippets route nothing."""
    lines = caddyfile.splitlines()
    routed: set[str] = set()
    snippets: set[str] = set()
    depth = 0
    index = 0
    while index < len(lines):
        raw = lines[index]
        number = index + 1
        index += 1
        line = " ".join(raw.split())
        if not line or line.startswith("#"):
            continue
        if depth == 0 and (header := _SNIPPET_HEADER.fullmatch(line)):
            slot = header.group(1)
            if slot not in SLOT_NAMES:
                raise _unplaced(number, f"defines snippet slot{slot}-upstream, not in the slot table")
            if slot in snippets:
                raise _unplaced(number, f"defines snippet slot{slot}-upstream twice")
            snippets.add(slot)
            block = [raw.rstrip()]
            open_braces = 1
            while open_braces > 0:
                if index >= len(lines):
                    raise GoLiveRefused("the configuration cannot be read: its braces do not balance")
                body = lines[index].rstrip()
                index += 1
                block.append(body)
                open_braces += body.count("{") - body.count("}")
            if "\n".join(block) != render_slot_snippet(slot):
                raise _unplaced(number, f"snippet slot{slot}-upstream is not the one the renderer writes")
            continue
        _read_outside_snippet(number, line, routed)
        depth += line.count("{") - line.count("}")
        if depth < 0:
            raise _unplaced(number, "closes a brace that is not open")
    if depth != 0:
        raise GoLiveRefused("the configuration cannot be read: its braces do not balance")
    return frozenset(routed)


def check_routes(caddyfile: str, named: tuple[str, ...]) -> None:
    """Refuses unless the finished configuration routes no slot outside `named`. It is
    the configuration's own routes that are compared, not the list the option gave."""
    extra = sorted(routed_slots(caddyfile) - set(named), key=int)
    if extra:
        allowed = ", ".join(named) if named else OWN_TRIAL_NONE
        raise GoLiveRefused(
            f"the configuration routes slot {', '.join(extra)}, which {OWN_TRIAL_FLAG} does not name (named: {allowed})"
        )


def go_live(
    broker_url: str,
    caddyfile_src: str,
    install_path: str,
    *,
    fetch: Callable[[str, str], object] | None = None,
    clock: Callable[[], bool] | None = None,
    own_trial: tuple[str, ...] | None = None,
) -> None:
    # Resolved at call time, so a caller (or a test) that replaces the module's
    # own reader is honoured. With an own-trial door, only the verdict-source
    # condition is skipped; the routes are read before anything is installed.
    check_seams(
        broker_url,
        fetch=fetch or fetch_status,
        require_verdict=own_trial is None,
    )
    if not (clock or clock_is_synchronised)():
        raise GoLiveRefused("the host clock is not synchronised (gate cookies and break-glass tokens expire)")
    with open(caddyfile_src, encoding="utf-8") as handle:
        content = handle.read()
    if own_trial is not None:
        check_routes(content, own_trial)
    # Caddy runs as uid 65532 and reads this file through a bind mount, so it must be
    # world-readable. It holds no secret: the DNS token is read at run time, never written here.
    write_generated_file(install_path, content, mode=LIVE_CADDYFILE_MODE)


def own_trial_slots(values: list[str] | None) -> tuple[str, ...] | None:
    """The slots named with --own-trial-only: None when the flag is absent; `()` for
    `none`; else one to seven different known slot numbers. Anything else is a refusal."""
    if values is None:
        return None
    if values == [OWN_TRIAL_NONE]:
        return ()
    if OWN_TRIAL_NONE in values:
        raise GoLiveRefused(f"{OWN_TRIAL_FLAG}: {OWN_TRIAL_NONE} stands alone, not with a slot number")
    if not 1 <= len(values) <= OWN_TRIAL_MAX_SLOTS:
        raise GoLiveRefused(
            f"{OWN_TRIAL_FLAG} takes one to seven different slot numbers, or {OWN_TRIAL_NONE}; got {len(values)} values"
        )
    for value in values:
        if value not in SLOT_NAMES:
            raise GoLiveRefused(f"{OWN_TRIAL_FLAG}: slot {_clean(value)} is not one of {', '.join(SLOT_NAMES)}")
    if len(set(values)) != len(values):
        raise GoLiveRefused(f"{OWN_TRIAL_FLAG} names a slot twice")
    return tuple(values)


def own_trial_line(named: tuple[str, ...]) -> str:
    """The one line printed on an own-trial success."""
    if not named:
        return (
            "demo open for no slot (own trial): the front door refuses every trial request, "
            "so no trial is routed"
        )
    if len(named) == 1:
        return (
            f"demo open for slot {named[0]} only (own trial): no picture check stands behind it, "
            "because uploads are refused for it"
        )
    names = f"{', '.join(named[:-1])} and {named[-1]}"
    return (
        f"demo open for slots {names} only (own trial): no picture check stands behind them, "
        "because uploads are refused for them"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--broker-url", required=True)
    parser.add_argument("--caddyfile", required=True)
    parser.add_argument("--install", required=True)
    parser.add_argument(
        OWN_TRIAL_FLAG, nargs="*", default=None, metavar="SLOT",
        help="open the demo for one to seven different slots (our own trials) without the production "
             f"verdict source check, or `{OWN_TRIAL_NONE}` for a front door that refuses every trial",
    )
    args = parser.parse_args(argv)
    own: tuple[str, ...] | None = None
    try:
        own = own_trial_slots(args.own_trial_only)
        go_live(args.broker_url, args.caddyfile, args.install, own_trial=own)
    except GoLiveRefused as refusal:
        print(f"REFUSED: {refusal}", file=sys.stderr)
        return 1
    if own is not None:
        print(own_trial_line(own))
        return 0
    print(f"demo opened: {os.path.abspath(args.install)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
