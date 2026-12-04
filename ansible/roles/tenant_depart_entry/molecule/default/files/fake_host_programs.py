#!/usr/bin/python3
"""Stand-ins for systemctl, docker and the deploy slot program, for the role's container test.

One file, installed under three names; it answers by the name it is called under. It answers only
the calls the departure program makes, keeps what runs and what exists in one JSON file, applies a
removal to it, and records every call (one line of arguments) to calls.log, so the scenario can say
what reached each program and what did not. Any other call is an error, which is how a program that
runs something it should not is caught. The slot program's revoke removes the slot's register file,
as the real one does.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

RECORD = Path("/var/lib/entry-test")
STATE = RECORD / "state.json"
CALLS = RECORD / "calls.log"
SLOTS = Path("/etc/branchleft/deploy-slots")

State = dict[str, Any]


def load() -> State:
    state: State = json.loads(STATE.read_text(encoding="utf-8"))
    return state


def save(state: State) -> None:
    STATE.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")


def record(name: str, argv: list[str]) -> None:
    with CALLS.open("a", encoding="utf-8") as handle:
        handle.write(name + " " + " ".join(argv) + "\n")


def labels(argv: list[str]) -> dict[str, str]:
    found: dict[str, str] = {}
    for index, value in enumerate(argv):
        if value == "--filter":
            match = re.fullmatch(r"label=([^=]+)=(.*)", argv[index + 1])
            if match is None:
                sys.stderr.write("a filter the program never uses\n")
                raise SystemExit(99)
            found[match.group(1)] = match.group(2)
    return found


def systemctl(argv: list[str]) -> int:
    state = load()
    units = state["units"]
    match = re.fullmatch(r"branchleft-compose@([a-z0-9-]+)\.service", argv[1])
    if match is None or argv[0] not in {"is-active", "is-enabled", "stop", "disable"}:
        sys.stderr.write("the stand-in was called in a way the program never does\n")
        return 99
    unit = units.get(match.group(1))
    if argv[0] == "is-active":
        active = bool(unit and unit["active"])
        sys.stdout.write("active\n" if active else "inactive\n")
        return 0 if active else 3
    if argv[0] == "is-enabled":
        enabled = bool(unit and unit["enabled"])
        sys.stdout.write("enabled\n" if enabled else "disabled\n")
        return 0 if enabled else 1
    if unit is not None:
        unit["active" if argv[0] == "stop" else "enabled"] = False
        save(state)
    return 0


def docker(argv: list[str]) -> int:
    state = load()
    if argv[0] == "ps":
        wanted = labels(argv)
        project = wanted["com.docker.compose.project"]
        if wanted.get("com.docker.compose.project.working_dir") != f"/opt/branchleft/{project}":
            sys.stderr.write("ps must name the project and its working directory\n")
            return 99
        for identifier, slug in state["containers"].items():
            if slug == project:
                sys.stdout.write(identifier + "\n")
        return 0
    if argv[:2] == ["network", "ls"]:
        project = labels(argv)["com.docker.compose.project"]
        for identifier, (name, slug) in state["networks"].items():
            if slug == project:
                sys.stdout.write(f"{identifier} {name}\n")
        return 0
    if argv[:2] == ["network", "rm"]:
        for identifier in argv[2:]:
            del state["networks"][identifier]
        save(state)
        return 0
    if argv[:2] == ["volume", "ls"]:
        wanted_name = re.fullmatch(r"name=\^(.+)\$", argv[-1])
        if wanted_name is not None and wanted_name.group(1) in state["volumes"]:
            sys.stdout.write(wanted_name.group(1) + "\n")
        return 0
    if argv[:2] == ["volume", "rm"] and len(argv) == 3:
        state["volumes"] = [name for name in state["volumes"] if name != argv[2]]
        save(state)
        return 0
    if argv[:2] == ["rm", "--force"]:
        for identifier in argv[2:]:
            del state["containers"][identifier]
        save(state)
        return 0
    sys.stderr.write("the stand-in was called in a way the program never does\n")
    return 99


def slot_program(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] != "--revoke" or re.fullmatch(r"[a-z0-9-]+", argv[1]) is None:
        sys.stderr.write("the stand-in was called in a way the program never does\n")
        return 99
    slot = SLOTS / f"{argv[1]}.pub"
    if not slot.exists():
        sys.stderr.write("no deploy slot for this stack\n")
        return 1
    slot.unlink()
    return 0


def main(argv: list[str]) -> int:
    name = Path(sys.argv[0]).name
    record(name, argv)
    if name == "systemctl":
        return systemctl(argv)
    if name == "docker":
        return docker(argv)
    if name == "branchleft-provision-deploy-slot":
        return slot_program(argv)
    sys.stderr.write("the stand-in was installed under a name it does not know\n")
    return 99


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
