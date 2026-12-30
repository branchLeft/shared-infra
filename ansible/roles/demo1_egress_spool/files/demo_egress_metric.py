#!/usr/bin/python3 -I
"""Writes whether the demo host's egress policy is in force, as a node_exporter textfile metric.

The pinned egress program keeps the chain BRANCHLEFT-DEMO-EGRESS and jumps to it from DOCKER-USER.
This program reads the live filter table of each address family, not the unit's state, and gives
1 only when, in that family, the chain is declared, DOCKER-USER's first jump goes to it, and the
chain's last rule is a REJECT. Otherwise it gives 0. A table that cannot be read gives 0 too, so a
failed read is a 0 and not a missing series.

  write (no arguments)  Reads both families and writes the metric file atomically, to the textfile
                        directory node_exporter reads. Run by a timer, as root.

Standard library only, and no shell: each tool is run from an argv list.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Final

CHAIN: Final = "BRANCHLEFT-DEMO-EGRESS"
JUMP_FROM: Final = "DOCKER-USER"
METRIC: Final = "branchleft_demo_egress_policy_ok"
# The label each family is reported under, and the tool that reads its table.
FAMILIES: Final = (("ipv4", "iptables"), ("ipv6", "ip6tables"))
# The file demo1's exporter (node_exporter_public, the Debian package) reads. A unit test holds it
# equal to the role's textfile directory and to the package default.
OUT: Final = Path("/var/lib/prometheus/node-exporter/branchleft_demo_egress.prom")
# Seconds a tool waits for the xtables lock, so an apply that holds it is not read as a
# missing policy.
LOCK_WAIT_SECONDS: Final = "10"
# Seconds a single tool call may run before it is read as unreadable.
TIMEOUT: Final = 30
OK: Final = 0
FAILED: Final = 1

# Returns the lines of one family's filter table, or None when the table cannot be read.
Reader = Callable[[str], "list[str] | None"]


def jump_target(words: Sequence[str]) -> str | None:
    """The target of the rule's -j, or None when the rule jumps nowhere."""
    if "-j" not in words:
        return None
    at = words.index("-j")
    return words[at + 1] if at + 1 < len(words) else None


def in_force(lines: Sequence[str]) -> bool:
    """Whether one family's filter table holds the policy as the egress program builds it."""
    declared = f"-N {CHAIN}" in lines
    first_jump: str | None = None
    last_rule: list[str] = []
    for line in lines:
        words = line.split()
        if words[:2] == ["-A", JUMP_FROM] and first_jump is None:
            first_jump = jump_target(words)
        if words[:2] == ["-A", CHAIN]:
            last_rule = words
    return declared and first_jump == CHAIN and jump_target(last_rule) == "REJECT"


def read_table(tool: str) -> list[str] | None:
    """The lines of the tool's filter table, one rule or declaration to a line.

    None when the table cannot be read.
    """
    try:
        done = subprocess.run(  # noqa: S603 - an argument list, no shell, fixed programs
            [tool, "-w", LOCK_WAIT_SECONDS, "-S"],
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if done.returncode != 0:
        return None
    return [line.strip() for line in done.stdout.splitlines() if line.strip()]


def verdicts(read: Reader) -> dict[str, int]:
    """1 or 0 for each family label: 1 only when the table was read and the policy is in force."""
    result: dict[str, int] = {}
    for family, tool in FAMILIES:
        lines = read(tool)
        result[family] = 1 if lines is not None and in_force(lines) else 0
    return result


def render(values: dict[str, int]) -> str:
    """The textfile body: the help and type lines, then one sample per family."""
    lines = [
        f"# HELP {METRIC} 1 when the demo host's egress policy is in force in the address family,"
        " else 0.",
        f"# TYPE {METRIC} gauge",
    ]
    lines.extend(f'{METRIC}{{family="{family}"}} {value}' for family, value in values.items())
    return "\n".join(lines) + "\n"


def write_atomic(path: Path, text: str) -> None:
    """Replace the file in one step, so node_exporter reads either the old body or the new one."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def main(read: Reader = read_table, out: Path = OUT) -> int:
    """Read both families and write the metric; exit 1 only if the file cannot be written."""
    values = verdicts(read)
    try:
        write_atomic(out, render(values))
    except OSError as error:
        print(
            f"branchleft-demo-egress-metric: cannot write {out}: {error}",
            file=sys.stderr,
            flush=True,
        )
        return FAILED
    summary = " ".join(f"{family}={value}" for family, value in values.items())
    print(f"branchleft-demo-egress-metric: {summary}", flush=True)
    return OK


if __name__ == "__main__":
    sys.exit(main())
