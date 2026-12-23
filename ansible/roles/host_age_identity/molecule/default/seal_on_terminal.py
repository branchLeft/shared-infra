#!/usr/bin/env python3
"""Run one command on a pseudo-terminal, typing each line of standard input as a person would.

The Molecule scenario uses it for the owner's sealing commands, which read each value from a
terminal and refuse a paste of several lines. Each line is typed after a pause, so the program sees
one line at a time. The command's standard output and error pass through, and the exit status is the
command's. What the terminal itself echoes, which is where a typed value would show, is written to
the --screen file.

    python3 seal_on_terminal.py --screen FILE COMMAND [ARG ...]   (lines to type on standard input)
"""

from __future__ import annotations

import os
import pty
import select
import subprocess  # noqa: S404
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Final

# Longer than the program's paste wait (0.3 s), so each line is taken as typed, never as a paste.
PAUSE_SECONDS: Final = 1.5
SCREEN_FLAG: Final = "--screen"


def screen_for(master: int, seconds: float) -> bytes:
    """What the terminal echoes until it has been quiet for this many seconds."""
    seen = b""
    while select.select([master], [], [], seconds)[0]:
        try:
            chunk = os.read(master, 65536)
        except OSError:  # the command has closed the terminal
            break
        if not chunk:
            break
        seen += chunk
    return seen


def main(argv: Sequence[str]) -> int:
    """Run the command on a terminal, type the lines, and return the command's status.

    Raises:
        SystemExit: when the call does not start with --screen FILE and a command.
    """
    if len(argv) < 3 or argv[0] != SCREEN_FLAG:  # noqa: PLR2004
        raise SystemExit(__doc__)
    screen_file, command = Path(argv[1]), list(argv[2:])
    lines = sys.stdin.read().split("\n")[:-1]
    master, slave = pty.openpty()
    try:
        process = subprocess.Popen(  # noqa: S603
            command,
            stdin=slave,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    finally:
        os.close(slave)
    time.sleep(PAUSE_SECONDS)
    screen = b""
    for line in lines:
        os.write(master, line.encode("utf-8") + b"\n")
        time.sleep(PAUSE_SECONDS)
        screen += screen_for(master, 0.2)
    out, err = process.communicate()
    os.close(master)
    screen_file.write_bytes(screen)
    sys.stdout.buffer.write(out)
    sys.stderr.buffer.write(err)
    return int(process.returncode)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
