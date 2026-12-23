#!/usr/bin/env python3
"""Run one command on a pseudo-terminal, typing each line of standard input as a person would.

The Molecule scenario uses it for the owner's sealing commands, which read each value from a
terminal, refuse a paste of several lines, and throw away what was typed before their prompt. So a
line is typed only when the command has said something new and is quiet again. The command's
standard output and error pass through, and the exit status is the command's. What the terminal
itself echoes, which is where a typed value would show, is written to the --screen file.

    python3 seal_on_terminal.py --screen FILE COMMAND [ARG ...]   (lines to type on standard input)
"""

from __future__ import annotations

import os
import pty
import select
import subprocess  # noqa: S404
import sys
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from typing import IO, Final

# Quiet for longer than the program's paste wait (0.3 s), so each line is taken as typed.
QUIET_SECONDS: Final = 1.0
# How long to wait for the command to say something. Some commands take a line and say nothing.
PROMPT_SECONDS: Final = 20.0
# How long the command may take to end after the last line.
END_SECONDS: Final = 60.0
SCREEN_FLAG: Final = "--screen"


class Output(threading.Thread):
    """One output stream of the command, read as it comes."""

    def __init__(self, stream: IO[bytes]) -> None:
        super().__init__(daemon=True)
        self.stream, self.seen = stream, b""
        self.start()

    def run(self) -> None:
        while chunk := os.read(self.stream.fileno(), 65536):
            self.seen += chunk


def wait_for_prompt(outputs: Sequence[Output], said_before: int) -> int:
    """Wait until the command has said something new and is quiet; return how much it has said."""
    end = time.monotonic() + PROMPT_SECONDS
    said, since = said_before, time.monotonic()
    while time.monotonic() < end:
        now = sum(len(output.seen) for output in outputs)
        if now != said:
            said, since = now, time.monotonic()
        elif said > said_before and time.monotonic() - since > QUIET_SECONDS:
            break
        time.sleep(0.05)
    return said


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
    if process.stdout is None or process.stderr is None:
        raise SystemExit(__doc__)
    outputs = [Output(process.stdout), Output(process.stderr)]
    screen, said = b"", 0
    for line in lines:
        said = wait_for_prompt(outputs, said)
        os.write(master, line.encode("utf-8") + b"\n")
        screen += screen_for(master, 0.2)
    try:
        process.wait(END_SECONDS)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        sys.stderr.write("seal_on_terminal: the command still waited for input, and was stopped\n")
    for output in outputs:
        output.join(5)
    screen += screen_for(master, 0.2)
    os.close(master)
    screen_file.write_bytes(screen)
    sys.stdout.buffer.write(outputs[0].seen)
    sys.stderr.buffer.write(outputs[1].seen)
    return int(process.returncode)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
