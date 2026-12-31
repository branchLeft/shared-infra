#!/usr/bin/python3
"""A stand-in for docker, for the role's container test. It answers the two calls the program makes.

  docker ps --quiet --no-trunc --filter ... --filter ... --filter status=running
      prints the one container identifier
  docker exec --interactive ID sh -c SCRIPT
      reads the statements on standard input, accepts them and prints nothing

It holds no database, so no statement is applied. Each exec appends one line, with no statement
text, to an exec log, so the verify play can see that the program ran. Any other call is an error.
"""

from __future__ import annotations

import sys
from pathlib import Path

CONTAINER_ID: str = "b2" * 32
EXEC_LOG: Path = Path("/var/lib/db-t1-backup-account-test/exec.log")


def main(argv: list[str]) -> int:
    if argv[:1] == ["ps"]:
        sys.stdout.write(CONTAINER_ID + "\n")
        return 0
    if (
        argv[:2] == ["exec", "--interactive"]
        and argv[2:3] == [CONTAINER_ID]
        and argv[3:5]
        == [
            "sh",
            "-c",
        ]
    ):
        sys.stdin.read()
        with EXEC_LOG.open("a", encoding="utf-8") as handle:
            handle.write("exec\n")
        return 0
    sys.stderr.write("the stand-in was called in a way the program never does\n")
    return 99


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
