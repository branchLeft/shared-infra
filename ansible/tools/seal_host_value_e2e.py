#!/usr/bin/env python3
"""Seal one made-up value for the role's Molecule test, with the real sealing program.

Molecule copies this file, seal_host_value.py and a real-log fixture into the test container and
runs it there, where the role has just made the host's key. Instead of asking GitHub for a look, it
reads the fixture (a real look log with a made-up key) and puts the host's published key in place of
the made-up one, so the sealed file is for the key the role holds. The value is read from standard
input.

    python3 seal_host_value_e2e.py NAME ACCESS FIXTURE PUBLIC_KEY_FILE OUT_DIR
"""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final

import seal_host_value as seal

# The fixture is the look of ops1, the one host the role tests on.
E2E_HOST: Final = "ops1"
MADE_UP_KEY: Final = "age1qpzry9x8gf2tvdw0s3jn54khce6muqpzry9x8gf2tvdw0s3jn54khce6mu"
RUNS: Final = json.dumps(
    [
        {
            "databaseId": 1,
            "url": "https://example.invalid/runs/1",
            "createdAt": "2026-12-20T03:00:00Z",
            "event": "workflow_dispatch",
            "headBranch": "main",
            "conclusion": "success",
        }
    ]
)


def main(argv: Sequence[str]) -> int:
    """Seal the value on standard input and print the program's message."""
    name, access, fixture, public_key_file, out_dir = argv
    key = Path(public_key_file).read_text(encoding="ascii").strip()
    log = Path(fixture).read_text(encoding="utf-8").replace(MADE_UP_KEY, key)
    value = sys.stdin.buffer.read()
    message = seal.run(
        E2E_HOST,
        name,
        access,
        lambda: value,
        lambda: True,
        runs_json=lambda: RUNS,
        log_of=lambda _run_id: log,
        sealed_dir=Path(out_dir),
        say=lambda _text: None,
    )
    print(message)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
