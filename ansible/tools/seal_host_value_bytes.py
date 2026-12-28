#!/usr/bin/env python3
"""Byte test for seal_host_value.py: a sealed value opens to its access line, then the same bytes.

It needs `age` and `age-keygen` and fails, never skips, when they are missing: CI's tool tests
have no `age`, so the role's Molecule scenario runs this program in its container, where the
role installed `age`. It reads the real-log fixture (a made-up key) given as its one argument and
swaps in a key made here. The values are made up and include bytes that are not text.

    python3 seal_host_value_bytes.py FIXTURE
"""

from __future__ import annotations

import json
import shutil
import subprocess  # noqa: S404
import sys
import tempfile
import unittest
from functools import partial
from pathlib import Path
from typing import Final

import seal_host_value as seal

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
VALUES: Final = (
    b"line one\n  line two with trailing spaces  \n\nlast line without newline\xff",
    b"\x00\x01\xfe\xff binary start",
    b"one line, trailing newline\n",
    b"x",
)
FIXTURE: Path


def fixed_log(log: str, _run_id: int) -> str:
    """The same log for any run."""
    return log


def run_tool(argv: list[str], data: bytes | None = None) -> bytes:
    """Run a tool that must exist, and return its standard output."""
    return subprocess.run(  # noqa: S603
        argv, input=data, check=True, capture_output=True
    ).stdout


class ByteTests(unittest.TestCase):
    """Each value round-trips byte for byte behind its access word, for both access words."""

    def test_values_round_trip_behind_their_access_word(self) -> None:
        for access in sorted(seal.ACCESS):
            for index, value in enumerate(VALUES):
                with self.subTest(access=access, index=index):
                    tmp = Path(tempfile.mkdtemp())
                    self.addCleanup(shutil.rmtree, tmp, True)
                    identity = tmp / "identity.txt"
                    run_tool(["age-keygen", "-o", str(identity)])
                    pub = run_tool(["age-keygen", "-y", str(identity)]).decode("ascii").strip()
                    log = FIXTURE.read_text(encoding="utf-8").replace(MADE_UP_KEY, pub)
                    message = seal.run(
                        "ops1",
                        "db-pass",
                        access,
                        partial(bytes, value),
                        partial(bool, 1),
                        runs_json=partial(str, RUNS),
                        log_of=partial(fixed_log, log),
                        sealed_dir=tmp / "sealed",
                        say=lambda _text: None,
                    )
                    self.assertIn(f"{len(value)} bytes", message)
                    plain = run_tool(
                        ["age", "-d", "-i", str(identity), str(tmp / "sealed" / "db-pass.age")]
                    )
                    self.assertEqual(
                        plain, f"branchleft-sealed-v1 access={access}\n".encode() + value
                    )


if __name__ == "__main__":
    FIXTURE = Path(sys.argv.pop(1))
    unittest.main()
