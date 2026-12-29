#!/usr/bin/env python3
"""Byte test for seal_host_value.py: a sealed value opens to its access line, then the same bytes.

It needs `age` and `age-keygen` and fails, never skips, when they are missing: CI's tool tests
have no `age`, so the role's Molecule scenario runs this program in its container, where the
role installed `age`. It makes a key here, writes its public half as the recipient of a temporary
folder, seals each value with the real program's run() (armored, through the real `age`), and opens
the armor with `age -d`. The values are made up and include bytes that are not text.

    python3 seal_host_value_bytes.py
"""

from __future__ import annotations

import shutil
import subprocess  # noqa: S404
import tempfile
import unittest
from functools import partial
from pathlib import Path
from typing import Final

import seal_host_value as seal

VALUES: Final = (
    b"line one\n  line two with trailing spaces  \n\nlast line without newline\xff",
    b"\x00\x01\xfe\xff binary start",
    b"one line, trailing newline\n",
    b"x",
)


def _the_value(data: bytes, _item: seal.Item) -> bytes:
    """The value to seal, whatever item is asked for: this test seals one value at a time."""
    return data


def run_tool(argv: list[str]) -> bytes:
    """Run a tool that must exist, and return its standard output."""
    return subprocess.run(  # noqa: S603
        argv, check=True, capture_output=True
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
                    run_tool(["age-keygen", "-pq", "-o", str(identity)])
                    pub = run_tool(["age-keygen", "-y", str(identity)]).decode("ascii").strip()
                    folder = tmp / "sealed"
                    folder.mkdir()
                    (folder / seal.RECIPIENT_FILE).write_bytes((pub + "\n").encode("ascii"))
                    sealed = seal.run(
                        "ops1",
                        [seal.Item("db-pass", access)],
                        partial(_the_value, value),
                        partial(bool, 1),
                        sealed_dir=folder,
                        version=lambda: "bytes-test",
                        say=lambda _text: None,
                    )
                    armored = tmp / "db-pass.armored"
                    armored.write_bytes(sealed[0].armored)
                    plain = run_tool(["age", "-d", "-i", str(identity), str(armored)])
                    self.assertEqual(
                        plain, f"branchleft-sealed-v1 access={access}\n".encode() + value
                    )


if __name__ == "__main__":
    unittest.main()
