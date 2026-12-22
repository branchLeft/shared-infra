"""Tests for make_push_key.py: the ops1 request-signing key is made on the host, never carried."""

from __future__ import annotations

import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import make_push_key as tool

# RFC 8032 section 7.1, test 1: the seed and the public key of the empty message.
RFC_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
RFC_PUBLIC = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
HERE = Path(__file__).resolve().parents[2] / "files"


class DerivePublic(unittest.TestCase):
    def test_the_rfc_8032_vector(self) -> None:
        self.assertEqual(tool.public_key(RFC_SEED).hex(), RFC_PUBLIC)


class MakeKey(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.private = self.dir / "push.key"
        self.public = self.dir / "push.pub.hex"

    def test_writes_a_32_byte_private_key_owner_only_and_its_public_half(self) -> None:
        tool.make(self.private, self.public)
        seed = self.private.read_bytes()
        self.assertEqual(len(seed), 32)
        self.assertEqual(stat.S_IMODE(self.private.stat().st_mode), 0o600)
        self.assertEqual(self.public.read_text().strip(), tool.public_key(seed).hex())

    def test_an_existing_key_with_its_public_half_is_never_replaced(self) -> None:
        self.private.write_bytes(RFC_SEED)
        self.public.write_text(RFC_PUBLIC + "\n")
        with self.assertRaisesRegex(tool.KeyRefusedError, "private_key_exists"):
            tool.make(self.private, self.public)
        self.assertEqual(self.private.read_bytes(), RFC_SEED)
        self.assertEqual(self.public.read_text(), RFC_PUBLIC + "\n")

    def test_a_key_with_no_public_half_gets_it_again_and_keeps_its_seed(self) -> None:
        self.private.write_bytes(RFC_SEED)
        tool.make(self.private, self.public)
        self.assertEqual(self.private.read_bytes(), RFC_SEED)
        self.assertEqual(self.public.read_text().strip(), RFC_PUBLIC)

    def test_a_key_of_the_wrong_length_is_refused_not_derived(self) -> None:
        self.private.write_bytes(b"short")
        with self.assertRaisesRegex(tool.KeyRefusedError, "seed_length"):
            tool.make(self.private, self.public)
        self.assertFalse(self.public.exists())

    def test_the_command_line_refuses_an_existing_key(self) -> None:
        self.private.write_bytes(RFC_SEED)
        self.public.write_text(RFC_PUBLIC + "\n")
        result = subprocess.run(  # noqa: S603 - fixed argv, the script under test, no shell
            [
                sys.executable,
                "-I",
                str(HERE / "make_push_key.py"),
                str(self.private),
                str(self.public),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.private.read_bytes(), RFC_SEED)


if __name__ == "__main__":
    unittest.main()
