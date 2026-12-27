"""Unit tests for provisioning_controller_host_broker_key: the promotion controller's broker key.

The controller signs its requests to the demo broker with an Ed25519 key that it reads as 32 raw
bytes (promotionConfig.ts: brokerKeyFile, "32 raw bytes"). This module makes that key once, on the
host, root-only, and never again. Each test uses a throwaway key in a temporary directory; no real
key is read. The public half is checked against the `cryptography` package.

Sabotage controls, each red when its guard is removed: test_an_existing_key_is_never_replaced,
test_a_key_that_has_gone_is_not_made_again (the refusal), test_the_key_is_0400_raw_32_bytes (the
form and mode), test_check_mode_writes_nothing.
"""

import base64
import os
import stat
import tempfile
import unittest
from pathlib import Path

import provisioning_controller_host_broker_key as broker_key
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _public_of(seed: bytes) -> bytes:
    return (
        Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )


class BrokerKeyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.root = Path(self._dir.name)
        self.key = self.root / "broker-signing-key"
        self.public = self.root / "broker-signing-key.pub"

    def test_a_new_key_is_0400_raw_32_bytes_and_its_public_half_is_written(self) -> None:
        outcome = broker_key.ensure_key(str(self.key), str(self.public), check_mode=False)
        self.assertTrue(outcome.changed)
        seed = self.key.read_bytes()
        self.assertEqual(len(seed), 32)
        self.assertEqual(stat.S_IMODE(self.key.stat().st_mode), 0o400)
        expected = base64.b64encode(_public_of(seed)).decode("ascii")
        self.assertEqual(outcome.public_key, expected)
        self.assertEqual(self.public.read_text(encoding="ascii"), expected + "\n")
        self.assertEqual(stat.S_IMODE(self.public.stat().st_mode), 0o444)

    def test_an_existing_key_is_never_replaced(self) -> None:
        broker_key.ensure_key(str(self.key), str(self.public), check_mode=False)
        before = self.key.read_bytes()
        outcome = broker_key.ensure_key(str(self.key), str(self.public), check_mode=False)
        self.assertFalse(outcome.changed)
        self.assertEqual(self.key.read_bytes(), before)

    def test_a_key_that_has_gone_is_not_made_again(self) -> None:
        broker_key.ensure_key(str(self.key), str(self.public), check_mode=False)
        self.key.unlink()
        with self.assertRaises(broker_key.RefusalError) as refused:
            broker_key.ensure_key(str(self.key), str(self.public), check_mode=False)
        self.assertEqual(refused.exception.code, "E-KEY-LOST")
        self.assertFalse(self.key.exists())

    def test_a_file_that_is_not_32_bytes_is_refused_without_its_bytes(self) -> None:
        self.key.write_bytes(b"not a key")
        self.key.chmod(0o400)
        with self.assertRaises(broker_key.RefusalError) as refused:
            broker_key.ensure_key(str(self.key), str(self.public), check_mode=False)
        self.assertEqual(refused.exception.code, "E-KEY-FORM")
        self.assertNotIn("not a key", str(refused.exception))

    def test_a_wider_mode_is_narrowed_to_0400_and_the_bytes_are_kept(self) -> None:
        seed = os.urandom(32)
        self.key.write_bytes(seed)
        self.key.chmod(0o644)
        outcome = broker_key.ensure_key(str(self.key), str(self.public), check_mode=False)
        self.assertTrue(outcome.changed)
        self.assertEqual(stat.S_IMODE(self.key.stat().st_mode), 0o400)
        self.assertEqual(self.key.read_bytes(), seed)

    def test_check_mode_writes_nothing(self) -> None:
        outcome = broker_key.ensure_key(str(self.key), str(self.public), check_mode=True)
        self.assertTrue(outcome.changed)
        self.assertFalse(self.key.exists())
        self.assertFalse(self.public.exists())

    def test_the_public_half_is_rewritten_when_it_differs(self) -> None:
        broker_key.ensure_key(str(self.key), str(self.public), check_mode=False)
        self.public.chmod(0o644)
        self.public.write_text("stale\n", encoding="ascii")
        outcome = broker_key.ensure_key(str(self.key), str(self.public), check_mode=False)
        self.assertTrue(outcome.changed)
        self.assertEqual(self.public.read_text(encoding="ascii"), outcome.public_key + "\n")


if __name__ == "__main__":
    unittest.main()
