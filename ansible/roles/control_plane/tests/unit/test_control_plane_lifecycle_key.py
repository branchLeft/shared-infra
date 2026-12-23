"""Unit tests for control_plane_lifecycle_key, the module that makes the worker's key.

The key is made once on the host and kept: its bytes are never rewritten, a link, a non-regular file
or a file of another size is refused by a fixed code, and check mode writes nothing. The public half
is computed by the real openssl, in a temporary directory, as the test's own user.

Sabotage: each test's assertion message names what breaks if the module rewrites an existing key.
"""

import base64
import contextlib
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROLE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROLE / "library"))

import control_plane_lifecycle_key as lifecycle_key  # noqa: E402
from ansible.module_utils.testing import patch_module_args  # noqa: E402

# RFC 8032, test 1: a public seed and its public key.
RFC_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
RFC_PUBLIC_HEX = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"


def _openssl_path() -> str:
    homebrew = Path("/opt/homebrew/opt/openssl@3/bin")
    current = os.environ.get("PATH", "")
    return f"{homebrew}{os.pathsep}{current}" if homebrew.is_dir() else current


class KeyTestCase(unittest.TestCase):
    def setUp(self) -> None:
        # The host runs OpenSSL 3, which reads Ed25519 keys. macOS ships LibreSSL, which does not;
        # where Homebrew's OpenSSL 3 is installed, the test puts it first on PATH. Anywhere else the
        # module's own openssl is used, and a LibreSSL refusal shows as openssl-failed.
        patch = mock.patch.dict(os.environ, {"PATH": _openssl_path()})
        patch.start()
        self.addCleanup(patch.stop)
        self.directory = Path(tempfile.mkdtemp(prefix="lifecycle-key-"))
        self.addCleanup(shutil.rmtree, self.directory, ignore_errors=True)
        self.path = self.directory / "broker-signing-key"
        self.uid = os.getuid()
        self.gid = os.getgid()

    def make(self, check_mode: bool = False) -> lifecycle_key.KeyResult:
        return lifecycle_key.ensure_key(str(self.path), self.uid, self.gid, check_mode)

    def refusal(self) -> str:
        with self.assertRaises(lifecycle_key.KeyRefusedError) as caught:
            self.make()
        return caught.exception.code


class MadeOnceTests(KeyTestCase):
    def test_the_key_is_made_once_with_the_right_shape(self) -> None:
        result = self.make()
        self.assertEqual("made", result.state)
        self.assertTrue(result.changed)
        self.assertRegex(result.public_hex, r"\A[0-9a-f]{64}\Z")
        info = os.stat(self.path)
        self.assertEqual(32, info.st_size, "the key must be exactly 32 raw bytes")
        self.assertEqual(0o400, stat.S_IMODE(info.st_mode), "the key must be mode 0400")
        self.assertEqual(1, info.st_nlink)
        self.assertFalse(
            (self.directory / "broker-signing-key.making").exists(), "no leftover file"
        )

    def test_a_second_run_keeps_the_bytes_the_first_made(self) -> None:
        first = self.make()
        before = self.path.read_bytes()
        second = self.make()
        self.assertEqual(
            before,
            self.path.read_bytes(),
            "an existing key's bytes changed: the module must never rewrite a kept key",
        )
        self.assertEqual("kept", second.state)
        self.assertFalse(second.changed)
        self.assertEqual(first.public_hex, second.public_hex)

    def test_a_leftover_temporary_file_is_removed_before_the_key_is_made(self) -> None:
        leftover = self.directory / "broker-signing-key.making"
        leftover.write_bytes(b"stale")
        self.make()
        self.assertFalse(leftover.exists(), "the leftover temporary file must be removed")
        self.assertEqual(32, self.path.stat().st_size)


class PublicHalfTests(KeyTestCase):
    def test_the_public_half_of_the_rfc_8032_seed_is_the_known_public_key(self) -> None:
        self.path.write_bytes(RFC_SEED)
        result = self.make()
        self.assertEqual("kept", result.state)
        self.assertEqual(RFC_PUBLIC_HEX, result.public_hex)

    def test_the_seed_is_in_no_result_or_module_output(self) -> None:
        self.path.write_bytes(RFC_SEED)
        seed_hex = RFC_SEED.hex()
        seed_b64 = base64.b64encode(RFC_SEED).decode("ascii")
        result = self.make()
        rendered = repr(result)
        self.assertNotIn(seed_hex, rendered)
        self.assertNotIn(seed_b64, rendered)

    def test_the_module_output_holds_no_seed(self) -> None:
        self.path.write_bytes(RFC_SEED)
        buffer = io.StringIO()
        args = {
            "path": str(self.path),
            "uid": self.uid,
            "gid": self.gid,
            "_ansible_check_mode": False,
        }
        with patch_module_args(args), contextlib.redirect_stdout(buffer):
            with contextlib.suppress(SystemExit):
                lifecycle_key.main()
        printed = buffer.getvalue()
        document = json.loads(printed)
        self.assertEqual(RFC_PUBLIC_HEX, document["public_hex"])
        self.assertNotIn(RFC_SEED.hex(), printed, "the seed's hex must not be printed")
        self.assertNotIn(base64.b64encode(RFC_SEED).decode("ascii"), printed)


class RefusalTests(KeyTestCase):
    def test_a_file_of_another_size_is_refused_and_not_changed(self) -> None:
        self.path.write_bytes(b"x" * 31)
        self.assertEqual("size", self.refusal())
        self.assertEqual(b"x" * 31, self.path.read_bytes(), "a refused file must not change")

    def test_a_symbolic_link_is_refused_and_its_target_is_not_changed(self) -> None:
        target = self.directory / "target"
        target.write_bytes(RFC_SEED)
        os.symlink(target, self.path)
        self.assertEqual("link", self.refusal())
        self.assertEqual(RFC_SEED, target.read_bytes())

    def test_a_hard_link_is_refused(self) -> None:
        self.path.write_bytes(RFC_SEED)
        other = self.directory / "other"
        os.link(self.path, other)
        self.assertEqual("link", self.refusal())
        self.assertEqual(RFC_SEED, self.path.read_bytes())

    def test_a_directory_in_place_of_the_key_is_refused(self) -> None:
        self.path.mkdir()
        self.assertEqual("not-regular", self.refusal())
        self.assertTrue(self.path.is_dir())

    def test_a_refusal_carries_a_code_and_no_bytes_of_the_file(self) -> None:
        self.path.write_bytes(RFC_SEED[:31])
        try:
            self.make()
        except lifecycle_key.KeyRefusedError as exc:
            self.assertEqual("size", str(exc))
            self.assertNotIn(RFC_SEED[:31].hex(), str(exc))
        else:
            self.fail("a 31-byte key must be refused")


class OwnerAndModeTests(KeyTestCase):
    def test_a_wrong_mode_is_corrected_and_the_bytes_are_kept(self) -> None:
        self.path.write_bytes(RFC_SEED)
        os.chmod(self.path, 0o600)
        result = self.make()
        self.assertTrue(result.changed)
        self.assertEqual(0o400, stat.S_IMODE(self.path.stat().st_mode))
        self.assertEqual(RFC_SEED, self.path.read_bytes(), "the bytes must not be rewritten")


class CheckModeTests(KeyTestCase):
    def test_check_mode_writes_nothing_when_no_key_exists(self) -> None:
        result = self.make(check_mode=True)
        self.assertEqual("would-make", result.state)
        self.assertTrue(result.changed)
        self.assertEqual("", result.public_hex)
        self.assertEqual([], list(self.directory.iterdir()), "check mode must write nothing")

    def test_check_mode_reports_a_correction_without_making_it(self) -> None:
        self.path.write_bytes(RFC_SEED)
        os.chmod(self.path, 0o600)
        result = self.make(check_mode=True)
        self.assertEqual("kept", result.state)
        self.assertTrue(result.changed)
        self.assertEqual(RFC_PUBLIC_HEX, result.public_hex)
        self.assertEqual(0o600, stat.S_IMODE(self.path.stat().st_mode), "check mode must not chmod")


if __name__ == "__main__":
    unittest.main()
