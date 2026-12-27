"""Unit tests for the database login values module: the SHA-crypt digest, and the files it makes.

The known answers are the test vectors of Ulrich Drepper's "Unix crypt using SHA-256 and SHA-512"
specification (sha256-crypt.txt), which use salts of 16 bytes or fewer, and hashcat's published
example for its mode 7401 (MySQL caching_sha2_password), which uses a 20-byte salt.
"""

import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

LIBRARY = Path(__file__).resolve().parents[2] / "library"
sys.path.insert(0, str(LIBRARY))

import database_login_values as module  # noqa: E402

ALPHABET = set("./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
SAMPLE_TEXT = "pw-for-test-only-0123456789"


def digest_text(password: str, salt: str, rounds: int = module.ROUNDS) -> str:
    """Return the 43-character encoded digest of a password with a salt."""
    return module.encode_digest(
        module.sha256_crypt_digest(password.encode(), salt.encode(), rounds)
    )


class DigestKnownAnswerTests(unittest.TestCase):
    """The specification's vectors: they pin the rounds, the order of the steps and the encoding."""

    def test_the_specification_vector_with_the_default_rounds(self) -> None:
        self.assertEqual(
            "5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5",
            digest_text("Hello world!", "saltstring"),
        )

    def test_the_specification_vector_with_ten_thousand_rounds(self) -> None:
        self.assertEqual(
            "3xv.VbSHBb41AL9AvLeujZkZRBAwqFMz2.opqey6IcA",
            digest_text("Hello world!", "saltstringsaltst", rounds=10_000),
        )

    def test_a_key_longer_than_one_digest_gives_a_full_digest(self) -> None:
        """The key-length loops run past 32 bytes only for a longer key."""
        key = "Hello world!" * 4
        self.assertEqual(48, len(key))
        digest = module.sha256_crypt_digest(key.encode(), b"saltstring")
        self.assertEqual(32, len(digest))
        self.assertEqual(43, len(module.encode_digest(digest)))


HASHCAT_SALT = bytes.fromhex("F9CC98CE08892924F50A213B6BC571A2C11778C5")
HASHCAT_DIGEST = "bTy95Y99eAME1dwEkHOA1ndHGBWz.1bxSSRkuTXFGV/"


class HashcatKnownAnswerTests(unittest.TestCase):
    """hashcat's example for mode 7401: a 20-byte salt, which the whole digest must use."""

    def test_the_hashcat_example_with_its_twenty_byte_salt(self) -> None:
        digest = module.sha256_crypt_digest(b"hashcat", HASHCAT_SALT)
        self.assertEqual(HASHCAT_DIGEST, module.encode_digest(digest))

    def test_the_salt_cut_to_sixteen_bytes_gives_another_digest(self) -> None:
        digest = module.sha256_crypt_digest(b"hashcat", HASHCAT_SALT[:16])
        self.assertNotEqual(HASHCAT_DIGEST, module.encode_digest(digest))


LONG_SAMPLE = "Tq8_xV2mLz0Rb-KpN4sYc7WdFh1JgE6uAoIvZ9eQ3rM"
LONG_SALT = "k3Vq.9xZ1mWb0pLs7RcE"
LONG_DIGEST = "Rkfpb1ozI67LTHRn0RaTudWUDj/cKdV6Qa7nYe1Zs6D"


class LongPasswordKnownAnswerTests(unittest.TestCase):
    """A real password is 43 characters, longer than one digest: the key-length steps run past 32
    bytes. The expected value is the module's own digest, checked against MySQL's hash function on
    200 random cases."""

    def test_a_real_length_password_with_its_twenty_character_salt(self) -> None:
        self.assertEqual(43, len(LONG_SAMPLE))
        self.assertEqual(LONG_DIGEST, digest_text(LONG_SAMPLE, LONG_SALT))

    def test_the_check_value_is_the_salt_and_the_digest(self) -> None:
        self.assertEqual(
            "$A$005$" + LONG_SALT + LONG_DIGEST, module.check_value(LONG_SAMPLE, LONG_SALT)
        )


class SaltTests(unittest.TestCase):
    """The 20-character salt: the whole salt takes part, and the check value has its shape."""

    def test_the_whole_twenty_character_salt_takes_part(self) -> None:
        salt = "abcdefghijklmnopqrst"
        whole = digest_text(SAMPLE_TEXT, salt)
        self.assertNotEqual(whole, digest_text(SAMPLE_TEXT, salt[:16]))
        for index in range(16, 20):
            changed = salt[:index] + ("A" if salt[index] != "A" else "B") + salt[index + 1 :]
            with self.subTest(index=index):
                self.assertNotEqual(whole, digest_text(SAMPLE_TEXT, changed))

    def test_a_check_value_has_the_mysql_shape(self) -> None:
        value = module.check_value(SAMPLE_TEXT, "A" * 20)
        self.assertEqual(70, len(value))
        self.assertTrue(value.startswith("$A$005$" + "A" * 20))
        self.assertTrue(set(value[7:]) <= ALPHABET)

    def test_a_new_salt_is_twenty_characters_of_the_crypt_alphabet(self) -> None:
        for _ in range(50):
            salt = module.new_salt()
            self.assertEqual(20, len(salt))
            self.assertTrue(set(salt) <= ALPHABET)

    def test_a_matching_check_value_is_recognised_and_another_is_not(self) -> None:
        value = module.check_value(SAMPLE_TEXT, "Z9" * 10)
        self.assertTrue(module.matches(SAMPLE_TEXT, value))
        self.assertFalse(module.matches("pw-for-test-only-0123456780", value))
        self.assertFalse(module.matches(SAMPLE_TEXT, value[:-1] + "A"))


class FileTests(unittest.TestCase):
    """What the module makes on disk: once, root-only, refused when wrong, never via a link."""

    def setUp(self) -> None:
        """Make a temporary root, and make the module give its files to this user."""
        self.tmp = Path(tempfile.mkdtemp(prefix="dlv")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = self.tmp / "database-logins"
        patcher = mock.patch.object(module, "OWNER", (os.getuid(), os.getgid()))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.login = self.root / "tenants-db-dump"

    def run_module(self, check: bool = False) -> list[str]:
        """Run the module's logic once."""
        return module.run(self.root, "tenants-db-dump", check)

    def mode(self, *parts: str) -> int:
        """Return the permission bits of a path under the root."""
        return stat.S_IMODE(os.lstat(self.root.joinpath(*parts)).st_mode)

    def test_a_check_run_on_a_fresh_host_changes_nothing(self) -> None:
        actions = self.run_module(check=True)
        self.assertFalse(self.root.exists())
        self.assertEqual(["make-root", "make-directory", "make-password", "make-verifier"], actions)

    def test_a_first_run_makes_root_only_files_and_directories(self) -> None:
        actions = self.run_module()
        self.assertEqual(["make-root", "make-directory", "make-password", "make-verifier"], actions)
        self.assertEqual(0o700, self.mode())
        self.assertEqual(0o700, self.mode("tenants-db-dump"))
        self.assertEqual(0o600, self.mode("tenants-db-dump", "password"))
        self.assertEqual(0o600, self.mode("tenants-db-dump", "verifier"))

    def test_two_fresh_roots_get_different_passwords(self) -> None:
        self.run_module()
        (self.tmp / "second").mkdir()
        other = self.tmp / "second" / "database-logins"
        module.run(other, "tenants-db-dump", False)
        first = (self.login / "password").read_bytes()
        second = (other / "tenants-db-dump" / "password").read_bytes()
        self.assertNotEqual(first, second)

    def test_a_second_run_changes_nothing_and_keeps_the_files(self) -> None:
        self.run_module()
        password = (self.login / "password").read_bytes()
        verifier = (self.login / "verifier").read_bytes()
        self.assertEqual([], self.run_module())
        self.assertEqual(password, (self.login / "password").read_bytes())
        self.assertEqual(verifier, (self.login / "verifier").read_bytes())

    def test_the_verifier_is_the_check_value_of_the_stored_password(self) -> None:
        self.run_module()
        password = (self.login / "password").read_text("ascii")[:-1]
        verifier = (self.login / "verifier").read_text("ascii")[:-1]
        self.assertEqual(43, len(password))
        self.assertTrue(module.matches(password, verifier))

    def test_a_verifier_that_does_not_match_is_replaced_and_the_password_is_kept(self) -> None:
        self.run_module()
        before = (self.login / "password").read_bytes()
        (self.login / "verifier").write_text("$A$005$" + "Q" * 20 + "R" * 43 + "\n", "ascii")
        self.assertEqual(["replace-verifier"], self.run_module())
        self.assertEqual(before, (self.login / "password").read_bytes())
        self.assertEqual([], self.run_module())

    def test_a_malformed_password_is_refused_and_never_replaced(self) -> None:
        self.run_module()
        (self.login / "password").write_text("too short\n", encoding="ascii")
        with self.assertRaises(module.RefusalError):
            self.run_module()
        self.assertEqual("too short\n", (self.login / "password").read_text("ascii"))

    def test_a_link_where_the_password_is_due_is_refused(self) -> None:
        self.run_module()
        target = self.tmp / "elsewhere"
        target.write_text("x" * 43 + "\n", encoding="ascii")
        (self.login / "password").unlink()
        (self.login / "password").symlink_to(target)
        with self.assertRaises(module.RefusalError):
            self.run_module()
        self.assertEqual("x" * 43 + "\n", target.read_text("ascii"))

    def test_a_link_in_place_of_the_directory_is_refused(self) -> None:
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        self.root.mkdir()
        self.login.symlink_to(elsewhere)
        with self.assertRaises(module.RefusalError):
            self.run_module()
        self.assertEqual([], list(elsewhere.iterdir()))

    def test_a_name_that_is_not_one_short_lower_case_word_is_refused(self) -> None:
        for bad in ("Tenants", "1db", "a" * 32, "a_b", ""):
            with self.subTest(bad=bad):
                with self.assertRaises(module.RefusalError):
                    module.run(self.root, bad, False)
        self.assertFalse(self.root.exists())

    def test_no_password_appears_in_the_actions(self) -> None:
        self.run_module()
        password = (self.login / "password").read_text("ascii")[:-1]
        self.assertNotIn(password, " ".join(self.run_module()))
        self.assertNotIn(password, " ".join(self.run_module(check=True)))


if __name__ == "__main__":
    unittest.main()
