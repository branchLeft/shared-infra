"""Tests for seal_host_value.py: refusals before any write, the key read from the look, byte fidelity."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import seal_host_value as seal

KEY_A = "age1" + "q" * 58
KEY_B = "age1" + "z" * 58
LOG_OK = "host_age_public_status: ok\nhost_age_public_key: {}\nfields_rejected: 0\n"


def log_with(*keys: str) -> str:
    return "".join(LOG_OK.format(key) for key in keys)


RUNS = json.dumps([{"databaseId": 7, "url": "https://example.invalid/runs/7"}])


class NameAndAccessTests(unittest.TestCase):
    def test_a_name_must_be_a_plain_lowercase_word(self) -> None:
        for bad in ("../x", "A", "x/y", "", "x" * 64, "x y"):
            with self.subTest(bad=bad), self.assertRaises(seal.Refusal):
                seal.check_name(bad)

    def test_access_is_one_of_the_closed_list(self) -> None:
        self.assertEqual(seal.check_access("root"), ("root", "root", "0600"))
        self.assertEqual(
            seal.check_access("provisioning-controller"), ("root", "provisioning-controller", "0640")
        )
        with self.assertRaises(seal.Refusal):
            seal.check_access("world")


class KeyTests(unittest.TestCase):
    def test_exactly_one_well_formed_key_is_taken(self) -> None:
        self.assertEqual(seal.keys_in_log(log_with(KEY_A)), [KEY_A])

    def test_a_run_with_no_key_is_not_used_and_none_is_refused(self) -> None:
        with self.assertRaises(seal.Refusal):
            seal.newest_look(RUNS, lambda _id: "host_age_public_status: absent\n")

    def test_two_keys_in_one_run_are_refused_not_chosen(self) -> None:
        with self.assertRaises(seal.Refusal) as caught:
            seal.newest_look(RUNS, lambda _id: log_with(KEY_A, KEY_B))
        self.assertIn("holds 2 keys", str(caught.exception))

    def test_a_malformed_key_is_not_a_key(self) -> None:
        self.assertEqual(seal.keys_in_log(log_with("age1short")), [])

    def test_a_key_under_a_non_ok_status_is_not_used(self) -> None:
        log = "host_age_public_status: malformed\nhost_age_public_key: " + KEY_A + "\n"
        self.assertEqual(seal.keys_in_log(log), [])

    def test_the_fingerprint_is_short_and_stable(self) -> None:
        self.assertEqual(len(seal.fingerprint(KEY_A)), 16)
        self.assertEqual(seal.fingerprint(KEY_A), seal.fingerprint(KEY_A))


class RefusalBeforeWriteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_an_empty_value_is_refused_and_writes_nothing(self) -> None:
        with self.assertRaises(seal.Refusal):
            seal.run("db-pass", "root", b"", lambda: RUNS, lambda _id: log_with(KEY_A), self.tmp)
        self.assertEqual(list(self.tmp.iterdir()), [])

    def test_an_existing_sealed_file_is_never_overwritten(self) -> None:
        (self.tmp / "db-pass.age").write_bytes(b"old")
        with self.assertRaises(seal.Refusal):
            seal.run("db-pass", "root", b"new", lambda: RUNS, lambda _id: log_with(KEY_A), self.tmp)
        self.assertEqual((self.tmp / "db-pass.age").read_bytes(), b"old")


@unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"), "needs age on PATH")
class ByteFidelityTests(unittest.TestCase):
    """A sealed value decrypts to the same bytes, newlines and spaces included, and the count is printed."""

    def test_the_value_round_trips_byte_for_byte_and_only_the_count_is_printed(self) -> None:
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        identity = tmp / "identity.txt"
        subprocess.run(["age-keygen", "-o", str(identity)], check=True, capture_output=True)
        pub = subprocess.run(
            ["age-keygen", "-y", str(identity)], check=True, capture_output=True, text=True
        ).stdout.strip()
        value = b"line one\n  line two with trailing spaces  \n\nlast line without newline"
        key_log = log_with(pub)
        message = seal.run(
            "db-pass", "root", value, lambda: RUNS, lambda _id: key_log, tmp / "sealed"
        )
        self.assertNotIn("line one", message)
        self.assertIn(f"sealed {len(value)} bytes", message)
        plain = subprocess.run(
            ["age", "-d", "-i", str(identity), str(tmp / "sealed" / "db-pass.age")],
            check=True,
            capture_output=True,
        ).stdout
        self.assertEqual(plain, value)


if __name__ == "__main__":
    unittest.main()
