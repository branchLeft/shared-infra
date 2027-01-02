"""Tests for dkim_from_look: the record cut from a log, checked against openssl and ssh-keygen.

Every key is made at run time; none is committed. The conversion is compared with openssl in both
directions: an ssh-rsa key's DER must be what openssl writes for the same key, and the DER this
program writes must be read back by openssl, and by ssh-keygen, as the same key.
"""

from __future__ import annotations

import base64
import io
import json
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest
from typing import cast

import dkim_from_look as dkim

ZONE = dkim.ZONE_FILE
SSH_KEYGEN = shutil.which("ssh-keygen") or "/usr/bin/ssh-keygen"
OPENSSL = shutil.which("openssl") or "/usr/bin/openssl"
KEY_COUNT = 20


def ssh_blob(*fields: bytes) -> str:
    """Return the base64 of length-prefixed fields, the body of an ssh public key line."""
    body = b"".join(len(field).to_bytes(4, "big") + field for field in fields)
    return base64.b64encode(body).decode("ascii")


def log_line(result: str, prefix: str = "") -> str:
    return f"{prefix}look issue=1234 name=mx1-sites-dkim kind=ssh_public_key result={result}"


def run_main(argv: list[str], log: str, zone: pathlib.Path = ZONE) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = dkim.main(argv, io.StringIO(log), out, err, zone)
    return code, out.getvalue(), err.getvalue()


def fake_modulus(mpint_len: int = 257) -> bytes:
    """Return an ssh mpint of a modulus with its top bit set: a leading zero, then 0xc3 and filler."""
    return b"\x00" + b"\xc3" + b"\x5a" * (mpint_len - 2)


class ExistingRecordFormTests(unittest.TestCase):
    """The formatter gives the zone file's own bl._domainkey record for its own key."""

    def test_the_formatter_reproduces_the_zone_files_bl_domainkey_record(self) -> None:
        data = json.loads(ZONE.read_text(encoding="utf-8"))
        existing = [e for e in data["rrsets"] if e["name"] == "bl._domainkey"][0]
        self.assertEqual(1, len(existing["values"]))
        text = existing["values"][0]
        p_value = "".join(re.findall(r'"([^"]*)"', text)).split("p=", 1)[1]
        der = base64.b64decode(p_value, validate=True)
        self.assertEqual([text], dkim.txt_values(der))

    def test_a_record_value_is_cut_into_strings_of_at_most_255_characters(self) -> None:
        der = bytes(range(256)) + b"\x01" * 38
        values = dkim.txt_values(der)
        pieces = [piece for piece in values[0].split('" "')]
        for piece in pieces:
            self.assertLessEqual(len(piece.strip('"')), 255)


class ConversionTests(unittest.TestCase):
    """The ssh-rsa key's DER is the SubjectPublicKeyInfo openssl writes, in both directions."""

    def test_twenty_keys_agree_with_openssl_and_ssh_keygen(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dkim-from-look") as tmp:
            work = pathlib.Path(tmp)
            for index in range(KEY_COUNT):
                with self.subTest(key=index):
                    self.check_one_key(work, index)

    def check_one_key(self, work: pathlib.Path, index: int) -> None:
        pem = work / f"k{index}.pem"
        subprocess.run(
            [OPENSSL, "genrsa", "-out", str(pem), "2048"], check=True, capture_output=True
        )
        pem.chmod(0o600)  # ssh-keygen refuses a private key other users can read
        ssh_line = subprocess.run(
            [SSH_KEYGEN, "-y", "-f", str(pem)], check=True, capture_output=True, text=True
        ).stdout
        ssh_type, ssh_key = ssh_line.split()[:2]
        self.assertEqual("ssh-rsa", ssh_type)
        openssl_der = subprocess.run(
            [OPENSSL, "rsa", "-in", str(pem), "-pubout", "-outform", "DER"],
            check=True,
            capture_output=True,
        ).stdout
        ours = dkim.der_from_ssh_rsa(ssh_key)
        self.assertEqual(openssl_der, ours, "ssh-keygen's key gives openssl's DER")

        our_der_file = work / f"ours{index}.der"
        our_der_file.write_bytes(ours)
        openssl_modulus = subprocess.run(
            [OPENSSL, "rsa", "-in", str(pem), "-noout", "-modulus"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        read_back = subprocess.run(
            [OPENSSL, "rsa", "-pubin", "-inform", "DER", "-in", str(our_der_file), "-noout", "-modulus"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        self.assertEqual(openssl_modulus, read_back, "openssl reads our DER as the same modulus")

        our_pem = work / f"ours{index}.pem"
        subprocess.run(
            [
                OPENSSL,
                "rsa",
                "-pubin",
                "-inform",
                "DER",
                "-outform",
                "PEM",
                "-in",
                str(our_der_file),
                "-out",
                str(our_pem),
            ],
            check=True,
            capture_output=True,
        )
        back = subprocess.run(
            [SSH_KEYGEN, "-i", "-m", "PKCS8", "-f", str(our_pem)],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        self.assertEqual(ssh_key, back.split()[1], "ssh-keygen reads our DER as the same key")

        log = log_line(f"ssh-rsa {ssh_key}", prefix="host 9: ")
        record = dkim.record_from_log(log)
        self.assertEqual(dkim.txt_values(openssl_der), record.values)


class RefusalTests(unittest.TestCase):
    """Each refusal exits 2, says why in words, and echoes nothing of the log."""

    def assert_refused(self, log: str, why: str) -> None:
        code, out, err = run_main(["record"], log)
        self.assertEqual(2, code)
        self.assertEqual("", out)
        self.assertIn(why, err)
        last = log.split()[-1]
        if len(last) >= 4:
            self.assertNotIn(last, err)

    def test_no_line_is_refused(self) -> None:
        self.assert_refused("nothing here\n", "no line")

    def test_two_different_lines_are_refused(self) -> None:
        blob = ssh_blob(b"ssh-rsa", b"\x01\x00\x01", fake_modulus())
        other = ssh_blob(b"ssh-rsa", b"\x01\x00\x01", fake_modulus()[:-1] + b"\x01")
        log = log_line(f"ssh-rsa {blob}") + "\n" + log_line(f"ssh-rsa {other}") + "\n"
        self.assert_refused(log, "differ")

    def test_two_identical_lines_are_accepted(self) -> None:
        blob = ssh_blob(b"ssh-rsa", b"\x01\x00\x01", fake_modulus())
        log = log_line(f"ssh-rsa {blob}") + "\n" + log_line(f"ssh-rsa {blob}") + "\n"
        self.assertEqual(0, run_main(["record"], log)[0])

    def test_a_result_that_is_not_an_ssh_rsa_key_is_refused(self) -> None:
        for result in ("absent", "not-ssh-key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"):
            with self.subTest(result=result):
                self.assert_refused(log_line(result) + "\n", "not an ssh-rsa key")

    def test_a_key_that_is_not_2048_bits_is_refused(self) -> None:
        blob = ssh_blob(b"ssh-rsa", b"\x01\x00\x01", fake_modulus(mpint_len=385))
        self.assert_refused(log_line(f"ssh-rsa {blob}") + "\n", "not 2048 bits")

    def test_a_modulus_with_a_clear_top_bit_is_refused(self) -> None:
        low = b"\x00" + b"\x3c" + b"\x5a" * 255
        blob = ssh_blob(b"ssh-rsa", b"\x01\x00\x01", low)
        self.assert_refused(log_line(f"ssh-rsa {blob}") + "\n", "not 2048 bits")

    def test_an_exponent_other_than_65537_is_refused(self) -> None:
        blob = ssh_blob(b"ssh-rsa", b"\x03", fake_modulus())
        self.assert_refused(log_line(f"ssh-rsa {blob}") + "\n", "exponent")

    def test_a_truncated_or_non_base64_key_is_refused(self) -> None:
        blob = ssh_blob(b"ssh-rsa", b"\x01\x00\x01", fake_modulus())
        self.assert_refused(log_line(f"ssh-rsa {blob[:-8]}") + "\n", "truncated")
        self.assert_refused(log_line("ssh-rsa not*base64!") + "\n", "not base64")


class CheckTests(unittest.TestCase):
    """The check compares with the zone file: same is 0, no record is 3, different is 1."""

    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="dkim-check"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        blob = ssh_blob(b"ssh-rsa", b"\x01\x00\x01", fake_modulus())
        self.log = log_line(f"ssh-rsa {blob}") + "\n"
        self.record = dkim.record_from_log(self.log)

    def write_zone(self, values: list[str] | None) -> pathlib.Path:
        """The real zone with this name's record replaced, or taken out: a day it is published changes no test."""
        data = json.loads(ZONE.read_text(encoding="utf-8"))
        data["rrsets"] = [r for r in data["rrsets"] if (r["name"], r["type"]) != (dkim.RECORD_NAME, "TXT")]
        if values is not None:
            data["rrsets"].append(
                {"name": dkim.RECORD_NAME, "type": "TXT", "ttl": 3600, "values": values}
            )
        path = self.tmp / "zone.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def test_no_record_yet_exits_3(self) -> None:
        code, out, _ = run_main(["check"], self.log, self.write_zone(None))
        self.assertEqual(3, code)
        self.assertIn("no record yet", out)

    def test_a_matching_record_exits_0(self) -> None:
        zone = self.write_zone(self.record.values)
        code, out, _ = run_main(["check"], self.log, zone)
        self.assertEqual(0, code)
        self.assertIn("same", out)

    def test_a_different_record_exits_1(self) -> None:
        zone = self.write_zone(['"v=DKIM1; k=rsa; h=sha256; p=AAAA"'])
        code, out, _ = run_main(["check"], self.log, zone)
        self.assertEqual(1, code)
        self.assertIn("different", out)

    def test_record_prints_a_zone_file_entry(self) -> None:
        code, out, _ = run_main(["record"], self.log)
        self.assertEqual(0, code)
        entry = cast(dict[str, object], json.loads(out))
        self.assertEqual(
            {"name": "bl._domainkey.sites", "type": "TXT", "ttl": 3600, "values": self.record.values},
            entry,
        )


if __name__ == "__main__":
    unittest.main()
