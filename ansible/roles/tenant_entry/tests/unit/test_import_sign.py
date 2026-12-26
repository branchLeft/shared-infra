"""`import-sign`: the tenant host signs its import-key answer for the demo host.

The signature is OpenSSH's SSHSIG, made by the real ssh-keygen with the host's own key, in the
namespace branchleft-tenant-import, over the canonical JSON of the approval, attempt, expiry,
promotion, recipient key and slug. The tests check it with ssh-keygen -Y verify,
as the demo host does.
"""

from __future__ import annotations

import base64
import dataclasses
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import branchleft_tenant_entry as entry
from test_branchleft_tenant_entry import (
    ATTEMPT,
    PROMOTION,
    SLUG,
    EntryTestCase,
    make_import_key,
)

NAMESPACE = "branchleft-tenant-import"
# The real ssh-keygen, by full path, so the test never runs a program found on a search path.
SSH_KEYGEN = shutil.which("ssh-keygen") or "/usr/bin/ssh-keygen"
FUTURE = "2099-01-01T00:00:00Z"
APPROVAL = "approval-88"


class SigningTests(EntryTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.host.get_to("secrets")
        code, _o, err = self.host.request(f"await-import {SLUG}", {"promotion": PROMOTION})
        self.assertEqual(code, 0, err)
        self.host.get_to("enable")
        keys = Path(self._tmp.name) / "signing"
        subprocess.run(  # noqa: S603 - the real ssh-keygen, run with fixed arguments
            [SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(keys)],
            check=True,
        )
        self.signing_public = Path(str(keys) + ".pub").read_text(encoding="utf-8").strip()
        self.host.paths = dataclasses.replace(
            self.host.paths, signing_key=str(keys), signing_principal="tenant-host"
        )
        self.public = make_import_key(self)

    def sign(self, **changes: object) -> tuple[int, str, str]:
        payload: dict[str, object] = {
            "promotion": PROMOTION,
            "attempt": ATTEMPT,
            "approval": APPROVAL,
            "expires": FUTURE,
        }
        payload.update(changes)
        return self.host.request(f"import-sign {SLUG}", payload)

    def answer(self, out: str) -> tuple[str, bytes]:
        lines = dict(line.split("=", 1) for line in out.strip().splitlines())
        return lines["signer"], base64.b64decode(lines["signature"], validate=True)

    def verify(self, armor: bytes, approval: str = APPROVAL, expires: str = FUTURE) -> bool:
        message = (
            f'{{"approval_id":"{approval}","attempt_id":"{ATTEMPT}","expires_at":"{expires}",'
            f'"promotion_id":"{PROMOTION}","recipient":"{self.public}","slug":"{SLUG}"}}'
        ).encode("ascii")
        with tempfile.TemporaryDirectory() as directory:
            signers = os.path.join(directory, "signers")
            Path(signers).write_text(f"tenant-host {self.signing_public}\n", encoding="utf-8")
            sig = os.path.join(directory, "sig")
            Path(sig).write_bytes(armor)
            done = subprocess.run(  # noqa: S603 - the real ssh-keygen, run with fixed arguments
                [
                    SSH_KEYGEN,
                    "-Y",
                    "verify",
                    "-f",
                    signers,
                    "-I",
                    "tenant-host",
                    "-n",
                    NAMESPACE,
                    "-s",
                    sig,
                ],
                input=message,
                capture_output=True,
                check=False,
            )
            return done.returncode == 0

    def test_the_answer_is_a_signature_the_demo_host_accepts(self) -> None:
        code, out, err = self.sign()
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        signer, armor = self.answer(out)
        self.assertEqual(signer, "tenant-host")
        self.assertTrue(armor.startswith(b"-----BEGIN SSH SIGNATURE-----"))
        self.assertTrue(self.verify(armor))

    def test_a_changed_approval_or_expiry_is_not_the_signed_answer(self) -> None:
        _c, out, _e = self.sign()
        _s, armor = self.answer(out)
        self.assertFalse(self.verify(armor, approval="approval-99"))
        self.assertFalse(self.verify(armor, expires="2099-01-02T00:00:00Z"))

    def test_an_expired_answer_is_refused(self) -> None:
        self.assert_refused(self.sign(expires="2000-01-01T00:00:00Z"), "expired")

    def test_a_malformed_expiry_is_refused(self) -> None:
        code, _o, _e = self.sign(expires="tomorrow")
        self.assertEqual(code, entry.EXIT_REFUSED)

    def test_a_payload_without_the_approval_is_refused(self) -> None:
        code, _o, err = self.host.request(
            f"import-sign {SLUG}",
            {"promotion": PROMOTION, "attempt": ATTEMPT, "expires": FUTURE},
        )
        self.assertEqual(code, entry.EXIT_REFUSED)
        self.assertIn("payload-keys", err)

    def test_no_key_for_this_attempt_is_refused(self) -> None:
        self.assert_refused(self.sign(attempt="attempt-0002"), "no-key")

    def test_an_expired_import_key_is_swept_and_not_signed(self) -> None:
        # The sweep runs before the key is read: an expired key is removed, so nothing is signed.
        sidecar = Path(self.host.paths.import_dir) / f"{SLUG}.{PROMOTION}.{ATTEMPT}.json"
        record = json.loads(sidecar.read_text(encoding="utf-8"))
        record["expires"] = 1
        sidecar.write_text(json.dumps(record) + "\n", encoding="utf-8")
        self.assert_refused(self.sign(), "no-key")

    def test_a_missing_signing_key_is_a_failure_not_a_signature(self) -> None:
        self.host.paths = dataclasses.replace(
            self.host.paths, signing_key=os.path.join(self._tmp.name, "absent")
        )
        code, out, _err = self.sign()
        self.assertNotEqual(code, entry.EXIT_DONE)
        self.assertEqual(out, "")

    def test_a_slug_not_enabled_is_refused_before_any_signature(self) -> None:
        # Guard for require_enabled: with the unit not enabled, nothing is signed.
        with mock.patch.object(entry, "unit_enabled", return_value=False):
            self.assert_refused(self.sign(), "enable-first")

    def test_a_record_already_passed_refuses_a_second_signature(self) -> None:
        # Guard for the record-passed gate: once the record has passed, the answer is not signed.
        record = self.host.awaiting_dir / f"{SLUG}.json"
        record.write_text(
            json.dumps({"slug": SLUG, "promotion": PROMOTION, "state": "passed", "report": []})
            + "\n",
            encoding="utf-8",
        )
        self.assert_refused(self.sign(), "record-passed")

    def test_the_signing_step_names_no_secret_in_its_answer(self) -> None:
        _c, out, err = self.sign()
        self.assertNotIn("PRIVATE", out + err)
        self.assertNotIn("OPENSSH PRIVATE KEY", out + err)


if __name__ == "__main__":
    unittest.main()
