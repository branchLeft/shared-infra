"""The approval signature: the demo host checks the owner's signature itself, with the public half.

The signature is OpenSSH's SSHSIG (`ssh-keygen -Y sign`, namespace branchleft-promotion-approval),
made by the portal's code. One test feeds a real portal signature (a fixture made by the portal's
own signApproval with a throwaway key that was then deleted) into this check.
"""

from __future__ import annotations

import datetime
import json
import os
import subprocess
import tempfile
from dataclasses import replace
from pathlib import Path

import export_entry as entry
from export_entry import RefusalError
from test_export_approved import ATTEMPT, NOW, Approved, document, stamp
from test_export_entry import RECIPIENT

FIXTURE = Path(__file__).parent / "fixtures" / "portal_approval_signature.json"


def canonical(doc: dict[str, object]) -> bytes:
    """The signed bytes: the signed fields, sorted, compact, ASCII. Not attempt_id or signature."""
    fields = {name: doc[name] for name in entry.SIGNED_FIELDS}
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


class Keys:
    """One Ed25519 key pair made with ssh-keygen, in a temporary directory of the test run."""

    def __init__(self, directory: str, name: str) -> None:
        self.private = os.path.join(directory, name)
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", self.private],
            check=True,
        )
        self.public_line = Path(self.private + ".pub").read_text(encoding="utf-8").strip()

    def sign(self, message: bytes, directory: str) -> str:
        # A fresh directory per signature: ssh-keygen keeps an existing .sig, not a new one.
        directory = tempfile.mkdtemp(dir=directory)
        path = os.path.join(directory, "message.json")
        Path(path).write_bytes(message)
        subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", self.private, "-n", entry.SIGNING_NAMESPACE, path],
            check=True,
            capture_output=True,
        )
        return Path(path + ".sig").read_text(encoding="utf-8")


class Signed(Approved):
    """The approved verb with the signature check on, signing with a test key pair."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.keys_dir = tempfile.TemporaryDirectory()
        cls.key = Keys(cls.keys_dir.name, "portal")
        cls.wrong = Keys(cls.keys_dir.name, "wrong")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.keys_dir.cleanup()

    def setUp(self) -> None:
        super().setUp()
        self.paths = replace(
            self.paths,
            approval_signature_enabled=True,
            allowed_signers=os.path.join(self.root, "allowed-signers"),
        )
        self.allow(self.key.public_line)
        self.sign_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.sign_dir.cleanup)

    def allow(self, public_line: str) -> None:
        Path(self.paths.allowed_signers).write_text(
            f"{entry.SIGNING_PRINCIPAL} {public_line}\n", encoding="utf-8"
        )

    def signed(self, key: Keys | None = None, **changes: object) -> dict[str, object]:
        doc = document(**changes)
        doc["signature"] = (key or self.key).sign(canonical(doc), self.sign_dir.name)
        return doc


class SwitchAndKey(Signed):
    def test_off_by_default(self) -> None:
        self.assertFalse(entry.Paths().approval_signature_enabled)

    def test_on_without_allowed_signers_refuses_by_name(self) -> None:
        os.remove(self.paths.allowed_signers)
        self.refused("approval-key-missing", self.signed())

    def test_an_unsigned_document_is_refused_when_on(self) -> None:
        self.refused("bad-document", document())


class Valid(Signed):
    def test_a_signed_document_exports(self) -> None:
        self.assertEqual(self.send(self.signed()), 0)
        self.assertEqual(len(self.runner.calls), 1)

    def test_a_retry_under_the_same_signature_is_a_new_attempt(self) -> None:
        doc = self.signed()
        self.send(doc, attempt=ATTEMPT)
        self.assertEqual(self.send(doc, attempt="attempt-0002"), 0)

    def test_the_portal_signature_is_accepted_by_this_check(self) -> None:
        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.allow(fixture["public_line"])
        doc = {**fixture["fields"], "attempt_id": ATTEMPT, "signature": fixture["signature"]}
        self.assertEqual(self.send(doc), 0)


class Tampering(Signed):
    def test_another_demo_is_refused(self) -> None:
        self.refused("wrong-demo", self.signed(slug="demo-4"))

    def test_another_request_is_refused_as_a_bad_signature(self) -> None:
        doc = self.signed()
        doc["promotion_id"] = "promo-2026-12-20b"
        self.refused("bad-signature", doc)

    def test_a_changed_byte_is_refused(self) -> None:
        doc = self.signed()
        doc["recipient"] = RECIPIENT[:-1] + "p"
        self.refused("bad-signature", doc)

    def test_a_wrong_key_is_refused(self) -> None:
        self.refused("bad-signature", self.signed(key=self.wrong))

    def test_a_signature_for_another_approval_is_refused(self) -> None:
        doc = self.signed(approval_id="approval-99")
        doc["approval_id"] = "approval-88"
        self.refused("bad-signature", doc)


class Expiry(Signed):
    def test_an_expired_signed_approval_is_refused(self) -> None:
        self.refused(
            "expired",
            self.signed(expires_at=stamp(NOW - datetime.timedelta(seconds=1))),
        )


class Replaced(Signed):
    def test_an_older_approval_is_refused_once_a_newer_one_is_accepted(self) -> None:
        older = self.signed(
            approval_id="approval-87", approved_at=stamp(NOW - datetime.timedelta(hours=3))
        )
        newer = self.signed(
            approval_id="approval-88", approved_at=stamp(NOW - datetime.timedelta(minutes=30))
        )
        self.assertEqual(self.send(newer, attempt="attempt-0001"), 0)
        self.refused("replaced", older, attempt="attempt-0002")

    def test_the_same_approval_again_is_not_replaced(self) -> None:
        doc = self.signed()
        self.assertEqual(self.send(doc, attempt="attempt-0001"), 0)
        self.assertEqual(self.send(doc, attempt="attempt-0002"), 0)

    def test_the_record_is_written_durably_only_after_the_checks(self) -> None:
        self.refused("bad-signature", {**self.signed(), "recipient": RECIPIENT[:-1] + "p"})
        record = os.path.join(self.paths.state_dir, entry.APPROVALS_DIR)
        self.assertFalse(os.path.exists(record))


class Rotation(Signed):
    def test_a_second_key_on_the_allowed_line_is_accepted_during_overlap(self) -> None:
        Path(self.paths.allowed_signers).write_text(
            f"{entry.SIGNING_PRINCIPAL} {self.wrong.public_line}\n"
            f"{entry.SIGNING_PRINCIPAL} {self.key.public_line}\n",
            encoding="utf-8",
        )
        self.assertEqual(self.send(self.signed()), 0)
