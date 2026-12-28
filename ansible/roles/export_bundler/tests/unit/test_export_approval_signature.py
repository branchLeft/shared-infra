"""The two signatures on an approved export (workspace#5359, "Who signs what").

The portal signs the approval (approval, demo, slug, request, expiry). The tenant host signs its
import-key answer (approval, attempt, expiry, request, recipient, slug). The demo host checks both,
each with its own namespace, and that the tenant host is on its list. The portal signature in the
fixture is a real one from the portal's own signer (ghost-platform), made with a throwaway key that
was deleted; only its public line and signature are committed.
"""

from __future__ import annotations

import base64
import hashlib
import datetime
import json
import os
import subprocess
import tempfile
from dataclasses import replace
from pathlib import Path

import export_entry as entry
from test_export_approved import ATTEMPT, NOW, PORT, SLOT, Approved, document, stamp
from test_export_entry import RECIPIENT

FIXTURE = Path(__file__).parent / "fixtures" / "portal_approval_signature.json"
TENANT_PRINCIPAL = "tenant-host"
PORTAL_GOLDEN_SHA256 = "b13a4ade32ed655578ece082fa8be3224a2c99b5a2a060d75a09776c259a49a2"
GOLDEN = Path(__file__).parent / "fixtures" / "approved_argv.golden.json"
GOLDEN_SHA256 = "b5ca715287a4ce750274e0af697f0ed9c5c5edc88e7ccbad6695b5754d2508da"
FIXTURE_TENANT = Path(__file__).parent / "fixtures" / "tenant_import_sign.json"


def canonical(doc: dict[str, object], names: tuple[str, ...]) -> bytes:
    """The bytes a signer signed: the named fields, sorted, compact, ASCII."""
    return json.dumps(
        {name: doc[name] for name in sorted(names)},
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def _b64(armor: str) -> str:
    return base64.b64encode(armor.encode("ascii")).decode("ascii")


class Keys:
    """One Ed25519 key pair made with ssh-keygen, in a directory of the test run."""

    def __init__(self, directory: str, name: str) -> None:
        self.private = os.path.join(directory, name)
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", self.private],
            check=True,
        )
        self.public_line = Path(self.private + ".pub").read_text(encoding="utf-8").strip()

    def sign(self, message: bytes, namespace: str, directory: str) -> str:
        # A fresh directory per signature: ssh-keygen keeps an existing .sig, not a new one.
        directory = tempfile.mkdtemp(dir=directory)
        path = os.path.join(directory, "message.json")
        Path(path).write_bytes(message)
        subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", self.private, "-n", namespace, path],
            check=True,
            capture_output=True,
        )
        return Path(path + ".sig").read_text(encoding="utf-8")


class Signed(Approved):
    """The approved verb with both signature checks on, and a portal key and a tenant key."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.keys_dir = tempfile.TemporaryDirectory()
        cls.portal = Keys(cls.keys_dir.name, "portal")
        cls.tenant = Keys(cls.keys_dir.name, "tenant")
        cls.other = Keys(cls.keys_dir.name, "other")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.keys_dir.cleanup()

    def setUp(self) -> None:
        super().setUp()
        self.paths = replace(
            self.paths,
            approval_signature_enabled=True,
            allowed_signers=os.path.join(self.root, "portal-signers"),
            tenant_allowed_signers=os.path.join(self.root, "tenant-signers"),
        )
        self.allow_portal(self.portal.public_line)
        self.allow_tenant(f"{TENANT_PRINCIPAL} {self.tenant.public_line}\n")
        self.sign_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.sign_dir.cleanup)

    def allow_portal(self, public_line: str) -> None:
        Path(self.paths.allowed_signers).write_text(
            f"{entry.PORTAL_PRINCIPAL} {public_line}\n", encoding="utf-8"
        )

    def allow_tenant(self, text: str) -> None:
        Path(self.paths.tenant_allowed_signers).write_text(text, encoding="utf-8")

    def signed_doc(
        self,
        attempt: str = ATTEMPT,
        portal_key: Keys | None = None,
        tenant_key: Keys | None = None,
        tenant_principal: str = TENANT_PRINCIPAL,
        **changes: object,
    ) -> dict[str, object]:
        """A document with both signatures made over its own fields, as the programs make them."""
        doc = document(**changes)
        doc["attempt_id"] = attempt
        doc["approval_signature"] = (portal_key or self.portal).sign(
            canonical(doc, entry.PORTAL_FIELDS), entry.PORTAL_NAMESPACE, self.sign_dir.name
        )
        doc["tenant_signer"] = tenant_principal
        doc["tenant_signature"] = _b64(
            (tenant_key or self.tenant).sign(
                canonical(doc, entry.TENANT_FIELDS), entry.TENANT_NAMESPACE, self.sign_dir.name
            )
        )
        return doc

    def send_doc(self, doc: dict[str, object]) -> int:
        return self.send(doc, attempt=str(doc["attempt_id"]))

    def refused_doc(self, reason: str | tuple[str, ...], doc: dict[str, object]) -> None:
        reasons = (reason,) if isinstance(reason, str) else reason
        calls_before = len(self.runner.calls)
        with self.assertRaises(entry.RefusalError) as caught:
            self.send_doc(doc)
        self.assertIn(caught.exception.reason, reasons)
        self.assertEqual(len(self.runner.calls), calls_before)


class Switch(Signed):
    def test_off_by_default(self) -> None:
        self.assertFalse(entry.Paths().approval_signature_enabled)

    def test_on_without_the_portal_list_refuses_by_name(self) -> None:
        os.remove(self.paths.allowed_signers)
        self.refused_doc("approval-key-missing", self.signed_doc())

    def test_on_without_the_tenant_list_refuses_by_name(self) -> None:
        os.remove(self.paths.tenant_allowed_signers)
        self.refused_doc("approval-key-missing", self.signed_doc())

    def test_an_unsigned_document_is_refused_when_on(self) -> None:
        self.refused("bad-document", document())


class Valid(Signed):
    def test_the_golden_portal_output_is_the_one_the_signer_made(self) -> None:
        # The golden file is the real portal signer's output (ghost-platform, the same bytes its
        # test checks by this hash). A change to the file, or to what the signer signs, fails here.
        self.assertEqual(
            hashlib.sha256(FIXTURE.read_bytes()).hexdigest(), PORTAL_GOLDEN_SHA256
        )

    def test_both_signatures_export(self) -> None:
        self.assertEqual(self.send_doc(self.signed_doc()), 0)
        self.assertEqual(len(self.runner.calls), 1)

    def test_a_retry_is_a_new_tenant_answer_under_the_same_portal_signature(self) -> None:
        first = self.signed_doc()
        self.assertEqual(self.send_doc(first), 0)
        retry = dict(first)
        retry["attempt_id"] = "attempt-0002"
        retry["tenant_signature"] = _b64(
            self.tenant.sign(
                canonical(retry, entry.TENANT_FIELDS), entry.TENANT_NAMESPACE, self.sign_dir.name
            )
        )
        self.assertEqual(self.send_doc(retry), 0)

    def test_the_real_portal_and_tenant_signatures_are_accepted_together(self) -> None:
        """Both signatures are made by the real programs: the portal's signer (ghost-platform) and
        the tenant host's import-sign (tenant_entry). Each was made with a throwaway key,
        since deleted."""
        portal = json.loads(FIXTURE.read_text(encoding="utf-8"))
        tenant = json.loads(FIXTURE_TENANT.read_text(encoding="utf-8"))
        self.allow_portal(portal["public_line"])
        self.allow_tenant(f"{tenant['signer']} {tenant['signer_public_line']}\n")
        fields = portal["fields"]
        self.assertEqual(fields["slug"], tenant["slug"])
        self.assertEqual(fields["promotion_id"], tenant["promotion_id"])
        self.assertEqual(fields["approval_id"], tenant["approval_id"])
        self.assertEqual(fields["expires_at"], tenant["expires_at"])
        self.write_record({SLOT: {"demo_id": fields["demo_id"], "port": PORT}})
        doc = document(
            slug=tenant["slug"],
            demo_id=fields["demo_id"],
            promotion_id=tenant["promotion_id"],
            attempt_id=tenant["attempt_id"],
            approval_id=tenant["approval_id"],
            approved_at=stamp(NOW - datetime.timedelta(hours=1)),
            expires_at=tenant["expires_at"],
            recipient=tenant["recipient"],
        )
        doc["approval_signature"] = portal["signature"]
        doc["tenant_signer"] = tenant["signer"]
        doc["tenant_signature"] = tenant["signature"]
        command = f"export-approved {SLOT} {tenant['attempt_id']}"
        self.assertEqual(self.send(doc, attempt=tenant["attempt_id"], command=command), 0)
        # The command line the demo check built is the golden one (ghost-platform's parseArgs reads
        # the same file). Only the temporary root differs between runs, so it is written as ROOT.
        self.assertEqual(hashlib.sha256(GOLDEN.read_bytes()).hexdigest(), GOLDEN_SHA256)
        argv, _env = self.runner.calls[0]
        root = os.path.dirname(self.paths.state_dir)
        built = [arg.replace(root, "ROOT") for arg in argv[2:]]
        self.assertEqual(built, json.loads(GOLDEN.read_text(encoding="utf-8")))


class EveryPortalField(Signed):
    """Each field the portal signed, changed after the signature: the portal's check refuses."""

    CHANGES = {
        "approval_id": "approval-99",
        "demo_id": "demo-uuid-4",
        "approved_at": stamp(NOW - datetime.timedelta(minutes=5)),
        "expires_at": stamp(NOW + datetime.timedelta(hours=1)),
        "promotion_id": "promo-2026-12-20b",
        "slug": "demo-4",
    }

    def test_each_portal_field_changed_is_refused(self) -> None:
        for field, value in self.CHANGES.items():
            with self.subTest(field=field):
                doc = self.signed_doc(attempt=self.next_attempt())
                doc[field] = value
                self.refused_doc(
                    ("bad-signature", "wrong-demo", "bad-document", "expired"), doc
                )


class EveryTenantField(Signed):
    """Each field the tenant host signed, changed after its signature: its check refuses."""

    def test_each_tenant_field_changed_is_refused(self) -> None:
        changes: dict[str, object] = {
            "attempt_id": "attempt-0009",
            "expires_at": stamp(NOW + datetime.timedelta(hours=1)),
            "promotion_id": "promo-2026-12-20b",
            "recipient": RECIPIENT[:-1] + "p",
            "slug": "demo-4",
            "approval_id": "approval-99",
        }
        for field, value in changes.items():
            with self.subTest(field=field):
                doc = self.signed_doc(attempt=self.next_attempt())
                doc[field] = value
                self.refused_doc(
                    ("bad-signature", "wrong-demo", "wrong-attempt", "bad-document", "expired"), doc
                )


class Swapped(Signed):
    def test_the_tenant_signature_in_the_portal_place_is_refused(self) -> None:
        doc = self.signed_doc()
        doc["approval_signature"] = doc["tenant_signature"]
        self.refused_doc("bad-signature", doc)

    def test_the_portal_signature_in_the_tenant_place_is_refused(self) -> None:
        doc = self.signed_doc()
        doc["tenant_signature"] = doc["approval_signature"]
        self.refused_doc("bad-signature", doc)


class Listing(Signed):
    def test_a_tenant_host_not_on_the_list_is_refused(self) -> None:
        doc = self.signed_doc(tenant_principal="tenant-host-z", tenant_key=self.other)
        self.refused_doc("signer-not-listed", doc)

    def test_a_listed_host_with_another_key_is_refused(self) -> None:
        self.refused_doc("bad-signature", self.signed_doc(tenant_key=self.other))

    def test_the_portal_key_cannot_answer_as_a_tenant_host(self) -> None:
        self.refused_doc("bad-signature", self.signed_doc(tenant_key=self.portal))


class NotTogether(Signed):
    def test_a_portal_signature_and_a_tenant_answer_for_other_approvals_are_refused(self) -> None:
        # Each is genuine; the document carries one approval, so one of them does not match it.
        portal_part = self.signed_doc(approval_id="approval-88")
        tenant_part = self.signed_doc(approval_id="approval-99")
        doc = dict(portal_part)
        doc["tenant_signature"] = tenant_part["tenant_signature"]
        self.refused_doc("bad-signature", doc)

    def test_a_portal_signature_and_a_tenant_answer_for_other_requests_are_refused(self) -> None:
        portal_part = self.signed_doc(promotion_id="promo-2026-12-20a")
        tenant_part = self.signed_doc(promotion_id="promo-2026-12-20b")
        doc = dict(portal_part)
        doc["tenant_signature"] = tenant_part["tenant_signature"]
        self.refused_doc("bad-signature", doc)


class Replaced(Signed):
    def test_an_older_approval_is_refused_once_a_newer_one_is_accepted(self) -> None:
        older = self.signed_doc(
            attempt="attempt-0002",
            approval_id="approval-87",
            approved_at=stamp(NOW - datetime.timedelta(hours=3)),
        )
        newer = self.signed_doc(
            approval_id="approval-88",
            approved_at=stamp(NOW - datetime.timedelta(minutes=30)),
        )
        self.assertEqual(self.send_doc(newer), 0)
        self.refused_doc("replaced", older)


class Expiry(Signed):
    def test_an_expired_signed_approval_is_refused(self) -> None:
        self.refused_doc(
            "expired", self.signed_doc(expires_at=stamp(NOW - datetime.timedelta(seconds=1)))
        )
