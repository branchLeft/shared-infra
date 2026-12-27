"""Tests for the mail spool's owner values: owner_vars/appt1.yml and ops1's two spool keys.

Each test edits a copy of ansible/ and runs check_enrolment on it, so the real tree never changes.
"""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from check_enrolment import ROOT, check

APPT1_FILE = "owner_vars/appt1.yml"
OPS1_FILE = "owner_vars/ops1.yml"
DEMO1_FILE = "owner_vars/demo1.yml"
GOOD_DEMO1 = (
    "host_tls_identity_peer_cert: ''\n"
    "demo1_build_tunnel_ops1_public_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample'\n"
    "spool_path_account_public_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample'\n"
    "spool_path_account_from_address: '10.20.1.210'\n"
)
GOOD_APPT1 = (
    "tenant_mail_spool_enabled: true\n"
    "tenant_mail_spool_drain_token_sha256: '" + "a" * 64 + "'\n"
    "spool_path_account_public_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample'\n"
    "spool_path_account_from_address: '10.20.1.210'\n"
)


def _r10(findings: list[str]) -> list[str]:
    """The owner_vars findings, the only rule these tests are about."""
    return [finding for finding in findings if finding.startswith("R10 ")]


class SpoolOwnerVars(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        shutil.copytree(ROOT / "ansible", self.root / "ansible", symlinks=True)
        self.ansible = self.root / "ansible"

    def _write(self, relative: str, text: str) -> None:
        (self.ansible / relative).write_text(text, encoding="utf-8")

    def _append(self, relative: str, extra: str) -> None:
        path = self.ansible / relative
        path.write_text(path.read_text(encoding="utf-8") + extra, encoding="utf-8")

    def test_the_real_tree_has_no_owner_vars_finding(self) -> None:
        self.assertEqual(_r10(check(ROOT)), [])

    def test_appt1_with_all_four_spool_keys_passes(self) -> None:
        self._write(APPT1_FILE, GOOD_APPT1)
        self.assertEqual(_r10(check(self.root)), [])

    def test_appt1_with_an_unknown_key_is_refused(self) -> None:
        self._append(APPT1_FILE, "spool_path_account_loopback: 127.0.0.1\n")
        findings = _r10(check(self.root))
        self.assertTrue(
            any("must hold exactly" in finding for finding in findings), f"got {findings}"
        )

    def test_appt1_switch_as_text_is_refused(self) -> None:
        self._write(APPT1_FILE, "tenant_mail_spool_enabled: 'yes'\n")
        findings = _r10(check(self.root))
        self.assertTrue(
            any("tenant_mail_spool_enabled must be a bool" in f for f in findings),
            f"got {findings}",
        )

    def test_appt1_digest_as_a_number_is_refused(self) -> None:
        self._write(APPT1_FILE, "tenant_mail_spool_drain_token_sha256: 1234\n")
        findings = _r10(check(self.root))
        self.assertTrue(
            any("tenant_mail_spool_drain_token_sha256 must be text" in f for f in findings),
            f"got {findings}",
        )

    def test_ops1_may_hold_its_path_table(self) -> None:
        self._append(
            OPS1_FILE,
            "spool_paths_hosts: []\nspool_paths_alias_block: ''\n",
        )
        self.assertEqual(_r10(check(self.root)), [])

    def test_ops1_path_host_list_as_text_is_refused(self) -> None:
        self._append(OPS1_FILE, "spool_paths_hosts: 'app-t1'\n")
        findings = _r10(check(self.root))
        self.assertTrue(
            any("spool_paths_hosts must be a list" in f for f in findings),
            f"got {findings}",
        )

    def test_the_spool_keys_are_not_allowed_on_another_host(self) -> None:
        self._append("owner_vars/demo1.yml", "tenant_mail_spool_enabled: false\n")
        findings = _r10(check(self.root))
        self.assertTrue(findings, "demo1 must not accept the appt1 spool key")

    def test_demo1_with_the_spool_account_pair_filled_passes(self) -> None:
        self._write(DEMO1_FILE, GOOD_DEMO1)
        self.assertEqual(_r10(check(self.root)), [])

    def test_demo1_spool_account_key_as_a_number_is_refused(self) -> None:
        self._write(
            DEMO1_FILE,
            GOOD_DEMO1.replace(
                "spool_path_account_public_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample'",
                "spool_path_account_public_key: 5",
            ),
        )
        findings = _r10(check(self.root))
        self.assertTrue(
            any("spool_path_account_public_key must be text" in f for f in findings),
            f"got {findings}",
        )

    def test_demo1_without_the_spool_account_pair_is_refused(self) -> None:
        self._write(
            DEMO1_FILE,
            GOOD_DEMO1.replace("spool_path_account_from_address: '10.20.1.210'\n", ""),
        )
        self.assertTrue(_r10(check(self.root)), "a missing key must be refused")

    def test_appt1_without_its_playbook_vars_file_is_refused(self) -> None:
        playbook = self.ansible / "playbooks" / "appt1.yml"
        text = playbook.read_text(encoding="utf-8")
        line = "    - '{{ playbook_dir }}/../owner_vars/appt1.yml'\n"
        self.assertIn(line, text, "the sabotage matched nothing in playbooks/appt1.yml")
        playbook.write_text(text.replace(line, "", 1), encoding="utf-8")
        findings = check(self.root)
        self.assertTrue(
            any(finding.startswith("R2 appt1.yml: vars_files") for finding in findings),
            f"got {findings}",
        )


if __name__ == "__main__":
    unittest.main()
