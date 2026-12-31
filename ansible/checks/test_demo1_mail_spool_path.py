"""demo1's mail spool path on ops1 (alpha break 12): the owner values that let ops1 collect
a trial site's mail.

Reads owner_vars/ops1.yml only. Before the change, spool_paths_hosts and spool_paths_alias_block are
unset and the collector has no sending server, so these tests fail.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import unittest

import yaml  # type: ignore[import-untyped]
from check_enrolment import ROOT

OPS1 = ROOT / "ansible" / "owner_vars" / "ops1.yml"
DEMO1_SPOOL_PORT = 8095


def _ops1() -> dict[str, object]:
    loaded = yaml.safe_load(OPS1.read_text(encoding="utf-8"))
    return loaded if isinstance(loaded, dict) else {}


class Demo1MailSpoolPath(unittest.TestCase):
    def setUp(self) -> None:
        self.values = _ops1()

    def _demo1_row(self) -> dict[str, object]:
        rows = self.values.get("spool_paths_hosts")
        if not isinstance(rows, list):
            self.fail("spool_paths_hosts must be set on ops1")
        matched = [row for row in rows if isinstance(row, dict) and row.get("slug") == "demo1"]
        self.assertEqual(len(matched), 1, "spool_paths_hosts needs exactly one demo1 row")
        return matched[0]

    def test_demo1_has_a_spool_path_row(self) -> None:
        row = self._demo1_row()
        self.assertEqual(row.get("spool_port"), DEMO1_SPOOL_PORT)
        self.assertTrue(str(row.get("ssh_host", "")).strip(), "demo1 row needs ssh_host")
        self.assertTrue(str(row.get("host_key", "")).startswith("ssh-ed25519 "))

    def test_alias_block_is_a_private_block_outside_the_estate_network(self) -> None:
        block = ipaddress.IPv4Network(str(self.values.get("spool_paths_alias_block", "")))
        self.assertTrue(block.subnet_of(ipaddress.IPv4Network("10.0.0.0/8")))
        self.assertFalse(block.overlaps(ipaddress.ip_network("10.20.0.0/16")))

    def test_demo1_descriptor_address_is_the_alias_in_the_block(self) -> None:
        block = ipaddress.IPv4Network(str(self.values.get("spool_paths_alias_block", "")))
        hosts = self.values.get("mail_collector_hosts", [])
        if not isinstance(hosts, list):
            self.fail("mail_collector_hosts must be a list")
        demo1 = [row for row in hosts if isinstance(row, dict) and row.get("slug") == "demo1"]
        self.assertEqual(len(demo1), 1)
        self.assertIn(ipaddress.ip_address(str(demo1[0]["app_host_ip"])), block)

    def test_the_collector_sending_server_is_left_for_the_owner(self) -> None:
        # shared-infra#2076 keeps mail_collector_smtp_host empty until the owner seeds it.
        self.assertEqual(self.values.get("mail_collector_smtp_host"), "")


class Demo1DrainTokenIsHashed(unittest.TestCase):
    """demo1's spool takes the drain token's SHA-256, never the token (review on 81fa5652)."""

    ROLE = ROOT / "ansible" / "roles" / "demo1_egress_spool"

    def test_the_compose_file_takes_the_hash_not_the_token(self) -> None:
        golden = (
            self.ROLE
            / "files"
            / "ghost-platform"
            / "render-core"
            / "test"
            / "golden"
            / "mail-spool-compose.demo1.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("SHIM_DRAIN_TOKEN_SHA256: '${SHIM_DRAIN_TOKEN_SHA256:?", golden)
        self.assertNotIn("SHIM_DRAIN_TOKEN: '", golden)

    def test_the_golden_pin_matches_the_file(self) -> None:
        pins = yaml.safe_load((self.ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
        golden_rel = "render-core/test/golden/mail-spool-compose.demo1.yml"
        pinned = [f["sha256"] for f in pins["demo1_egress_spool_files"] if f["path"] == golden_rel]
        self.assertEqual(len(pinned), 1)
        digest = hashlib.sha256((self.ROLE / "files" / "ghost-platform" / golden_rel).read_bytes())
        self.assertEqual(pinned[0], digest.hexdigest())

    def test_the_spool_image_is_the_hash_capable_build(self) -> None:
        golden = (
            self.ROLE
            / "files"
            / "ghost-platform"
            / "render-core"
            / "test"
            / "golden"
            / "mail-spool-compose.demo1.yml"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "mailgun-shim:02f1abd42cee2064d16ceaeb76a45fc719e57775@sha256:42220a00", golden
        )

    def test_a_missing_hash_line_skips_the_spool_not_the_apply(self) -> None:
        tasks = yaml.safe_load((self.ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
        spool = [t for t in tasks if "_spool.yml" in str(t)]
        self.assertTrue(spool)
        self.assertIn("token_line_present", str(spool[0].get("when", "")))

    def test_the_image_pin_file_is_rewritten_so_an_old_pin_cannot_survive(self) -> None:
        tasks = yaml.safe_load((self.ROLE / "tasks" / "_spool.yml").read_text(encoding="utf-8"))
        pin = [
            t
            for t in tasks
            if "IMAGE=" in str(t.get("ansible.builtin.copy", {}).get("content", ""))
        ]
        self.assertEqual(len(pin), 1)
        # Only an absent or pre-hash pin is overwritten: force is the old-pin test,
        # never a constant true.
        self.assertEqual(
            pin[0]["ansible.builtin.copy"].get("force"), "{{ demo1_egress_spool_pin_is_old }}"
        )

    def test_the_token_file_line_is_a_hash_line(self) -> None:
        loaded = yaml.safe_load((self.ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
        pattern = re.compile(loaded["demo1_egress_spool_token_line_pattern"])
        self.assertIsNotNone(pattern.match("SHIM_DRAIN_TOKEN_SHA256=" + "a" * 64))
        self.assertIsNone(pattern.match("SHIM_DRAIN_TOKEN=some-raw-token"))


if __name__ == "__main__":
    unittest.main()
