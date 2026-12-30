"""demo1's mail spool path on ops1 (alpha break 12): the owner values that let ops1 collect a trial site's mail.

Reads owner_vars/ops1.yml only. Before the change, spool_paths_hosts and spool_paths_alias_block are
unset and the collector has no sending server, so these tests fail.
"""

from __future__ import annotations

import ipaddress
import unittest

from check_enrolment import ROOT

import yaml  # type: ignore[import-untyped]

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
        self.assertIsInstance(rows, list, "spool_paths_hosts must be set on ops1")
        matched = [row for row in rows if isinstance(row, dict) and row.get("slug") == "demo1"]
        self.assertEqual(len(matched), 1, "spool_paths_hosts needs exactly one demo1 row")
        return matched[0]

    def test_demo1_has_a_spool_path_row(self) -> None:
        row = self._demo1_row()
        self.assertEqual(row.get("spool_port"), DEMO1_SPOOL_PORT)
        self.assertTrue(str(row.get("ssh_host", "")).strip(), "demo1 row needs ssh_host")
        self.assertTrue(str(row.get("host_key", "")).startswith("ssh-ed25519 "))

    def test_alias_block_is_a_private_block_outside_the_estate_network(self) -> None:
        block = ipaddress.ip_network(str(self.values.get("spool_paths_alias_block", "")))
        self.assertTrue(block.subnet_of(ipaddress.ip_network("10.0.0.0/8")))
        self.assertFalse(block.overlaps(ipaddress.ip_network("10.20.0.0/16")))

    def test_demo1_descriptor_address_is_the_alias_in_the_block(self) -> None:
        block = ipaddress.ip_network(str(self.values.get("spool_paths_alias_block", "")))
        demo1 = [
            row
            for row in self.values.get("mail_collector_hosts", [])
            if isinstance(row, dict) and row.get("slug") == "demo1"
        ]
        self.assertEqual(len(demo1), 1)
        self.assertIn(ipaddress.ip_address(str(demo1[0]["app_host_ip"])), block)

    def test_the_collector_has_a_sending_server(self) -> None:
        self.assertEqual(self.values.get("mail_collector_smtp_host"), "mx1.branchleft.co.uk")


if __name__ == "__main__":
    unittest.main()
