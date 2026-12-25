"""The ops1 round trip and health list name what the roles make and install on ops1.

Two faults from host-roundtrip run 50714345246 (21 Dec 2026): four files that roles make once on
the host were compared by content, so two equal hosts read as different; and an active timer the
control-plane backup role installs was not on ops1's health list.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

import host_roundtrip as rt

ROOT = Path(__file__).resolve().parents[2]
HOST = "ops1"

# Made once on the host by a role at its first run, with regenerate: never or a creates: guard
# (the tasks of the broker_tunnel_client, host_age_identity and provisioning_controller_host
# roles). Their content differs between two equal hosts, so they are compared by name, mode
# and owner.
MADE_ONCE = (
    "/etc/branchleft/broker-tunnel/id_ed25519",
    "/etc/branchleft/broker-tunnel/id_ed25519.pub",
    "/etc/branchleft/tunnel-keys/tenants-db/id_ed25519",
    "/etc/branchleft/tunnel-keys/tenants-db/id_ed25519.pub",
    "/etc/branchleft/host-age/identity.txt",
    "/etc/branchleft/host-age.pub",
    "/etc/branchleft/provisioning-controller/storage-gateway/storage-gateway.key",
    "/etc/branchleft/provisioning-controller/storage-gateway.pub",
)


class Ops1ScenarioTest(unittest.TestCase):
    def test_keys_a_role_makes_once_are_names_only(self) -> None:
        listed = {path for path, _reason in rt.load_scenario(HOST).names_only_trees}
        self.assertEqual([path for path in MADE_ONCE if path not in listed], [])


class Ops1HealthListTest(unittest.TestCase):
    def test_control_plane_backup_timer_is_listed_with_its_service(self) -> None:
        listed = json.loads((ROOT / "ansible/tools/health/ops1.json").read_text(encoding="utf-8"))
        self.assertIn(
            {
                "timer": "branchleft-control-plane-backup.timer",
                "service": "branchleft-control-plane-backup.service",
            },
            listed["timers"],
        )


if __name__ == "__main__":
    unittest.main()
