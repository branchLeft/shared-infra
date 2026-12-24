"""The trial worker joins the trial broker network that broker_tunnel_client makes, by one name.

The two roles may not import each other, so the name is pinned here by reading the other role's
variables file as text: the worker's unit must join exactly the network that role names, and must
fail its start when that network is missing rather than run without it.

Sabotage: a worker unit that names another network fails the equality test, with both names shown.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml  # type: ignore[import-untyped]

ROLE = Path(__file__).resolve().parent.parent.parent
TUNNEL_VARS = ROLE.parent / "broker_tunnel_client" / "vars" / "main.yml"
WORKER = ROLE / "files" / "branchleft-demo-lifecycle.service"
CONTROL_PLANE_NETWORK = "control-plane_default"


def tunnel_network() -> str:
    loaded = yaml.safe_load(TUNNEL_VARS.read_text(encoding="utf-8"))
    return str(loaded["broker_tunnel_client_trial_network"])


class SharedNetworkNameTests(unittest.TestCase):
    def setUp(self) -> None:
        self.unit = WORKER.read_text(encoding="utf-8")
        self.joined = re.findall(r"--network (\S+)", self.unit)

    def test_the_worker_joins_the_network_the_tunnel_role_makes(self) -> None:
        name = tunnel_network()
        self.assertIn(
            name,
            self.joined,
            f"the worker joins {self.joined}, not the trial network {name} that "
            "broker_tunnel_client makes: the two roles have drifted apart",
        )

    def test_the_worker_keeps_the_stack_network_as_well(self) -> None:
        self.assertEqual(self.joined, [CONTROL_PLANE_NETWORK, tunnel_network()])

    def test_the_start_fails_by_name_when_the_trial_network_is_missing(self) -> None:
        name = tunnel_network()
        check = [line for line in self.unit.splitlines() if line.startswith("ExecStartPre=")]
        self.assertTrue(
            any("network inspect" in line and line.endswith(name) for line in check),
            f"no ExecStartPre inspects the trial network {name} before the run: {check}",
        )
        self.assertFalse(
            any(line.startswith("ExecStartPre=-") and "network" in line for line in check),
            "the network check must not be ignorable: a missing network must fail the start",
        )


if __name__ == "__main__":
    unittest.main()
