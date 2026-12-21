"""demo1_edge rides demo1's ordinary gated release: after the gate, in the playbook and host list.

The role is off until demo1_edge_enabled is set true, so wiring it
writes nothing to demo1 today.
"""

from __future__ import annotations

import unittest
from pathlib import Path

from check_pins import load_yaml

ROOT = Path(__file__).resolve().parents[2]
PLAYBOOK = ROOT / "ansible" / "playbooks" / "demo1.yml"
HOST_ROLES = ROOT / "ansible" / "checks" / "host_roles" / "demo1.yml"
EDGE = "demo1_edge"
GATE = "demo1_gate"


def playbook_roles() -> list[str]:
    """Return the role names of demo1's play, in order, from the ``../roles/NAME`` entries."""
    plays, problem = load_yaml(PLAYBOOK)
    roles: list[str] = []
    if problem is not None or not isinstance(plays, list):
        return roles
    for play in plays:
        for entry in play.get("roles") or []:
            name = entry["role"] if isinstance(entry, dict) else entry
            roles.append(str(name).removeprefix("../roles/"))
    return roles


def host_role_list() -> list[str]:
    """Return the roles listed for demo1 in checks/host_roles/demo1.yml."""
    loaded, problem = load_yaml(HOST_ROLES)
    if problem is not None or not isinstance(loaded, list):
        return []
    return [str(item) for item in loaded]


class DemoOneEdgeWiringTests(unittest.TestCase):
    def test_the_playbook_applies_the_edge_after_the_gate(self) -> None:
        roles = playbook_roles()
        self.assertIn(EDGE, roles)
        self.assertGreater(roles.index(EDGE), roles.index(GATE))

    def test_the_host_role_list_names_the_edge_after_the_gate(self) -> None:
        roles = host_role_list()
        self.assertIn(EDGE, roles)
        self.assertGreater(roles.index(EDGE), roles.index(GATE))


if __name__ == "__main__":
    unittest.main()
