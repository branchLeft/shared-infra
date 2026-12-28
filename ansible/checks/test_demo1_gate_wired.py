"""demo1_gate rides demo1's ordinary gated release: in the playbook, the host's role list and the vendored check.

The role is off until its image digest is set, so wiring it writes
nothing to demo1 today.
"""

from __future__ import annotations

import unittest
from pathlib import Path

from check_pins import load_yaml
from check_vendored_ghost_platform import ROLES as VENDORED_ROLES

ROOT = Path(__file__).resolve().parents[2]
PLAYBOOK = ROOT / "ansible" / "playbooks" / "demo1.yml"
HOST_ROLES = ROOT / "ansible" / "checks" / "host_roles" / "demo1.yml"
GATE = "demo1_gate"
EGRESS = "demo1_egress_spool"


def playbook_roles() -> list[str]:
    """Return the role names of demo1's play, in order, from the ``../roles/NAME`` entries."""
    plays, problem = load_yaml(PLAYBOOK)
    assert problem is None, problem
    assert isinstance(plays, list)
    roles: list[str] = []
    for play in plays:
        assert isinstance(play, dict)
        for entry in play.get("roles") or []:
            name = entry["role"] if isinstance(entry, dict) else entry
            roles.append(str(name).removeprefix("../roles/"))
    return roles


def host_role_list() -> list[str]:
    """Return the roles listed for demo1 in checks/host_roles/demo1.yml."""
    loaded, problem = load_yaml(HOST_ROLES)
    assert problem is None, problem
    assert isinstance(loaded, list)
    return [str(item) for item in loaded]


class DemoOneGateWiringTests(unittest.TestCase):
    def test_the_playbook_applies_the_gate_after_the_egress_spool(self) -> None:
        roles = playbook_roles()
        self.assertIn(GATE, roles)
        self.assertGreater(roles.index(GATE), roles.index(EGRESS))

    def test_the_host_role_list_names_the_gate_after_the_egress_spool(self) -> None:
        roles = host_role_list()
        self.assertIn(GATE, roles)
        self.assertGreater(roles.index(GATE), roles.index(EGRESS))

    def test_the_vendored_check_compares_the_gate_copies(self) -> None:
        self.assertIn(GATE, VENDORED_ROLES)


if __name__ == "__main__":
    unittest.main()
