"""Tests of how the edge_entry role is wired to edge-t, and of the switch that holds it back.

The role (roles/edge_entry) makes the account, the sudoers file and the forced-command key line
that let the provisioning controller publish and withdraw a tenant's hostname. edget lists it after
edge_stack, which installs the program it runs. owner_vars/edget.yml ships its switch false, so
edge-t's plan skips every task of the role, and holds the controller's public key, the same line the
controller already has in ci_jump_keys, so no hand step places it. Each test reads the real ansible/
tree; none runs Ansible.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml  # type: ignore[import-untyped]

ROOT = Path(__file__).resolve().parents[2]
ANSIBLE = ROOT / "ansible"
ROLE = ANSIBLE / "roles" / "edge_entry"
SWITCH = "edge_entry_enabled"
KEY = "edge_entry_key"
# The provisioning controller's entry among ci_jump_keys: the one that lists the tenants hosts only.
CONTROLLER_COMMENT = "The ops1 provisioning controller"


def _load(path: Path) -> object:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _mapping(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise TypeError(type(value).__name__)
    return {str(key): item for key, item in value.items()}


def _sequence(value: object) -> list[object]:
    if not isinstance(value, list):
        raise TypeError(type(value).__name__)
    return list(value)


def _owner_vars() -> dict[str, object]:
    return _mapping(_load(ANSIBLE / "owner_vars" / "edget.yml"))


def _playbook_roles() -> list[str]:
    plays = _sequence(_load(ANSIBLE / "playbooks" / "edget.yml"))
    entries = [_mapping(role) for role in _sequence(_mapping(plays[0])["roles"])]
    return [str(entry["role"]).rsplit("/", 1)[-1] for entry in entries]


def _controllers(jump: list[dict[str, object]]) -> list[dict[str, object]]:
    """The controller's entries: those with destinations of their own that reach app-t1. The other
    limited entry is ops1's key for the database server, which reaches db-t1 alone."""
    limited = [entry for entry in jump if "destinations" in entry]
    return [entry for entry in limited if "10.20.1.201" in _sequence(entry["destinations"])]


class EdgeEntryWiring(unittest.TestCase):
    def test_the_role_defaults_the_switch_off(self) -> None:
        defaults = _mapping(_load(ROLE / "defaults" / "main.yml"))
        self.assertIs(defaults.get(SWITCH), False)

    def test_the_owner_file_turns_the_switch_on(self) -> None:
        # Turned on after edge_stack_enabled, which owner_vars/edget.yml already holds true; the
        # controller's own edge section is switched on separately, after this applies.
        self.assertIs(_owner_vars().get(SWITCH), True)

    def test_edget_lists_the_role_right_after_the_edge_stack(self) -> None:
        listed = _sequence(_load(ANSIBLE / "checks" / "host_roles" / "edget.yml"))
        self.assertEqual(listed.index("edge_entry"), listed.index("edge_stack") + 1)
        roles = _playbook_roles()
        self.assertEqual(roles.index("edge_entry"), roles.index("edge_stack") + 1)

    def test_edge1_does_not_apply_the_role(self) -> None:
        listed = _sequence(_load(ANSIBLE / "checks" / "host_roles" / "edge1.yml"))
        self.assertNotIn("edge_entry", listed)

    def test_the_playbook_entry_is_a_plain_role_line(self) -> None:
        plays = _sequence(_load(ANSIBLE / "playbooks" / "edget.yml"))
        entries = [_mapping(role) for role in _sequence(_mapping(plays[0])["roles"])]
        (entry,) = [e for e in entries if str(e["role"]).endswith("/edge_entry")]
        self.assertEqual(entry, {"role": "../roles/edge_entry"})

    def test_the_key_is_the_controllers_own_entry_among_the_jump_keys(self) -> None:
        # One public key reaches edge-t both as the jump account's second-hop key and as the entry
        # account's, so the controller needs no second key and nothing is placed by hand. The two
        # lines are held equal here; changing one means changing both.
        doc = _owner_vars()
        jump = [_mapping(entry) for entry in _sequence(doc["ci_jump_keys"])]
        controller = _controllers(jump)
        self.assertEqual(len(controller), 1)
        self.assertEqual(doc[KEY], controller[0]["key"])

    def test_the_key_is_not_the_one_the_pipeline_uses(self) -> None:
        doc = _owner_vars()
        jump = [_mapping(entry) for entry in _sequence(doc["ci_jump_keys"])]
        pipeline = [entry for entry in jump if "destinations" not in entry]
        self.assertEqual(len(pipeline), 1)
        self.assertNotEqual(doc[KEY], pipeline[0]["key"])

    def test_the_jump_list_of_edget_does_not_gain_edge_t_for_this_key(self) -> None:
        # The controller reaches edge-t's own sshd through edge1's jump account, at edge-t's public
        # address, which edge1's file already permits for this key. edge-t's own jump list names the
        # hosts behind it, so it never needs edge-t itself for this key.
        doc = _owner_vars()
        jump = [_mapping(entry) for entry in _sequence(doc["ci_jump_keys"])]
        controller = _controllers(jump)
        self.assertNotIn(doc["ci_jump_own_address"], _sequence(controller[0]["destinations"]))


if __name__ == "__main__":
    unittest.main()
