"""Tests of the owner switch that holds edge-t's edge stack back until the owner turns it on.

The switch is edge_stack_enabled. The role reads it, defaults it on (edge1 is unchanged), and
owner_vars/edget.yml ships it false, so edge-t's plan skips every task of the role. The playbook
entry stays a plain `role:` line, which check_enrolment R2 requires. Each test reads the real
ansible/ tree; none runs Ansible.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml  # type: ignore[import-untyped]

ROOT = Path(__file__).resolve().parents[2]
ANSIBLE = ROOT / "ansible"
ROLE = ANSIBLE / "roles" / "edge_stack"
SWITCH = "edge_stack_enabled"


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


def _role_entry(playbook: str) -> dict[str, object]:
    plays = _sequence(_load(ANSIBLE / "playbooks" / playbook))
    roles = _sequence(_mapping(plays[0])["roles"])
    entries = [_mapping(role) for role in roles]
    (entry,) = [e for e in entries if str(e.get("role", "")).endswith("/edge_stack")]
    return entry


class EdgetEdgeStackSwitch(unittest.TestCase):
    def test_the_role_defaults_the_switch_on_so_edge1_is_unchanged(self) -> None:
        defaults = _mapping(_load(ROLE / "defaults" / "main.yml"))
        self.assertIs(defaults.get(SWITCH), True)

    def test_the_switch_is_declared_as_a_bool_input_of_the_role(self) -> None:
        spec = _mapping(_load(ROLE / "meta" / "argument_specs.yml"))
        main = _mapping(_mapping(spec["argument_specs"])["main"])
        option = _mapping(_mapping(main["options"])[SWITCH])
        self.assertEqual(option["type"], "bool")
        self.assertIs(option["default"], True)

    def test_every_task_include_of_the_role_is_gated_by_the_switch(self) -> None:
        tasks = [_mapping(task) for task in _sequence(_load(ROLE / "tasks" / "main.yml"))]
        includes = [
            task for task in tasks if any(str(key).endswith("include_tasks") for key in task)
        ]
        self.assertEqual(len(includes), 2)
        for task in includes:
            # The switch is the first term of each include's condition, so a false switch skips it.
            self.assertTrue(str(task.get("when")).startswith(f"{SWITCH} and "))

    def test_the_owner_file_ships_the_switch_off_for_edget(self) -> None:
        doc = _mapping(_load(ANSIBLE / "owner_vars" / "edget.yml"))
        self.assertIs(doc.get(SWITCH), False)

    def test_edge1_owner_file_has_no_switch_so_its_edge_stack_applies(self) -> None:
        doc = _mapping(_load(ANSIBLE / "owner_vars" / "edge1.yml"))
        self.assertNotIn(SWITCH, doc)

    def test_edget_still_lists_the_role_as_a_plain_entry(self) -> None:
        self.assertEqual(_role_entry("edget.yml"), {"role": "../roles/edge_stack"})

    def test_edge1_still_applies_the_role_as_a_plain_entry(self) -> None:
        self.assertEqual(_role_entry("edge1.yml"), {"role": "../roles/edge_stack"})

    def test_the_secrets_refusal_is_still_in_the_role(self) -> None:
        text = "\n".join(p.read_text(encoding="utf-8") for p in (ROLE / "tasks").glob("*.yml"))
        self.assertIn("Refuse a secrets file that is missing", text)


if __name__ == "__main__":
    unittest.main()
