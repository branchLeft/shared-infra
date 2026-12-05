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


def _role_entry(playbook: str) -> dict[str, object]:
    plays = _load(ANSIBLE / "playbooks" / playbook)
    roles = plays[0]["roles"]  # type: ignore[index]
    (entry,) = [r for r in roles if str(r.get("role", "")).endswith("/edge_stack")]  # type: ignore[union-attr]
    return entry  # type: ignore[no-any-return]


class EdgetEdgeStackSwitch(unittest.TestCase):
    def test_the_role_defaults_the_switch_on_so_edge1_is_unchanged(self) -> None:
        defaults = _load(ROLE / "defaults" / "main.yml")
        self.assertIs(defaults.get(SWITCH), True)  # type: ignore[union-attr]

    def test_the_switch_is_declared_as_a_bool_input_of_the_role(self) -> None:
        spec = _load(ROLE / "meta" / "argument_specs.yml")
        option = spec["argument_specs"]["main"]["options"][SWITCH]  # type: ignore[index]
        self.assertEqual(option["type"], "bool")
        self.assertIs(option["default"], True)

    def test_every_task_include_of_the_role_is_gated_by_the_switch(self) -> None:
        tasks = _load(ROLE / "tasks" / "main.yml")
        includes = [
            t
            for t in tasks  # type: ignore[union-attr]
            if any(k.endswith("include_tasks") for k in t)
        ]
        self.assertEqual(len(includes), 2)
        for task in includes:
            # The switch is the first term of each include's condition, so a false switch skips it.
            self.assertTrue(str(task.get("when")).startswith(f"{SWITCH} and "))  # type: ignore[union-attr]

    def test_the_owner_file_ships_the_switch_off_for_edget(self) -> None:
        doc = _load(ANSIBLE / "owner_vars" / "edget.yml")
        self.assertIs(doc.get(SWITCH), False)  # type: ignore[union-attr]

    def test_edge1_owner_file_has_no_switch_so_its_edge_stack_applies(self) -> None:
        doc = _load(ANSIBLE / "owner_vars" / "edge1.yml")
        self.assertNotIn(SWITCH, doc)  # type: ignore[operator]

    def test_edget_still_lists_the_role_as_a_plain_entry(self) -> None:
        self.assertEqual(_role_entry("edget.yml"), {"role": "../roles/edge_stack"})

    def test_edge1_still_applies_the_role_as_a_plain_entry(self) -> None:
        self.assertEqual(_role_entry("edge1.yml"), {"role": "../roles/edge_stack"})

    def test_the_secrets_refusal_is_still_in_the_role(self) -> None:
        text = "\n".join(p.read_text(encoding="utf-8") for p in (ROLE / "tasks").glob("*.yml"))
        self.assertIn("Refuse a secrets file that is missing", text)


if __name__ == "__main__":
    unittest.main()
