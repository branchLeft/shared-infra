"""Wiring tests for the shared verdict_hop role (workspace#5941, workspace#5892).

Both callers include this role with the same file: tenant_onboarding (its plain apply and its
guarded slot step, with the slot UIDs) and demo1 (no slots, so demo1 gets the group and volume).
These read files only. They fail if a caller stops including the role, if demo1 drops it from its
playbook or host role list, or if a caller copies the gid or volume name instead of including it.

Sabotage, the CI-runnable red and then green: remove the verdict_hop include from demo1's
playbook, and these tests fail; restore it and they pass.
"""

import unittest
from pathlib import Path
from typing import Any

import yaml

ANSIBLE = Path(__file__).resolve().parents[4]
TENANT_TASKS = ANSIBLE / "roles" / "tenant_onboarding" / "tasks"
PLAYBOOK = ANSIBLE / "playbooks" / "demo1.yml"
HOST_ROLES = ANSIBLE / "checks" / "host_roles" / "demo1.yml"
ROLE_NAME = "verdict_hop"


def _load(path: Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _includes(path: Path) -> list[dict[str, Any]]:
    return [t["ansible.builtin.include_role"] | {"_task": t} for t in _load(path) if "ansible.builtin.include_role" in t]


class WiringTests(unittest.TestCase):
    def test_demo1_applies_the_shared_role_before_the_demo_build(self) -> None:
        roles: list[str] = []
        for play in _load(PLAYBOOK):
            for entry in play.get("roles", []):
                name = entry["role"] if isinstance(entry, dict) else entry
                roles.append(name.replace("../roles/", "").split(" ")[0])
        self.assertIn(ROLE_NAME, roles)
        self.assertLess(roles.index(ROLE_NAME), roles.index("demo1_build"))

    def test_the_host_role_list_names_the_shared_role(self) -> None:
        self.assertIn(ROLE_NAME, _load(HOST_ROLES))

    def test_tenant_onboarding_includes_the_role_with_its_slot_uids(self) -> None:
        for name in ("hop.yml", "_volumes.yml"):
            inc = _includes(TENANT_TASKS / name)
            self.assertEqual(len(inc), 1, f"{name} includes the role once")
            self.assertEqual(inc[0]["name"], "../roles/verdict_hop")
            self.assertEqual(inc[0]["_task"]["vars"]["verdict_hop_uids"], "{{ tenant_onboarding_hop_uids }}")

    def test_no_caller_copies_the_gid_or_the_volume_name(self) -> None:
        for path in (TENANT_TASKS / "hop.yml", TENANT_TASKS / "_volumes.yml", PLAYBOOK):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("31200", text, path.name)
            self.assertNotIn("branchleft-verdict-hop", text, path.name)


if __name__ == "__main__":
    unittest.main()
