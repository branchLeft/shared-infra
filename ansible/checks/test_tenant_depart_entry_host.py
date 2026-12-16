"""The app host's plan with tenant_depart_entry in its role list, while the switch is off.

The role's own contract is in roles/tenant_depart_entry/tests/unit. This file holds the host's
side of it: the role is on the app host's list, after the inputs and the onboarding role it
follows; the switch is off unless the host's inputs turn it on; and while it is off, the tasks
that run change nothing but absent files. So the host's plan adds no `tenant-depart` account
and no sudoers rule. A sabotage that turns the switch on by default must fail here.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml  # type: ignore[import-untyped]

CHECKS = Path(__file__).resolve().parent
ANSIBLE = CHECKS.parent
HOST_LIST = CHECKS / "host_roles" / "appt1.yml"
ROLE = ANSIBLE / "roles" / "tenant_depart_entry"
SWITCH = "tenant_depart_entry_enabled"
ROLE_NAME = "tenant_depart_entry"
PLAYBOOK = ANSIBLE / "playbooks" / "appt1.yml"
ROLE_LINE = re.compile(r"^\s*- role: \.\./roles/([a-z0-9_]+)", re.MULTILINE)
# Modules that create or write something on the host. While the switch is off none may run.
CREATING_MODULES = frozenset(
    (
        "user",
        "copy",
        "template",
        "ansible.builtin.user",
        "ansible.builtin.copy",
        "ansible.builtin.template",
    )
)


def load_list(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    lines = [line for line in text.splitlines() if line.startswith("- ")]
    return [line[2:].strip() for line in lines]


def load_mapping(path: Path) -> dict[str, object]:
    parsed: object = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        raise TypeError(path)
    return {str(key): value for key, value in parsed.items()}


def off_block_tasks(tasks: list[dict[str, object]]) -> list[dict[str, object]]:
    """The tasks of the block that runs when the switch is off."""
    found: list[dict[str, object]] = []
    for item in tasks:
        when = str(item.get("when", ""))
        if "not (" + SWITCH in when and "not " in when:
            block = item.get("block")
            if isinstance(block, list):
                found.extend(
                    {str(key): value for key, value in task.items()}
                    for task in block
                    if isinstance(task, dict)
                )
    return found


class TenantDepartEntryOnAppHost(unittest.TestCase):
    def test_the_role_is_on_the_app_host_list_after_the_onboarding_role(self) -> None:
        hosts = load_list(HOST_LIST)
        self.assertIn(ROLE_NAME, hosts)
        self.assertLess(hosts.index("tenant_entry"), hosts.index(ROLE_NAME))
        self.assertLess(hosts.index("host_inputs"), hosts.index(ROLE_NAME))

    def test_the_playbook_applies_the_role_after_tenant_entry_as_the_host_list_does(self) -> None:
        playbook_text = PLAYBOOK.read_text(encoding="utf-8")
        applied = ROLE_LINE.findall(playbook_text)
        self.assertIn(ROLE_NAME, applied)
        self.assertLess(applied.index("tenant_entry"), applied.index(ROLE_NAME))
        # Every role the host list names is applied by the playbook, in the same order.
        hosts = load_list(HOST_LIST)
        in_playbook_order = [name for name in applied if name in hosts]
        self.assertEqual(in_playbook_order, hosts)

    def test_the_switch_is_off_by_default(self) -> None:
        defaults = load_mapping(ROLE / "defaults" / "main.yml")
        self.assertIs(defaults.get(SWITCH), False)

    def test_the_host_list_does_not_set_the_switch(self) -> None:
        self.assertNotIn(SWITCH, HOST_LIST.read_text(encoding="utf-8"))

    def test_while_off_no_task_creates_an_account_a_rule_or_a_key(self) -> None:
        tasks_raw = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
        self.assertIsInstance(tasks_raw, list)
        tasks = [
            {str(key): value for key, value in item.items()}
            for item in tasks_raw
            if isinstance(item, dict)
        ]
        off = off_block_tasks(tasks)
        self.assertTrue(off, "the off block has no tasks, so the test would prove nothing")
        for task in off:
            modules = [key for key in task if key not in ("name", "when", "no_log", "diff")]
            self.assertEqual(len(modules), 1, f"task has not one module: {task.get('name')}")
            module = modules[0]
            self.assertNotIn(module, CREATING_MODULES, f"off block runs {module}")
            self.assertIn(module, ("file", "ansible.builtin.file"), f"not a removal: {module}")
            args = task[module]
            self.assertIsInstance(args, dict)
            self.assertEqual(args.get("state") if isinstance(args, dict) else None, "absent")


if __name__ == "__main__":
    unittest.main()
