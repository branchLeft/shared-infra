"""The departure key's ssh config and controller section (ws#5984), rendered with jinja2.

Each alias of the departure key must hold exactly one identity, the departure key, with
IdentitiesOnly yes; the switch off must render exactly what it rendered before the switch existed.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path
from typing import Any

import jinja2
import yaml

ROLE = Path(__file__).resolve().parents[2]
ALIASES = (
    "branchleft-depart-edge1",
    "branchleft-depart-edget",
    "branchleft-depart-app",
    "branchleft-depart-db",
)
DEPART_KEY = "/run/credentials/provisioning-controller.service/depart-key"
ENTRY_KEY = "/run/credentials/provisioning-controller.service/ssh-key"


def _context(enabled: bool) -> dict[str, Any]:
    ctx: dict[str, Any] = {}
    for part in ("defaults/main.yml", "vars/main.yml"):
        ctx.update(yaml.safe_load((ROLE / part).read_text(encoding="utf-8")))
    ctx.update(
        {
            "provisioning_controller_host_depart_enabled": enabled,
            "provisioning_controller_host_edge1_jump_user": "jumpone",
            "provisioning_controller_host_edget_jump_user": "jumptwo",
            "provisioning_controller_host_edge1_address": "10.20.1.10",
            "provisioning_controller_host_edget_address": "94.130.108.53",
            "provisioning_controller_host_app_t1_address": "10.20.1.201",
            "provisioning_controller_host_db_t1_address": "10.20.1.200",
            "provisioning_controller_host_app_entry_user": "tenant-entry",
            "provisioning_controller_host_db_entry_user": "tenantdb",
            "provisioning_controller_host_edge_entry_enabled": False,
            "provisioning_controller_host_database_enabled": False,
            "provisioning_controller_host_run_state_file": "/state/run-state.jsonl",
            "provisioning_controller_host_steps_program": "/opt/steps",
            "provisioning_controller_host_register_file": "/reg.json",
            "provisioning_controller_host_escrow_dir": "/escrow",
            "provisioning_controller_host_steps_timeout_ms": 1000,
            "provisioning_controller_host_known_hosts_file": "/etc/kh",
            "provisioning_controller_host_ssh_config_file": "/etc/ssh_config",
            "provisioning_controller_host_ssh_key_runtime_path": ENTRY_KEY,
            "provisioning_controller_host_approvals_file": "/a.json",
            "provisioning_controller_host_handover_dir": "/h",
            "provisioning_controller_host_secrets_file": "/s.json",
            "provisioning_controller_host_stack_file": "/k.json",
            "provisioning_controller_host_owners_key_enabled": False,
            "provisioning_controller_host_owners_file": "/o.json",
            "provisioning_controller_host_platform_zone": "z",
            "tenant_backup_enrol_enabled": False,
        }
    )
    return ctx


def _render(template: str, enabled: bool) -> str:
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True)
    env.filters["to_json"] = lambda v: __import__("json").dumps(v)
    text = (ROLE / "templates" / template).read_text(encoding="utf-8")
    return env.from_string(text).render(_context(enabled))


def _blocks(text: str) -> dict[str, list[str]]:
    """Map each Host line to the option lines under it."""
    blocks: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line in text.splitlines():
        if line.startswith("Host "):
            current = blocks.setdefault(line[5:].strip(), [])
        elif line.startswith("  ") and current is not None:
            current.append(line.strip())
        else:
            current = None
    return blocks


class DepartSshConfig(unittest.TestCase):
    def test_switch_off_renders_nothing_new(self) -> None:
        off = _render("ssh_config.j2", enabled=False)
        self.assertNotIn("branchleft-depart", off)
        self.assertNotIn(DEPART_KEY, off)

    def test_each_alias_holds_exactly_one_identity_the_departure_key(self) -> None:
        blocks = _blocks(_render("ssh_config.j2", enabled=True))
        for alias in ALIASES:
            self.assertIn(alias, blocks)
            options = blocks[alias]
            identities = [o for o in options if o.startswith("IdentityFile ")]
            self.assertEqual([f"IdentityFile {DEPART_KEY}"], identities, alias)
            self.assertIn("IdentitiesOnly yes", options, alias)
            self.assertNotIn(ENTRY_KEY, "\n".join(options), alias)

    def test_no_existing_block_gains_the_departure_key(self) -> None:
        blocks = _blocks(_render("ssh_config.j2", enabled=True))
        for name, options in blocks.items():
            if name in ALIASES:
                continue
            self.assertNotIn(DEPART_KEY, "\n".join(options), name)
            self.assertLessEqual(
                len([o for o in options if o.startswith("IdentityFile ")]), 1, name
            )

    def test_aliases_point_at_the_one_host_each_names(self) -> None:
        blocks = _blocks(_render("ssh_config.j2", enabled=True))
        expected = {
            "branchleft-depart-edge1": "10.20.1.10",
            "branchleft-depart-edget": "94.130.108.53",
            "branchleft-depart-app": "10.20.1.201",
            "branchleft-depart-db": "10.20.1.200",
        }
        for alias, address in expected.items():
            self.assertIn(f"HostName {address}", blocks[alias], alias)


class DepartConfigSection(unittest.TestCase):
    def test_switch_off_has_no_depart_entry(self) -> None:
        self.assertNotIn("departEntry", _render("config.json.j2", enabled=False))

    def test_switch_on_names_the_two_accounts_and_both_hops(self) -> None:
        import json

        doc = json.loads(_render("config.json.j2", enabled=True))
        depart = doc["departEntry"]
        self.assertEqual(DEPART_KEY, depart["keyFile"])
        self.assertEqual({"user": "tenant-depart", "host": "10.20.1.201"}, depart["appHost"])
        self.assertEqual({"user": "tenantdbdepart", "host": "10.20.1.200"}, depart["dbHost"])
        self.assertEqual(
            [
                {"user": "jumpone", "host": "10.20.1.10"},
                {"user": "jumptwo", "host": "94.130.108.53"},
            ],
            depart["jumpHops"],
        )
        self.assertNotEqual(depart["keyFile"], doc["sshEntry"]["keyFile"])


ROLES = ROLE.parent
TASKS = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
DEPART_TASK_NAMES = [
    "Refuse the departure switch while its public half is missing or malformed",
    "Make the departure key if it is absent",
    "Stop if the departure key module refused, or its key is not the one owner_vars names",
    "Write the public half of the departure key",
    "Install the departure drop-in that hands the controller its departure key",
    "Remove the departure drop-in on a host where the departure switch is off",
]


def _task(name: str) -> str:
    start = TASKS.index(f"- name: {name}")
    nxt = TASKS.find("\n- name:", start + 1)
    return TASKS[start : nxt if nxt != -1 else len(TASKS)]


class DepartKeyTasks(unittest.TestCase):
    def test_the_key_is_made_by_the_same_module_in_its_own_directory(self) -> None:
        task = _task("Make the departure key if it is absent")
        self.assertIn("provisioning_controller_host_ssh_key:", task)
        self.assertIn("directory: '{{ provisioning_controller_host_depart_key_directory }}'", task)
        self.assertIn("public_file: '{{ provisioning_controller_host_depart_public_file }}'", task)
        self.assertIn("no_log: true", task)
        self.assertIn("diff: false", task)

    def test_every_depart_task_runs_only_while_the_switch_is_on_except_the_removal(self) -> None:
        for name in DEPART_TASK_NAMES[:5]:
            self.assertIn("depart_enabled | bool", _task(name), name)
        self.assertIn("not (provisioning_controller_host_depart_enabled | bool)", _task(DEPART_TASK_NAMES[5]))

    def test_the_switch_refuses_before_any_key_is_made(self) -> None:
        refuse = TASKS.index(f"- name: {DEPART_TASK_NAMES[0]}")
        make = TASKS.index(f"- name: {DEPART_TASK_NAMES[1]}")
        self.assertLess(refuse, make)

    def test_the_drop_in_names_the_same_credential_the_config_and_ssh_config_use(self) -> None:
        vars_text = (ROLE / "vars" / "main.yml").read_text(encoding="utf-8")
        self.assertIn("provisioning_controller_host_depart_credential_id: depart-key", vars_text)
        self.assertIn(
            "provisioning_controller_host_depart_key_runtime_path: "
            "/run/credentials/provisioning-controller.service/depart-key",
            vars_text,
        )
        self.assertIn("LoadCredential={{ provisioning_controller_host_depart_credential_id }}", _task(DEPART_TASK_NAMES[4]))

    def test_the_departure_key_is_off_by_default(self) -> None:
        defaults = (ROLE / "defaults" / "main.yml").read_text(encoding="utf-8")
        self.assertIn("provisioning_controller_host_depart_enabled: false", defaults)
        self.assertIn("provisioning_controller_host_depart_public_key: ''", defaults)


class DepartHop(unittest.TestCase):
    """The hop's ci_jump authorized_keys line for the departure key, rendered as ci_jump would."""

    def _render(self, destinations: list[str], port: int = 22) -> str:
        env = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True)
        ctx = {
            "ci_jump_fixed_options": "restrict,port-forwarding",
            "ci_jump_forced_command": "/usr/sbin/nologin",
            "ci_jump_port": port,
            "ci_jump_destinations": [],
            "ci_jump_keys": [
                {"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "A" * 43 + " depart",
                 "destinations": destinations}
            ],
        }
        text = (ROLES / "ci_jump" / "templates" / "authorized_keys.j2").read_text(encoding="utf-8")
        return env.from_string(text).render(ctx)

    def test_edget_forwards_to_the_two_targets_on_port_22_and_nothing_else(self) -> None:
        line = self._render(["10.20.1.201", "10.20.1.200"])
        self.assertEqual(
            ['permitopen="10.20.1.201:22"', 'permitopen="10.20.1.200:22"'],
            re.findall(r'permitopen="[^"]+"', line),
        )
        self.assertIn("restrict,port-forwarding,", line)

    def test_edge1_forwards_to_the_one_hop_only(self) -> None:
        line = self._render(["94.130.108.53"])
        self.assertEqual(['permitopen="94.130.108.53:22"'], re.findall(r'permitopen="[^"]+"', line))

    def test_the_hop_port_is_the_one_constant_22(self) -> None:
        # ci_jump writes one port for every destination of every key. A forward to another port
        # therefore cannot be written without changing this constant, which this test holds.
        jump = yaml.safe_load((ROLES / "ci_jump" / "vars" / "main.yml").read_text(encoding="utf-8"))
        self.assertEqual(22, jump["ci_jump_port"])

    def test_the_entry_key_and_the_departure_key_are_different_lines(self) -> None:
        entry = self._render(["10.20.1.201", "10.20.1.200"])
        self.assertNotIn("depart", entry.split(" ", 1)[0])


class KeysAreSeparate(unittest.TestCase):
    def test_the_entry_program_has_no_depart_verb(self) -> None:
        entry = (ROLES / "tenant_entry" / "files" / "branchleft_tenant_entry.py").read_text(encoding="utf-8")
        self.assertNotIn('"depart"', entry)
        self.assertNotIn("drop-tenant-db", entry)

    def test_the_depart_key_runs_a_different_program_from_the_entry_key(self) -> None:
        entry_vars = (ROLES / "tenant_entry" / "vars" / "main.yml").read_text(encoding="utf-8")
        depart_vars = (ROLES / "tenant_depart_entry" / "vars" / "main.yml").read_text(encoding="utf-8")
        entry_program = re.search(r"^tenant_entry_program: (\S+)$", entry_vars, re.M)
        depart_program = re.search(r"^tenant_depart_entry_program: (\S+)$", depart_vars, re.M)
        self.assertIsNotNone(entry_program)
        self.assertIsNotNone(depart_program)
        self.assertNotEqual(entry_program.group(1), depart_program.group(1))


if __name__ == "__main__":
    unittest.main()
