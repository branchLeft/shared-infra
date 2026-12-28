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


if __name__ == "__main__":
    unittest.main()
