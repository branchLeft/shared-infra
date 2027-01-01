"""The committed register entry for the test tenant, and the task that pipes it in.

The portal's register entry program refuses an entry with a missing or extra field, and the approval
rules spare only the tenant named `demo-tenant` at slot 0 under `none:demo-tenant`. The entry must
also name the same tenant as the controller's own file, on a host the console places tenants on.
"""

import json
import unittest
from pathlib import Path
from typing import cast

import yaml  # type: ignore[import-untyped]

ROLE = Path(__file__).resolve().parents[2]
REPO = ROLE.parents[2]
ENTRY = ROLE / "files" / "register" / "demo-tenant.json"
CONTROLLER = ROLE.parent / "provisioning_controller_host" / "files" / "register.json"
ESTATE = REPO / "hetzner" / "control-plane" / "stack" / "placement" / "estate.json"


def findings(
    entry: dict[str, object], controller: dict[str, object], hosts: list[str]
) -> list[str]:
    """Name every way the entry is not the one the estate needs."""
    found = []
    if set(entry) != {"tenantId", "name", "kind", "identityOrgId", "ring", "host", "slot"}:
        found.append("fields")
    ids = [e["tenantId"] for e in cast(list[dict[str, object]], controller["entries"])]
    if entry.get("tenantId") not in ids:
        found.append("tenantId")
    wanted = {"name": "demo-tenant", "kind": "REAL", "identityOrgId": "none:demo-tenant", "slot": 0}
    found += [key for key, value in wanted.items() if entry.get(key) != value]
    if entry.get("ring") != "slot-0":
        found.append("ring")
    if entry.get("host") not in hosts:
        found.append("host")
    return found


def load(path: Path) -> dict[str, object]:
    return cast(dict[str, object], json.loads(path.read_text(encoding="utf-8")))


class TestRegisterEntry(unittest.TestCase):
    def setUp(self) -> None:
        self.entry = load(ENTRY)
        self.controller = load(CONTROLLER)
        self.hosts = cast(list[str], load(ESTATE)["hosts"])

    def test_the_committed_entry_is_the_estates_test_tenant(self) -> None:
        self.assertEqual(findings(self.entry, self.controller, self.hosts), [])

    def test_each_wrong_field_is_named(self) -> None:
        wrong = {
            "tenantId": "00000000-0000-4000-8000-000000000000",
            "name": "other",
            "kind": "DEMO",
            "identityOrgId": "123456",
            "ring": "demos",
            "host": "app-t9",
            "slot": 1,
        }
        for key, value in wrong.items():
            with self.subTest(key=key):
                broken = {**self.entry, key: value}
                self.assertEqual(findings(broken, self.controller, self.hosts), [key])

    def test_the_task_runs_only_where_the_controller_reads_the_database(self) -> None:
        tasks = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
        imported = "ansible.builtin.import_tasks"
        (call,) = [t for t in tasks if t.get(imported) == "_register_entry.yml"]
        switch = "control_plane_db_controller_enabled | default(false) | ansible.builtin.bool"
        self.assertIn(switch, call["when"])


if __name__ == "__main__":
    unittest.main()
