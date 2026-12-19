"""Pins for the tenant_health_router role: off by default, the vendored bytes match the pin, the
unit runs as the claim's uid, and no task reads vars from a file."""

from __future__ import annotations

import hashlib
import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parents[2]
PROGRAM = ROLE / "files" / "ghost-platform" / "demo-host" / "provision" / "health_router.py"


def load_mapping(path: Path) -> dict[str, object]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise TypeError(path)
    return data


class TenantHealthRouterPins(unittest.TestCase):
    def test_the_switch_is_off_by_default(self) -> None:
        defaults = load_mapping(ROLE / "defaults" / "main.yml")
        self.assertIs(defaults["tenant_health_router_enabled"], False)

    def test_the_vendored_program_is_the_pinned_bytes(self) -> None:
        defaults = load_mapping(ROLE / "defaults" / "main.yml")
        digest = hashlib.sha256(PROGRAM.read_bytes()).hexdigest()
        self.assertEqual(defaults["tenant_health_router_program_sha256"], digest)

    def test_the_unit_runs_as_the_claims_uid_not_a_fixed_one(self) -> None:
        unit_path = ROLE / "templates" / "branchleft-tenant-health@.service.j2"
        unit = unit_path.read_text(encoding="utf-8")
        self.assertIn("User=%i", unit)
        self.assertIn("Group=%i", unit)
        self.assertNotIn("User=3", unit)

    def test_no_task_reads_vars_from_a_file(self) -> None:
        for name in ("main.yml", "_install.yml"):
            text = (ROLE / "tasks" / name).read_text(encoding="utf-8")
            self.assertNotIn("include_vars", text, name)


if __name__ == "__main__":
    unittest.main()
