"""Tests for check_test_tenant_register: the real files agree, and each sabotage is refused."""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from typing import cast

import check_test_tenant_register as check

TENANT = "6f3c9a1e-2b7d-4e58-8a14-9d0c5b7e2f61"
DEMO = "3b8e0d7a-5c1f-4a92-9e6d-7f2a4c8b1e05"

GOOD_CONTROLLER: dict[str, object] = {
    "entries": [{"tenantId": TENANT, "appHostSlot": "demo-tenant"}]
}
GOOD_DEMOS: dict[str, object] = {
    "demos": [
        {
            "tenantId": TENANT,
            "demoId": DEMO,
            "address": "demo-tenant.example.test",
            "state": "LIVE",
            "expiresAt": None,
        }
    ]
}
GOOD_SEED: dict[str, object] = {"requests": [{"tenantId": TENANT, "tier": "essentials"}]}


def first_demo(document: dict[str, object]) -> dict[str, object]:
    """Return the one demo of a copied register, for a test to change."""
    return cast(dict[str, object], cast(list[object], document["demos"])[0])


def write(tmp: Path, controller: object, demos: object, seed: object) -> tuple[Path, Path, Path]:
    paths = (tmp / "register.json", tmp / "demos.json", tmp / "seed.json")
    for path, body in zip(paths, (controller, demos, seed), strict=True):
        path.write_text(json.dumps(body), encoding="utf-8")
    return paths


class TestTestTenantRegister(unittest.TestCase):
    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._dir.name)

    def tearDown(self) -> None:
        self._dir.cleanup()

    def run_check(self, controller: object, demos: object, seed: object) -> list[str]:
        return check.check(*write(self.tmp, controller, demos, seed))

    def test_the_real_files_agree(self) -> None:
        self.assertEqual(check.main([]), 0)

    def test_agreeing_files_pass(self) -> None:
        self.assertEqual(self.run_check(GOOD_CONTROLLER, GOOD_DEMOS, GOOD_SEED), [])

    def test_a_changed_id_in_one_file_is_refused(self) -> None:
        demos = copy.deepcopy(GOOD_DEMOS)
        first_demo(demos)["tenantId"] = "11111111-1111-4111-8111-111111111111"
        problems = self.run_check(GOOD_CONTROLLER, demos, GOOD_SEED)
        self.assertIn("demo register's tenantId differs from the controller register's", problems)

    def test_a_seed_for_another_tenant_is_refused(self) -> None:
        seed = {
            "requests": [{"tenantId": "11111111-1111-4111-8111-111111111111", "tier": "essentials"}]
        }
        problems = self.run_check(GOOD_CONTROLLER, GOOD_DEMOS, seed)
        self.assertIn("seed's tenantId differs from the controller register's", problems)

    def test_a_slug_instead_of_a_uuid_is_refused(self) -> None:
        controller = {"entries": [{"tenantId": "demo-tenant", "appHostSlot": "demo-tenant"}]}
        problems = self.run_check(controller, GOOD_DEMOS, GOOD_SEED)
        self.assertIn("controller register's tenantId is not a UUID", problems)

    def test_a_slot_change_is_refused(self) -> None:
        controller = {"entries": [{"tenantId": TENANT, "appHostSlot": "other"}]}
        problems = self.run_check(controller, GOOD_DEMOS, GOOD_SEED)
        self.assertTrue(any("appHostSlot" in p for p in problems))

    def test_an_extra_demo_field_is_refused(self) -> None:
        demos = copy.deepcopy(GOOD_DEMOS)
        first_demo(demos)["extra"] = 1
        problems = self.run_check(GOOD_CONTROLLER, demos, GOOD_SEED)
        self.assertTrue(any("exactly the API's fields" in p for p in problems))


if __name__ == "__main__":
    unittest.main()
