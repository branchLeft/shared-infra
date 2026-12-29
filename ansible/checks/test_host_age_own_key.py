"""Step 3 of the host age key switch: db1 and app1 make their own age key, as edge1 and ops1 do.

The switch is the owner's per-host value in owner_vars/HOST.yml.
The role includes no task without it.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml  # type: ignore[import-untyped]

OWNER_VARS = Path(__file__).resolve().parent.parent / "owner_vars"
SWITCH = "host_age_identity_enabled"


class HostAgeOwnKeyTest(unittest.TestCase):
    def _switch(self, host: str) -> object:
        path = OWNER_VARS / f"{host}.yml"
        self.assertTrue(path.is_file(), f"{path} must exist: the role's switch lives there")
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return doc.get(SWITCH, False)

    def test_db1_switch_is_on(self) -> None:
        self.assertIs(self._switch("db1"), True)

    def test_app1_switch_is_on(self) -> None:
        self.assertIs(self._switch("app1"), True)

    def test_edge1_and_ops1_switch_stays_on(self) -> None:
        self.assertIs(self._switch("edge1"), True)
        self.assertIs(self._switch("ops1"), True)


if __name__ == "__main__":
    unittest.main()
