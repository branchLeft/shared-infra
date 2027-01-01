"""The tenant backup enrolment switch in owner_vars/ops1.yml is off in the change that adds it.

The role's refusals need the owner's inputs on the host, which a check-mode plan does not write. So the switch
stays a literal false here; a follow-up PR turns it on after those inputs are applied.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml  # type: ignore[import-untyped]
from check_enrolment import TENANT_BACKUP_ENROL_KEY, _owner_key_problems

ROOT = Path(__file__).resolve().parents[2]
OPS1_FILE = ROOT / "ansible" / "owner_vars" / "ops1.yml"


class TenantBackupEnrolSwitch(unittest.TestCase):
    def test_ops1_switch_is_a_literal_false(self) -> None:
        doc = yaml.safe_load(OPS1_FILE.read_text(encoding="utf-8"))
        self.assertIs(doc[TENANT_BACKUP_ENROL_KEY], False)

    def test_checker_accepts_a_bool_and_refuses_text(self) -> None:
        self.assertFalse([p for p in _owner_key_problems({TENANT_BACKUP_ENROL_KEY: False}) if TENANT_BACKUP_ENROL_KEY in p])
        self.assertFalse([p for p in _owner_key_problems({TENANT_BACKUP_ENROL_KEY: True}) if TENANT_BACKUP_ENROL_KEY in p])
        self.assertTrue([p for p in _owner_key_problems({TENANT_BACKUP_ENROL_KEY: "{{ true }}"}) if TENANT_BACKUP_ENROL_KEY in p])


if __name__ == "__main__":
    unittest.main()
