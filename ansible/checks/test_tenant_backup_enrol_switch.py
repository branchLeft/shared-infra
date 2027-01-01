"""The tenant backup enrolment switch in owner_vars/ops1.yml turns on only with the owner's inputs.

The switch is an expression over host_age_identity_sealed and backup_restore_drill_env_enabled. It must be
false until both spare storage keys are sealed to ops1 and the restore drill's environment is enabled, so the
role's refusals never fail the ops1 apply. Each case renders the real expression from the real file.
"""

from __future__ import annotations

import unittest
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]
from check_enrolment import _is_gated_tenant_backup_switch
from jinja2.nativetypes import NativeEnvironment

ROOT = Path(__file__).resolve().parents[2]
OPS1_FILE = ROOT / "ansible" / "owner_vars" / "ops1.yml"
KEY_ID_DEST = "/etc/branchleft/sealed/tenant-backup-spare-access-key-id"
SECRET_DEST = "/etc/branchleft/sealed/tenant-backup-spare-secret-access-key"


def _switch_expression() -> str:
    """The raw value of tenant_backup_enrol_enabled as written in ops1.yml."""
    value = yaml.safe_load(OPS1_FILE.read_text(encoding="utf-8"))["tenant_backup_enrol_enabled"]
    assert isinstance(value, str), "the switch must be a template expression, not a literal"
    return value


def _render(context: dict[str, Any]) -> Any:
    """Evaluate the switch against a host's variables, as Jinja's native types do for Ansible."""
    template = NativeEnvironment().from_string(_switch_expression())
    return template.render(**context)


def _sealed(*dests: str) -> list[dict[str, str]]:
    return [{"name": dest.rsplit("/", 1)[1], "src": "x.age", "dest": dest} for dest in dests]


class TenantBackupEnrolSwitch(unittest.TestCase):
    def test_off_on_main_as_it_stands(self) -> None:
        self.assertIs(_render({"host_age_identity_sealed": [], "backup_restore_drill_env_enabled": False}), False)

    def test_off_with_no_variables_at_all(self) -> None:
        self.assertIs(_render({}), False)

    def test_off_with_both_keys_but_no_drill_environment(self) -> None:
        context = {"host_age_identity_sealed": _sealed(KEY_ID_DEST, SECRET_DEST)}
        self.assertIs(_render({**context, "backup_restore_drill_env_enabled": False}), False)
        self.assertIs(_render(context), False)

    def test_off_with_the_drill_but_one_key(self) -> None:
        for dests in ((KEY_ID_DEST,), (SECRET_DEST,)):
            with self.subTest(dests=dests):
                context = {"host_age_identity_sealed": _sealed(*dests), "backup_restore_drill_env_enabled": True}
                self.assertIs(_render(context), False)

    def test_off_when_a_key_is_sealed_under_another_name(self) -> None:
        other = "/etc/branchleft/sealed/some-other-value"
        context = {
            "host_age_identity_sealed": _sealed(KEY_ID_DEST, other),
            "backup_restore_drill_env_enabled": True,
        }
        self.assertIs(_render(context), False)

    def test_on_with_both_keys_sealed_and_the_drill_enabled(self) -> None:
        context = {
            "host_age_identity_sealed": _sealed(KEY_ID_DEST, SECRET_DEST),
            "backup_restore_drill_env_enabled": True,
        }
        self.assertIs(_render(context), True)


class TenantBackupSwitchChecker(unittest.TestCase):
    """The owner_vars checker accepts the gated template and refuses any other text for the switch."""

    def test_accepts_a_bool_and_the_gated_template(self) -> None:
        self.assertTrue(_is_gated_tenant_backup_switch(True))
        self.assertTrue(_is_gated_tenant_backup_switch(False))
        self.assertTrue(_is_gated_tenant_backup_switch(_switch_expression()))

    def test_refuses_other_text_and_templates_that_skip_the_sealed_keys(self) -> None:
        self.assertFalse(_is_gated_tenant_backup_switch("true"))
        self.assertFalse(_is_gated_tenant_backup_switch("{{ true }}"))
        self.assertFalse(
            _is_gated_tenant_backup_switch("{{ backup_restore_drill_env_enabled | default(false) }}")
        )


if __name__ == "__main__":
    unittest.main()
