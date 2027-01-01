"""The link from the one database switch to the controller's backup enrolment.

It runs through the rendered config. A direct sign-up's plan reaches `enrol-backups` only if the
controller reads its tenants from the database (the config names source "database") and its
configuration names `backupEnrolDir`. This test renders the real `config.json.j2` with the switch as
the control_plane_db vars file ships it, and with the backup enrolment switched on, and reads back
what the controller would be given.

The rest of the configuration is left blank: only the keys this link depends on are asserted.
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

import jinja2

ROLE = Path(__file__).resolve().parents[2]
ROLES = ROLE.parent
TEMPLATE_DIR = ROLE / "templates"
DB_VARS = ROLES / "control_plane_db" / "vars" / "main.yml"
SWITCH_LINE = re.compile(r"^control_plane_db_controller_enabled:\s*(true|false)\s*$", re.MULTILINE)
BACKUP_ENROL_DIR = "/var/lib/branchleft/backup-enrol"
NO_SWITCH_LINE = "control_plane_db_controller_enabled is not a plain true/false line"


class _Blank(jinja2.Undefined):
    """A value the test does not set: empty where it is used as text, a container or a flag."""

    def __str__(self) -> str:
        return "0"

    # jinja2 types these hooks as returning Never (they raise); the blank overrides return values.
    def __int__(self) -> int:  # type: ignore[override]
        return 0

    def __bool__(self) -> bool:
        return False

    def __len__(self) -> int:
        return 0

    def __call__(self, *args: object, **kwargs: object) -> _Blank:  # type: ignore[override]
        return self

    def __getattr__(self, name: str) -> _Blank:
        if name.startswith("__"):
            raise AttributeError(name)
        return self


def _to_json(value: object) -> str:
    return json.dumps("" if isinstance(value, jinja2.Undefined) else value)


def _as_bool(value: object) -> bool:
    return value is True or str(value).lower() == "true"


def _shipped_switch() -> bool:
    """Return the switch's value as the control_plane_db vars file ships it.

    The value is read from the file, not copied.

    Raises:
        AssertionError: the switch line is missing or is not a plain true/false line.

    """
    match = SWITCH_LINE.search(DB_VARS.read_text(encoding="utf-8"))
    if match is None:
        raise AssertionError(NO_SWITCH_LINE)
    return match.group(1) == "true"


def _render(context: dict[str, object]) -> dict[str, object]:
    # The output is JSON config, not HTML, so autoescape would only change the values compared.
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(TEMPLATE_DIR)),
        undefined=_Blank,
        autoescape=False,  # noqa: S701 - a JSON config, not HTML
    )
    env.filters["to_json"] = _to_json
    env.filters["bool"] = _as_bool
    text = env.get_template("config.json.j2").render(context)
    loaded: dict[str, object] = json.loads(text)
    return loaded


class ControllerDatabaseEnrolLinkTest(unittest.TestCase):
    def _context(self, database_enabled: bool, enrol_enabled: bool) -> dict[str, object]:
        return {
            "provisioning_controller_host_database_enabled": database_enabled,
            "provisioning_controller_host_database_host": "/var/run/branchleft-db",
            "provisioning_controller_host_database_port": 5432,
            "provisioning_controller_host_database_name": "portal",
            "provisioning_controller_host_database_user": "portal_controller_login",
            "provisioning_controller_host_database_password_runtime_path": "/run/controller/db.pw",
            "provisioning_controller_host_steps_timeout_ms": 600000,
            "tenant_backup_enrol_enabled": enrol_enabled,
        }

    def test_shipped_switch_reads_database_and_enrols_backups(self) -> None:
        """Red on main, where the switch is false: no database source, so no tenants to plan."""
        config = _render(self._context(database_enabled=_shipped_switch(), enrol_enabled=True))
        self.assertEqual(config.get("source"), "database")
        self.assertNotIn("approvalsFile", config)
        self.assertNotIn("registerFile", config)
        self.assertEqual(config.get("backupEnrolDir"), BACKUP_ENROL_DIR)

    def test_switch_off_names_neither_database_nor_enrolment(self) -> None:
        config = _render(self._context(database_enabled=False, enrol_enabled=False))
        self.assertNotIn("source", config)
        self.assertNotIn("backupEnrolDir", config)


if __name__ == "__main__":
    unittest.main()
