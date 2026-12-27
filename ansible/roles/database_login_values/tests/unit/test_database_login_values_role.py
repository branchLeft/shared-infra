"""The role's tasks: names checked first, the module run once per name, and no logging.

The module's own behaviour is in test_database_login_values.py. These tests read the role's files.
"""

import re
import unittest
from pathlib import Path

import yaml  # type: ignore[import-untyped]

ROLE = Path(__file__).resolve().parents[2]
ROLES = ROLE.parent


def load(path: Path) -> object:
    """Read a YAML file."""
    return yaml.safe_load(path.read_text(encoding="utf-8"))


class RoleTests(unittest.TestCase):
    """The task file, the constants and the argument spec."""

    def setUp(self) -> None:
        """Read the role's tasks and variables."""
        self.tasks: list[dict[str, object]] = load(ROLE / "tasks" / "main.yml")  # type: ignore[assignment]
        self.vars: dict[str, object] = load(ROLE / "vars" / "main.yml")  # type: ignore[assignment]

    def test_the_names_are_one_short_lower_case_word_and_the_only_one_is_ops1s_dump_login(
        self,
    ) -> None:
        self.assertEqual(["tenants-db-dump"], self.vars["database_login_values_names"])
        pattern = str(self.vars["database_login_values_name_pattern"])
        self.assertEqual(r"^[a-z][a-z0-9-]{0,30}\Z", pattern)
        self.assertIsNotNone(re.match(pattern, "tenants-db-dump"))
        self.assertIsNone(re.match(pattern, "Tenants"))

    def test_the_root_is_the_one_root_only_folder(self) -> None:
        self.assertEqual("/etc/branchleft/database-logins", self.vars["database_login_values_root"])

    def test_every_role_variable_starts_with_the_role_name(self) -> None:
        for key in self.vars:
            with self.subTest(key=key):
                self.assertTrue(key.startswith("database_login_values_"), key)

    def test_the_name_check_comes_before_the_module_runs(self) -> None:
        names = [str(task.get("name", "")) for task in self.tasks]
        check = names.index(
            "Refuse a login name that is not one short lower-case word, or that is repeated"
        )
        run = [i for i, task in enumerate(self.tasks) if "database_login_values" in task]
        self.assertEqual(1, len(run))
        self.assertLess(check, run[0])

    def test_the_module_runs_once_per_name_under_no_log_and_without_a_diff(self) -> None:
        run = [task for task in self.tasks if "database_login_values" in task]
        self.assertEqual(1, len(run))
        self.assertIs(True, run[0]["no_log"])
        self.assertIs(False, run[0]["diff"])
        self.assertEqual("{{ database_login_values_names }}", run[0]["loop"])

    def test_no_task_reads_or_prints_a_password_or_a_check_value(self) -> None:
        for task in self.tasks:
            text = yaml.safe_dump(task, width=10_000)
            with self.subTest(task=task.get("name")):
                if "password" in text or "verifier" in text:
                    self.assertIs(True, task.get("no_log"))
                self.assertNotIn("slurp", text)

    def test_the_argument_spec_has_no_input(self) -> None:
        spec = load(ROLE / "meta" / "argument_specs.yml")
        self.assertEqual({}, spec["argument_specs"]["main"]["options"])  # type: ignore[index]

    def test_the_role_is_listed_on_ops1_right_after_the_tunnel_keys(self) -> None:
        play = load(ROLES.parent / "playbooks" / "ops1.yml")
        applied = [entry["role"] for entry in play[0]["roles"]]  # type: ignore[index]
        at = applied.index("../roles/database_login_values")
        self.assertEqual("../roles/tunnel_keys", applied[at - 1])
        self.assertEqual("../roles/broker_tunnel_client", applied[at + 1])


if __name__ == "__main__":
    unittest.main()
