"""The ActivityPub grant plan: exact privilege sets, one database, no global or grant-option rights.

The privilege sets are the contract's (ghost-platform scripts/activitypub-contract/CONTRACT.md).
A test that names a set here fails if the module's set drifts from the contract's.
"""

from __future__ import annotations

import unittest

import activitypub_db_grants as grants
from activitypub_db_grants import PlanError

APP_HOST = "10.20.1.201"
MIGRATE_PASSWORD = "MIGRATE_TEST_VALUE_0123456789abcdef"  # noqa: S105 - a stand-in, not a secret
SERVICE_PASSWORD = "SERVICE_TEST_VALUE_0123456789abcdef"  # noqa: S105 - a stand-in, not a secret


class PrivilegeSetTests(unittest.TestCase):
    def test_migrate_holds_the_ten_contract_privileges(self) -> None:
        self.assertEqual(
            set(grants.MIGRATE_PRIVILEGES),
            {
                "ALTER",
                "CREATE",
                "CREATE TEMPORARY TABLES",
                "DELETE",
                "DROP",
                "INDEX",
                "INSERT",
                "REFERENCES",
                "SELECT",
                "UPDATE",
            },
        )

    def test_service_holds_rows_only(self) -> None:
        self.assertEqual(set(grants.SERVICE_PRIVILEGES), {"SELECT", "INSERT", "UPDATE", "DELETE"})


class PlanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.plan = grants.build_plan(MIGRATE_PASSWORD, SERVICE_PASSWORD, APP_HOST)

    def test_plan_creates_the_database_first_then_two_accounts(self) -> None:
        self.assertEqual(len(self.plan), 7)
        self.assertTrue(self.plan[0].startswith("CREATE DATABASE IF NOT EXISTS `activitypub`"))
        self.assertIn("CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci", self.plan[0])
        self.assertIn("'activitypub_migrate'@'10.20.1.201'", self.plan[1])
        self.assertIn("'activitypub_service'@'10.20.1.201'", self.plan[4])

    def test_every_grant_names_the_one_database_and_no_other(self) -> None:
        grant_lines = [line for line in self.plan if line.startswith("GRANT ")]
        self.assertEqual(len(grant_lines), 2)
        for line in grant_lines:
            self.assertIn(" ON `activitypub`.* TO ", line)
            self.assertNotIn("*.*", line)
            self.assertNotIn("GRANT OPTION", line)

    def test_service_grant_is_exactly_rows_only(self) -> None:
        service_grant = [line for line in self.plan if "'activitypub_service'" in line][-1]
        self.assertEqual(
            service_grant,
            "GRANT SELECT, INSERT, UPDATE, DELETE ON `activitypub`.* TO "
            "'activitypub_service'@'10.20.1.201';",
        )

    def test_migrate_grant_is_exactly_the_ten_privileges(self) -> None:
        migrate_grant = [line for line in self.plan if "'activitypub_migrate'" in line][-1]
        privileges = migrate_grant.removeprefix("GRANT ").split(" ON ")[0].split(", ")
        self.assertEqual(set(privileges), set(grants.MIGRATE_PRIVILEGES))
        self.assertEqual(len(privileges), 10)

    def test_passwords_appear_only_in_user_statements(self) -> None:
        for line in self.plan:
            if line.startswith("GRANT ") or line.startswith("CREATE DATABASE"):
                self.assertNotIn(MIGRATE_PASSWORD, line)
                self.assertNotIn(SERVICE_PASSWORD, line)

    def test_create_user_is_idempotent(self) -> None:
        self.assertTrue(self.plan[1].startswith("CREATE USER IF NOT EXISTS "))
        self.assertTrue(self.plan[4].startswith("CREATE USER IF NOT EXISTS "))

    def test_account_repr_does_not_print_the_password(self) -> None:
        spec = grants.account_spec(
            grants.SERVICE_ACCOUNT,
            APP_HOST,
            SERVICE_PASSWORD,
            grants.SERVICE_PRIVILEGES,
            grants.SERVICE_MAX_CONNECTIONS,
        )
        self.assertNotIn(SERVICE_PASSWORD, repr(spec))
        self.assertIn(grants.SERVICE_ACCOUNT, repr(spec))

    def test_connection_caps_match_the_contract(self) -> None:
        self.assertIn("WITH MAX_USER_CONNECTIONS 3;", self.plan[5])
        self.assertIn("WITH MAX_USER_CONNECTIONS 2;", self.plan[2])


class RefusalTests(unittest.TestCase):
    def test_refuses_a_public_address(self) -> None:
        with self.assertRaisesRegex(PlanError, "not a private address"):
            grants.build_plan(MIGRATE_PASSWORD, SERVICE_PASSWORD, "8.8.8.8")

    def test_refuses_a_wildcard_or_malformed_host(self) -> None:
        for host in ("%", "10.20.1.*", "10.20.1", "10.20.1.201/32"):
            with self.subTest(host=host), self.assertRaises(PlanError):
                grants.build_plan(MIGRATE_PASSWORD, SERVICE_PASSWORD, host)

    def test_refuses_a_password_that_needs_quoting(self) -> None:
        # Length is in range (26 characters), so only the character check can refuse it.
        bad = "ABCDEFGHIJKLMNOPQRSTUVWX'x"
        self.assertTrue(24 <= len(bad) <= 128)
        with self.assertRaises(PlanError) as raised:
            grants.build_plan(bad, SERVICE_PASSWORD, APP_HOST)
        self.assertIn("outside the allowed characters", str(raised.exception))
        self.assertNotIn(bad, str(raised.exception))

    def test_refuses_a_short_password(self) -> None:
        with self.assertRaises(PlanError):
            grants.build_plan("short", SERVICE_PASSWORD, APP_HOST)


if __name__ == "__main__":
    unittest.main()
