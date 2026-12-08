"""Red-then-green proof that risk_class guards each listed role (run by ansible-offline.yml).

A role dropped from the reviewed list must turn the per-role assertion red, naming the role.
The real list must keep it green. See risk_class.md.
"""

from __future__ import annotations

import json
import unittest

from risk_class import LIST_PATH, REPO_ROOT, Rules, classify, load_rules

LIST_TEXT = (REPO_ROOT / LIST_PATH).read_text(encoding="utf-8")
# Three roles of two kinds: two lock-out roles and one data role.
SABOTAGED_ROLES = ("ci_jump", "backup_worker", "tunnel_account")


def assert_role_is_high(rules: Rules, role: str) -> None:
    """Assert that a change to a data file of ``role`` is high-risk.

    Raises:
        AssertionError: the change is routine, so the list does not guard the role.
    """
    # A data directory: only the list makes it high, since any other role's data is routine.
    path = f"ansible/roles/{role}/templates/guarded.j2"
    found = classify([path], rules, frozenset({role}))
    if not found:
        message = f"{role}: a change to {path} is routine, so the list does not guard it"
        raise AssertionError(message)


def list_without(role: str) -> Rules:
    """Return the real rules with ``role`` taken off both role lists: the planted defect."""
    document: dict[str, object] = json.loads(LIST_TEXT)
    for key in ("lock_out_roles", "data_roles"):
        value = document[key]
        if isinstance(value, list):
            document[key] = [name for name in value if name != role]
    return load_rules(json.dumps(document))


class Sabotage(unittest.TestCase):
    def test_the_real_list_guards_each_sabotaged_role(self) -> None:
        for role in SABOTAGED_ROLES:
            with self.subTest(role=role):
                assert_role_is_high(load_rules(LIST_TEXT), role)

    def test_a_role_dropped_from_the_list_turns_the_assertion_red_naming_it(self) -> None:
        for role in SABOTAGED_ROLES:
            with self.subTest(role=role):
                with self.assertRaises(AssertionError) as caught:
                    assert_role_is_high(list_without(role), role)
                self.assertIn(role, str(caught.exception))


if __name__ == "__main__":
    unittest.main()
