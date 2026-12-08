"""Red-then-green proof that risk_class guards what the list names (run by ansible-offline.yml).

A role dropped from the reviewed list, an installed tool dropped from it, or a planted
reference the list does not cover must each turn the matching assertion red, naming it. The
real list must keep every assertion green. See risk_class.md.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from risk_class import (
    LIST_PATH,
    REPO_ROOT,
    UNPROVABLE,
    Rules,
    load_rules,
    tool_reference_problems,
    unlisted_container_users,
    verdict,
)

LIST_TEXT = (REPO_ROOT / LIST_PATH).read_text(encoding="utf-8")
# Three roles of two kinds: two lock-out roles and one data role.
SABOTAGED_ROLES = ("ci_jump", "backup_worker", "tunnel_account")
# A role whose tasks run a firewall tool a container cannot exercise.
SABOTAGED_CONTAINER_ROLE = "tenant_compose"
# An installed tool that a role and a playbook both read on a host.
SABOTAGED_TOOL = "ansible/tools/seed_host_inputs.py"


def assert_role_is_unprovable(rules: Rules, role: str) -> None:
    """Assert that a change to a data file of ``role`` is unprovable.

    Raises:
        AssertionError: the change is a content class, so the list does not guard the role.
    """
    # A data directory: only the list makes it unprovable, since any other role's data is content.
    path = f"ansible/roles/{role}/templates/guarded.j2"
    cls = verdict([path], rules, frozenset({role})).cls
    if cls != UNPROVABLE:
        message = f"{role}: a change to {path} is {cls}, so the list does not guard it"
        raise AssertionError(message)


def assert_tools_are_listed(rules: Rules, root: Path) -> None:
    """Assert that every reference into ansible/tools/ under ``root`` is on the list.

    Raises:
        AssertionError: a reference is not on the list, or names a directory or nothing.
    """
    problems = tool_reference_problems(root, rules)
    if problems:
        raise AssertionError("; ".join(problems))


def list_without(role: str) -> Rules:
    """Return the real rules with ``role`` taken off both role lists: the planted defect."""
    document: dict[str, object] = json.loads(LIST_TEXT)
    for key in ("lock_out_roles", "data_roles"):
        value = document[key]
        if isinstance(value, list):
            document[key] = [name for name in value if name != role]
    return load_rules(json.dumps(document))


def assert_container_roles_are_listed(rules: Rules) -> None:
    """Assert that every role using a container-unexercisable module is on the list.

    Raises:
        AssertionError: a role uses such a module and is not listed.
    """
    problems = unlisted_container_users(REPO_ROOT, rules)
    if problems:
        raise AssertionError("; ".join(problems))


def list_without_container_role(role: str) -> Rules:
    """Return the real rules with ``role`` taken off the container-unexercisable list."""
    document: dict[str, object] = json.loads(LIST_TEXT)
    value = document["container_unexercisable_roles"]
    if isinstance(value, list):
        document["container_unexercisable_roles"] = [name for name in value if name != role]
    return load_rules(json.dumps(document))


def list_without_tool(tool: str) -> Rules:
    """Return the real rules with ``tool`` taken off the installed list: the planted defect."""
    document: dict[str, object] = json.loads(LIST_TEXT)
    value = document["installed_tools"]
    if isinstance(value, list):
        document["installed_tools"] = [name for name in value if name != tool]
    return load_rules(json.dumps(document))


class Sabotage(unittest.TestCase):
    def test_the_real_list_guards_each_sabotaged_role(self) -> None:
        for role in SABOTAGED_ROLES:
            with self.subTest(role=role):
                assert_role_is_unprovable(load_rules(LIST_TEXT), role)

    def test_a_role_dropped_from_the_list_turns_the_assertion_red_naming_it(self) -> None:
        for role in SABOTAGED_ROLES:
            with self.subTest(role=role):
                with self.assertRaises(AssertionError) as caught:
                    assert_role_is_unprovable(list_without(role), role)
                self.assertIn(role, str(caught.exception))

    def test_the_real_tree_references_only_listed_tools(self) -> None:
        assert_tools_are_listed(load_rules(LIST_TEXT), REPO_ROOT)

    def test_an_installed_tool_dropped_from_the_list_turns_the_assertion_red_naming_it(
        self,
    ) -> None:
        with self.assertRaises(AssertionError) as caught:
            assert_tools_are_listed(list_without_tool(SABOTAGED_TOOL), REPO_ROOT)
        self.assertIn(SABOTAGED_TOOL, str(caught.exception))

    def test_the_real_list_names_every_role_that_uses_a_container_unexercisable_module(
        self,
    ) -> None:
        assert_container_roles_are_listed(load_rules(LIST_TEXT))

    def test_a_container_role_dropped_from_the_list_turns_the_assertion_red_naming_it(self) -> None:
        with self.assertRaises(AssertionError) as caught:
            assert_container_roles_are_listed(list_without_container_role(SABOTAGED_CONTAINER_ROLE))
        self.assertIn(SABOTAGED_CONTAINER_ROLE, str(caught.exception))

    def test_a_planted_whole_directory_reference_turns_the_assertion_red(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / "ansible" / "tools").mkdir(parents=True)
            role = root / "ansible" / "roles" / "planted" / "tasks"
            role.mkdir(parents=True)
            (role / "main.yml").write_text(
                "src: '{{ role_path }}/../../tools/'\n", encoding="utf-8"
            )
            with self.assertRaises(AssertionError) as caught:
                assert_tools_are_listed(load_rules(LIST_TEXT), root)
            self.assertIn("directory reference", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
