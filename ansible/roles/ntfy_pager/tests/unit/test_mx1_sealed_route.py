"""The mail host token may come from the sealed route (workspace#5600).

The role reads /etc/branchleft/sealed/ntfy-pager-mx1-token only when host_age_identity judged it ok in
this run, and then uses it in place of the typed input. These tests read the real YAML and hold:

- the sealed name is a valid sealed name and its destination is the fixed folder plus that name;
- a task reads the destination only when the name is in host_age_identity_sealed_ok, no_log and diff off;
- a task sets the token value from that read, no_log and diff off, before any check of the value.

Sabotage, red then green, is recorded in the commit message: drop the read task from tasks/main.yml and
test_sealed_read_precedes_the_checks fails.
"""

import re
import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parents[2]
NAME_PATTERN = re.compile(r"[a-z][a-z0-9-]{0,62}")


def _load(relative: str) -> object:
    return yaml.safe_load((ROLE / relative).read_text())


def _tasks() -> list[dict]:
    tasks = _load("tasks/main.yml")
    assert isinstance(tasks, list)
    return tasks


def _index_of(tasks: list[dict], module: str, attribute: str) -> int:
    for index, task in enumerate(tasks):
        if module in task and attribute in str(task[module]):
            return index
    return -1


class MailHostTokenSealedRouteTest(unittest.TestCase):
    def test_sealed_name_and_destination_are_valid(self) -> None:
        variables = _load("vars/main.yml")
        assert isinstance(variables, dict)
        name = variables["ntfy_pager_mx1_sealed_name"]
        dest = variables["ntfy_pager_mx1_sealed_dest"]
        self.assertIsNotNone(NAME_PATTERN.fullmatch(name), name)
        self.assertEqual(dest, "/etc/branchleft/sealed/" + name)

    def test_sealed_read_only_when_judged_ok(self) -> None:
        tasks = _tasks()
        index = _index_of(tasks, "ansible.builtin.slurp", "ntfy_pager_mx1_sealed_dest")
        self.assertGreaterEqual(index, 0, "no task reads the sealed destination")
        task = tasks[index]
        self.assertIn("ntfy_pager_mx1_sealed_name in (host_age_identity_sealed_ok", task["when"])
        self.assertTrue(task["no_log"])
        self.assertFalse(task["diff"])

    def test_sealed_value_sets_the_token_and_is_hidden(self) -> None:
        tasks = _tasks()
        index = _index_of(tasks, "ansible.builtin.set_fact", "ntfy_pager_mx1_sealed_read")
        self.assertGreaterEqual(index, 0, "no task sets the token from the sealed read")
        task = tasks[index]
        self.assertIn("ntfy_pager_mx1_token_value", task["ansible.builtin.set_fact"])
        self.assertIn("b64decode", task["ansible.builtin.set_fact"]["ntfy_pager_mx1_token_value"])
        self.assertTrue(task["no_log"])
        self.assertFalse(task["diff"])

    def test_sealed_read_precedes_the_checks(self) -> None:
        tasks = _tasks()
        read = _index_of(tasks, "ansible.builtin.set_fact", "ntfy_pager_mx1_sealed_read")
        check = _index_of(tasks, "ansible.builtin.assert", "ntfy_pager_mx1_token_value")
        self.assertGreaterEqual(read, 0)
        self.assertGreaterEqual(check, 0)
        self.assertLess(read, check, "the token must be set from the sealed route before it is checked")


if __name__ == "__main__":
    unittest.main()
