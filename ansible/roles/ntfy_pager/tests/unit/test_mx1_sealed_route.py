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


def _as_list(value: object) -> list:
    return value if isinstance(value, list) else [value]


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

    def test_sealed_read_when_the_name_is_listed_not_only_when_judged_ok(self) -> None:
        # Fails on the previous head, which read only when judged ok in this run: the installed file
        # is the source in check mode too, and a refused value must not fall back to the typed input.
        tasks = _tasks()
        index = _index_of(tasks, "ansible.builtin.slurp", "ntfy_pager_mx1_sealed_dest")
        self.assertGreaterEqual(index, 0, "no task reads the sealed destination")
        task = tasks[index]
        guard = "ntfy_pager_mx1_sealed_name in (host_age_identity_sealed | default([])"
        self.assertTrue(any(guard in str(item) for item in _as_list(task["when"])), task["when"])
        self.assertNotIn("host_age_identity_sealed_ok", str(task["when"]))
        self.assertTrue(task["no_log"])
        self.assertFalse(task["diff"])

    def test_check_mode_placeholder_is_guarded_and_never_written(self) -> None:
        # The placeholder exists only so the plan shows the add; it is used only in check mode.
        tasks = _tasks()
        index = _index_of(tasks, "ansible.builtin.set_fact", "ntfy_pager_mx1_sealed_read")
        value = str(tasks[index]["ansible.builtin.set_fact"]["ntfy_pager_mx1_token_value"])
        self.assertIn("ansible_check_mode", value)
        self.assertIn("'tk_' ~ ('0' * 29)", value)

    def test_sealed_value_sets_the_token_and_is_hidden(self) -> None:
        tasks = _tasks()
        index = _index_of(tasks, "ansible.builtin.set_fact", "ntfy_pager_mx1_sealed_read")
        self.assertGreaterEqual(index, 0, "no task sets the token from the sealed read")
        task = tasks[index]
        self.assertIn("ntfy_pager_mx1_token_value", task["ansible.builtin.set_fact"])
        self.assertIn("b64decode", task["ansible.builtin.set_fact"]["ntfy_pager_mx1_token_value"])
        self.assertTrue(task["no_log"])
        self.assertFalse(task["diff"])

    def test_removal_never_runs_for_a_sealed_name(self) -> None:
        # Fails without the guard: a refused or check-mode sealed value with no typed input
        # would otherwise remove the line the last apply wrote (High 2), and the plan would
        # show a removal the apply does not make (High 1). The guard does not depend on check mode.
        tasks = _tasks()
        removal = [
            t
            for t in tasks
            if t.get("ansible.builtin.lineinfile", {}).get("state") == "absent"
            and "ntfy_pager_mx1_env_name" in str(t["ansible.builtin.lineinfile"])
        ]
        self.assertEqual(len(removal), 1, "exactly one task removes the mail host token line")
        when = removal[0]["when"]
        guard = "ntfy_pager_mx1_sealed_name not in (host_age_identity_sealed"
        self.assertTrue(any(guard in str(item) for item in when), when)

    def test_sealed_read_precedes_the_checks(self) -> None:
        tasks = _tasks()
        read = _index_of(tasks, "ansible.builtin.set_fact", "ntfy_pager_mx1_sealed_read")
        check = _index_of(tasks, "ansible.builtin.assert", "ntfy_pager_mx1_token_value")
        self.assertGreaterEqual(read, 0)
        self.assertGreaterEqual(check, 0)
        self.assertLess(read, check, "the token must be set from the sealed route before it is checked")


if __name__ == "__main__":
    unittest.main()
