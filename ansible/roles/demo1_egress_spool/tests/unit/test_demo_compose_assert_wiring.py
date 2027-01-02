"""The Compose posture check reads the file where the run reads it.

A plan (check mode) judges the vendored golden, which lives on the controller, so that read
must be delegated to localhost without become. An apply judges the host file, so that read must
stay on the host and must not be delegated. Delegating both reads breaks the apply; delegating
neither breaks every plan. This module turns red if either wiring is lost.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parents[2]
TASKS = ROLE / "tasks" / "_compose_assert.yml"


def load() -> list[dict[str, object]]:
    data = yaml.safe_load(TASKS.read_text(encoding="utf-8"))
    assert isinstance(data, list)  # noqa: S101 - narrows the type
    return data


class NoSuchTaskError(AssertionError):
    """The wiring test expects a task that the file does not have."""


def named(tasks: list[dict[str, object]], prefix: str) -> dict[str, object]:
    for task in tasks:
        if str(task.get("name", "")).startswith(prefix):
            return task
    raise NoSuchTaskError(prefix)


def module_args(task: dict[str, object], module: str) -> dict[str, object]:
    body = task[module]
    assert isinstance(body, dict)  # noqa: S101 - narrows the type
    return body


def slurp_src(task: dict[str, object]) -> str:
    return str(module_args(task, "ansible.builtin.slurp")["src"])


class ComposeReadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tasks = load()

    def test_the_plan_read_is_delegated_to_the_controller(self) -> None:
        read = named(self.tasks, "Read the vendored Compose file on the controller")
        self.assertEqual(read.get("delegate_to"), "localhost")
        self.assertIs(read.get("become"), False)
        self.assertEqual(read.get("when"), "ansible_check_mode")
        self.assertIn("demo1_egress_spool_vendored_root", slurp_src(read))

    def test_the_apply_read_stays_on_the_host(self) -> None:
        read = named(self.tasks, "Read the Compose file on the host")
        self.assertNotIn("delegate_to", read)
        self.assertEqual(read.get("when"), "not ansible_check_mode")
        self.assertEqual(slurp_src(read), "{{ demo1_egress_spool_compose_dest }}")

    def test_the_parse_chooses_the_read_that_ran(self) -> None:
        parse = named(self.tasks, "Parse the Compose file")
        expr = str(module_args(parse, "ansible.builtin.set_fact")["demo1_egress_spool_compose_doc"])
        self.assertIn("demo1_egress_spool_compose_raw_plan if ansible_check_mode", expr)


if __name__ == "__main__":
    unittest.main()
