"""The inputs role's state fact and the judged sealed values it passes to the module.

The role's own task expressions are evaluated here, as Ansible would judge them with the role's
variables and Ansible's filters and tests. Nothing is copied from the tasks.
"""

import unittest
from collections.abc import Mapping
from pathlib import Path
from typing import cast

import jinja2
from ansible.plugins.filter.core import FilterModule
from ansible.plugins.test.core import TestModule
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
STATE_FACT = "mail_collector_inputs_state"
DEFAULT_TASK = "Set the collector's input state to its default"
READY_TASK = "Set the collector's input state to ready"
MODULE_TASK = "Make the collector's input file from the sealed files, then check it"


def tasks() -> list[dict[str, object]]:
    """Return the role's tasks."""
    text = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
    return cast("list[dict[str, object]]", YAML(typ="safe").load(text))


def named(name_start: str) -> dict[str, object]:
    """Return the one task whose name starts with the text.

    Raises:
        AssertionError: when no task, or more than one, matches.
    """
    found = [t for t in tasks() if str(t.get("name", "")).startswith(name_start)]
    if len(found) != 1:
        message = f"{len(found)} tasks start with {name_start!r}"
        raise AssertionError(message)
    return found[0]


def render(text: str, variables: Mapping[str, object]) -> str:
    """Render one Jinja expression with Ansible's filters and tests, and the given variables."""
    # Ansible text, never HTML, so there is nothing to escape.
    environment = jinja2.Environment(  # noqa: S701
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True
    )
    environment.filters.update(FilterModule().filters())
    # Ansible's own default filter does not accept jinja's undefined value outside a template run;
    # Jinja's default does, and it means the same thing for an undefined name.
    environment.filters["default"] = jinja2.filters.do_default
    environment.tests.update(TestModule().tests())
    return environment.from_string(text).render(**variables)


def holds(task: dict[str, object], variables: Mapping[str, object]) -> bool:
    """Return whether every `when` condition of the task holds for the variables."""
    conditions = task.get("when", [])
    if isinstance(conditions, str):
        conditions = [conditions]
    return all(
        render("{{ " + str(c) + " }}", variables) == "True" for c in cast("list[str]", conditions)
    )


def that_holds(task: dict[str, object], variables: Mapping[str, object]) -> bool:
    """Return whether every `that` condition of an assert task holds for the variables."""
    items = cast("dict[str, object]", task["ansible.builtin.assert"])["that"]
    return all(
        render("{{ " + str(c) + " }}", variables) == "True" for c in cast("list[str]", items)
    )


def collector_named(name_start: str) -> dict[str, object]:
    """Return the first task of the collector role whose name starts with this text."""
    text = (ROLE.parent / "mail_collector" / "tasks" / "main.yml").read_text(encoding="utf-8")
    loaded = cast("list[dict[str, object]]", YAML(typ="safe").load(text))
    return next(task for task in loaded if str(task.get("name", "")).startswith(name_start))


def set_fact_value(task: dict[str, object], variables: Mapping[str, object]) -> str:
    """Return the rendered value the task's set_fact sets for the state fact."""
    args = cast("dict[str, object]", task["ansible.builtin.set_fact"])
    return render(str(args[STATE_FACT]), variables)


class StateFactTest(unittest.TestCase):
    """The state fact is set first, and is ready only at the very end of a real run."""

    def test_the_first_task_sets_the_default_state(self) -> None:
        first = tasks()[0]
        self.assertTrue(str(first.get("name", "")).startswith(DEFAULT_TASK))
        self.assertEqual("held", set_fact_value(first, {"ansible_check_mode": False}))
        self.assertEqual("not-judged", set_fact_value(first, {"ansible_check_mode": True}))

    def test_ready_is_set_by_the_last_task_only(self) -> None:
        self.assertTrue(str(tasks()[-1].get("name", "")).startswith(READY_TASK))

    def test_ready_needs_a_real_run_with_a_host_and_nothing_held(self) -> None:
        task = named(READY_TASK)
        good = {
            "ansible_check_mode": False,
            "mail_collector_hosts": ["demo"],
            "mail_collector_inputs_result": {"held": [], "problems": [], "present": True},
        }
        self.assertTrue(holds(task, good))
        self.assertEqual("ready", set_fact_value(task, good))
        changes: tuple[dict[str, object], ...] = (
            {"ansible_check_mode": True},
            {"mail_collector_hosts": []},
            {"mail_collector_inputs_result": {"held": ["x"], "problems": [], "present": True}},
            {"mail_collector_inputs_result": {"held": [], "problems": ["x"], "present": True}},
            {"mail_collector_inputs_result": {"held": [], "problems": [], "present": False}},
        )
        for change in changes:
            with self.subTest(change=change):
                self.assertFalse(holds(task, {**good, **change}))

    def test_the_module_gets_the_judged_facts_with_their_defaults(self) -> None:
        args = cast("dict[str, object]", named(MODULE_TASK)["mail_collector_inputs_check"])
        # Undefined facts: nothing is accepted and nothing is judged.
        self.assertEqual("[]", render(str(args["sealed_ok"]), {}))
        self.assertEqual("False", render(str(args["sealed_judged"]), {}))
        judged = {
            "host_age_identity_sealed_ok": ["collector-smtp-password"],
            "host_age_identity_sealed_judged": True,
        }
        self.assertEqual("['collector-smtp-password']", render(str(args["sealed_ok"]), judged))
        self.assertEqual("True", render(str(args["sealed_judged"]), judged))


if __name__ == "__main__":
    unittest.main()
