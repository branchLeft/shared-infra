"""The promotion route's guards in tasks/main.yml, run as Ansible evaluates them.

Each guard is an assert (or a task with a `when`) whose conditions are Jinja text. These tests read
the task by its name and evaluate its conditions with Ansible's own templar, against a scope built
from the role's variables, so a guard that is removed, or whose condition is changed, fails here by
name.

Sabotage: delete the named task from tasks/main.yml; the test that names it goes red.
"""

import unittest
from pathlib import Path
from typing import cast

from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar, trust_as_template
from test_provisioning_controller_host_units import PREFIX, load_yaml, role_vars

ROLE = Path(__file__).resolve().parents[2]
TASKS = ROLE / "tasks" / "main.yml"


class NoSuchTaskError(Exception):
    """A guard named by a test is not in tasks/main.yml."""


def task_named(name: str) -> dict[str, object]:
    for task in cast(list[dict[str, object]], load_yaml(TASKS)):
        if task.get("name") == name:
            return task
    raise NoSuchTaskError(name)


def conditions(values: object) -> list[str]:
    if isinstance(values, str):
        return [values]
    return [str(item) for item in cast(list[object], values)]


def holds(expression: str, scope: dict[str, object]) -> bool:
    templar = Templar(loader=DataLoader(), variables=scope)
    return bool(templar.evaluate_conditional(trust_as_template(expression)))


def assertion_passes(task: dict[str, object], scope: dict[str, object]) -> bool:
    assertion = cast(dict[str, object], task["ansible.builtin.assert"])
    return all(holds(text, scope) for text in conditions(assertion["that"]))


def task_runs(task: dict[str, object], scope: dict[str, object]) -> bool:
    return all(holds(text, scope) for text in conditions(task.get("when", [])))


def route_scope(**overrides: object) -> dict[str, object]:
    """The role's variables with the promotion route switched on and its inputs set."""
    scope: dict[str, object] = {
        **role_vars(),
        PREFIX + "promotion_enabled": True,
        PREFIX + "demo1_address": "10.20.5.5",
        PREFIX + "demo1_host_key": "ssh-ed25519 AAAAdemo",
        "demo_lifecycle_broker_url": "http://172.31.250.1:18090",
        PREFIX + "promotion_route_supported": True,
        PREFIX + "key_ready": True,
        PREFIX + "broker_key_result": {"changed": False},
    }
    scope.update(overrides)
    return scope


class PromotionInputGuardTests(unittest.TestCase):
    NAME = "Stop unless the promotion route's inputs are all set"

    def test_the_route_stops_when_an_input_is_unset(self) -> None:
        task = task_named(self.NAME)
        for unset in (
            "demo_lifecycle_broker_url",
            PREFIX + "demo1_address",
            PREFIX + "demo1_host_key",
        ):
            with self.subTest(unset=unset):
                self.assertFalse(assertion_passes(task, route_scope(**{unset: ""})))

    def test_the_route_passes_with_every_input_set(self) -> None:
        self.assertTrue(assertion_passes(task_named(self.NAME), route_scope()))

    def test_the_guard_is_skipped_while_the_switch_is_off(self) -> None:
        task = task_named(self.NAME)
        self.assertFalse(task_runs(task, route_scope(**{PREFIX + "promotion_enabled": False})))


class PromotionSupportGuardTests(unittest.TestCase):
    NAME = "Stop unless the pinned controller bundle reads the promotion route"

    def test_the_pinned_bundle_does_not_yet_read_the_route(self) -> None:
        # bin.ts passes no promotionRequests on main or v0.3.0, so the flag stays false and the
        # switch cannot go on.
        self.assertIs(False, role_vars()[PREFIX + "promotion_route_supported"])

    def test_the_switch_stops_while_the_bundle_does_not_read_the_route(self) -> None:
        task = task_named(self.NAME)
        self.assertTrue(task_runs(task, route_scope()))
        self.assertFalse(
            assertion_passes(task, route_scope(**{PREFIX + "promotion_route_supported": False}))
        )

    def test_the_switch_passes_once_the_bundle_reads_the_route(self) -> None:
        self.assertTrue(assertion_passes(task_named(self.NAME), route_scope()))


class BrokerKeyRefusalGuardTests(unittest.TestCase):
    NAME = "Stop if the broker key module refused"

    def test_a_refusal_message_stops_the_run(self) -> None:
        scope = route_scope(**{PREFIX + "broker_key_result": {"msg": "E-KEY-LOST: /etc/x"}})
        self.assertFalse(assertion_passes(task_named(self.NAME), scope))

    def test_a_clean_result_passes(self) -> None:
        self.assertTrue(assertion_passes(task_named(self.NAME), route_scope()))


if __name__ == "__main__":
    unittest.main()
