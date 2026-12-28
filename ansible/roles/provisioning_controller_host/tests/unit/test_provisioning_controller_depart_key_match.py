"""The two key-matching expressions of tasks/main.yml, evaluated with Jinja over the four cases.

The departure key is compared with the owner's half in two places: the assertion that stops the
role unless owner_vars holds the half the module printed, and the fact that says whether the
departure is active. Both are read here from the tasks file itself, and rendered with Jinja, over
the cases that matter: the key absent, the key present and matching, present and mismatched, and
present with owner_vars empty. Each case also says whether the stop fires, so an inverted comparison
or a dropped owner's half turns a case red.
"""

from __future__ import annotations

import unittest
from pathlib import Path
from typing import Any

import jinja2
import yaml

ROLE = Path(__file__).resolve().parents[2]
TASKS: list[dict[str, Any]] = yaml.safe_load(
    (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
)

ASSERT_NAME = "Stop unless owner_vars holds the departure key's public half"
FACT_NAME = "Note whether the departure is active on this host"
PREFIX = "provisioning_controller_host_depart_"
KEY_LINE = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKEYHALFONLY printed-comment"
OWNER_SAME = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKEYHALFONLY owner-comment"
OWNER_OTHER = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOTHERHALFONLY other-comment"

TRUE_WORDS = frozenset({"true", "yes", "on", "y", "1"})


class NotABooleanError(Exception):
    """An expression rendered to something other than True or False."""


def _ansible_bool(value: object) -> bool:
    """Ansible's bool filter for the values these expressions meet: a Python bool, or its words."""
    if isinstance(value, bool):
        return value
    return str(value).lower() in TRUE_WORDS


# Only the filter the two expressions need beyond Jinja's own: bool, as Ansible defines it.
ENV = jinja2.Environment(autoescape=True)
ENV.filters["bool"] = _ansible_bool


def _task(name: str) -> dict[str, Any]:
    matches = [task for task in TASKS if task.get("name") == name]
    if len(matches) != 1:
        raise LookupError(name)
    return matches[0]


def _boolean(text: str) -> bool:
    """The rendered text as a bool.

    Raises:
        NotABooleanError: the text is neither True nor False.
    """
    stripped = text.strip()
    if stripped not in ("True", "False"):
        raise NotABooleanError(stripped)
    return stripped == "True"


def _stop_fires(variables: dict[str, Any]) -> bool:
    """True when the assertion task runs (its when clauses hold) and its condition is false."""
    task = _task(ASSERT_NAME)
    runs = all(
        _boolean(ENV.from_string("{{ " + clause + " }}").render(**variables))
        for clause in task["when"]
    )
    if not runs:
        return False
    conditions: list[str] = task["ansible.builtin.assert"]["that"]
    holds = all(
        _boolean(ENV.from_string("{{ " + condition + " }}").render(**variables))
        for condition in conditions
    )
    return not holds


def _active(variables: dict[str, Any]) -> bool:
    """The value of the departure-active fact, rendered the way set_fact would store it.

    Raises:
        NotABooleanError: the fact does not render to True or False.
    """
    value = _task(FACT_NAME)["ansible.builtin.set_fact"][PREFIX + "active"]
    return _boolean(ENV.from_string(value).render(**variables))


def _variables(enabled: bool, key_result: dict[str, Any], owner: str) -> dict[str, Any]:
    return {
        PREFIX + "enabled": enabled,
        PREFIX + "key_result": key_result,
        PREFIX + "public_key": owner,
    }


class KeyMatchTests(unittest.TestCase):
    def test_the_key_absent_stops_nothing_and_the_departure_is_inactive(self) -> None:
        for key_result in ({}, {"public_key": ""}):
            with self.subTest(key_result=key_result):
                variables = _variables(True, key_result, OWNER_SAME)
                self.assertFalse(_stop_fires(variables))
                self.assertFalse(_active(variables))

    def test_the_key_present_and_matching_stops_nothing_and_the_departure_is_active(self) -> None:
        variables = _variables(True, {"public_key": KEY_LINE}, OWNER_SAME)
        self.assertFalse(_stop_fires(variables))
        self.assertTrue(_active(variables))

    def test_the_key_present_and_mismatched_stops_and_the_departure_is_inactive(self) -> None:
        variables = _variables(True, {"public_key": KEY_LINE}, OWNER_OTHER)
        self.assertTrue(_stop_fires(variables))
        self.assertFalse(_active(variables))

    def test_the_key_present_and_owner_vars_empty_stops_and_the_departure_is_inactive(self) -> None:
        variables = _variables(True, {"public_key": KEY_LINE}, "")
        self.assertTrue(_stop_fires(variables))
        self.assertFalse(_active(variables))

    def test_the_switch_off_is_inactive_whatever_the_key_is(self) -> None:
        for key_result in ({}, {"public_key": KEY_LINE}):
            with self.subTest(key_result=key_result):
                variables = _variables(False, key_result, OWNER_SAME)
                self.assertFalse(_stop_fires(variables))
                self.assertFalse(_active(variables))


if __name__ == "__main__":
    unittest.main()
