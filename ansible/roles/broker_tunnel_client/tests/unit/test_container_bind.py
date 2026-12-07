"""Tests of the container bind address: one private IPv4 address, and the forward it adds.

The role refuses a container bind address that is not one private IPv4 address (tasks/main.yml,
with the patterns in vars/main.yml). These tests hold that rule to lists of addresses, hold the
task to it and to run before the configuration is written, and render demo1.conf.j2 the way
Ansible does (trim_blocks) to hold the forward that is written.

Sabotage: a private pattern that admits a public or wildcard address turns the rule tests red.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path
from typing import Any

import jinja2
import yaml

ROLE = Path(__file__).resolve().parent.parent.parent
TEMPLATES = ROLE / "templates"
PRIVATE = ["10.20.1.50", "172.17.0.1", "172.16.0.1", "172.31.255.254", "192.168.1.1"]
PUBLIC_OR_WILDCARD = [
    "0.0.0.0",
    "8.8.8.8",
    "203.0.113.80",
    "11.0.0.1",
    "100.64.0.1",
    "172.15.0.1",
    "172.32.0.1",
    "192.169.1.1",
    "127.0.0.1",
]
LOOPBACK_FORWARD = "LocalForward 127.0.0.1:18090 127.0.0.1:8090"
TASK_NAME = "Refuse a container bind address that is not one private IPv4 address"
WRITE_NAME = "Write the ssh client configuration of the broker tunnel"


def role_vars() -> dict[str, Any]:
    """The role's variables with their own references resolved, as Ansible resolves them."""
    raw = yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, autoescape=False)  # noqa: S701

    def resolve(value: object, depth: int = 0) -> object:
        if depth > 5:  # noqa: PLR2004
            raise RecursionError("a role variable refers to itself")
        if isinstance(value, str) and "{{" in value:
            return resolve(env.from_string(value).render(raw), depth + 1)
        return value

    return {key: resolve(value) for key, value in raw.items()}


def admitted(value: str) -> bool:
    """Whether the role's two checks both accept the value, as its assert does."""
    variables = role_vars()
    return bool(
        re.match(variables["broker_tunnel_client_ipv4_pattern"], value)
        and re.match(variables["broker_tunnel_client_private_pattern"], value)
    )


def render(bind_in: str) -> list[str]:
    """Render demo1.conf.j2 with the container bind address the task would set."""
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(TEMPLATES)),
        undefined=jinja2.StrictUndefined,
        keep_trailing_newline=True,
        trim_blocks=True,
        autoescape=False,  # noqa: S701 - an ssh client configuration, not HTML
    )
    context = role_vars()
    context["broker_tunnel_client_address_in"] = "203.0.113.80"
    context["broker_tunnel_client_bind_in"] = bind_in
    text = env.get_template("demo1.conf.j2").render(context)
    return [line.strip() for line in text.splitlines() if "LocalForward" in line]


def role_tasks() -> list[dict[str, Any]]:
    """The role's tasks, as YAML reads them."""
    tasks = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
    return [task for task in tasks if isinstance(task, dict)]


class PrivateAddressRuleTests(unittest.TestCase):
    def test_the_rule_admits_every_private_ipv4_address_listed(self) -> None:
        for value in PRIVATE:
            with self.subTest(value=value):
                self.assertTrue(admitted(value))

    def test_the_rule_refuses_every_public_wildcard_and_loopback_address_listed(self) -> None:
        for value in PUBLIC_OR_WILDCARD:
            with self.subTest(value=value):
                self.assertFalse(admitted(value))

    def test_the_rule_refuses_a_second_line(self) -> None:
        self.assertFalse(admitted("172.17.0.1\n203.0.113.80"))


class TaskTests(unittest.TestCase):
    def test_the_task_refuses_before_the_configuration_is_written(self) -> None:
        names = [task.get("name") for task in role_tasks()]
        self.assertIn(TASK_NAME, names)
        self.assertLess(names.index(TASK_NAME), names.index(WRITE_NAME))

    def test_the_task_checks_the_shape_and_the_private_range(self) -> None:
        task = next(task for task in role_tasks() if task.get("name") == TASK_NAME)
        that = " ".join(task["ansible.builtin.assert"]["that"])
        self.assertIn("broker_tunnel_client_ipv4_pattern", that)
        self.assertIn("broker_tunnel_client_private_pattern", that)
        self.assertEqual(task["when"], "broker_tunnel_client_bind_in | length > 0")


class ForwardTests(unittest.TestCase):
    def test_unset_writes_the_one_forward_it_always_did(self) -> None:
        self.assertEqual(render(""), [LOOPBACK_FORWARD])

    def test_set_adds_one_forward_on_that_address_to_the_same_broker(self) -> None:
        self.assertEqual(
            render("172.17.0.1"),
            [LOOPBACK_FORWARD, "LocalForward 172.17.0.1:18090 127.0.0.1:8090"],
        )

    def test_the_template_never_writes_a_wildcard_bind(self) -> None:
        text = (TEMPLATES / "demo1.conf.j2").read_text(encoding="utf-8")
        self.assertNotIn("0.0.0.0", text)
        self.assertNotRegex(text, r"LocalForward\s+\*")


if __name__ == "__main__":
    unittest.main()
