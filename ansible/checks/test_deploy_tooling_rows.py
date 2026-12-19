"""The deploy_tooling role's row filter, run as the role writes it, over the real register.

The pull runs each playbook with `-i localhost,`, so inventory_hostname is localhost on every host.
The filter must name the host by enrolled_host. The test reads the `when` of the role's own task
and evaluates it with Jinja2, the engine Ansible uses, so the text under test is the role's text.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml  # type: ignore[import-untyped]
from jinja2 import Environment

ROOT = Path(__file__).resolve().parents[2]
ROLE_TASKS = ROOT / "ansible" / "roles" / "deploy_tooling" / "tasks" / "main.yml"
REGISTER = ROOT / "ansible" / "checks" / "third_party_images.yml"
TASK_NAME = "Keep each register row that names this host, routes by push and checks by digest"
NGINX = "docker.io/nginxinc/nginx-unprivileged:1.31.7-alpine@sha256:" + (
    "b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e"
)
CROWDSEC = (
    "docker.io/crowdsecurity/crowdsec:v1.8.2@sha256:"
    "65b74942f7e7ed5c60fde4ac15fc4ba715904c398c8b16dd451f4907d90347d4"
)


def filter_when(text: str) -> str:
    """Return the `when` of the role's row-filter task, as written.

    Raises:
        LookupError: the role has no task of that name.
    """
    tasks = yaml.safe_load(text)
    for task in tasks:
        if task.get("name") == TASK_NAME:
            return str(task["when"]).strip()
    raise LookupError(TASK_NAME)


def register_rows() -> list[dict[str, object]]:
    return list(yaml.safe_load(REGISTER.read_text(encoding="utf-8"))["images"])


def hosts_of(row: dict[str, object]) -> list[str]:
    """The hosts a register row names, as text.

    Raises:
        TypeError: the row's hosts is not a list.
    """
    value = row["hosts"]
    if not isinstance(value, list):
        raise TypeError(str(row["image"]))
    return [str(host) for host in value]


def rendered_rows(
    when: str, host_vars: dict[str, object], rows: list[dict[str, object]]
) -> set[str]:
    """Evaluate the role's `when` per register row, as its set_fact loop does; keep the images."""
    # Autoescape changes only what a template prints; an expression returns its own value.
    expression = Environment(autoescape=True).compile_expression(when)  # noqa: S701
    kept: set[str] = set()
    for row in rows:
        if expression(**host_vars, item=row):
            kept.add(str(row["image"]))
    return kept


class RenderedRows(unittest.TestCase):
    """What the role renders for each host, from the role's own filter."""

    def setUp(self) -> None:
        self.when = filter_when(ROLE_TASKS.read_text(encoding="utf-8"))
        self.rows = register_rows()

    def run_as(self, host: str) -> set[str]:
        # The pull's shape: localhost is the only inventory host; the playbook names the host.
        return rendered_rows(
            self.when,
            {"inventory_hostname": "localhost", "enrolled_host": host},
            self.rows,
        )

    def test_edget_renders_exactly_nginx_and_crowdsec(self) -> None:
        self.assertEqual(self.run_as("edget"), {NGINX, CROWDSEC})

    def test_edge1_gets_none_of_edgets_own_rows(self) -> None:
        # The nginx row names edget alone, so edge1 must not get it. Crowdsec names both
        # edge1 and edget, so it is edge1's row too; edge1 gets exactly the rows that name it.
        expected = {str(row["image"]) for row in self.rows if "edge1" in hosts_of(row)}
        got = self.run_as("edge1")
        self.assertNotIn(NGINX, got)
        self.assertEqual(got, expected)

    def test_a_host_no_row_names_renders_none(self) -> None:
        self.assertEqual(self.run_as("mx1"), set())

    def test_the_inventory_name_is_not_the_filter(self) -> None:
        # The pull's localhost must not stand in for a host: the filter reads enrolled_host only.
        self.assertNotIn("inventory_hostname", self.when)
        self.assertIn("enrolled_host", self.when)

    def test_an_unset_enrolled_host_renders_none_and_does_not_fail(self) -> None:
        # The molecule run and a playbook without enrolled_host: no rows, and no undefined error.
        got = rendered_rows(self.when, {"inventory_hostname": "localhost"}, self.rows)
        self.assertEqual(got, set())


if __name__ == "__main__":
    unittest.main()
