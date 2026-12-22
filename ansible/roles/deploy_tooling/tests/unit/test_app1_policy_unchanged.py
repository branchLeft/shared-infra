"""The policy program and its unit are what app1 runs, pinned by digest; the database host reaches
them only through the input the playbook gives.

The digests are pinned here: a change to either file is a change to what app1 runs, and it has to
be made on purpose, with its digest.
"""

from __future__ import annotations

import hashlib
import unittest
from pathlib import Path

import yaml  # type: ignore[import-untyped]
from jinja2 import Environment, StrictUndefined

ROLE = Path(__file__).resolve().parents[2]
FILES = ROLE / "files"
TEMPLATES = ROLE / "templates"

PROGRAM_SHA256 = "14986225e1707bfac5105fc79a4ee30d7f8f72cbc2733b596e7720f8b91198a7"
UNIT_SHA256 = "93b11b8a84d62d3102d570f1cf61e412807614b0f8d490e3f4f37367e8796e27"
ESTATE_DB_HOST = "10.20.1.20"
TENANT_DB_HOST = "10.20.1.200"


def digest(path: Path) -> str:
    """Return the SHA-256 of a file's bytes."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def render(name: str, **values: object) -> str:
    """Render a role template as Ansible does, with the given variables."""
    environment = Environment(  # noqa: S701 - a systemd unit, not HTML
        undefined=StrictUndefined, keep_trailing_newline=True, trim_blocks=True
    )
    environment.filters["quote"] = lambda text: f"'{text}'"
    return environment.from_string((TEMPLATES / name).read_text("utf-8")).render(values)


class PolicyUnchangedTests(unittest.TestCase):
    def test_the_program_is_the_one_app1_runs(self) -> None:
        # Changed on purpose: the writes now put every accept before any drop (same final chain).
        self.assertEqual(digest(FILES / "branchleft_docker_user_policy.py"), PROGRAM_SHA256)

    def test_the_unit_is_the_one_app1_runs(self) -> None:
        self.assertEqual(digest(FILES / "branchleft-docker-user-policy.service"), UNIT_SHA256)


class DropInTests(unittest.TestCase):
    def test_app1_gets_the_estate_host_appt1_gets_the_tenant_host(self) -> None:
        for host in (ESTATE_DB_HOST, TENANT_DB_HOST):
            with self.subTest(host=host):
                text = render(
                    "branchleft-docker-user-policy-db-host.conf.j2",
                    deploy_tooling_policy_db_host_effective=host,
                )
                line = f"Environment=BRANCHLEFT_DOCKER_USER_POLICY_DB_HOST={host}\n"
                self.assertIn(line, text)
                self.assertEqual(text.count("Environment="), 1)

    def test_a_protected_host_gets_an_empty_value_and_no_accept_host(self) -> None:
        text = render(
            "branchleft-docker-user-policy-db-host.conf.j2",
            deploy_tooling_policy_db_host_effective="",
        )
        self.assertIn("Environment=BRANCHLEFT_DOCKER_USER_POLICY_DB_HOST=\n", text)


class EffectiveHostTests(unittest.TestCase):
    """The effective host the role computes, rendered as Ansible renders it, for each case."""

    def _effective(self, **values: object) -> str:
        tasks = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text("utf-8"))
        name = "Work out the database host this host's policy accepts"
        task = next(t for t in tasks if t.get("name") == name)
        expression = task["ansible.builtin.set_fact"]["deploy_tooling_policy_db_host_effective"]
        expression = " ".join(expression.replace("{{", "").replace("}}", "").split())
        environment = Environment(undefined=StrictUndefined)  # noqa: S701 - not HTML
        return environment.from_string(f"{{{{ {expression} }}}}").render(values).strip()

    def test_standard_app_host_gets_its_host(self) -> None:
        got = self._effective(
            deploy_tooling_host_class="app",
            deploy_tooling_policy_variant="standard",
            deploy_tooling_policy_db_host=TENANT_DB_HOST,
        )
        self.assertEqual(got, TENANT_DB_HOST)

    def test_protected_app_host_gets_none_even_when_told_one(self) -> None:
        got = self._effective(
            deploy_tooling_host_class="app",
            deploy_tooling_policy_variant="protected_no_db",
            deploy_tooling_policy_db_host=TENANT_DB_HOST,
        )
        self.assertEqual(got, "")

    def test_a_non_app_host_gets_none(self) -> None:
        got = self._effective(
            deploy_tooling_host_class="internal",
            deploy_tooling_policy_variant="not_applicable",
        )
        self.assertEqual(got, "")


if __name__ == "__main__":
    unittest.main()
