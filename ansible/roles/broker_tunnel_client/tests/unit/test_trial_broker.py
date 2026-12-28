"""The trial broker network: only the trial worker reaches it, and one rule keeps it there.

Four holds, each a test class below:
  (a) no unit, drop-in, compose file or template under ansible/ names the trial network, except the
      trial worker's unit and this role, which make it;
  (c) the rule drops exactly the gateway's port from every interface but the bridge;
  (d) the tunnel's unit requires and follows the rule unit, through a drop-in written only when set.
The network name itself is pinned equal to control_plane's worker by that role's own tests.

Sabotage: a second file naming the network turns (a) red; a rule that accepts from every interface
turns (c) red. Both were run red and then green, as recorded in the change's description.
"""

from __future__ import annotations

import unittest
from pathlib import Path
from typing import Any

import jinja2
import yaml

ROLE = Path(__file__).resolve().parent.parent.parent
ANSIBLE = ROLE.parent.parent
TRIAL_WORKER_UNIT = ANSIBLE / "roles" / "control_plane" / "files" / "branchleft-demo-lifecycle.service"
TUNNEL_UNIT = ROLE / "files" / "branchleft-broker-tunnel.service"
RULE_UNIT = ROLE / "files" / "branchleft-trial-broker-rule.service"
DROPIN = ROLE / "files" / "trial-broker.conf"
RULE_TEMPLATE = ROLE / "templates" / "trial-broker.nft.j2"
MAIN_TASKS = ROLE / "tasks" / "main.yml"
TRIAL_TASKS = ROLE / "tasks" / "_trial_broker.yml"
SKIPPED_DIRS = frozenset({".git", "__pycache__", ".venv", "node_modules"})
SCANNED_SUFFIXES = frozenset({".service", ".timer", ".conf", ".j2", ".nft", ".yml", ".yaml"})
NETWORK_VAR = "broker_tunnel_client_trial_network"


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


def render_rule() -> str:
    """Render the rule file the way the role writes it."""
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(RULE_TEMPLATE.parent)),
        undefined=jinja2.StrictUndefined,
        keep_trailing_newline=True,
        autoescape=False,  # noqa: S701 - an nftables file, not HTML
    )
    return env.get_template(RULE_TEMPLATE.name).render(role_vars())


def scanned_files() -> list[Path]:
    """Every file under ansible/ that is a unit, drop-in, compose file or template."""
    found: list[Path] = []
    for path in ANSIBLE.rglob("*"):
        if any(part in SKIPPED_DIRS for part in path.parts):
            continue
        if not path.is_file():
            continue
        if path.suffix in SCANNED_SUFFIXES or path.name.startswith("compose"):
            found.append(path)
    return found


def tasks_of(path: Path) -> list[dict[str, Any]]:
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    return [task for task in loaded if isinstance(task, dict)]


class NothingElseNamesTheNetworkTests(unittest.TestCase):
    """(a) only the trial worker's unit and this role name the trial network."""

    def test_no_other_unit_drop_in_compose_file_or_template_names_it(self) -> None:
        network = str(role_vars()[NETWORK_VAR])
        allowed = {TRIAL_WORKER_UNIT.resolve()}
        offenders: list[str] = []
        for path in scanned_files():
            resolved = path.resolve()
            if resolved in allowed or ROLE.resolve() in resolved.parents:
                continue
            if network in path.read_text(encoding="utf-8", errors="replace"):
                offenders.append(str(path.relative_to(ANSIBLE)))
        self.assertEqual(
            offenders,
            [],
            "a unit, drop-in, compose file or template outside the trial worker and "
            f"broker_tunnel_client names the trial network {network}: it would join that network",
        )

    def test_the_worker_is_the_one_unit_that_joins_it(self) -> None:
        network = str(role_vars()[NETWORK_VAR])
        text = TRIAL_WORKER_UNIT.read_text(encoding="utf-8")
        self.assertIn(f"--network {network}", text)


class RuleTests(unittest.TestCase):
    """(c) the rule drops exactly the gateway and port from every interface but the bridge."""

    def setUp(self) -> None:
        self.rule = render_rule()
        self.vars = role_vars()

    def test_the_rule_drops_the_gateway_port_from_every_other_interface(self) -> None:
        expected = (
            f"ip daddr {self.vars['broker_tunnel_client_trial_gateway']} "
            f"tcp dport {self.vars['broker_tunnel_client_trial_port']} "
            f'iifname != "{self.vars["broker_tunnel_client_trial_bridge"]}" drop'
        )
        self.assertIn(expected, self.rule, "the drop rule for the gateway's port is missing or changed")

    def test_the_rule_drops_nothing_else_and_accepts_by_default(self) -> None:
        lines = [line.strip() for line in self.rule.splitlines() if not line.lstrip().startswith("#") and " drop" in line]
        self.assertEqual(len(lines), 1, f"exactly one drop rule expected, found {lines}")
        self.assertIn("policy accept;", self.rule)

    def test_the_rule_is_in_its_own_table_and_hooked_before_the_default_filter(self) -> None:
        table = self.vars["broker_tunnel_client_trial_table"]
        self.assertIn(f"add table inet {table}\n", self.rule)
        self.assertIn(f"delete table inet {table}\n", self.rule)
        self.assertIn(f"table inet {table} {{", self.rule)
        self.assertIn("type filter hook input priority -300;", self.rule)

    def test_the_rule_never_flushes_the_ruleset_or_another_table(self) -> None:
        self.assertNotIn("flush ruleset", self.rule)
        self.assertNotIn("flush table", self.rule)
        self.assertNotRegex(self.rule, r"(?m)^(add|delete) table (?!inet branchleft_trial_broker)")

    def test_the_rule_unit_loads_that_file_and_flushes_nothing(self) -> None:
        text = RULE_UNIT.read_text(encoding="utf-8")
        load = f"/usr/sbin/nft -f {self.vars['broker_tunnel_client_trial_rules_file']}"
        self.assertEqual(text.count(load), 2, "ExecStart and ExecReload must both load the rule file")
        directives = "\n".join(line for line in text.splitlines() if not line.startswith("#"))
        self.assertNotRegex(directives, r"(?m)^ExecStop=")
        self.assertNotIn("flush ruleset", directives)


class TunnelRequiresRuleTests(unittest.TestCase):
    """(d) the tunnel requires and follows the rule unit, through a drop-in written only when set."""

    def setUp(self) -> None:
        self.vars = role_vars()
        self.rule_unit = str(self.vars["broker_tunnel_client_trial_rule_unit_name"])

    def test_the_drop_in_requires_and_follows_the_rule_unit(self) -> None:
        text = DROPIN.read_text(encoding="utf-8")
        self.assertIn(f"Requires={self.rule_unit}", text.splitlines())
        self.assertIn(f"After={self.rule_unit}", text.splitlines())

    def test_the_drop_in_is_the_tunnel_units_own(self) -> None:
        self.assertEqual(
            self.vars["broker_tunnel_client_trial_dropin_file"],
            f"/etc/systemd/system/{self.vars['broker_tunnel_client_unit_name']}.d/trial-broker.conf",
        )

    def test_the_rule_unit_is_installed_and_the_drop_in_written_only_when_set(self) -> None:
        main = tasks_of(MAIN_TASKS)
        imports = [task for task in main if "ansible.builtin.import_tasks" in task]
        trial = [task for task in imports if task["ansible.builtin.import_tasks"] == "_trial_broker.yml"]
        self.assertEqual(len(trial), 1, "the trial tasks must be imported exactly once")
        self.assertEqual(trial[0]["when"], "broker_tunnel_client_bind_in | length > 0")

    def test_the_trial_tasks_come_before_the_tunnel_unit_is_handled(self) -> None:
        names = [task.get("name") for task in tasks_of(MAIN_TASKS)]
        imported = names.index(
            "Make the trial broker network, rule and drop-in when the container bind address is set"
        )
        self.assertLess(imported, names.index("Install the broker tunnel unit"))

    def test_the_bind_address_must_be_the_gateway(self) -> None:
        names = [task.get("name") for task in tasks_of(TRIAL_TASKS)]
        self.assertIn(
            "Refuse a container bind address that is not the trial broker network's gateway", names
        )
        assertion = next(
            task for task in tasks_of(TRIAL_TASKS) if "ansible.builtin.assert" in task
        )
        self.assertIn(
            "broker_tunnel_client_bind_in == broker_tunnel_client_trial_gateway",
            assertion["ansible.builtin.assert"]["that"],
        )


if __name__ == "__main__":
    unittest.main()
