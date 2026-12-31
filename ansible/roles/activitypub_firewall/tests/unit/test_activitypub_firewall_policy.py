"""Runs the rendered apply script against a fake iptables and checks the result with the policy.

The seed is the owned rule set deploy_tooling's module builds for a standard app host: its
``policies()`` and ``render()`` produce the rule text, read from the policy program the role
installs (``deploy_tooling/files``), so nothing is copied by hand. The apply script is rendered
from the role's own template and run with a fake ``iptables`` and ``iptables-restore`` on PATH,
backed by a JSON state file. The chains the script leaves are listed with ``iptables -S``, parsed
by the module's own ``parse_listing``, and checked with its ``check_chain``.

No real firewall is touched and no host is reached.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from typing import Any

import jinja2
import yaml  # type: ignore[import-untyped]

ROLE: Path = Path(__file__).resolve().parents[2]
RULES_TEMPLATE: Path = ROLE / "templates" / "activitypub.rules.j2"
SCRIPT_TEMPLATE: Path = ROLE / "templates" / "apply.sh.j2"
DEFAULTS: Path = ROLE / "defaults" / "main.yml"
CHAIN_MODULE: Path = ROLE.parent / "deploy_tooling" / "library" / "deploy_tooling_chain.py"
POLICY_PROGRAM: Path = ROLE.parent / "deploy_tooling" / "files" / "branchleft_docker_user_policy.py"

OWN_FORWARD: str = "BRANCHLEFT_ACTIVITYPUB"
OWN_INPUT: str = "BRANCHLEFT_ACTIVITYPUB_IN"

# Documentation ranges (RFC 5737) and the capture's own addresses.
SERVICE: str = "172.18.0.2"
EDGE: str = "198.51.100.10"
APP_T1: str = "198.51.100.20"
DB: str = "198.51.100.30"
ESTATE_EXTRA: str = "198.51.100.40"
GATEWAY: str = "172.18.0.1"

TEST_VALUES: dict[str, Any] = {
    "activitypub_firewall_service_address": SERVICE,
    "activitypub_firewall_service_port": 8443,
    "activitypub_firewall_edge_address": EDGE,
    "activitypub_firewall_app_t1_address": APP_T1,
    "activitypub_firewall_other_tenant_ports": [8080, 9000],
    "activitypub_firewall_db_address": DB,
    "activitypub_firewall_db_port": 5432,
    "activitypub_firewall_estate_addresses": [EDGE, APP_T1, DB, ESTATE_EXTRA],
    "activitypub_firewall_dns_gateway": GATEWAY,
}

# The fake tool: a JSON state file of chains, each with a policy (builtins) or none (user chains)
# and its rules as text after "-A CHAIN". It handles -S, -N, -I, -D, -C, and iptables-restore
# --noflush of a rules file. It refuses to flush DOCKER-USER or INPUT, as the policy must never.
FAKE_IPTABLES: str = r'''
import json
import os
import shlex
import sys

STATE = os.environ["FAKE_IPTABLES_STATE"]
OWN_ONLY = {"DOCKER-USER", "INPUT"}


def load():
    if not os.path.exists(STATE):
        return {name: {"policy": "ACCEPT", "rules": []} for name in ("FORWARD", "INPUT", "OUTPUT")}
    with open(STATE, encoding="utf-8") as handle:
        return json.load(handle)


def save(chains):
    with open(STATE, "w", encoding="utf-8") as handle:
        json.dump(chains, handle)


def fail(message, status=1):
    sys.stderr.write(message + "\n")
    sys.exit(status)


def chain_of(chains, name):
    if name not in chains:
        fail("iptables: No chain/target/match by that name.")
    return chains[name]


def listing(chains, name=None):
    lines = []
    for each in [name] if name else list(chains):
        entry = chain_of(chains, each)
        lines.append(f"-P {each} {entry['policy']}" if entry["policy"] else f"-N {each}")
        lines += [f"-A {each} {rule}" for rule in entry["rules"]]
    return "\n".join(lines) + "\n"


def iptables(args):
    chains = load()
    if args[:1] == ["-S"]:
        sys.stdout.write(listing(chains, args[1] if len(args) > 1 else None))
    elif args[:1] == ["-N"]:
        if args[1] in chains:
            fail("iptables: Chain already exists.")
        chains[args[1]] = {"policy": None, "rules": []}
        save(chains)
    elif args[:1] == ["-I"]:
        entry, rest, position = chain_of(chains, args[1]), args[2:], 1
        if rest and rest[0].isdigit():
            position, rest = int(rest[0]), rest[1:]
        if not 1 <= position <= len(entry["rules"]) + 1:
            fail("iptables: Index of insertion too big.")
        entry["rules"].insert(position - 1, " ".join(rest))
        save(chains)
    elif args[:1] == ["-D"]:
        entry, rule = chain_of(chains, args[1]), " ".join(args[2:])
        if rule not in entry["rules"]:
            fail("iptables: Bad rule (does a matching rule exist in that chain?).")
        entry["rules"].remove(rule)
        save(chains)
    elif args[:1] == ["-C"]:
        sys.exit(0 if " ".join(args[2:]) in chain_of(chains, args[1])["rules"] else 1)
    else:
        fail(f"fake iptables: unsupported arguments {args!r}", 2)


def restore(args):
    if "--noflush" not in args:
        fail("fake iptables-restore: only --noflush is supported", 2)
    chains = load()
    with open(args[-1], encoding="utf-8") as handle:
        for raw in handle:
            line = raw.strip()
            # A bare word is the table terminator (iptables-restore's end-of-table line).
            if not line or line.startswith(("#", "*")) or line.isalpha():
                continue
            if line.startswith(":"):
                chains.setdefault(line[1:].split()[0], {"policy": None, "rules": []})
                continue
            words = shlex.split(line)
            if words[0] == "-F":
                if words[1] in OWN_ONLY:
                    fail("refusing to flush a chain the policy does not own", 2)
                chain_of(chains, words[1])["rules"] = []
            elif words[0] == "-A":
                chain_of(chains, words[1])["rules"].append(" ".join(words[2:]))
            else:
                fail(f"fake iptables-restore: unsupported line {line!r}", 2)
    save(chains)


if sys.argv[1] == "iptables":
    iptables(sys.argv[2:])
elif sys.argv[1] == "restore":
    restore(sys.argv[2:])
else:
    fail("fake: unknown mode", 2)
'''


def load_chain_module() -> ModuleType:
    """Import deploy_tooling's module by file path, so the test uses its own constructors."""
    spec = importlib.util.spec_from_file_location("deploy_tooling_chain", CHAIN_MODULE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


chain = load_chain_module()


def render(template: Path, overrides: dict[str, Any]) -> str:
    """Renders as Ansible does: trim_blocks on, undefined names are errors."""
    defaults: dict[str, Any] = yaml.safe_load(DEFAULTS.read_text(encoding="utf-8"))
    env = jinja2.Environment(
        undefined=jinja2.StrictUndefined, trim_blocks=True, keep_trailing_newline=True
    )
    values = {**defaults, **overrides}
    return env.from_string(template.read_text(encoding="utf-8")).render(values)


def owned_text(policy: Any) -> list[str]:
    """The rule text deploy_tooling's module writes for each owned rule of a chain, in order."""
    return [chain.render(owned.rule) for owned in policy.owned]


class PolicyCheckTest(unittest.TestCase):
    def setUp(self) -> None:
        workdir = tempfile.TemporaryDirectory()
        self.addCleanup(workdir.cleanup)
        root = Path(workdir.name)
        bin_dir = root / "bin"
        bin_dir.mkdir()
        fake = root / "fake_iptables.py"
        fake.write_text(FAKE_IPTABLES, encoding="utf-8")
        for name, mode in (("iptables", "iptables"), ("iptables-restore", "restore")):
            wrapper = bin_dir / name
            wrapper.write_text(
                f'#!/bin/sh\nexec "{sys.executable}" "{fake}" {mode} "$@"\n', encoding="utf-8"
            )
            wrapper.chmod(0o755)
        self.state = root / "state.json"
        self.env = {
            **os.environ,
            "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
            "FAKE_IPTABLES_STATE": str(self.state),
        }
        self.rules_file = root / "activitypub.rules"
        self.rules_file.write_text(
            render(RULES_TEMPLATE, {**TEST_VALUES}), encoding="utf-8"
        )
        self.script = root / "apply.sh"
        self.script.write_text(
            render(SCRIPT_TEMPLATE, {**TEST_VALUES, "activitypub_firewall_rules_file": str(self.rules_file)}),
            encoding="utf-8",
        )
        self.script.chmod(0o700)

        literals = chain.read_literals(POLICY_PROGRAM.read_text(encoding="utf-8"))
        policies = chain.policies(literals, "standard")
        self.docker_policy = next(p for p in policies if p.chain == "DOCKER-USER")
        self.input_policy = next(p for p in policies if p.chain == "INPUT" and p.family == "iptables")
        self.seed_docker = owned_text(self.docker_policy)
        self.seed_input = owned_text(self.input_policy)

    def seed(self) -> None:
        """A standard app host as deploy_tooling leaves it: its owned rules, Docker's jump and
        its RETURN, and nothing of ours yet."""
        chains = {
            "FORWARD": {"policy": "ACCEPT", "rules": ["-j DOCKER-USER"]},
            "INPUT": {"policy": "ACCEPT", "rules": list(self.seed_input)},
            "OUTPUT": {"policy": "ACCEPT", "rules": []},
            "DOCKER-USER": {"policy": None, "rules": [*self.seed_docker, "-j RETURN"]},
        }
        self.state.write_text(json.dumps(chains), encoding="utf-8")

    def run_tool(self, *args: str) -> str:
        done = subprocess.run(list(args), env=self.env, capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 0, f"{args[0]} failed: {done.stderr}")
        return done.stdout

    def apply(self) -> None:
        self.run_tool(str(self.script))

    def listing(self) -> str:
        return self.run_tool("iptables", "-S")

    def check_both(self) -> None:
        table = chain.parse_listing(self.listing())
        chain.check_chain(self.docker_policy, table, "standard", frozenset())
        chain.check_chain(self.input_policy, table, "standard", frozenset())

    def test_jumps_placed_by_the_apply_script_pass_the_policy_check(self) -> None:
        self.seed()
        self.apply()
        self.check_both()

    def test_control_jump_forced_to_position_one_raises_bypass(self) -> None:
        self.seed()
        self.run_tool("iptables-restore", "--noflush", str(self.rules_file))
        self.run_tool("iptables", "-I", "DOCKER-USER", "1", "-j", OWN_FORWARD)
        self.run_tool("iptables", "-I", "INPUT", "1", "-j", OWN_INPUT)
        table = chain.parse_listing(self.listing())
        with self.assertRaises(chain.RuleBypassError):
            chain.check_chain(self.docker_policy, table, "standard", frozenset())
        with self.assertRaises(chain.RuleBypassError):
            chain.check_chain(self.input_policy, table, "standard", frozenset())

    def test_jump_already_above_the_drops_is_moved_below_them(self) -> None:
        self.seed()
        self.run_tool("iptables-restore", "--noflush", str(self.rules_file))
        self.run_tool("iptables", "-I", "DOCKER-USER", "1", "-j", OWN_FORWARD)
        self.run_tool("iptables", "-I", "INPUT", "1", "-j", OWN_INPUT)
        self.apply()
        self.check_both()
        docker_rules = chain.parse_listing(self.listing()).rules["DOCKER-USER"]
        jumps = [i for i, rule in enumerate(docker_rules) if rule.target == OWN_FORWARD]
        self.assertEqual(len(jumps), 1)
        self.assertGreater(jumps[0], len(self.seed_docker) - 1)

    def test_apply_is_idempotent_and_keeps_the_owned_rules(self) -> None:
        self.seed()
        self.apply()
        first = self.listing()
        self.apply()
        self.assertEqual(self.listing(), first)
        self.check_both()
        lines = first.splitlines()
        self.assertEqual(lines.count(f"-A DOCKER-USER -j {OWN_FORWARD}"), 1)
        self.assertEqual(lines.count(f"-A INPUT -j {OWN_INPUT}"), 1)


if __name__ == "__main__":
    unittest.main()
