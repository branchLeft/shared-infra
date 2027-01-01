"""Checks on the own-chain rules and apply script the activitypub_firewall role renders.

The rules template is rendered with the role's defaults plus test values, then parsed
into two chains: FORWARD (reached from DOCKER-USER, after DNAT) and INPUT (to this host).
A probe is judged by the first matching rule of its chain, as the kernel judges a packet;
no match is RETURN (falls through to Docker or to the host's own default). No packet is
sent and no host is touched.

Test addresses are from the documentation ranges (RFC 5737); the control public address
203.0.113.7 stands in for a public destination.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jinja2
import yaml  # type: ignore[import-untyped]

ROLE: Path = Path(__file__).resolve().parents[2]
RULES_TEMPLATE: Path = ROLE / "templates" / "activitypub.rules.j2"
SCRIPT_TEMPLATE: Path = ROLE / "templates" / "apply.sh.j2"
UNIT_TEMPLATE: Path = ROLE / "templates" / "activitypub-firewall.service.j2"
DEFAULTS: Path = ROLE / "defaults" / "main.yml"
TASKS: Path = ROLE / "tasks" / "main.yml"
README: Path = ROLE / "README.md"

FORWARD_CHAIN: str = "BRANCHLEFT_ACTIVITYPUB"
INPUT_CHAIN: str = "BRANCHLEFT_ACTIVITYPUB_IN"
OWN_CHAINS: frozenset[str] = frozenset({FORWARD_CHAIN, INPUT_CHAIN})

SERVICE: str = "172.18.0.2"
GATEWAY: str = "172.18.0.1"
EDGE: str = "198.51.100.10"
APP_T1: str = "198.51.100.20"
DB: str = "198.51.100.30"
ESTATE_EXTRA: str = "198.51.100.40"
PUBLIC_CONTROL: str = "203.0.113.7"
METADATA: str = "169.254.169.254"
SERVICE_PORT: int = 8443
DB_PORT: int = 5432

TEST_VALUES: dict[str, Any] = {
    "activitypub_firewall_service_address": SERVICE,
    "activitypub_firewall_service_port": SERVICE_PORT,
    "activitypub_firewall_edge_address": EDGE,
    "activitypub_firewall_app_t1_address": APP_T1,
    "activitypub_firewall_other_tenant_ports": [8080, 9000],
    "activitypub_firewall_db_address": DB,
    "activitypub_firewall_db_port": DB_PORT,
    "activitypub_firewall_estate_addresses": [EDGE, APP_T1, DB, ESTATE_EXTRA],
    "activitypub_firewall_dns_gateway": GATEWAY,
}

REFUSED: frozenset[str] = frozenset({"DROP", "REJECT"})
ALLOWED: frozenset[str] = frozenset({"ACCEPT", "RETURN"})


@dataclass(frozen=True)
class Rule:
    chain: str
    source: ipaddress.IPv4Network | None
    destination: ipaddress.IPv4Network | None
    proto: str | None
    dport: int | None
    states: frozenset[str] | None
    target: str


@dataclass(frozen=True)
class Probe:
    path: str  # "forward" (from DOCKER-USER) or "input" (to this host)
    source: str
    destination: str
    proto: str
    dport: int | None
    established: bool
    expect: frozenset[str]
    why: str


def render(template: Path, overrides: dict[str, Any]) -> str:
    """Renders as Ansible does: trim_blocks on, undefined names are errors."""
    defaults: dict[str, Any] = yaml.safe_load(DEFAULTS.read_text(encoding="utf-8"))
    values: dict[str, Any] = {**defaults, **overrides}
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, trim_blocks=True, keep_trailing_newline=True)
    return env.from_string(template.read_text(encoding="utf-8")).render(values)


def parse(text: str) -> tuple[list[Rule], list[str]]:
    """Returns the rules in file order, and every -F target. Unknown options are errors."""
    rules: list[Rule] = []
    flushed: list[str] = []
    for line in text.splitlines():
        # A bare word is the table terminator (iptables-restore's end-of-table line).
        if not line.strip() or line.startswith("#") or line.startswith("*") or line.isalpha():
            continue
        if line.startswith(":"):
            continue
        tokens: list[str] = shlex.split(line)
        if tokens[:1] == ["-F"] and len(tokens) == 2:
            flushed.append(tokens[1])
            continue
        if tokens[:1] != ["-A"] or len(tokens) < 2:
            raise ValueError(f"unexpected line: {line!r}")
        chain = tokens[1]
        source: ipaddress.IPv4Network | None = None
        destination: ipaddress.IPv4Network | None = None
        proto: str | None = None
        dport: int | None = None
        states: frozenset[str] | None = None
        target: str | None = None
        i = 2
        while i < len(tokens):
            flag = tokens[i]
            value = tokens[i + 1] if i + 1 < len(tokens) else ""
            if flag == "-s":
                source = ipaddress.ip_network(value, strict=False)
            elif flag == "-d":
                destination = ipaddress.ip_network(value, strict=False)
            elif flag == "-p":
                proto = value
            elif flag == "--dport":
                dport = int(value)
            elif flag == "-m" and value == "conntrack":
                if tokens[i + 2] != "--ctstate":
                    raise ValueError(f"unknown conntrack option in {line!r}")
                states = frozenset(tokens[i + 3].split(","))
                i += 2
            elif flag == "-j":
                target = value
            else:
                raise ValueError(f"unknown option {flag!r} in {line!r}")
            i += 2
        if target is None:
            raise ValueError(f"no target in {line!r}")
        rules.append(Rule(chain, source, destination, proto, dport, states, target))
    return rules, flushed


def verdict(rules: list[Rule], probe: Probe) -> str:
    """The target of the first rule in the probe's chain that matches; RETURN when none does."""
    chain = FORWARD_CHAIN if probe.path == "forward" else INPUT_CHAIN
    src = ipaddress.ip_address(probe.source)
    dst = ipaddress.ip_address(probe.destination)
    for rule in rules:
        if rule.chain != chain:
            continue
        if rule.source is not None and src not in rule.source:
            continue
        if rule.destination is not None and dst not in rule.destination:
            continue
        if rule.proto is not None and rule.proto != probe.proto:
            continue
        if rule.dport is not None and (probe.proto not in ("tcp", "udp") or probe.dport != rule.dport):
            continue
        if rule.states is not None:
            state = "ESTABLISHED" if probe.established else "NEW"
            if state not in rule.states:
                continue
        return rule.target
    return "RETURN"


def probes() -> list[Probe]:
    fwd = "forward"
    inp = "input"
    return [
        # Edge-only admission to the service.
        Probe(fwd, EDGE, SERVICE, "tcp", SERVICE_PORT, False, ALLOWED, "edge-t to the service's port"),
        Probe(fwd, PUBLIC_CONTROL, SERVICE, "tcp", SERVICE_PORT, False, REFUSED, "public host to the service"),
        Probe(fwd, ESTATE_EXTRA, SERVICE, "tcp", SERVICE_PORT, False, REFUSED, "estate host to the service"),
        Probe(fwd, EDGE, SERVICE, "tcp", 22, False, REFUSED, "edge-t to another service port"),
        Probe(fwd, APP_T1, SERVICE, "tcp", SERVICE_PORT, False, REFUSED, "app-t1 to the service"),
        # Replies on connections already admitted.
        Probe(fwd, SERVICE, EDGE, "tcp", 40000, True, ALLOWED, "reply from the service to edge-t"),
        # Other tenants on app-t1.
        Probe(fwd, SERVICE, APP_T1, "tcp", 8080, False, REFUSED, "service to another tenant's port"),
        Probe(fwd, SERVICE, APP_T1, "tcp", 9000, False, REFUSED, "service to another tenant's port"),
        # db-t1: the database's port is accepted before the drop that covers the rest.
        Probe(fwd, SERVICE, DB, "tcp", DB_PORT, False, ALLOWED, "service to the database's own port"),
        Probe(fwd, SERVICE, DB, "tcp", 22, False, REFUSED, "service to db-t1 on another port"),
        Probe(fwd, SERVICE, DB, "udp", DB_PORT, False, REFUSED, "service to db-t1 over udp"),
        # Estate, metadata, and private and link-local space.
        Probe(fwd, SERVICE, ESTATE_EXTRA, "tcp", 443, False, REFUSED, "service to an estate host"),
        Probe(fwd, SERVICE, EDGE, "tcp", 443, False, REFUSED, "service to edge-t, an estate host"),
        Probe(fwd, SERVICE, METADATA, "tcp", 80, False, REFUSED, "service to the metadata address"),
        Probe(fwd, SERVICE, "169.254.1.1", "tcp", 443, False, REFUSED, "service to link-local space"),
        Probe(fwd, SERVICE, "10.1.2.3", "tcp", 443, False, REFUSED, "service to 10/8"),
        Probe(fwd, SERVICE, "172.16.5.5", "tcp", 443, False, REFUSED, "service to 172.16/12"),
        Probe(fwd, SERVICE, "192.168.1.1", "tcp", 443, False, REFUSED, "service to 192.168/16"),
        Probe(fwd, SERVICE, "100.64.1.1", "tcp", 443, False, REFUSED, "service to CGNAT space"),
        # Controls that must be allowed: public destinations and a public reply.
        Probe(fwd, SERVICE, PUBLIC_CONTROL, "tcp", 443, False, ALLOWED, "control: service to a public address"),
        Probe(fwd, PUBLIC_CONTROL, SERVICE, "tcp", 443, True, ALLOWED, "control: reply to a public host"),
        # INPUT: the service's traffic to this host.
        Probe(inp, SERVICE, GATEWAY, "udp", 53, False, ALLOWED, "service to the gateway's DNS (udp)"),
        Probe(inp, SERVICE, GATEWAY, "tcp", 53, False, ALLOWED, "service to the gateway's DNS (tcp)"),
        Probe(inp, SERVICE, GATEWAY, "tcp", 22, False, REFUSED, "service to the host's ssh"),
        Probe(inp, SERVICE, APP_T1, "tcp", 8080, False, REFUSED, "service to a host port"),
        # INPUT control: traffic from other sources to this host is not touched.
        Probe(inp, PUBLIC_CONTROL, APP_T1, "tcp", 22, False, ALLOWED, "control: public host to this host"),
    ]


class ActivityPubFirewallRulesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.rules, self.flushed = parse(render(RULES_TEMPLATE, TEST_VALUES))
        self.script: str = render(SCRIPT_TEMPLATE, TEST_VALUES)

    def test_every_probe_row_gets_its_expected_verdict(self) -> None:
        for probe in probes():
            with self.subTest(why=probe.why):
                got = verdict(self.rules, probe)
                self.assertIn(got, probe.expect, f"{probe.why}: {probe.source}->{probe.destination}:{probe.dport} got {got}")

    def test_control_rows_are_present_and_allowed(self) -> None:
        controls = [p for p in probes() if p.why.startswith("control")]
        self.assertGreaterEqual(len(controls), 3)
        for probe in controls:
            with self.subTest(why=probe.why):
                self.assertIn(verdict(self.rules, probe), ALLOWED)

    def test_only_edge_reaches_the_service_on_its_port(self) -> None:
        for source in (PUBLIC_CONTROL, ESTATE_EXTRA, APP_T1):
            with self.subTest(source=source):
                got = verdict(self.rules, Probe("forward", source, SERVICE, "tcp", SERVICE_PORT, False, REFUSED, ""))
                self.assertIn(got, REFUSED)

    def test_edge_accept_comes_before_the_drop_to_the_service(self) -> None:
        edge = self._index(lambda r: r.source == ipaddress.ip_network(EDGE) and r.destination == ipaddress.ip_network(SERVICE) and r.target == "ACCEPT")
        drop = self._index(lambda r: r.source is None and r.destination == ipaddress.ip_network(SERVICE) and r.target == "DROP")
        self.assertLess(edge, drop)

    def test_db_accept_comes_before_every_private_drop(self) -> None:
        db = self._index(lambda r: r.destination == ipaddress.ip_network(DB) and r.dport == DB_PORT and r.target == "ACCEPT")
        private = self._index(lambda r: r.destination == ipaddress.ip_network("10.0.0.0/8") and r.target == "DROP")
        self.assertLess(db, private)

    def test_only_the_established_rule_accepts_without_a_source_or_destination(self) -> None:
        for chain in OWN_CHAINS:
            with self.subTest(chain=chain):
                open_accepts = [r for r in self.rules if r.chain == chain and r.target == "ACCEPT" and r.source is None and r.destination is None]
                self.assertEqual([r.states for r in open_accepts], [frozenset({"ESTABLISHED", "RELATED"})] if chain == FORWARD_CHAIN else [])

    def test_only_own_chains_are_declared_and_flushed(self) -> None:
        self.assertEqual(set(self.flushed), OWN_CHAINS)
        self.assertTrue(set(r.chain for r in self.rules) <= OWN_CHAINS)

    def test_script_never_flushes_docker_user_or_input(self) -> None:
        self.assertNotRegex(self.script, r"iptables\s+(-F|-X|-Z|-t\s+\S+\s+-F)")
        self.assertNotRegex(self.script, r"-F\s+(DOCKER-USER|INPUT)\b")
        self.assertNotIn("-F DOCKER-USER", render(RULES_TEMPLATE, TEST_VALUES))

    def test_script_jumps_go_below_the_last_drop_never_to_position_one(self) -> None:
        self.assertIn('iptables -I "$parent" "$(( last + 1 ))" -j "$chain"', self.script)
        self.assertNotRegex(self.script, r'iptables -I "\$parent" 1\b')
        self.assertIn('listing="$(iptables -S "$parent")"', self.script)
        self.assertIn(f"ensure_jump DOCKER-USER {FORWARD_CHAIN}", self.script)
        self.assertIn(f"ensure_jump INPUT {INPUT_CHAIN}", self.script)

    def test_script_restores_with_noflush_and_fails_loud(self) -> None:
        self.assertIn("set -euo pipefail", self.script)
        self.assertIn("iptables-restore --noflush", self.script)

    def test_boot_unit_reapplies_the_script_after_docker(self) -> None:
        unit = render(UNIT_TEMPLATE, TEST_VALUES)
        self.assertIn("After=docker.service", unit)
        self.assertIn("Type=oneshot", unit)
        self.assertIn("RemainAfterExit=yes", unit)
        self.assertIn("ExecStart=/usr/local/sbin/activitypub-firewall-apply", unit)

    def test_apply_runs_every_time_and_is_not_gated_on_a_change(self) -> None:
        tasks: list[dict[str, Any]] = yaml.safe_load(TASKS.read_text(encoding="utf-8"))
        apply = [t for t in tasks if "ansible.builtin.command" in t and "Apply" in t.get("name", "")]
        self.assertEqual(len(apply), 1)
        # Gated only on check mode (the script is not written there), never on a change.
        self.assertEqual(apply[0].get("when", "not ansible_check_mode"), "not ansible_check_mode")

    def test_defaults_hold_no_estate_value(self) -> None:
        defaults: dict[str, Any] = yaml.safe_load(DEFAULTS.read_text(encoding="utf-8"))
        for key in ("service_address", "edge_address", "app_t1_address", "db_address"):
            with self.subTest(key=key):
                self.assertEqual(defaults[f"activitypub_firewall_{key}"], "")
        self.assertEqual(defaults["activitypub_firewall_estate_addresses"], [])
        self.assertEqual(defaults["activitypub_firewall_other_tenant_ports"], [])
        self.assertEqual(defaults["activitypub_firewall_dns_gateway"], "")

    def test_dns_rule_is_written_only_when_the_gateway_is_set(self) -> None:
        without = parse(render(RULES_TEMPLATE, {**TEST_VALUES, "activitypub_firewall_dns_gateway": ""}))[0]
        self.assertFalse(any(r.chain == INPUT_CHAIN and r.dport == 53 for r in without))

    def test_apply_refuses_both_bypass_flags(self) -> None:
        tasks: list[dict[str, Any]] = yaml.safe_load(TASKS.read_text(encoding="utf-8"))
        bypass = [t for t in tasks if "ansible.builtin.assert" in t and "bypass" in t.get("name", "").lower()]
        self.assertEqual(len(bypass), 1)
        that = " ".join(str(c) for c in bypass[0]["ansible.builtin.assert"]["that"])
        self.assertIn("'ALLOW_PRIVATE_ADDRESS' not in", that)
        self.assertIn("'SKIP_SIGNATURE_VERIFICATION' not in", that)

    def test_rendered_rules_end_with_fall_through_and_commit(self) -> None:
        text = render(RULES_TEMPLATE, TEST_VALUES)
        self.assertRegex(text, re.compile(r"-A \S+ -j RETURN\nCOMMIT\n$"))

    def test_readme_states_the_pinned_address_variable_and_the_gaps(self) -> None:
        text = README.read_text(encoding="utf-8")
        self.assertIn("ACTIVITYPUB_IPV4_ADDRESS", text)
        self.assertIn("Not covered", text)

    def _index(self, pick: Any) -> int:
        for i, rule in enumerate(self.rules):
            if pick(rule):
                return i
        self.fail("rule not found")


if __name__ == "__main__":
    unittest.main()
