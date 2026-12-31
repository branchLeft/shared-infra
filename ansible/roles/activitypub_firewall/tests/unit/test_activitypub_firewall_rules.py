"""Checks on the DOCKER-USER rules the activitypub_firewall role renders.

The template is rendered with the role's defaults plus the test values below, then
the rule list is parsed and a probe table is run through it. A probe is judged by the
first rule that matches it, as the kernel judges a packet; no match falls through to
Docker's own forward rules (RETURN here). No packet is sent and no host is touched.

The test addresses are from the documentation ranges (RFC 5737). The public control
uses 203.0.113.7 as a stand-in for a public address.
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
TEMPLATE: Path = ROLE / "templates" / "docker_user.rules.j2"
DEFAULTS: Path = ROLE / "defaults" / "main.yml"
TASKS: Path = ROLE / "tasks" / "main.yml"

SERVICE: str = "172.18.0.2"
EDGE: str = "198.51.100.10"
APP_T1: str = "198.51.100.20"
DB: str = "198.51.100.30"
ESTATE_EXTRA: str = "198.51.100.40"
PUBLIC_CONTROL: str = "203.0.113.7"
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
}

METADATA: str = "169.254.169.254"
REFUSED: frozenset[str] = frozenset({"DROP", "REJECT"})
ALLOWED: frozenset[str] = frozenset({"ACCEPT", "RETURN"})


@dataclass(frozen=True)
class Rule:
    source: ipaddress.IPv4Network | None
    destination: ipaddress.IPv4Network | None
    proto: str | None
    dport: int | None
    states: frozenset[str] | None
    target: str


@dataclass(frozen=True)
class Probe:
    source: str
    destination: str
    proto: str
    dport: int | None
    established: bool
    expect: frozenset[str]
    why: str


def render(overrides: dict[str, Any]) -> str:
    """Renders the template as Ansible does: trim_blocks on, undefined names are errors."""
    defaults: dict[str, Any] = yaml.safe_load(DEFAULTS.read_text(encoding="utf-8"))
    values: dict[str, Any] = {**defaults, **overrides}
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, trim_blocks=True, keep_trailing_newline=True)
    return env.from_string(TEMPLATE.read_text(encoding="utf-8")).render(values)


def parse(text: str) -> list[Rule]:
    """Parses the DOCKER-USER append lines. An option the probe model does not know is an error."""
    rules: list[Rule] = []
    for line in text.splitlines():
        if not line.strip() or line.startswith("#") or line.startswith("*") or line == "COMMIT":
            continue
        if line.startswith(":"):
            continue
        tokens: list[str] = shlex.split(line)
        if tokens[:2] != ["-A", "DOCKER-USER"]:
            if tokens == ["-F", "DOCKER-USER"]:
                continue
            raise ValueError(f"unexpected line: {line!r}")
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
        rules.append(Rule(source, destination, proto, dport, states, target))
    return rules


def verdict(rules: list[Rule], probe: Probe) -> str:
    """The target of the first rule that matches the probe; RETURN when none does."""
    src = ipaddress.ip_address(probe.source)
    dst = ipaddress.ip_address(probe.destination)
    for rule in rules:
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
            if state not in rule.states and not (probe.established and "RELATED" in rule.states):
                continue
        return rule.target
    return "RETURN"


def probes() -> list[Probe]:
    svc_edge = Probe(EDGE, SERVICE, "tcp", SERVICE_PORT, False, ALLOWED, "edge-t to the service")
    return [
        svc_edge,
        Probe(PUBLIC_CONTROL, SERVICE, "tcp", SERVICE_PORT, False, REFUSED, "public host to the service"),
        Probe(ESTATE_EXTRA, SERVICE, "tcp", SERVICE_PORT, False, REFUSED, "estate host to the service"),
        Probe(EDGE, SERVICE, "tcp", 22, False, REFUSED, "edge-t to another service port"),
        Probe(SERVICE, APP_T1, "tcp", 8080, False, REFUSED, "service to another tenant's port on app-t1"),
        Probe(SERVICE, APP_T1, "tcp", 9000, False, REFUSED, "service to another tenant's port on app-t1"),
        Probe(SERVICE, DB, "tcp", DB_PORT, False, ALLOWED, "service to the database's own port"),
        Probe(SERVICE, DB, "tcp", 22, False, REFUSED, "service to db-t1 on a port that is not the database's"),
        Probe(SERVICE, DB, "udp", 5432, False, REFUSED, "service to db-t1 over udp"),
        Probe(SERVICE, ESTATE_EXTRA, "tcp", 443, False, REFUSED, "service to an estate host"),
        Probe(SERVICE, EDGE, "tcp", 443, False, REFUSED, "service to edge-t, an estate host"),
        Probe(SERVICE, METADATA, "tcp", 80, False, REFUSED, "service to the metadata address"),
        Probe(SERVICE, "169.254.1.1", "tcp", 443, False, REFUSED, "service to link-local space"),
        Probe(SERVICE, PUBLIC_CONTROL, "tcp", 443, False, ALLOWED, "control: service to a public address"),
        Probe(PUBLIC_CONTROL, SERVICE, "tcp", 443, True, ALLOWED, "control: reply to a public host"),
    ]


class ActivityPubFirewallRulesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.rules: list[Rule] = parse(render(TEST_VALUES))

    def test_every_probe_row_gets_its_expected_verdict(self) -> None:
        for probe in probes():
            with self.subTest(why=probe.why):
                got = verdict(self.rules, probe)
                self.assertIn(got, probe.expect, f"{probe.why}: {probe.source}->{probe.destination}:{probe.dport} got {got}")

    def test_control_public_address_is_allowed(self) -> None:
        got = verdict(self.rules, Probe(SERVICE, PUBLIC_CONTROL, "tcp", 443, False, ALLOWED, ""))
        self.assertIn(got, ALLOWED)

    def test_only_edge_reaches_the_service_on_its_port(self) -> None:
        for source in (PUBLIC_CONTROL, ESTATE_EXTRA, APP_T1):
            with self.subTest(source=source):
                got = verdict(self.rules, Probe(source, SERVICE, "tcp", SERVICE_PORT, False, REFUSED, ""))
                self.assertIn(got, REFUSED)

    def test_only_the_established_rule_accepts_without_a_source_or_destination(self) -> None:
        # A source-less, destination-less ACCEPT would admit everything. The one allowed
        # exception is the established-connections rule, which only admits replies.
        open_accepts = [r for r in self.rules if r.target == "ACCEPT" and r.source is None and r.destination is None]
        self.assertEqual([r.states for r in open_accepts], [frozenset({"ESTABLISHED", "RELATED"})])

    def test_defaults_hold_no_estate_value(self) -> None:
        defaults: dict[str, Any] = yaml.safe_load(DEFAULTS.read_text(encoding="utf-8"))
        for key in ("service_address", "edge_address", "app_t1_address", "db_address"):
            with self.subTest(key=key):
                self.assertEqual(defaults[f"activitypub_firewall_{key}"], "")
        self.assertEqual(defaults["activitypub_firewall_estate_addresses"], [])
        self.assertEqual(defaults["activitypub_firewall_other_tenant_ports"], [])
        self.assertEqual(defaults["activitypub_firewall_service_port"], 0)
        self.assertEqual(defaults["activitypub_firewall_db_port"], 0)

    def test_apply_refuses_both_bypass_flags(self) -> None:
        tasks: list[dict[str, Any]] = yaml.safe_load(TASKS.read_text(encoding="utf-8"))
        bypass = [t for t in tasks if "ansible.builtin.assert" in t and "bypass" in t.get("name", "").lower()]
        self.assertEqual(len(bypass), 1)
        that = " ".join(str(c) for c in bypass[0]["ansible.builtin.assert"]["that"])
        self.assertIn("'ALLOW_PRIVATE_ADDRESS' not in", that)
        self.assertIn("'SKIP_SIGNATURE_VERIFICATION' not in", that)

    def test_rendered_rules_end_with_fall_through_and_commit(self) -> None:
        text = render(TEST_VALUES)
        self.assertRegex(text, re.compile(r"-A DOCKER-USER -j RETURN\nCOMMIT\n$"))


if __name__ == "__main__":
    unittest.main()
