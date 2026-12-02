#!/usr/bin/env python3
"""Drift gate between the estate's address plan and its shell-side literals.

See check-address-plan-drift.comments.md, block 1.
"""

from __future__ import annotations

import argparse
import dataclasses
import ipaddress
import pathlib
import re
import sys

# Three parents up from hetzner/scripts/: the repository root, which is the
# common ancestor of hetzner-host/ (the plan) and hetzner/ (everything that
# has to agree with it).
DEFAULT_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent

# Not a TypeScript parser: a reader for this one file. It assumes no string value in addressPlan.ts contains
# `//` or `/*` (true today, checked nowhere); a value that broke it fails loud, as the constant regexes stop matching.
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.S)
_LINE_COMMENT_RE = re.compile(r"//[^\n]*")


def _strip_comments(text: str) -> str:
    """Removes `/* */` and `//` comments before anything else reads `text`.
    Otherwise a value mentioned only in prose (a deprecated setting, an example) reads as the live export when it sits
    ahead of the real one, and every downstream value is compared against a plan nobody set.
    """
    return _LINE_COMMENT_RE.sub("", _BLOCK_COMMENT_RE.sub("", text))


_NETWORK_CIDR_RE = re.compile(r"export const NETWORK_CIDR\s*=\s*'([^']+)'")
_SUBNET_CIDR_RE = re.compile(r"export const SUBNET_CIDR\s*=\s*'([^']+)'")
_OBJECT_ENTRY_RE = re.compile(r"(\w+)\s*:\s*'([^']+)'")


def _object_block(const_name: str, text: str) -> dict[str, str] | None:
    """Every `key: 'value'` entry inside `export const <const_name> = { ... }`, matched by the exact constant name.
    A global `edge1:` search would trust whichever of `HOST_IPS` and `APP_HOST_IPS` defines that key first.
    """
    pattern = re.compile(
        r"export const " + re.escape(const_name) + r"\s*=\s*\{(.*?)\}\s*as const", re.S
    )
    match = pattern.search(text)
    if match is None:
        return None
    return dict(_OBJECT_ENTRY_RE.findall(match.group(1)))


@dataclasses.dataclass(frozen=True)
class AddressPlan:
    network_cidr: str
    subnet_cidr: str
    host_ips: dict[str, str]
    app_host_ips: dict[str, str]

    @property
    def edge1(self) -> str:
        return self.host_ips["edge1"]

    @property
    def db1(self) -> str:
        return self.host_ips["db1"]

    def known_values(self) -> set[str]:
        """Every address or range this plan claims, plus each host's `/32` form, which `iptables -S` renders an unmasked
        `-d <addr>` back as. Without the `/32` forms, a correct host literal and a stale one look the same as a CIDR
        and match no bare plan value."""
        host_addresses = {*self.host_ips.values(), *self.app_host_ips.values()}
        return {
            self.network_cidr,
            self.subnet_cidr,
            *host_addresses,
            *(f"{address}/32" for address in host_addresses),
        }


def read_address_plan(path: pathlib.Path) -> AddressPlan:
    """The plan's current values, comment-stripped and read in full.
    Raises:
        rather: than defaulting: a default would compare the shell side against a value nobody wrote, which passes
    whether or not the two agree, the one outcome this gate exists to rule out.
    """
    try:
        text = path.read_text()
    except OSError as exc:
        raise ValueError(f"{path}: cannot read address plan ({exc})") from exc
    text = _strip_comments(text)

    network_match = _NETWORK_CIDR_RE.search(text)
    if network_match is None:
        raise ValueError(f"{path}: no `export const NETWORK_CIDR = '...'` found")

    subnet_match = _SUBNET_CIDR_RE.search(text)
    if subnet_match is None:
        raise ValueError(f"{path}: no `export const SUBNET_CIDR = '...'` found")

    host_ips = _object_block("HOST_IPS", text)
    if host_ips is None:
        raise ValueError(f"{path}: no `export const HOST_IPS = {{ ... }} as const` block found")
    if "edge1" not in host_ips:
        raise ValueError(f"{path}: HOST_IPS block names no `edge1`")
    if "db1" not in host_ips:
        raise ValueError(f"{path}: HOST_IPS block names no `db1`")

    # Optional: it only widens which addresses are recognised as someone
    # else's, legitimate value rather than a stale copy. Its absence narrows
    # that recognition; it does not make the plan unreadable.
    app_host_ips = _object_block("APP_HOST_IPS", text) or {}

    return AddressPlan(network_match.group(1), subnet_match.group(1), host_ips, app_host_ips)


_CIDR_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\b")
# The lookahead is what keeps this disjoint from _CIDR_RE: an address that is
# immediately followed by "/" is the CIDR's own base address, not a second,
# bare literal sitting next to it.
_BARE_IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b(?!/)")
# A single host as a `/32`: the form `iptables -S` renders an unmasked `-d <addr>` in. Kept distinct from the /16 and /24
# literals _CIDR_RE's other callers look for, with its own expected value and message, checked host by host.
_HOST_SLASH_32_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}/32\b")
# The subnet edge1's playbook hands the edge_firewall role: a YAML line at the start of a line
# (a comment is not matched), with the value optionally quoted. Only the value is captured.
_EDGE_FIREWALL_SOURCE_RE = re.compile(
    r"^[ \t]*edge_firewall_nat_source:[ \t]*['\"]?(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})['\"]?[ \t]*$",
    re.M,
)


def _within(literal: str, network: ipaddress.IPv4Network) -> bool:
    """Whether `literal` (a bare address or a CIDR) falls inside `network`.
    A malformed literal (an octet over 255, a prefix over 32) counts as outside rather than raising: refusing to compare
    gives the same outcome either way.
    """
    try:
        if "/" in literal:
            candidate = ipaddress.ip_network(literal, strict=False)
            return candidate.subnet_of(network)
        return ipaddress.ip_address(literal) in network
    except ValueError:
        return False


def _check_literals(
    path: pathlib.Path,
    pattern: re.Pattern[str],
    expected: str,
    expected_label: str,
    plan: AddressPlan,
) -> list[str]:
    """Every `pattern` match in `path` must equal `expected`, once non-copies of plan values are set aside.
    An empty result fails: a file that stopped mentioning the value is no evidence they agree. A mismatch is reported only
    when the literal is inside NETWORK_CIDR and matches no other plan value, so a route default is not misread.
    """
    try:
        text = path.read_text()
    except OSError as exc:
        return [f"{path}: cannot read ({exc})"]

    found = pattern.findall(text)
    if not found:
        return [
            f"{path}: expected at least one literal matching {expected_label} "
            f"({expected!r}), found none"
        ]

    network = ipaddress.ip_network(plan.network_cidr, strict=False)
    known = plan.known_values()

    failures = []
    for value in sorted(set(found)):
        if value == expected or value in known or not _within(value, network):
            continue
        count = found.count(value)
        occurrence = "occurrence" if count == 1 else "occurrences"
        failures.append(
            f"{path}: {count} {occurrence} of {value!r} disagree with "
            f"hetzner-host/addressPlan.ts's {expected_label} ({expected!r})"
        )
    return failures


# Any estate-shaped literal on a line: a bare address, a `/32` host, or a CIDR.
# The optional prefix keeps a `/32` or a `/24` whole, so it is compared as the
# value it is rather than as its base address.
_ESTATE_LITERAL_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b")


def _check_host_lines(path: pathlib.Path, plan: AddressPlan) -> list[str]:
    """Every line of `path` naming a plan host with an address inside NETWORK_CIDR must carry a current plan value.
    A host line whose address the plan no longer holds fails, naming the file, line, stale value and plan value per host.
    Host names come from the plan, so adding a host needs no edit here. Prose that names no host is not read.
    """
    try:
        text = path.read_text()
    except OSError as exc:
        return [f"{path}: cannot read ({exc})"]

    network = ipaddress.ip_network(plan.network_cidr, strict=False)
    known = plan.known_values()
    hosts = {**plan.app_host_ips, **plan.host_ips}

    failures = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        named = [host for host in hosts if re.search(rf"\b{re.escape(host)}\b", line)]
        if not named:
            continue
        plan_values = ", ".join(f"{host} = {hosts[host]!r}" for host in named)
        for literal in _ESTATE_LITERAL_RE.findall(line):
            if literal in known or not _within(literal, network):
                continue
            failures.append(
                f"{path}:{lineno}: {literal!r} is not any plan value, on a line that "
                f"names {', '.join(named)}; hetzner-host/addressPlan.ts has {plan_values}"
            )
    return failures


def check(root: pathlib.Path) -> list[str]:
    try:
        plan = read_address_plan(root / "hetzner-host" / "addressPlan.ts")
    except ValueError as exc:
        return [str(exc)]

    failures: list[str] = []
    failures += _check_host_lines(root / "hetzner" / "README.md", plan)
    failures += _check_host_lines(root / "hetzner" / "RUNBOOK-edge.md", plan)
    failures += _check_literals(
        root / "ansible" / "roles" / "egress_nat" / "files" / "branchleft_nat.py",
        _CIDR_RE,
        plan.subnet_cidr,
        "SUBNET_CIDR",
        plan,
    )
    failures += _check_literals(
        root / "ansible" / "playbooks" / "edge1.yml",
        _EDGE_FIREWALL_SOURCE_RE,
        plan.subnet_cidr,
        "SUBNET_CIDR",
        plan,
    )
    failures += _check_literals(
        root / "ansible" / "roles" / "deploy_tooling" / "files" / "branchleft_docker_user_policy.py",
        _BARE_IPV4_RE,
        plan.db1,
        "HOST_IPS.db1",
        plan,
    )
    failures += _check_literals(
        root / "hetzner" / "RUNBOOK-provision-host.md",
        _CIDR_RE,
        plan.subnet_cidr,
        "SUBNET_CIDR",
        plan,
    )
    failures += _check_literals(
        root / "hetzner" / "RUNBOOK-provision-host.md",
        _BARE_IPV4_RE,
        plan.edge1,
        "HOST_IPS.edge1",
        plan,
    )
    failures += _check_literals(
        root / "hetzner" / "RUNBOOK-provision-host.md",
        _HOST_SLASH_32_RE,
        f"{plan.db1}/32",
        "HOST_IPS.db1 (as a /32)",
        plan,
    )
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(DEFAULT_ROOT))
    args = parser.parse_args(argv)

    root = pathlib.Path(args.root).resolve()
    failures = check(root)
    if failures:
        for failure in failures:
            print(f"FAIL {failure}", file=sys.stderr)
        return 1
    print("address plan and its shell-side literals agree")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
