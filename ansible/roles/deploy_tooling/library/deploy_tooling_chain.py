#!/usr/bin/python
"""Read back the app-host firewall policy and fail unless the chains carry it.

Lists the IPv4 DOCKER-USER and INPUT chains and the IPv6 INPUT chain (and DOCKER-USER
where Docker made one), and checks the rules the policy program adds are all there in
the program's order and that nothing above its last drop can let a packet past. The
rules' literals are read from the program as installed, so the module restates none.
The README shows what the listing looks like.
"""

import ast
import dataclasses
import ipaddress
import re
import shlex
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Literal

try:
    from ansible.module_utils.basic import AnsibleModule
except ModuleNotFoundError:
    # A plain Python run on a host with no Ansible: the chain watcher imports the checks
    # below and never builds a module. main() refuses to run without it.
    AnsibleModule = None

DOCUMENTATION = r"""
module: deploy_tooling_chain
short_description: Check that the firewall chains carry the app-host isolation policy
description:
  - Lists the iptables and ip6tables filter tables and checks the chains the policy program
    writes to, without changing anything.
  - Fails when an owned rule is missing, is out of order, is one this host's variant must not
    carry, or when a foreign rule above the policy's last drop could let a packet past it.
  - Fails when the first rule of FORWARD is not the jump to DOCKER-USER, in each family
    where that chain exists, because a rule above the jump is evaluated before the policy.
  - Reads the rules' literals from the policy program installed on the host.
  - The IPv6 DOCKER-USER chain is checked only when the chain exists.
  - A failure names the chain and says how many other rules it holds. It never prints
    the text of a rule the policy did not put there, and for a rule above the last drop
    it names only the rule's place in the chain and its target.
  - In mode summary it changes nothing and fails on nothing the chains hold. It reports, for each
    chain, how many rules the chain has, how many of the policy's rules are in it, and one row
    for every other rule with its place, the name of its target and a verdict. would-refuse is
    exactly what mode check would fail on (the same test), ok cannot let a packet past,
    below-policy sits under the policy's last drop and is not checked, and at-risk could be
    refused if a tool put it above the policy, which is what a chain with no policy drop yet
    cannot show. It reports the first rule of FORWARD in each family where DOCKER-USER exists.
    It does not report a missing, misplaced or forbidden rule of the policy.
  - A target is named only if it is a chain name or a built-in target; any other is reported as
    none or unreadable. A rule's addresses, ports, interfaces and comments are never read out.
version_added: "1.0.0"
author:
  - branchLeft
options:
  mode:
    description:
      - check fails unless the chains carry the policy, and needs reconciler_path.
      - summary reports what check would refuse. It reads the literals from reconciler_text, so
        it runs before the policy program is installed on the host.
    type: str
    default: check
    choices: [check, summary]
  reconciler_path:
    description:
      - Absolute path of the installed policy program the rules' literals are read from.
      - Required when mode is check.
    type: path
  reconciler_text:
    description:
      - The text of the policy program, from which the rules' literals are read.
      - Required when mode is summary, which runs before the program is installed.
    type: str
  variant:
    description:
      - Which chain this host is expected to carry.
      - standard has the database exception and no protected-port drops.
      - protected_no_db has the protected-port drops and no database exception.
    type: str
    required: true
    choices: [standard, protected_no_db]
  foreign_chain_allowlist:
    description:
      - Names of chains other tools own. A rule above the policy's last drop may jump to one,
        if the rule has no match module beyond conntrack, tcp and udp. The chain jumped to
        is not read.
      - Any other rule there must be a drop or a reject with a match.
    type: list
    elements: str
    default: []
  policy_db_host:
    description:
      - The database host the policy's one database accept is written for, as an IPv4 address.
        Empty takes the policy program's own literal. The playbook gives a host of class app the
        value its settings file gives the program, so the read-back and the program agree.
    type: str
    default: ''
attributes:
  check_mode:
    support: full
    description: Reads only, so it behaves the same in check mode.
  diff_mode:
    support: none
"""

EXAMPLES = r"""
- name: Read the chains back
  deploy_tooling_chain:
    reconciler_path: /usr/local/sbin/EXAMPLE_POLICY_PROGRAM
    variant: standard
    foreign_chain_allowlist: []

- name: Say what the read-back would refuse, before the program is installed
  deploy_tooling_chain:
    mode: summary
    reconciler_text: "{{ lookup('ansible.builtin.file', '/EXAMPLE/POLICY_PROGRAM') }}"
    variant: standard
  register: example_summary
"""

RETURN = r"""
changed:
  description: Always false; the module changes nothing.
  returned: always
  type: bool
owned_rules:
  description: How many of the policy's rules were found, over all chains checked.
  returned: success
  type: int
foreign_rules:
  description: How many other rules the checked chains hold. They are counted, not listed.
  returned: success and mode is check
  type: int
summary_lines:
  description: The summary as printable lines. Names, positions and counts only.
  returned: success and mode is summary
  type: list
  elements: str
chains:
  description: Per chain, its state, rule counts, and a row (place, target, verdict) per other rule.
  returned: success and mode is summary
  type: list
  elements: dict
forward:
  description: Per family where DOCKER-USER exists, what the first rule of FORWARD is.
  returned: success and mode is summary
  type: list
  elements: dict
would_refuse:
  description: How many rows (and chains) mode check would fail on.
  returned: success and mode is summary
  type: int
at_risk:
  description: How many rows could be refused if a tool put them above the policy.
  returned: success and mode is summary
  type: int
unreadable:
  description: How many families could not be listed.
  returned: success and mode is summary
  type: int
"""

Variant = Literal["standard", "protected_no_db"]
Family = Literal["iptables", "ip6tables"]
Mode = Literal["check", "summary"]
Verdict = Literal["would-refuse", "ok", "below-policy", "at-risk"]
ChainState = Literal["listed", "absent", "unreadable"]
ForwardFirst = Literal["jump-to-DOCKER-USER", "other", "empty", "not-checked", "unreadable"]

DOCKER_USER = "DOCKER-USER"
FORWARD = "FORWARD"
INPUT = "INPUT"
ACCEPT = "ACCEPT"
DROP = "DROP"
DROPPING_TARGETS = frozenset({DROP, "REJECT"})
KNOWN_MATCH_MODULES = frozenset({"conntrack", "tcp", "udp"})
CHAIN_NAME = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_.-]{0,27}")
BRIDGE_NAME = re.compile(r"[A-Za-z0-9_.-]{1,15}")
PORT = re.compile(r"[0-9]{1,5}")
CONNTRACK_STATES = frozenset({"ESTABLISHED", "RELATED"})

UNREADABLE_TARGET = "none or unreadable"

ARGUMENT_SPEC: dict[str, dict[str, object]] = {
    "mode": {"type": "str", "default": "check", "choices": ["check", "summary"]},
    "reconciler_path": {"type": "path"},
    "reconciler_text": {"type": "str"},
    "variant": {"type": "str", "required": True, "choices": ["standard", "protected_no_db"]},
    "foreign_chain_allowlist": {"type": "list", "elements": "str", "default": []},
    "policy_db_host": {"type": "str", "default": ""},
}
REQUIRED_IF = [
    ("mode", "check", ("reconciler_path",)),
    ("mode", "summary", ("reconciler_text",)),
]

LITERAL_NAMES = (
    "SUBNET",
    "DB_PORT",
    "GATEWAY_PRIVATE_IP",
    "PROTECTED_ADDRESS",
    "PROTECTED_PORTS",
    "MAIL_SPOOL_BRIDGE",
    "MAIL_RANGE",
    "METADATA_ADDRESS",
    "DB_HOST",
)
# The module-level constant of the policy program (a Python program) each value is read from.
PROGRAM_CONSTANTS = {
    name: name if name == "METADATA_ADDRESS" else f"DEFAULT_{name}" for name in LITERAL_NAMES
}


class PolicyError(Exception):
    """A reason the chains are not the policy, or the check could not be made.

    Each subclass owns its message. None carries the text of a rule from outside the
    policy: the log of a plan is public, and a real chain holds the host's administration
    addresses and ports. A message may count such rules, and name the target of one.
    """


class ReconcilerUnreadableError(PolicyError):
    """The installed policy program could not be read."""

    def __init__(self, path: Path, reason: str) -> None:
        super().__init__(f"cannot read the policy program at {path}: {reason}")


class LiteralMissingError(PolicyError):
    """The policy program no longer assigns a value this module reads from it."""

    def __init__(self, name: str, found: int) -> None:
        super().__init__(
            f"the policy program has {found} usable assignment(s) of {name}, expected exactly one; "
            "the module reads it from there and cannot check the chains without it"
        )


class LiteralUnreadableError(PolicyError):
    """The policy program is not Python the module can parse."""

    def __init__(self) -> None:
        super().__init__(
            "the policy program is not valid Python, so the module cannot read the values "
            "it checks the chains against"
        )


class LiteralInvalidError(PolicyError):
    """A value read from the policy program is not the shape the module expects."""

    def __init__(self, name: str, value: str) -> None:
        super().__init__(f"the policy program's {name} is {value!r}, which is not a usable value")


class ListingError(PolicyError):
    """The firewall tool could not list its filter table."""

    def __init__(self, tool: str, status: int, detail: str) -> None:
        super().__init__(f"{tool} could not list the filter table (exit {status}): {detail}")


class ChainAbsentError(PolicyError):
    """A chain the policy needs does not exist."""

    def __init__(self, family: Family, chain: str) -> None:
        super().__init__(f"{family} has no {chain} chain")


def shown_target(target: str) -> str:
    """Return a rule's target as it may be printed: a chain or built-in name, or a stand-in."""
    return target if CHAIN_NAME.fullmatch(target) else UNREADABLE_TARGET


def _others(count: int) -> str:
    """Return how many rules the chain holds that the policy did not put there."""
    return f"the chain holds {count} other rule{'' if count == 1 else 's'}"


class RuleMissingError(PolicyError):
    """An owned rule is not in its chain."""

    def __init__(self, family: Family, chain: str, label: str, rendered: str, others: int) -> None:
        super().__init__(
            f"{family} {chain}: the {label} is missing; expected {rendered}; {_others(others)}"
        )


class RuleMisplacedError(PolicyError):
    """An owned rule is in its chain, below a rule it must come before."""

    def __init__(
        self, family: Family, chain: str, label: str, order: Sequence[str], others: int
    ) -> None:
        super().__init__(
            f"{family} {chain}: the {label} is in the wrong place; the policy's rules must run in "
            f"this order: {', '.join(order)}; {_others(others)}"
        )


class RuleForbiddenError(PolicyError):
    """The chain carries an owned rule this host's variant must not carry."""

    def __init__(self, family: Family, chain: str, label: str, variant: str, others: int) -> None:
        super().__init__(
            f"{family} {chain}: the {label} is present, and a {variant} host must not carry it; "
            f"{_others(others)}"
        )


class RuleBypassError(PolicyError):
    """A foreign rule above the policy's last drop could let a packet past it.

    The message names the chain, the rule's place in it and the rule's target, and
    nothing else of the rule. A real chain carries addresses and ports of the host's
    administration, and this repository's Actions logs are public.
    """

    def __init__(self, family: Family, chain: str, position: int, target: str, others: int) -> None:
        shown = shown_target(target)
        super().__init__(
            f"{family} {chain}: rule {position} of the chain (target: {shown}) is above the "
            f"policy's last drop and can let a packet past it; {_others(others)}"
        )


class ForwardBypassError(PolicyError):
    """Forwarded packets can reach Docker's rules without first passing through DOCKER-USER."""

    def __init__(self, family: Family, others: int) -> None:
        super().__init__(
            f"{family} FORWARD: its first rule is not the jump to {DOCKER_USER}, so a forwarded "
            f"packet can be accepted before the policy sees it; the chain holds {others} rule"
            f"{'' if others == 1 else 's'}"
        )


class ParameterError(PolicyError):
    """A parameter the module was given is not usable."""

    def __init__(self, name: str, value: str) -> None:
        super().__init__(f"{name} {value!r} is not usable")


@dataclasses.dataclass(frozen=True)
class Params:
    """The module's parameters.

    ``db_host`` is the database host this host was told to accept, or None when it was told
    none and the program's own literal is what the chains must carry.
    """

    reconciler_path: Path
    variant: Variant
    foreign_chain_allowlist: frozenset[str]
    db_host: str | None = None


@dataclasses.dataclass(frozen=True)
class SummaryParams:
    """The parameters of mode summary: the policy program's text in place of its path."""

    reconciler_text: str
    variant: Variant
    foreign_chain_allowlist: frozenset[str]
    db_host: str | None = None


@dataclasses.dataclass(frozen=True)
class Literals:
    """The values the policy program carries, read from it."""

    subnet: str
    db_port: str
    gateway_ip: str
    protected_address: str
    protected_ports: tuple[str, ...]
    mail_spool_bridge: str
    mail_range: str
    metadata_address: str
    db_host: str


@dataclasses.dataclass(frozen=True)
class Rule:
    """One rule as ``iptables -S`` prints it, reduced to the fields the policy uses.

    A rule with an option this parser does not know has it in ``extra``, so it is
    never equal to an owned rule, and it counts as a rule with a match.
    """

    target: str = ""
    goto: bool = False
    in_iface: str = ""
    out_iface: str = ""
    out_negated: bool = False
    src: str = ""
    src_negated: bool = False
    dst: str = ""
    protocol: str = ""
    dport: str = ""
    ctstate: frozenset[str] = frozenset()
    ctorigdst: str = ""
    ctorigdstport: str = ""
    extra: tuple[str, ...] = ()

    @property
    def has_match(self) -> bool:
        """Whether the rule matches on anything, so that it is not a rule for every packet."""
        return bool(
            self.in_iface
            or self.out_iface
            or self.src
            or self.dst
            or self.protocol
            or self.dport
            or self.ctstate
            or self.ctorigdst
            or self.ctorigdstport
            or self.extra
        )


@dataclasses.dataclass(frozen=True)
class Owned:
    """One rule the policy adds, with the name a message gives it."""

    label: str
    rule: Rule


@dataclasses.dataclass(frozen=True)
class ChainPolicy:
    """What one chain must carry, top to bottom, and what it must not."""

    family: Family
    chain: str
    owned: tuple[Owned, ...]
    forbidden: tuple[Owned, ...]
    only_if_present: bool


@dataclasses.dataclass(frozen=True)
class Table:
    """The chains of one filter table and the rules in each, in order."""

    chains: frozenset[str]
    rules: Mapping[str, tuple[Rule, ...]]


@dataclasses.dataclass(frozen=True)
class Result:
    """What a passing check found."""

    owned_rules: int
    foreign_rules: int


@dataclasses.dataclass(frozen=True)
class ForeignRow:
    """One rule the policy did not put in a chain: its place, its target's name, its verdict.

    Nothing else of the rule is kept, so nothing else can be printed.
    """

    position: int
    target: str
    verdict: Verdict


@dataclasses.dataclass(frozen=True)
class ChainSummary:
    """What the summary found in one chain."""

    family: Family
    chain: str
    state: ChainState
    required: bool
    exit_status: int
    rules: int
    policy_present: int
    policy_total: int
    rows: tuple[ForeignRow, ...]

    @property
    def refused(self) -> bool:
        """Whether the chain is one the policy needs and the host does not have."""
        return self.state == "absent" and self.required


@dataclasses.dataclass(frozen=True)
class ForwardSummary:
    """What the first rule of FORWARD is, in a family where DOCKER-USER exists."""

    family: Family
    first: ForwardFirst
    rules: int

    @property
    def refused(self) -> bool:
        """Whether the check would fail on it: anything but the plain jump, rule one."""
        return self.first in ("other", "empty")


@dataclasses.dataclass(frozen=True)
class Summary:
    """Everything mode summary reports, as counts, positions and names."""

    chains: tuple[ChainSummary, ...]
    forwards: tuple[ForwardSummary, ...]

    @property
    def would_refuse(self) -> int:
        """How many rows, FORWARD first rules and absent chains the read-back would fail on."""
        rows = sum(row.verdict == "would-refuse" for chain in self.chains for row in chain.rows)
        return (
            rows
            + sum(chain.refused for chain in self.chains)
            + sum(forward.refused for forward in self.forwards)
        )

    @property
    def at_risk(self) -> int:
        """How many rows could be refused if a tool put them above the policy."""
        return sum(row.verdict == "at-risk" for chain in self.chains for row in chain.rows)

    @property
    def unreadable(self) -> int:
        """How many chains and FORWARD checks could not be read."""
        return sum(chain.state == "unreadable" for chain in self.chains) + sum(
            forward.first == "unreadable" for forward in self.forwards
        )

    def lines(self) -> list[str]:
        """Return the summary as lines that carry names, positions and counts only."""
        out: list[str] = []
        for chain in self.chains:
            out.append(_chain_line(chain))
            out.extend(
                f"  {chain.family} {chain.chain} rule {row.position} (target: {row.target}): "
                f"{row.verdict}"
                for row in chain.rows
            )
        out.extend(
            f"{forward.family} FORWARD: first rule is {forward.first} "
            f"({forward.rules} rule{'' if forward.rules == 1 else 's'})"
            f"{': would-refuse' if forward.refused else ''}"
            for forward in self.forwards
        )
        out.append(
            f"would-refuse: {self.would_refuse}; at-risk: {self.at_risk}; "
            f"unreadable: {self.unreadable}"
        )
        return out


def _chain_line(chain: ChainSummary) -> str:
    """Return the line that heads one chain of the summary."""
    head = f"{chain.family} {chain.chain}:"
    if chain.state == "unreadable":
        return f"{head} unreadable (the tool exited {chain.exit_status})"
    if chain.state == "absent":
        return f"{head} no such chain{': would-refuse' if chain.refused else ''}"
    return (
        f"{head} {chain.rules} rule{'' if chain.rules == 1 else 's'}, "
        f"{chain.policy_present} of {chain.policy_total} policy rules present, "
        f"{len(chain.rows)} other"
    )


@dataclasses.dataclass(frozen=True)
class Listing:
    """The outcome of one list command."""

    status: int
    stdout: str
    stderr: str


Runner = Callable[[Family], Listing]


def normalise_address(value: str) -> str:
    """Return an address as the policy writes it: a host route's ``/32`` is dropped."""
    return value.removesuffix("/32")


def read_literals(text: str) -> Literals:
    """Read the values the policy program carries from its text.

    A value is a module-level constant the program assigns a non-empty string literal, as
    ``PROGRAM_CONSTANTS`` names it. Anything assigned inside a function or a class is not read.

    Raises:
        LiteralUnreadableError: when the program is not valid Python.
        LiteralMissingError: when a value is not assigned exactly once.
        LiteralInvalidError: when a value is not an address, a port or a bridge name.
    """
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError) as error:
        raise LiteralUnreadableError from error
    constants = {constant: name for name, constant in PROGRAM_CONSTANTS.items()}
    found: dict[str, list[str]] = {name: [] for name in LITERAL_NAMES}
    for node in tree.body:
        if not (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id in constants
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
            and node.value.value
        ):
            continue
        found[constants[node.targets[0].id]].append(node.value.value)
    for name, values in found.items():
        if len(values) != 1:
            raise LiteralMissingError(name, len(values))
    return _checked_literals({name: values[0] for name, values in found.items()})


def _checked_literals(values: Mapping[str, str]) -> Literals:
    """Return the literals once every value has the shape it needs.

    Raises:
        LiteralInvalidError: when a value is not an address, a port or a bridge name.
    """
    for name in (
        "SUBNET",
        "GATEWAY_PRIVATE_IP",
        "PROTECTED_ADDRESS",
        "METADATA_ADDRESS",
        "DB_HOST",
    ):
        if not _plausible(name, values[name]):
            raise LiteralInvalidError(name, values[name])
    ports = tuple(values["PROTECTED_PORTS"].split())
    for name, value in (("DB_PORT", values["DB_PORT"]), *(("PROTECTED_PORTS", p) for p in ports)):
        if PORT.fullmatch(value) is None:
            raise LiteralInvalidError(name, value)
    if not ports:
        raise LiteralInvalidError("PROTECTED_PORTS", values["PROTECTED_PORTS"])
    if BRIDGE_NAME.fullmatch(values["MAIL_SPOOL_BRIDGE"]) is None:
        raise LiteralInvalidError("MAIL_SPOOL_BRIDGE", values["MAIL_SPOOL_BRIDGE"])
    if not _mail_range_usable(values["MAIL_RANGE"], values["SUBNET"]):
        raise LiteralInvalidError("MAIL_RANGE", values["MAIL_RANGE"])
    return Literals(
        subnet=values["SUBNET"],
        db_port=values["DB_PORT"],
        gateway_ip=values["GATEWAY_PRIVATE_IP"],
        protected_address=values["PROTECTED_ADDRESS"],
        protected_ports=ports,
        mail_spool_bridge=values["MAIL_SPOOL_BRIDGE"],
        mail_range=values["MAIL_RANGE"],
        metadata_address=values["METADATA_ADDRESS"],
        db_host=values["DB_HOST"],
    )


def _mail_range_usable(value: str, subnet: str) -> bool:
    """Return whether the mail range is a network written as itself, not /0, clear of the subnet.

    The same rule the program applies to its own value, so a value it refuses is refused here too.
    """
    try:
        network = ipaddress.IPv4Network(value)
        estate = ipaddress.IPv4Network(subnet)
    except ValueError:
        return False
    return "/" in value and network.prefixlen > 0 and not network.overlaps(estate)


def _plausible(name: str, value: str) -> bool:
    """Return whether ``value`` parses as the kind of address ``name`` holds."""
    try:
        if name == "SUBNET":
            ipaddress.ip_network(value)
        else:
            ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def parse_rule(line: str) -> tuple[str, Rule]:
    """Parse one ``-A`` line of ``iptables -S`` into its chain and a rule.

    A line the parser cannot read, or an option it does not know, ends up in the
    rule's ``extra``: such a rule is foreign and counts as having a match.
    """
    try:
        words = shlex.split(line)
    except ValueError:
        return "", Rule(extra=("unparsed",))
    chain = words[1] if len(words) > 1 else ""
    fields: dict[str, object] = {}
    extra: list[str] = []
    negate = False
    index = 2
    while index < len(words):
        word = words[index]
        value = words[index + 1] if index + 1 < len(words) else ""
        if word == "!":
            negate = True
            index += 1
            continue
        consumed = 2
        if word in ("-m", "--match") and value in KNOWN_MATCH_MODULES:
            pass
        elif word in ("-s", "--source"):
            fields["src"], fields["src_negated"] = normalise_address(value), negate
            negate = False
        elif word in ("-o", "--out-interface"):
            fields["out_iface"], fields["out_negated"] = value, negate
            negate = False
        elif word in _PLAIN_OPTIONS and not negate:
            fields[_PLAIN_OPTIONS[word]] = value
        elif word == "--ctstate" and not negate:
            fields["ctstate"] = frozenset(value.split(","))
        elif word in ("-j", "--jump", "-g", "--goto"):
            fields["target"], fields["goto"] = value, word in ("-g", "--goto")
        else:
            # An option this parser does not know. Its value is read as the next word and
            # lands here too, so nothing after it can be mistaken for a known option.
            extra.append(word)
            consumed = 1
        if negate:
            extra.append("!")
        negate = False
        index += consumed
    return chain, _build_rule(fields, tuple(extra))


_PLAIN_OPTIONS: Mapping[str, str] = {
    "-i": "in_iface",
    "--in-interface": "in_iface",
    "-d": "dst",
    "--destination": "dst",
    "-p": "protocol",
    "--protocol": "protocol",
    "--dport": "dport",
    "--destination-port": "dport",
    "--ctorigdst": "ctorigdst",
    "--ctorigdstport": "ctorigdstport",
}


def _build_rule(fields: Mapping[str, object], extra: tuple[str, ...]) -> Rule:
    """Build a rule from the parsed fields, with addresses normalised."""
    state = fields.get("ctstate")
    return Rule(
        target=str(fields.get("target", "")),
        goto=bool(fields.get("goto", False)),
        in_iface=str(fields.get("in_iface", "")),
        out_iface=str(fields.get("out_iface", "")),
        out_negated=bool(fields.get("out_negated", False)),
        src=str(fields.get("src", "")),
        src_negated=bool(fields.get("src_negated", False)),
        dst=normalise_address(str(fields.get("dst", ""))),
        protocol=str(fields.get("protocol", "")),
        dport=str(fields.get("dport", "")),
        ctstate=state if isinstance(state, frozenset) else frozenset(),
        ctorigdst=normalise_address(str(fields.get("ctorigdst", ""))),
        ctorigdstport=str(fields.get("ctorigdstport", "")),
        extra=extra,
    )


def parse_listing(text: str) -> Table:
    """Parse the output of ``iptables -S`` or ``ip6tables -S`` into chains and rules."""
    chains: set[str] = set()
    rules: dict[str, list[Rule]] = {}
    for line in text.splitlines():
        if line.startswith(("-N ", "-P ")):
            chains.add(line.split()[1])
        elif line.startswith("-A "):
            chain, rule = parse_rule(line)
            chains.add(chain)
            rules.setdefault(chain, []).append(rule)
    return Table(
        chains=frozenset(chains),
        rules={chain: tuple(found) for chain, found in rules.items()},
    )


def render(rule: Rule) -> str:
    """Return the rule as the option string the policy program passes to the firewall tool."""
    parts: list[str] = []
    if rule.in_iface:
        parts += ["-i", rule.in_iface]
    if rule.out_iface:
        parts += ["!" if rule.out_negated else "", "-o", rule.out_iface]
    if rule.src:
        parts += ["!" if rule.src_negated else "", "-s", rule.src]
    if rule.dst:
        parts += ["-d", rule.dst]
    if rule.protocol:
        parts += ["-p", rule.protocol]
    if rule.dport:
        parts += ["--dport", rule.dport]
    if rule.ctstate:
        parts += ["-m", "conntrack", "--ctstate", ",".join(sorted(rule.ctstate))]
    if rule.ctorigdst:
        parts += ["--ctorigdst", rule.ctorigdst, "--ctorigdstport", rule.ctorigdstport]
    parts += ["-j", rule.target]
    return " ".join(part for part in parts if part)


def _established_accept(bridge: str = "") -> Rule:
    return Rule(target=ACCEPT, in_iface=bridge, ctstate=CONNTRACK_STATES)


def _spool_forward_drop(literals: Literals) -> Owned:
    return Owned(
        "spool bridge forward drop",
        Rule(
            target=DROP,
            in_iface=literals.mail_spool_bridge,
            out_iface=literals.mail_spool_bridge,
            out_negated=True,
        ),
    )


def _spool_input(literals: Literals) -> tuple[Owned, Owned]:
    return (
        Owned("spool bridge established accept", _established_accept(literals.mail_spool_bridge)),
        Owned("spool bridge input drop", Rule(target=DROP, in_iface=literals.mail_spool_bridge)),
    )


def _mail_range_input(literals: Literals) -> tuple[Owned, Owned]:
    # Above the bridge pair in IPv4 INPUT, in the order the program inserts them.
    source = literals.mail_range
    return (
        Owned(
            "mail range established accept",
            Rule(target=ACCEPT, src=source, ctstate=CONNTRACK_STATES),
        ),
        Owned("mail range input drop", Rule(target=DROP, src=source)),
    )


def _db_accept(literals: Literals) -> Owned:
    return Owned(
        "database accept",
        Rule(
            target=ACCEPT,
            dst=literals.db_host,
            protocol="tcp",
            dport=literals.db_port,
        ),
    )


def _protected_drops(literals: Literals) -> tuple[Owned, ...]:
    # The program inserts each at the same position, so the last port ends up first.
    return tuple(
        Owned(
            f"protected-port drop {port}",
            Rule(
                target=DROP,
                src=literals.gateway_ip,
                src_negated=True,
                protocol="tcp",
                ctorigdst=literals.protected_address,
                ctorigdstport=port,
            ),
        )
        for port in reversed(literals.protected_ports)
    )


def policies(literals: Literals, variant: Variant) -> tuple[ChainPolicy, ...]:
    """Return what each chain must carry on a host of ``variant``, from the program's literals."""
    database = (_db_accept(literals),)
    protected = _protected_drops(literals)
    standard = variant == "standard"
    docker_user = (
        Owned("established accept", _established_accept()),
        _spool_forward_drop(literals),
        *(() if standard else protected),
        *(database if standard else ()),
        Owned("subnet drop", Rule(target=DROP, dst=literals.subnet)),
        Owned("metadata drop", Rule(target=DROP, dst=literals.metadata_address)),
    )
    spool_input = _spool_input(literals)
    return (
        ChainPolicy(
            "iptables", DOCKER_USER, docker_user, protected if standard else database, False
        ),
        ChainPolicy("iptables", INPUT, (*_mail_range_input(literals), *spool_input), (), False),
        ChainPolicy("ip6tables", INPUT, spool_input, (), False),
        ChainPolicy("ip6tables", DOCKER_USER, (_spool_forward_drop(literals),), (), True),
    )


def check_chain(
    policy: ChainPolicy, table: Table, variant: str, allowed_chains: frozenset[str]
) -> Result:
    """Check one chain against its policy.

    Raises:
        ChainAbsentError: when a chain that must exist does not.
        RuleMissingError: when an owned rule is not in the chain.
        RuleMisplacedError: when an owned rule is in the chain, out of order.
        RuleForbiddenError: when the chain carries a rule this variant must not.
        RuleBypassError: when a foreign rule above the last drop could let a packet past it.
    """
    if policy.chain not in table.chains:
        if policy.only_if_present:
            return Result(0, 0)
        raise ChainAbsentError(policy.family, policy.chain)
    observed = table.rules.get(policy.chain, ())
    others = _others_count(policy, observed)
    matched = _match_owned(policy, observed)
    if len(matched) < len(policy.owned):
        missing = policy.owned[len(matched)]
        if any(rule == missing.rule for rule in observed):
            raise RuleMisplacedError(
                policy.family,
                policy.chain,
                _displaced(policy, observed, missing.label),
                [o.label for o in policy.owned],
                others,
            )
        raise RuleMissingError(
            policy.family, policy.chain, missing.label, render(missing.rule), others
        )
    for forbidden in policy.forbidden:
        if any(rule == forbidden.rule for rule in observed):
            raise RuleForbiddenError(policy.family, policy.chain, forbidden.label, variant, others)
    last_drop = _last_drop(policy, matched)
    owned_positions = set(matched.values())
    for index, rule in enumerate(observed[:last_drop]):
        if _bypasses(rule, index, owned_positions, allowed_chains):
            raise RuleBypassError(policy.family, policy.chain, index + 1, rule.target, others)
    return Result(len(policy.owned), len(observed) - len(policy.owned))


def _match_owned(policy: ChainPolicy, observed: Sequence[Rule]) -> dict[int, int]:
    """Return, for each owned rule found in order, where in the chain it was found.

    The scan takes the owned rules in their order and each one at its first place after the
    one before; an owned rule that comes out of order is not in the result.
    """
    matched: dict[int, int] = {}
    for index, rule in enumerate(observed):
        wanted = len(matched)
        if wanted < len(policy.owned) and rule == policy.owned[wanted].rule:
            matched[wanted] = index
    return matched


def _last_drop(policy: ChainPolicy, matched: Mapping[int, int]) -> int:
    """Return the place of the lowest drop of the policy that was found, or -1 if none was."""
    return max(
        (
            matched[i]
            for i, owned in enumerate(policy.owned)
            if owned.rule.target == DROP and i in matched
        ),
        default=-1,
    )


def _bypasses(
    rule: Rule, index: int, owned_positions: set[int], allowed_chains: frozenset[str]
) -> bool:
    """Return whether a rule above the policy's last drop could let a packet past it.

    The one decision, used by the read-back that fails on it and by the summary that
    reports it. A rule the policy put there is not foreign, so it never bypasses.
    """
    return index not in owned_positions and not _cannot_bypass(rule, allowed_chains)


def _others_count(policy: ChainPolicy, observed: Sequence[Rule]) -> int:
    """Return how many rules of the chain are neither ones the policy owns nor forbids."""
    known = [owned.rule for owned in (*policy.owned, *policy.forbidden)]
    return sum(1 for rule in observed if rule not in known)


def check_forward(family: Family, table: Table) -> None:
    """Check that a forwarded packet reaches DOCKER-USER before any other rule of FORWARD.

    Docker puts the jump to DOCKER-USER first in FORWARD, and every rule of the policy sits
    in DOCKER-USER. A rule put above that jump is evaluated first, so an accept there lets a
    forwarded packet past every drop. Only a chain that exists is reached, so this runs for a
    family only where DOCKER-USER does.

    Raises:
        ForwardBypassError: when the first rule of FORWARD is not a plain jump to DOCKER-USER.
    """
    if _forward_first(table) != "jump-to-DOCKER-USER":
        raise ForwardBypassError(family, len(table.rules.get(FORWARD, ())))


def _forward_first(table: Table) -> ForwardFirst:
    """Return what the first rule of FORWARD is: the plain jump to DOCKER-USER, or not."""
    forward = table.rules.get(FORWARD, ())
    if not forward:
        return "empty"
    return "jump-to-DOCKER-USER" if forward[0] == Rule(target=DOCKER_USER) else "other"


def _displaced(policy: ChainPolicy, observed: Sequence[Rule], fallback: str) -> str:
    """Return the label of the owned rule whose move alone would put the chain in order.

    The in-order scan stops at the first rule that does not follow the one before it, which
    blames the rule after a displaced one. The rule to name is the first whose removal leaves
    the rest in order; when no single rule does, or one is absent, ``fallback`` is named.
    """
    positions: list[int] = []
    for owned in policy.owned:
        found = [index for index, rule in enumerate(observed) if rule == owned.rule]
        if not found:
            return fallback
        positions.append(found[0])
    for skip, owned in enumerate(policy.owned):
        rest = [place for index, place in enumerate(positions) if index != skip]
        if all(before < after for before, after in zip(rest, rest[1:], strict=False)):
            return owned.label
    return fallback


def _cannot_bypass(rule: Rule, allowed_chains: frozenset[str]) -> bool:
    """Return whether a foreign rule above the policy's last drop cannot let a packet past it.

    A drop or a reject with a match takes packets away and cannot add any. A jump to a
    chain another tool owns is allowed only by name, from the allow-list.
    """
    if rule.target in DROPPING_TARGETS and rule.has_match:
        return True
    return rule.target in allowed_chains and not rule.goto and not rule.extra


def check_all(params: Params, runner: Runner) -> Result:
    """Read the program's literals, list both tables and check every chain.

    Raises:
        ReconcilerUnreadableError: when the policy program cannot be read.
        PolicyError: when the chains are not the policy (a subclass names how).
    """
    try:
        text = params.reconciler_path.read_text(encoding="utf-8")
    except OSError as error:
        raise ReconcilerUnreadableError(
            params.reconciler_path, error.strerror or "unreadable"
        ) from error
    literals = _with_db_host(read_literals(text), params.db_host)
    tables: dict[Family, Table] = {}
    owned = 0
    foreign = 0
    for policy in policies(literals, params.variant):
        if policy.family not in tables:
            tables[policy.family] = _list_table(policy.family, runner)
        found = check_chain(
            policy, tables[policy.family], params.variant, params.foreign_chain_allowlist
        )
        owned += found.owned_rules
        foreign += found.foreign_rules
    for family, table in tables.items():
        if DOCKER_USER in table.chains:
            check_forward(family, table)
    return Result(owned, foreign)


def summarise(params: SummaryParams, runner: Runner) -> Summary:
    """Report what the read-back would refuse, from the chains as they are now.

    Reads only. The chains are listed once per family, and a family that cannot be listed
    is reported as unreadable, with the tool's exit status and nothing else, instead of
    failing: the summary is a plan's evidence, and a plan that stops cannot show the rest.

    Raises:
        PolicyError: when the policy's text is not usable, as the read-back would fail.
    """
    literals = _with_db_host(read_literals(params.reconciler_text), params.db_host)
    tables: dict[Family, Table | int] = {}
    chains: list[ChainSummary] = []
    for policy in policies(literals, params.variant):
        if policy.family not in tables:
            tables[policy.family] = _table_or_status(policy.family, runner)
        chains.append(
            _summarise_chain(policy, tables[policy.family], params.foreign_chain_allowlist)
        )
    forwards = tuple(_summarise_forward(family, table) for family, table in tables.items())
    return Summary(tuple(chains), forwards)


def _table_or_status(family: Family, runner: Runner) -> Table | int:
    """List one family's filter table, or return the tool's exit status if it failed."""
    listing = runner(family)
    if listing.status != 0:
        return listing.status
    return parse_listing(listing.stdout)


def _summarise_chain(
    policy: ChainPolicy, table: Table | int, allowed_chains: frozenset[str]
) -> ChainSummary:
    """Summarise one chain: its counts and a verdict for each rule the policy did not put there."""
    total = len(policy.owned)
    required = not policy.only_if_present
    if isinstance(table, int):
        return ChainSummary(
            policy.family, policy.chain, "unreadable", required, table, 0, 0, total, ()
        )
    if policy.chain not in table.chains:
        return ChainSummary(policy.family, policy.chain, "absent", required, 0, 0, 0, total, ())
    observed = table.rules.get(policy.chain, ())
    matched = _match_owned(policy, observed)
    last_drop = _last_drop(policy, matched)
    owned_positions = set(matched.values())
    rows = tuple(
        ForeignRow(
            index + 1,
            shown_target(rule.target),
            _verdict(policy, observed, index, last_drop, owned_positions, allowed_chains),
        )
        for index, rule in enumerate(observed)
        if index not in owned_positions
    )
    return ChainSummary(
        policy.family, policy.chain, "listed", required, 0, len(observed), len(matched), total, rows
    )


def _verdict(
    policy: ChainPolicy,
    observed: Sequence[Rule],
    index: int,
    last_drop: int,
    owned_positions: set[int],
    allowed_chains: frozenset[str],
) -> Verdict:
    """Return the verdict on one rule the policy did not put in the chain.

    Above the policy's last drop it is the read-back's own decision. Where the chain has no
    drop of the policy yet, the policy goes in at the top, so every rule now there ends up
    below it; the rules that could be refused are the ones a tool might put back above it.
    """
    rule = observed[index]
    bypasses = _bypasses(rule, index, owned_positions, allowed_chains)
    if last_drop >= 0:
        if index > last_drop:
            return "below-policy"
        return "would-refuse" if bypasses else "ok"
    if not bypasses:
        return "ok"
    docker_tail = (
        policy.chain == DOCKER_USER
        and index == len(observed) - 1
        and rule.target == "RETURN"
        and not rule.has_match
    )
    return "below-policy" if docker_tail else "at-risk"


def _summarise_forward(family: Family, table: Table | int) -> ForwardSummary:
    """Summarise the first rule of FORWARD, where DOCKER-USER exists in the family."""
    if isinstance(table, int):
        return ForwardSummary(family, "unreadable", 0)
    if DOCKER_USER not in table.chains:
        return ForwardSummary(family, "not-checked", 0)
    return ForwardSummary(family, _forward_first(table), len(table.rules.get(FORWARD, ())))


def _list_table(family: Family, runner: Runner) -> Table:
    """List one family's filter table.

    Raises:
        ListingError: when the tool exits non-zero.
    """
    listing = runner(family)
    if listing.status != 0:
        detail = listing.stderr.strip().splitlines()[:1]
        raise ListingError(family, listing.status, detail[0] if detail else "no output")
    return parse_listing(listing.stdout)


def params_from_mapping(values: Mapping[str, object]) -> Params:
    """Build the typed parameters from the values AnsibleModule validated.

    Raises:
        ParameterError: when a value is not the type or shape it must be.
    """
    path = values["reconciler_path"]
    if not isinstance(path, str):
        raise ParameterError("reconciler_path", str(path))
    return Params(
        Path(path),
        _variant_from(values),
        _allowlist_from(values["foreign_chain_allowlist"]),
        _db_host_from(values),
    )


def summary_params_from_mapping(values: Mapping[str, object]) -> SummaryParams:
    """Build the typed parameters of mode summary from the values AnsibleModule validated.

    Raises:
        ParameterError: when a value is not the type or shape it must be.
    """
    text = values["reconciler_text"]
    if not isinstance(text, str):
        raise ParameterError("reconciler_text", type(text).__name__)
    return SummaryParams(
        text,
        _variant_from(values),
        _allowlist_from(values["foreign_chain_allowlist"]),
        _db_host_from(values),
    )


def _db_host_from(values: Mapping[str, object]) -> str | None:
    """Return the database host the parameters name, or None when they name none.

    An empty value names none, so the program's own literal is what the chains must carry. A
    value that is not one IPv4 address is refused: it is the destination the one database
    accept is written for, and a wrong one would make the read-back and the program disagree.

    Raises:
        ParameterError: when the value is not an IPv4 address.
    """
    given = values.get("policy_db_host", "")
    if given == "":
        return None
    if not isinstance(given, str) or not _is_ipv4(given):
        raise ParameterError("policy_db_host", str(given))
    return given


def _is_ipv4(value: str) -> bool:
    """Return whether ``value`` is one IPv4 address, as the policy program requires."""
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def _with_db_host(literals: Literals, db_host: str | None) -> Literals:
    """Return the literals with the database host the host was told, when it was told one."""
    if db_host is None:
        return literals
    return dataclasses.replace(literals, db_host=db_host)


def _variant_from(values: Mapping[str, object]) -> Variant:
    """Return the variant the parameters name.

    Raises:
        ParameterError: when it is neither of the two.
    """
    given = values["variant"]
    if given == "standard":
        return "standard"
    if given == "protected_no_db":
        return "protected_no_db"
    raise ParameterError("variant", str(given))


def _allowlist_from(allowlist: object) -> frozenset[str]:
    """Return the foreign-chain allowlist as a set of names.

    Raises:
        ParameterError: when it is not a list of chain names.
    """
    if not isinstance(allowlist, list):
        raise ParameterError("foreign_chain_allowlist", str(allowlist))
    names = [str(name) for name in allowlist]
    for name in names:
        if CHAIN_NAME.fullmatch(name) is None:
            raise ParameterError("foreign_chain_allowlist", name)
    return frozenset(names)


def summary_result(summary: Summary) -> dict[str, object]:
    """Return what mode summary hands back: counts, positions, names and printable lines.

    Every value is an integer, a flag, or a short name the module chose or checked against
    CHAIN_NAME. The listing's text is not in it, so nothing a task registers can print it.
    """
    return {
        "msg": "the firewall chains were summarised; nothing was changed",
        "summary_lines": summary.lines(),
        "chains": [dataclasses.asdict(chain) for chain in summary.chains],
        "forward": [dataclasses.asdict(forward) for forward in summary.forwards],
        "would_refuse": summary.would_refuse,
        "at_risk": summary.at_risk,
        "unreadable": summary.unreadable,
    }


def run(values: Mapping[str, object], runner: Runner) -> dict[str, object]:
    """Do what the mode asks and return the module's result.

    Raises:
        PolicyError: when mode check finds the chains are not the policy, or either mode
            cannot read the policy or its parameters.
    """
    if values.get("mode", "check") == "summary":
        return summary_result(summarise(summary_params_from_mapping(values), runner))
    found = check_all(params_from_mapping(values), runner)
    return {
        "msg": "the firewall chains carry the policy",
        "owned_rules": found.owned_rules,
        "foreign_rules": found.foreign_rules,
    }


def main() -> None:
    """Run as an Ansible module.

    Raises:
        SystemExit: when Ansible cannot be imported, because there is no module to run.
    """
    if AnsibleModule is None:
        message = "deploy_tooling_chain runs as an Ansible module, and Ansible is not importable"
        raise SystemExit(message)
    module = AnsibleModule(
        argument_spec=ARGUMENT_SPEC, required_if=REQUIRED_IF, supports_check_mode=True
    )

    def runner(family: Family) -> Listing:
        binary = module.get_bin_path(family, required=True)
        status, out, err = module.run_command([binary, "-w", "-t", "filter", "-S"], check_rc=False)
        return Listing(status, out, err)

    try:
        result = run(module.params, runner)
    except PolicyError as error:
        module.fail_json(msg=str(error))
    else:
        module.exit_json(changed=False, **result)


if __name__ == "__main__":
    main()
