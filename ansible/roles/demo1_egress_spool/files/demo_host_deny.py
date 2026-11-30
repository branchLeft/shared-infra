#!/usr/bin/python3
"""Keeps the demo host's own outbound traffic away from GitHub and its container registry.

The pinned egress program denies every demo container any connection it opens. The host keeps
its own egress, and the demo host is meant to reach no registry and no GitHub content host: its
commit arrives by push and its images arrive by the broker's signed load. This program closes
the host's side. It keeps one chain, BRANCHLEFT-DEMO-HOST-DENY, in the filter table of both
families, with a REJECT rule per destination, and keeps one jump to it as the first rule of
OUTPUT. The host's DNS, NTP, package mirrors, SSH and the broker's traffic are not touched: only
the destinations below are refused.

  load    Builds the chain and puts the jump first. Called at boot and by a timer, so an address
          GitHub moves a name to is refused within the hour.
  check   Reads the live tables and exits 0 only if the chain holds a REJECT for every block
          below and nothing but REJECT rules, and OUTPUT's first rule jumps to it, in both
          families. Resolved addresses are not part of the check: DNS moves them.

The destinations are the blocks GitHub itself owns (static, so a failed lookup still leaves
them refused) and what each name below resolves to when the program runs. An address that is
not globally routable is never refused, so a name that resolves to a loopback or a private
address cannot cut the host off from itself. Standard library only, and no shell.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
import sys
from dataclasses import dataclass
from typing import Final, Protocol

CHAIN: Final = "BRANCHLEFT-DEMO-HOST-DENY"
EXPECTED_HOST: Final = "demo1"
TIMEOUT: Final = 30
RESOLVE_TIMEOUT: Final = 5
OK: Final = 0
FAILED: Final = 1
USAGE: Final = 2

# Blocks GitHub owns (the `web`, `api` and `git` lists of https://api.github.com/meta, which
# ghcr.io, github.com and every githubusercontent.com host sit in or beside).
BLOCKS_V4: Final = ("140.82.112.0/20", "143.55.64.0/20", "185.199.108.0/22", "192.30.252.0/22")
BLOCKS_V6: Final = ("2606:50c0::/32", "2a0a:a440::/29")
# The names the demo host must never reach. Each is resolved at every load.
NAMES: Final = (
    "ghcr.io",
    "github.com",
    "api.github.com",
    "codeload.github.com",
    "uploads.github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "pkg-containers.githubusercontent.com",
    "release-assets.githubusercontent.com",
)

TOOLS: Final = {"ip": "iptables", "ip6": "ip6tables"}
JUMP_FROM: Final = "OUTPUT"
DENY_RULE: Final = re.compile(r"^-A " + re.escape(CHAIN) + r" -d (\S+) -j REJECT(?: .*)?\Z")


class DenyError(Exception):
    """A step failed, or the loaded table is not the one the program means to leave."""


class NotANetworkError(DenyError):
    """A destination in the program's own list is not an address or a block."""

    def __init__(self, text: str) -> None:
        """Name the text."""
        super().__init__(f"'{text}' is not an address or a block")


class CommandFailedError(DenyError):
    """A step the program ran exited with a status other than 0."""

    def __init__(self, argv: tuple[str, ...], result: Result) -> None:
        """Name the command, its status and what it said."""
        super().__init__(
            f"{' '.join(argv)} failed with status {result.status}: {result.stderr.strip()}"
        )


class WrongHostError(DenyError):
    """The program was run on a host that is not the demo host."""

    def __init__(self, actual: str) -> None:
        """Name the host it found."""
        super().__init__(
            f"this host is '{actual}', not '{EXPECTED_HOST}' -- "
            "the demo host's GitHub deny belongs on the demo host only"
        )


@dataclass(frozen=True)
class Result:
    """What a command printed and the status it exited with."""

    status: int
    stdout: str
    stderr: str


class Host(Protocol):
    """What the program asks of the machine; a test supplies a fake one."""

    def hostname(self) -> str:
        """Return the host's short name."""
        ...

    def run(
        self, argv: tuple[str, ...], stdin: str | None = None, timeout: int = TIMEOUT
    ) -> Result:
        """Run one command from an argument list, never through a shell."""
        ...


class RealHost:
    """The machine the program runs on."""

    def hostname(self) -> str:
        """Return the host's short name."""
        return socket.gethostname().split(".", 1)[0]

    def run(
        self, argv: tuple[str, ...], stdin: str | None = None, timeout: int = TIMEOUT
    ) -> Result:
        """Run one command; a command that does not finish in time is a status of 124."""
        try:
            done = subprocess.run(  # noqa: S603 - an argument list, no shell, fixed programs
                argv, input=stdin, capture_output=True, text=True, timeout=timeout, check=False
            )
        except subprocess.TimeoutExpired:
            return Result(124, "", f"{argv[0]} did not finish within {timeout}s")
        except FileNotFoundError:
            return Result(127, "", f"{argv[0]} is not installed")
        return Result(done.returncode, done.stdout, done.stderr)


def say(message: str) -> None:
    """Print one line, named for the program."""
    print(f"branchleft-demo-host-deny: {message}", flush=True)


def network(text: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Read one address or block.

    Raises:
        NotANetworkError: when the text is neither.
    """
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError as error:
        raise NotANetworkError(text) from error


def resolved(host: Host, name: str) -> tuple[str, ...]:
    """Return the addresses `name` resolves to, or none: a failed lookup refuses nothing extra."""
    answer = host.run(("getent", "ahosts", name), timeout=RESOLVE_TIMEOUT)
    if answer.status != 0:
        say(f"{name} did not resolve (status {answer.status}); only the static blocks cover it")
        return ()
    found: list[str] = []
    for line in answer.stdout.splitlines():
        fields = line.split()
        if fields and fields[0] not in found:
            found.append(fields[0])
    return tuple(found)


def lookup(host: Host) -> tuple[str, ...]:
    """Return every address any of the names resolves to, once, in the order found."""
    found: list[str] = []
    for name in NAMES:
        for text in resolved(host, name):
            if text not in found:
                found.append(text)
    return tuple(found)


def destinations(addresses: tuple[str, ...], family: str) -> tuple[str, ...]:
    """Return the blocks to refuse in one family: the static ones, then each global address."""
    blocks = BLOCKS_V4 if family == "ip" else BLOCKS_V6
    static = [network(block) for block in blocks]
    extra: list[str] = []
    for text in addresses:
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            continue
        if address.version != (4 if family == "ip" else 6) or not address.is_global:
            continue
        if any(address in block for block in static):
            continue
        single = str(network(text))
        if single not in extra:
            extra.append(single)
    return (*blocks, *sorted(extra, key=lambda block: network(block)))


def ruleset(blocks: tuple[str, ...]) -> str:
    """Return the `*filter` text that declares the chain and fills it."""
    lines = ["*filter", f":{CHAIN} - [0:0]"]
    lines.extend(f"-A {CHAIN} -d {block} -j REJECT" for block in blocks)
    lines.append("COMMIT\n")
    return "\n".join(lines)


def must(host: Host, argv: tuple[str, ...], stdin: str | None = None) -> Result:
    """Run a step and stop the program, naming it, when it fails.

    Raises:
        CommandFailedError: when the step exits with a status other than 0.
    """
    answer = host.run(argv, stdin)
    if answer.status != 0:
        raise CommandFailedError(argv, answer)
    return answer


def load_family(host: Host, family: str, addresses: tuple[str, ...]) -> None:
    """Fill the chain in one family and make the jump to it the first rule of OUTPUT."""
    tool = TOOLS[family]
    must(host, (f"{tool}-restore", "--noflush"), ruleset(destinations(addresses, family)))
    present = host.run((tool, "-t", "filter", "-C", JUMP_FROM, "-j", CHAIN))
    if present.status == 0 and first_jump_is_ours(host, tool):
        return
    if present.status == 0:
        must(host, (tool, "-t", "filter", "-D", JUMP_FROM, "-j", CHAIN))
    must(host, (tool, "-t", "filter", "-I", JUMP_FROM, "1", "-j", CHAIN))
    say(f"{tool}: jump to {CHAIN} is now the first rule of {JUMP_FROM}")


def first_jump_is_ours(host: Host, tool: str) -> bool:
    """Whether the first rule of OUTPUT is the jump to the chain."""
    listing = must(host, (tool, "-t", "filter", "-S", JUMP_FROM)).stdout.splitlines()
    rules = [line for line in listing if line.startswith(f"-A {JUMP_FROM} ")]
    return bool(rules) and rules[0].split() == ["-A", JUMP_FROM, "-j", CHAIN]


def check_family(host: Host, family: str) -> list[str]:
    """Return what is wrong with one family's table; an empty list is a pass."""
    tool = TOOLS[family]
    problems: list[str] = []
    chain = host.run((tool, "-t", "filter", "-S", CHAIN))
    if chain.status != 0:
        return [f"{tool}: no chain {CHAIN}"]
    denied: set[ipaddress.IPv4Network | ipaddress.IPv6Network] = set()
    for line in chain.stdout.splitlines():
        if line.startswith("-N "):
            continue
        matched = DENY_RULE.match(line)
        if matched is None:
            problems.append(
                f"{tool}: {CHAIN} holds a rule that is not a REJECT of a destination: {line}"
            )
        else:
            denied.add(network(matched.group(1)))
    wanted = BLOCKS_V4 if family == "ip" else BLOCKS_V6
    problems.extend(
        f"{tool}: {CHAIN} does not refuse {block}"
        for block in wanted
        if network(block) not in denied
    )
    if not first_jump_is_ours(host, tool):
        problems.append(f"{tool}: the first rule of {JUMP_FROM} is not the jump to {CHAIN}")
    return problems


def guard_host(host: Host) -> None:
    """Refuse any host but the demo host: the rule set belongs there only.

    Raises:
        WrongHostError: on any other host.
    """
    if host.hostname() != EXPECTED_HOST:
        raise WrongHostError(host.hostname())


def load(host: Host) -> int:
    """Build the chain and the jump in both families."""
    guard_host(host)
    addresses = lookup(host)
    for family in TOOLS:
        load_family(host, family, addresses)
    say(f"outbound to GitHub and its registry refused on {host.hostname()}")
    return OK


def check(host: Host) -> int:
    """Read the live tables back; print each problem and fail on any."""
    guard_host(host)
    problems = [problem for family in TOOLS for problem in check_family(host, family)]
    for problem in problems:
        say(problem)
    if problems:
        return FAILED
    say("check: the deny chain and its first jump are in place in both families")
    return OK


def main(argv: list[str], host: Host) -> int:
    """Run the one command named on the line."""
    if len(argv) != 2 or argv[1] not in {"load", "check"}:
        print("usage: branchleft-demo-host-deny load|check", file=sys.stderr)
        return USAGE
    try:
        return load(host) if argv[1] == "load" else check(host)
    except DenyError as error:
        print(f"branchleft-demo-host-deny: {error}", file=sys.stderr, flush=True)
        return FAILED


if __name__ == "__main__":
    sys.exit(main(sys.argv, RealHost()))
