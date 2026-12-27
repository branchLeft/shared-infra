#!/usr/bin/python3 -I
"""Confines what a container on an app host may reach, in the DOCKER-USER chain.

Every container's forwarded reach is limited to db1:3306 (skipped on a host that
is not a Ghost tenant host), and everything a container on the mail spool's
drain bridge opens is refused, over IPv4 and IPv6. Over IPv4 the host itself refuses
every packet from the mail spool's address range that does not belong to a connection
already set up, whichever bridge it comes in on. On ops1 alone the published
control-plane ports 8300, 8301, 8302, 8303, 8304 and 8305 are also refused to every source
but the gateway. Installed as /usr/local/sbin/branchleft-docker-user-policy by
the deploy_tooling role and re-run at boot by its unit, with no arguments and
no environment. Refuses to run on edge1. Idempotent: every rule is checked
before it is added.

Every rule is inserted at the top of its chain, so the order the calls run in is
the reverse of the order the rules are evaluated in. That order is load-bearing:
the conntrack accept must be evaluated before any drop, or the replies of
allowed flows are dropped. The role's README and the unit tests say why.

Every external command runs from an argument list, never through a shell, under
a timeout. A probe that cannot run, does not finish, or exits with a status that is
not one of its documented answers counts as no answer, and the program stops rather
than guess.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import stat
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import NoReturn

PREFIX = "branchleft-docker-user-policy"
ENVIRONMENT_PREFIX = "BRANCHLEFT_DOCKER_USER_POLICY_"
# The one settings file the program reads: the database host a host of class app is told to
# accept, written by the deploy_tooling role. Absent, the program takes its own literal, as it did
# before the file existed.
DB_HOST_FILE = "/etc/branchleft/policy-db-host"

# The estate's addresses, restated because this program has no stack state to read
# them from. They are hetzner-host/addressPlan.ts's HOST_IPS and subnet. The
# environment overrides below exist so the tests can drive other values; nothing
# sets them on a host, and a value that is not an address, a port or a bridge name
# is refused.
DEFAULT_SUBNET = "10.20.1.0/24"
DEFAULT_DB_PORT = "3306"
DEFAULT_GATEWAY_PRIVATE_IP = "10.20.1.10"
DEFAULT_DB_HOST = "10.20.1.20"
# A host holding one of these addresses is not a Ghost tenant host, so it gets no
# exception for db1 and recognises itself from its own address alone.
DEFAULT_NO_DB_EXCEPTION_ADDRESSES = "10.20.1.50"
# ops1's published control-plane ports (the sign-in service, the tenant portal, the
# owner console, the status page, the front door and the test mail sink reader):
# reachable from the gateway alone. A host holding the protected address gets one
# drop per port for every source but the gateway; any other host gets none.
DEFAULT_PROTECTED_ADDRESS = "10.20.1.50"
DEFAULT_PROTECTED_PORTS = "8300 8301 8302 8303 8304 8305"
# The spool's one non-internal network, a bridge with a fixed name so a host rule
# can match it. The spool opens no connection of its own, so everything it opens
# off this bridge is refused.
DEFAULT_MAIL_SPOOL_BRIDGE = "br-mailspool"
# The range every mail spool network is a /29 out of, on any bridge. Matched by source, because
# the spool's bridges are not named in advance: a host rule on one bridge name would miss the rest.
DEFAULT_MAIL_RANGE = "10.231.204.0/23"
# The metadata service's own address: the provider's, not the estate's.
METADATA_ADDRESS = "169.254.169.254"

COMMAND_TIMEOUT_SECONDS = 30
# What iptables and ip6tables exit with when asked about a chain that does not exist.
NO_SUCH_CHAIN_STATUS = 1
BRIDGE_NAME = re.compile(r"[A-Za-z0-9_.-]{1,15}")
PORT_NUMBER = re.compile(r"[0-9]{1,5}")
CONNTRACK_REPLIES = ("-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
# The options whose address iptables prints with a /32 where the rule wrote a bare address.
ADDRESS_OPTIONS = ("-d", "-s", "--ctorigdst")
RuleKey = tuple[tuple[str, bool, tuple[str, ...]], ...]


def die(*lines: str, status: int = 1) -> NoReturn:
    """Print each line to stderr and stop with the status."""
    for line in lines:
        print(line, file=sys.stderr)
    sys.exit(status)


@dataclass(frozen=True)
class Settings:
    """What the program was told, with the estate's values for what it was not."""

    subnet: str
    db_port: str
    gateway_ip: str
    no_db_exception_addresses: tuple[str, ...]
    db_host_override: str | None
    protected_address: str
    protected_ports: tuple[str, ...]
    mail_spool_bridge: str
    mail_range: str
    # The storage gateway's address and port, when the host is told both. Absent (the default,
    # and every host but one told them), no rule is written for it.
    storage_gateway_ip: str | None
    storage_gateway_port: str | None


def is_address(value: str) -> bool:
    """Whether a value is one IPv4 address."""
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def is_subnet(value: str) -> bool:
    """Whether a value is an IPv4 network written with its prefix length."""
    try:
        ipaddress.IPv4Network(value, strict=False)
    except ValueError:
        return False
    return "/" in value


def is_port(value: str) -> bool:
    """Whether a value is a TCP port number."""
    return PORT_NUMBER.fullmatch(value) is not None and 0 < int(value) < 65536  # noqa: PLR2004


def is_mail_range(value: str, subnet: str) -> bool:
    """Whether a value is a network written as itself, not /0, and clear of the estate.

    A range with host bits set is not the network it names, and a /0 would refuse the whole
    internet. A range that overlaps the estate's subnet would cut the host off from its own
    services.
    """
    try:
        network = ipaddress.IPv4Network(value)
        estate = ipaddress.IPv4Network(subnet)
    except ValueError:
        return False
    return "/" in value and network.prefixlen > 0 and not network.overlaps(estate)


def read_settings(environment: Mapping[str, str]) -> Settings:
    """Return the settings, with an unset or empty value taking the estate's own.

    An address list, a port list, a subnet or a bridge name that is not that shape is
    refused. The database host is the one value that may be set to empty on purpose: an
    explicit empty value means no exception for db1, and wins over self-identification.
    """

    def value(name: str, default: str) -> str:
        return environment.get(ENVIRONMENT_PREFIX + name) or default

    subnet = value("SUBNET", DEFAULT_SUBNET)
    db_port = value("DB_PORT", DEFAULT_DB_PORT)
    gateway_ip = value("GATEWAY_IP", DEFAULT_GATEWAY_PRIVATE_IP)
    protected_address = value("PROTECTED_ADDRESS", DEFAULT_PROTECTED_ADDRESS)
    bridge = value("MAIL_SPOOL_BRIDGE", DEFAULT_MAIL_SPOOL_BRIDGE)
    mail_range = value("MAIL_RANGE", DEFAULT_MAIL_RANGE)
    no_db = tuple(value("NO_DB_EXCEPTION_ADDRESSES", DEFAULT_NO_DB_EXCEPTION_ADDRESSES).split())
    ports = tuple(value("PROTECTED_PORTS", DEFAULT_PROTECTED_PORTS).split())
    db_host = environment.get(ENVIRONMENT_PREFIX + "DB_HOST")
    storage_ip = environment.get(ENVIRONMENT_PREFIX + "STORAGE_GATEWAY_IP") or None
    storage_port = environment.get(ENVIRONMENT_PREFIX + "STORAGE_GATEWAY_PORT") or None
    if (storage_ip is None) != (storage_port is None):
        die(
            f"{PREFIX}: {ENVIRONMENT_PREFIX}STORAGE_GATEWAY_IP and "
            f"{ENVIRONMENT_PREFIX}STORAGE_GATEWAY_PORT are set together or not at all"
        )

    checks = (
        ("SUBNET", subnet, is_subnet(subnet)),
        ("DB_PORT", db_port, is_port(db_port)),
        ("GATEWAY_IP", gateway_ip, is_address(gateway_ip)),
        ("PROTECTED_ADDRESS", protected_address, is_address(protected_address)),
        ("MAIL_SPOOL_BRIDGE", bridge, BRIDGE_NAME.fullmatch(bridge) is not None),
        ("MAIL_RANGE", mail_range, is_mail_range(mail_range, subnet)),
        ("DB_HOST", db_host or "", db_host is None or db_host == "" or is_address(db_host)),
        *(
            (
                ("STORAGE_GATEWAY_IP", storage_ip, is_address(storage_ip)),
                ("STORAGE_GATEWAY_PORT", storage_port, is_port(storage_port)),
            )
            if storage_ip is not None and storage_port is not None
            else ()
        ),
        *(("NO_DB_EXCEPTION_ADDRESSES", address, is_address(address)) for address in no_db),
        *(("PROTECTED_PORTS", port, is_port(port)) for port in ports),
    )
    for name, checked, usable in checks:
        if not usable:
            die(f"{PREFIX}: {ENVIRONMENT_PREFIX}{name} is {checked!r}, which is not a usable value")
    return Settings(
        subnet=subnet,
        db_port=db_port,
        gateway_ip=gateway_ip,
        no_db_exception_addresses=no_db,
        db_host_override=db_host,
        protected_address=protected_address,
        protected_ports=ports,
        mail_spool_bridge=bridge,
        mail_range=mail_range,
        storage_gateway_ip=storage_ip,
        storage_gateway_port=storage_port,
    )


def run(argv: list[str]) -> subprocess.CompletedProcess[str] | None:
    """Run one command from its argument list, or return None if it cannot run or finish."""
    try:
        return subprocess.run(  # noqa: S603 -- argv is a fixed list, and no shell is involved
            argv,
            capture_output=True,
            text=True,
            check=False,
            timeout=COMMAND_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def learn(argv: list[str], question: str) -> subprocess.CompletedProcess[str]:
    """Run a probe whose answer decides what is installed, and refuse when no answer comes.

    A probe that times out or cannot run has told us nothing. Reading that as "no" would
    insert rules on a guess, so the program stops with nothing more inserted.
    """
    result = run(argv)
    if result is None:
        die(
            f"{PREFIX}: could not learn {question}: {' '.join(argv)} did not run to completion",
            f"{PREFIX}: refusing rather than guess",
        )
    return result


def passthrough(result: subprocess.CompletedProcess[str]) -> None:
    """Pass a command's own output on, as it appeared when the command ran unredirected."""
    if result.stdout:
        sys.stdout.write(result.stdout)
    if result.stderr:
        sys.stderr.write(result.stderr)


def status_of(result: subprocess.CompletedProcess[str] | None) -> int:
    """The status a failed command passes on: its own when it is 1 to 255, else 1."""
    if result is None or not 0 < result.returncode < 256:  # noqa: PLR2004
        return 1
    return result.returncode


def held_addresses() -> list[str]:
    """Return every IPv4 address with global scope that this host holds."""
    argv = ["ip", "-4", "-o", "addr", "show", "scope", "global"]
    result = learn(argv, "which addresses it holds")
    if result.returncode != 0:
        # An empty answer from a failed probe would read as a host with no addresses: ops1
        # would look like an app host and skip its port drops.
        passthrough(result)
        die(
            f"{PREFIX}: could not learn which addresses it holds: {' '.join(argv)} "
            f"exited {result.returncode}",
            f"{PREFIX}: refusing rather than guess",
        )
    found: list[str] = []
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) > 3:  # noqa: PLR2004
            found.append(fields[3].split("/")[0])
    return found


def ensure_rule_at(tool: str, position: int, chain: str, *rule: str) -> None:
    """Insert a rule into a chain of the filter table at a position, once.

    A rule that is already present is left where it is.
    """
    text = " ".join(rule)
    where = f"filter/{chain}"
    check = learn(
        [tool, "-t", "filter", "-C", chain, *rule], f"whether {tool} {where} already carries a rule"
    )
    if check.returncode == 0:
        print(f"{PREFIX}: {tool} {where} already carries: {text}")
        return
    inserted = run([tool, "-t", "filter", "-I", chain, str(position), *rule])
    if inserted is None:
        die(f"{PREFIX}: {tool} could not insert into {where}")
    passthrough(inserted)
    if inserted.returncode != 0:
        die(status=status_of(inserted))
    print(f"{PREFIX}: {tool} inserted into {where} at {position}: {text}")


def port_drop(settings: Settings, port: str) -> tuple[str, ...]:
    """Return the rule that refuses a new connection to one published port, gateway excepted."""
    return (
        *("-p", "tcp", "-m", "conntrack"),
        *("--ctorigdst", settings.protected_address, "--ctorigdstport", port),
        *("!", "-s", settings.gateway_ip),
        *("-j", "DROP"),
    )


def ensure_spool_rules(tool: str, forward_position: int, bridge: str) -> None:
    """Refuse everything the spool's drain bridge opens, forwarded or to the host itself.

    Written after the conntrack accept so a failure here cannot drop replies. The forward
    drop goes at the position given: IPv4 puts it at 2, under the conntrack accept, so a
    re-run orders as a boot does. IPv6 has no accept of ours and Docker's own RETURN may be
    the chain's only rule, so it goes at 1, above that RETURN, which also works on an empty
    chain.
    """
    if shutil.which(tool) is None:
        die(f"{PREFIX}: {tool} is not installed")
    chain_exists = learn([tool, "-t", "filter", "-S", "DOCKER-USER"], f"whether {tool} has a chain")
    if chain_exists.returncode not in (0, NO_SUCH_CHAIN_STATUS):
        # Only "no such chain" lets the forward drop be skipped; any other failure is no answer.
        passthrough(chain_exists)
        die(
            f"{PREFIX}: could not learn whether {tool} has a chain: it exited "
            f"{chain_exists.returncode}",
            f"{PREFIX}: refusing rather than guess",
        )
    if chain_exists.returncode == 0:
        ensure_rule_at(
            tool, forward_position, "DOCKER-USER", "-i", bridge, "!", "-o", bridge, "-j", "DROP"
        )
    else:
        print(
            f"{PREFIX}: no {tool} DOCKER-USER chain, so Docker forwards no such traffic yet; "
            "forward drop skipped"
        )
    ensure_rule_at(tool, 1, "INPUT", "-i", bridge, "-j", "DROP")
    ensure_rule_at(tool, 1, "INPUT", "-i", bridge, *CONNTRACK_REPLIES)


def rule_key(words: Sequence[str]) -> RuleKey:
    """Return a rule as its set of options, so the order iptables prints them in does not matter.

    iptables writes a host address with /32, sorts a comma list its own way, and names the tcp
    match that -p tcp already implies. Two spellings of one rule give one key.
    """
    options: list[tuple[str, bool, list[str]]] = []
    negated = False
    for word in words:
        if word == "!":
            negated = True
        elif word.startswith("-"):
            options.append((word, negated, []))
            negated = False
        elif options:
            options[-1][2].append(word)
    key: list[tuple[str, bool, tuple[str, ...]]] = []
    for flag, negate, values in options:
        if flag == "-m" and values == ["tcp"]:
            continue
        normal: list[str] = []
        for value in values:
            if flag in ADDRESS_OPTIONS and value.endswith("/32"):
                value = value[: -len("/32")]
            normal.append(",".join(sorted(value.split(","))))
        key.append((flag, negate, tuple(normal)))
    return tuple(sorted(key))


def listed_docker_user() -> list[list[str]]:
    """Return the DOCKER-USER rules as they stand, top to bottom, each as its words.

    Only the rule lines count, so a position is a rule's position. A listing that fails is no
    answer, and the program stops rather than reorder on a guess.
    """
    argv = ["iptables", "-t", "filter", "-S", "DOCKER-USER"]
    result = learn(argv, "which DOCKER-USER rules are in place")
    if result.returncode != 0:
        passthrough(result)
        die(
            f"{PREFIX}: could not list DOCKER-USER: {' '.join(argv)} exited {result.returncode}",
            f"{PREFIX}: refusing rather than guess",
        )
    return [
        line.split()[2:]
        for line in result.stdout.splitlines()
        if line.startswith("-A DOCKER-USER ")
    ]


def position_of(chain: Sequence[Sequence[str]], key: RuleKey) -> int | None:
    """Return the 1-based position of the first rule in a listing that has this key, or None."""
    for number, words in enumerate(chain, start=1):
        if rule_key(words) == key:
            return number
    return None


def position_in(rows: Sequence[tuple[RuleKey, list[str]]], key: RuleKey) -> int | None:
    """Return the 1-based position of the first row with this key, or None."""
    for number, (row_key, _) in enumerate(rows, start=1):
        if row_key == key:
            return number
    return None


def refuse_foreign_crossings(owned: Sequence[tuple[str, ...]]) -> None:
    """Refuse, before anything changes, a reorder that carries an owned rule below a foreign one.

    Walks the owned rules as reconcile_order does, over a copy of the chain as it stands. A move
    that passes a rule this policy does not own (Docker's own return, another tool's accept) would
    leave the owned rule beneath it, where it no longer comes first. Moves that cross owned rules
    only are allowed and are carried out as before.
    """
    owned_keys = {rule_key(words) for words in owned}
    rows: list[tuple[RuleKey, list[str]]] = [
        (rule_key(words), words) for words in listed_docker_user()
    ]
    previous: RuleKey | None = None
    for words in owned:
        key = rule_key(words)
        here = position_in(rows, key)
        if here is None:
            continue
        if previous is None:
            previous = key
            continue
        above = position_in(rows, previous)
        if above is None:
            die(f"{PREFIX}: the owned rule above {' '.join(words)} is no longer in DOCKER-USER")
        if here > above:
            previous = key
            continue
        for number in range(here + 1, above + 1):
            passed_key, passed_words = rows[number - 1]
            if passed_key not in owned_keys:
                die(
                    f"{PREFIX}: refusing to move {' '.join(words)} below "
                    f"{' '.join(passed_words)} in DOCKER-USER: that rule is not this policy's, "
                    "and the move would leave the rule under it",
                    f"{PREFIX}: DOCKER-USER is unchanged",
                )
        rows.insert(above - 1, rows.pop(here - 1))
        previous = key


def reconcile_order(owned: Sequence[tuple[str, ...]]) -> None:
    """Hold the DOCKER-USER chain to the owned order, moving only the rules out of place.

    Walks the owned rules in order. A rule present in the chain that is not below the owned rule
    before it (the nearest one present) is deleted and inserted directly under that rule. Each
    walk step re-lists the chain, and a rule already in place is never moved. Rules outside
    the owned list (Docker's own, for one) are never read as a position to move to, and a move
    that would pass one is refused before the first change (see refuse_foreign_crossings).
    """
    refuse_foreign_crossings(owned)
    previous: RuleKey | None = None
    for words in owned:
        key = rule_key(words)
        chain = listed_docker_user()
        here = position_of(chain, key)
        if here is None:
            continue
        if previous is None:
            previous = key
            continue
        above = position_of(chain, previous)
        if above is None:
            die(f"{PREFIX}: the owned rule above {' '.join(words)} is no longer in DOCKER-USER")
        if here > above:
            previous = key
            continue
        # Insert the correct copy first, directly under the owned rule above it, so the rule is
        # never absent. Then delete the misplaced one by its position, which sits above that
        # rule and so is unaffected by the insert. A spec delete could match the new copy.
        inserted = run(["iptables", "-t", "filter", "-I", "DOCKER-USER", str(above + 1), *words])
        if inserted is None or inserted.returncode != 0:
            if inserted is not None:
                passthrough(inserted)
            die(
                f"{PREFIX}: could not move {' '.join(words)} in DOCKER-USER",
                status=status_of(inserted),
            )
        after_insert = listed_docker_user()
        if not (
            rule_key(after_insert[here - 1]) == key
            and rule_key(after_insert[above - 1]) == previous
            and rule_key(after_insert[above]) == key
        ):
            die(f"{PREFIX}: DOCKER-USER changed while moving {' '.join(words)}")
        deleted = run(["iptables", "-t", "filter", "-D", "DOCKER-USER", str(here)])
        if deleted is None or deleted.returncode != 0:
            if deleted is not None:
                passthrough(deleted)
            die(
                f"{PREFIX}: could not delete the misplaced {' '.join(words)} in DOCKER-USER",
                status=status_of(deleted),
            )
        after_delete = listed_docker_user()
        if not (
            rule_key(after_delete[above - 2]) == previous
            and rule_key(after_delete[above - 1]) == key
        ):
            die(f"{PREFIX}: DOCKER-USER changed while moving {' '.join(words)}")
        previous = key


def ensure_mail_range_input(mail_range: str) -> None:
    """Accept replies from the mail range on the host, and refuse the rest of what it sends.

    The accept goes in first, at the top, and the drop under it. A run that stops between the two
    leaves an accept with no drop, which cuts nothing; the other order would drop replies until a
    rerun. Both sit above the bridge pair, so a packet from the range on any bridge is tested here.
    """
    accept = ("-s", mail_range, *CONNTRACK_REPLIES)
    drop = ("-s", mail_range, "-j", "DROP")
    for position, rule in ((1, accept), (2, drop)):
        ensure_rule_at("iptables", position, "INPUT", *rule)


def apply(settings: Settings) -> None:
    """Check the host is an app host with an iptables DOCKER-USER chain, then insert the rules."""
    # Debian ships no iptables in the cloud image; it arrives as a dependency of docker-ce.
    # Named explicitly because the alternative is a failure from inside a systemd oneshot,
    # which reads as a broken unit rather than a missing step.
    if shutil.which("iptables") is None:
        die(f"{PREFIX}: iptables is not installed: apply the host_baseline role first")

    # The role guard. "Holds a public address" is not the test: app1 has one too, for CI
    # SSH deploys. What identifies edge1 is its address, which no app host holds.
    addresses = held_addresses()
    if settings.gateway_ip in addresses:
        die(
            f"{PREFIX}: this host holds the estate's gateway address ({settings.gateway_ip}) -- "
            "it is edge1, not an app host, and this policy is scoped to app hosts only"
        )
    holds_protected = settings.protected_address in addresses
    no_db_exception = any(address in addresses for address in settings.no_db_exception_addresses)

    # An explicit caller value, empty included, wins over self-identification, which only
    # supplies the default for a host that was never told anything (every real boot).
    if settings.db_host_override is not None:
        db_host = settings.db_host_override
    elif no_db_exception:
        db_host = ""
    else:
        db_host = DEFAULT_DB_HOST

    # DOCKER-USER exists only under dockerd's iptables firewall backend. There is no safe
    # substitute chain: a policy that bounds container traffic has nothing to bound where
    # Docker is not enforcing through iptables, and FORWARD would filter traffic that has
    # nothing to do with any container.
    chain = learn(["iptables", "-t", "filter", "-S", "DOCKER-USER"], "whether DOCKER-USER exists")
    if chain.returncode != 0:
        die(
            f"{PREFIX}: no DOCKER-USER chain in iptables -- either Docker is not installed yet "
            "(apply the host_baseline role first) or its nftables firewall backend is active "
            "instead of iptables, and there is no safe substitute chain for this policy"
        )

    # The owned order, top to bottom: what a fresh host's inserts leave in the chain, restricted to
    # the rules this host has. The reconcile holds the chain to it, so a rerun that adds a rule
    # (the storage accept) cannot leave that rule above the conntrack accept or the spool drop.
    owned: list[tuple[str, ...]] = [
        CONNTRACK_REPLIES,
        ("-i", settings.mail_spool_bridge, "!", "-o", settings.mail_spool_bridge, "-j", "DROP"),
    ]
    if holds_protected:
        owned.extend(port_drop(settings, port) for port in reversed(settings.protected_ports))
    if settings.storage_gateway_ip is not None and settings.storage_gateway_port is not None:
        owned.append(
            (
                "-d",
                settings.storage_gateway_ip,
                "-p",
                "tcp",
                "--dport",
                settings.storage_gateway_port,
                "-j",
                "ACCEPT",
            )
        )
    if db_host:
        owned.append(("-d", db_host, "-p", "tcp", "--dport", settings.db_port, "-j", "ACCEPT"))
    owned.append(("-d", settings.subnet, "-j", "DROP"))
    owned.append(("-d", METADATA_ADDRESS, "-j", "DROP"))
    # Before any change: a chain that needs a reorder across a rule this policy does not own is
    # refused here, with nothing inserted or deleted.
    refuse_foreign_crossings(owned)

    def insert(position: int, *rule: str) -> None:
        ensure_rule_at("iptables", position, "DOCKER-USER", *rule)

    # Written in the reverse of the order the rules must be evaluated in: each insert lands
    # at its position, so whichever call runs last is matched first. The decided order is
    # (1) established traffic, (2) db1, (3) drop the rest.
    #
    # Every accept is written before any drop. A run that stops part-way (a failed probe, a
    # reboot in the middle of the apply) then leaves the chain with accepts above whatever
    # drops it has, so established replies still pass and no running site stops answering.
    # The drops go in under the accepts at the position the accepts leave them.
    #
    # DOCKER-USER sees every forwarded packet on the host, including a tenant's own outbound
    # traffic to the public internet, so the drops name the subnet and the metadata address
    # specifically rather than refusing everything that is not db1.

    # The one destination a Ghost tenant legitimately opens, scoped to TCP and the port
    # MySQL listens on, not merely the address. Skipped entirely when the database host is
    # empty, which turns this into a deny-all-to-the-subnet policy for a host with no
    # reason to reach db1.
    if db_host:
        insert(1, "-d", db_host, "-p", "tcp", "--dport", settings.db_port, "-j", "ACCEPT")

    # The storage gateway, when this host is told its address and port: one destination, one
    # TCP port, accepted above the subnet drop because the gateway sits inside the subnet. Only
    # the host that holds a tenant's upload path is told it; every other host writes nothing here.
    storage_accepts = 0
    if settings.storage_gateway_ip is not None and settings.storage_gateway_port is not None:
        # Under the spool's forward drop when that drop is already in the chain, so the new
        # accept never sits above a drop it must lose to. Top of the chain on a fresh host.
        bridge = settings.mail_spool_bridge
        spool_drop = rule_key(("-i", bridge, "!", "-o", bridge, "-j", "DROP"))
        spool_at = position_of(listed_docker_user(), spool_drop)
        insert(
            1 if spool_at is None else spool_at + 1,
            "-d",
            settings.storage_gateway_ip,
            "-p",
            "tcp",
            "--dport",
            settings.storage_gateway_port,
            "-j",
            "ACCEPT",
        )
        storage_accepts = 1

    # Has to be the first rule DOCKER-USER evaluates. A published port is a DNAT, so an
    # inbound flow's reply leaves the container with a destination inside the subnet,
    # exactly what the drop above matches, and conntrack state is the only thing that tells
    # that reply apart from a tenant-initiated connection to a co-tenant.
    insert(1, *CONNTRACK_REPLIES)

    # The drops, under the accepts: the subnet drop ends above the metadata drop, as the
    # decided order needs. The drops start under every accept: conntrack, then the database and
    # storage accepts that are written.
    under_accepts = 2 + (1 if db_host else 0) + storage_accepts
    insert(under_accepts, "-d", METADATA_ADDRESS, "-j", "DROP")
    insert(under_accepts, "-d", settings.subnet, "-j", "DROP")

    # Published ports on the protected address are refused to every source but the gateway.
    # Docker publishes a port with a DNAT, which bypasses INPUT and leaves DOCKER-USER seeing
    # the container's address and port, so the rule matches the original destination through
    # conntrack. Position 2, under the accept: the reply of an allowed flow is the accept
    # above, and a new connection from anyone else is dropped here.
    if holds_protected:
        for port in settings.protected_ports:
            insert(2, *port_drop(settings, port))

    ensure_spool_rules("iptables", 2, settings.mail_spool_bridge)
    reconcile_order(owned)
    ensure_mail_range_input(settings.mail_range)
    ensure_spool_rules("ip6tables", 1, settings.mail_spool_bridge)
    print(f"{PREFIX}: app-host isolation applied in DOCKER-USER")


def read_told_db_host(path: str) -> str | None:
    """Return the database host the settings file names, or None when there is no file.

    The file is written by the deploy_tooling role on a host of class app, and holds one value.
    It is refused when it is not a plain file that root alone can write: a link, or a file another
    account can write, is a file that runs as root and can be replaced by that account.
    """
    try:
        status = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(status.st_mode):
        die(f"{PREFIX}: {path} is not a plain file, and a link is never followed")
    if status.st_uid != 0 or status.st_mode & 0o022:
        die(f"{PREFIX}: {path} is not owned by root alone, and is refused")
    with open(path, encoding="utf-8") as handle:
        return handle.read().strip()


def environment_with_told_host(environment: Mapping[str, str], path: str) -> dict[str, str]:
    """Return the environment with the settings file's database host, when it has one.

    An environment value wins, and a host with no file gets the environment as it was, so the
    program takes its own literal exactly as it did before the file existed.
    """
    result = dict(environment)
    told = read_told_db_host(path)
    if told is not None and ENVIRONMENT_PREFIX + "DB_HOST" not in result:
        result[ENVIRONMENT_PREFIX + "DB_HOST"] = told
    return result


def main() -> None:
    """Apply the policy, or print why not and exit with a status."""
    if len(sys.argv) > 1:
        die(f"usage: {PREFIX} (takes no arguments)", status=2)
    apply(read_settings(environment_with_told_host(os.environ, DB_HOST_FILE)))


if __name__ == "__main__":
    main()
