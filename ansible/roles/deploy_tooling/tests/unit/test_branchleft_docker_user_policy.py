"""Unit tests for branchleft_docker_user_policy.py, the program the role installs.

The program talks to the live network configuration and to netfilter, so both are replaced by
fake programs earlier on PATH. Rule order is asserted by replaying every insert into a model of
the chain. What each rule is for, and why the order matters, is in the program's docstring and
the role's README.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Mapping, Sequence
from pathlib import Path
from unittest import mock

import branchleft_docker_user_policy as policy

ROLE = Path(__file__).resolve().parents[2]
REPOSITORY = ROLE.parents[2]
PROGRAM = ROLE / "files" / "branchleft_docker_user_policy.py"
UNIT = ROLE / "files" / "branchleft-docker-user-policy.service"
HAND_UNIT = REPOSITORY / "hetzner" / "provision" / "branchleft-docker-user-policy.service"
CONTROL_PLANE_COMPOSE = REPOSITORY / "hetzner" / "control-plane" / "stack" / "compose.yml"

FAKE_IP = """#!@PY@
import os
import sys

if "addr" in sys.argv[1:]:
    sys.stdout.write(os.environ["FAKE_IP_ADDR"] + "\\n")
sys.exit(int(os.environ.get("FAKE_IP_EXIT", "0")))
"""

# Without FAKE_STATE the fake answers from the environment: a check succeeds for every
# rule or fails for every rule (except those that contain FAKE_ABSENT), an insert succeeds or
# fails as told. With FAKE_STATE it keeps the chains in a file and answers like the real
# tool, so a second run sees what the first inserted.
FAKE_IPTABLES = """#!@PY@
import json
import os
import sys

args = " ".join(sys.argv[1:])
with open(os.environ["@LOG@"], "a", encoding="utf-8") as handle:
    handle.write(args + "\\n")
if os.environ.get("FAKE_HANG") and os.environ["FAKE_HANG"] in args:
    os.execvp("sleep", ["sleep", "60"])
fail = os.environ.get("FAKE_FAIL_INSERT")
if fail and " -I " in args and fail in args:
    sys.exit(1)
state_path = os.environ.get("FAKE_STATE")
words = sys.argv[1:]
if state_path:
    try:
        with open(state_path, encoding="utf-8") as handle:
            state = json.load(handle)
    except FileNotFoundError:
        state = {}
    key = os.path.basename(sys.argv[0]) + " " + words[3]
    rules = state.setdefault(key, [])
    code = 0
    if " -S " in args:
        print("-N " + words[3])
        for stored in rules:
            print("-A " + words[3] + " " + stored)
        code = int(os.environ.get("@DOCKER_USER_EXIT@", "1"))
    elif " -C " in args:
        code = 0 if " ".join(words[4:]) in rules else 1
    elif " -D " in args and words[4].isdigit():
        position = int(words[4])
        if 1 <= position <= len(rules):
            rules.pop(position - 1)
        else:
            code = 1
    elif " -D " in args:
        rule = " ".join(words[4:])
        if rule in rules:
            rules.remove(rule)
        else:
            code = 1
    elif " -I " in args:
        rules.insert(int(words[4]) - 1, " ".join(words[5:]))
    with open(state_path, "w", encoding="utf-8") as handle:
        json.dump(state, handle)
    trace = os.environ.get("FAKE_TRACE")
    if trace:
        with open(trace, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"call": args, "state": state}) + "\\n")
    sys.exit(code)
if "-S DOCKER-USER" in args:
    sys.exit(int(os.environ.get("@DOCKER_USER_EXIT@", "1")))
if " -C " in args:
    if os.environ.get("FAKE_ABSENT", "@@none@@") in args:
        sys.exit(1)
    sys.exit(int(os.environ.get("FAKE_IPTABLES_CHECK_EXIT", "1")))
if " -I " in args:
    sys.exit(int(os.environ.get("FAKE_IPTABLES_INSERT_EXIT", "0")))
"""

# An app host: one private address, no public interface at all.
APP_HOST_ADDRESSES = "3: enp7s0    inet 10.20.1.100/32 brd 10.20.1.100 scope global dynamic enp7s0"

# edge1's own addresses: the estate's NAT gateway, identified by holding 10.20.1.10.
GATEWAY_ADDRESSES = "\n".join(
    [
        "2: eth0    inet 203.0.113.10/32 brd 203.0.113.10 scope global dynamic eth0",
        "3: enp7s0    inet 10.20.1.10/32 brd 10.20.1.10 scope global dynamic enp7s0",
    ]
)

# app1's real shape: it holds a public address exactly like edge1 does, so a guard that
# asked "does this host hold any public interface" would refuse to run on the one host the
# policy exists to protect. The guard checks the gateway's specific address instead.
APP_HOST_WITH_PUBLIC_IP_ADDRESSES = "\n".join(
    [
        "2: eth0    inet 203.0.113.50/32 brd 203.0.113.50 scope global dynamic eth0",
        "3: enp7s0    inet 10.20.1.100/32 brd 10.20.1.100 scope global dynamic enp7s0",
    ]
)

# ops1's real shape: private-only, and the one host that recognises itself as not a Ghost
# tenant host by default.
OPS1_ADDRESSES = "3: enp7s0    inet 10.20.1.50/32 brd 10.20.1.50 scope global dynamic enp7s0"

EXISTING_POLICY = [
    "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    "-d 10.20.1.20 -p tcp --dport 3306 -j ACCEPT",
    "-d 10.20.1.0/24 -j DROP",
    "-d 169.254.169.254 -j DROP",
]
SPOOL_RULES = [
    "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    "-i br-mailspool ! -o br-mailspool -j DROP",
    "-d 10.20.1.20 -p tcp --dport 3306 -j ACCEPT",
    "-d 10.20.1.0/24 -j DROP",
    "-d 169.254.169.254 -j DROP",
]
INPUT_RULES = [
    "-i br-mailspool -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    "-i br-mailspool -j DROP",
]
# IPv4 INPUT: the mail range's pair sits above the bridge pair.
MAIL_RANGE_INPUT_RULES = [
    "-s 10.231.204.0/23 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    "-s 10.231.204.0/23 -j DROP",
]
IPV4_INPUT_RULES = [*MAIL_RANGE_INPUT_RULES, *INPUT_RULES]
FORWARD_DROP = "-i br-mailspool ! -o br-mailspool -j DROP"
PORT_8300 = (
    "-p tcp -m conntrack --ctorigdst 10.20.1.50 --ctorigdstport 8300 ! -s 10.20.1.10 -j DROP"
)
PORT_8301 = PORT_8300.replace("8300", "8301")
PORT_8302 = PORT_8300.replace("8300", "8302")
PORT_8303 = PORT_8300.replace("8300", "8303")
PORT_8304 = PORT_8300.replace("8300", "8304")
PORT_8305 = PORT_8300.replace("8300", "8305")
PROTECTED_PORT_RULES = [PORT_8300, PORT_8301, PORT_8302, PORT_8303, PORT_8304, PORT_8305]
# The whole DOCKER-USER chain of ops1, top to bottom: the established accept, the spool's
# forward drop, the six port drops (the last inserted is the first evaluated), the subnet
# drop and the metadata drop, and no database exception.
OPS1_CHAIN = [
    "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    FORWARD_DROP,
    PORT_8305,
    PORT_8304,
    PORT_8303,
    PORT_8302,
    PORT_8301,
    PORT_8300,
    "-d 10.20.1.0/24 -j DROP",
    "-d 169.254.169.254 -j DROP",
]


def replay(calls: Sequence[str], chain: str, start: Sequence[str] = ()) -> list[str]:
    """Return the chain's final top-to-bottom order after every insert lands."""
    rules = list(start)
    for call in calls:
        parts = call.split()
        if " -I " in call and parts[3] == chain:
            rules.insert(int(parts[4]) - 1, " ".join(parts[5:]))
    return rules


class PolicyCase(unittest.TestCase):
    """A scratch directory with fake ip, iptables and ip6tables, and a way to run the program."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.bin_dir = Path(self.tmp.name) / "bin"
        self.bin_dir.mkdir()
        self.write_fake("ip", FAKE_IP)
        self.write_fake(
            "iptables",
            FAKE_IPTABLES.replace("@LOG@", "FAKE_IPTABLES_LOG").replace(
                "@DOCKER_USER_EXIT@", "FAKE_IPTABLES_DOCKER_USER_EXIT"
            ),
        )
        self.write_fake(
            "ip6tables",
            FAKE_IPTABLES.replace("@LOG@", "FAKE_IP6TABLES_LOG").replace(
                "@DOCKER_USER_EXIT@", "FAKE_IP6TABLES_DOCKER_USER_EXIT"
            ),
        )
        self.iptables_log = Path(self.tmp.name) / "iptables.log"
        self.ip6tables_log = Path(self.tmp.name) / "ip6tables.log"
        self.state_path = Path(self.tmp.name) / "state.json"

    def write_fake(self, name: str, content: str) -> None:
        """Write one fake program, run by the interpreter that runs the tests."""
        path = self.bin_dir / name
        path.write_text(content.replace("@PY@", sys.executable), encoding="utf-8")
        path.chmod(stat.S_IMODE(path.stat().st_mode) | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def environment(
        self,
        addresses: str = APP_HOST_ADDRESSES,
        *,
        docker_user: bool = True,
        rule_present: bool = False,
        insert_exit: str = "0",
        ip6_docker_user: bool = True,
        ip6_docker_user_exit: str | None = None,
        ip_exit: str = "0",
        extra: Mapping[str, str] | None = None,
    ) -> dict[str, str]:
        """Return the child's environment: PATH with the fakes, and what the fakes are told."""
        ip6_exit = ip6_docker_user_exit or ("0" if ip6_docker_user else "1")
        env = dict(os.environ)
        for name in [key for key in env if key.startswith(policy.ENVIRONMENT_PREFIX)]:
            del env[name]
        env.update(
            {
                "PATH": f"{self.bin_dir}:/usr/bin:/bin",
                "FAKE_IP_ADDR": addresses,
                "FAKE_IPTABLES_LOG": str(self.iptables_log),
                "FAKE_IP6TABLES_LOG": str(self.ip6tables_log),
                "FAKE_IP_EXIT": ip_exit,
                "FAKE_IP6TABLES_DOCKER_USER_EXIT": ip6_exit,
                "FAKE_IPTABLES_DOCKER_USER_EXIT": "0" if docker_user else "1",
                "FAKE_IPTABLES_CHECK_EXIT": "0" if rule_present else "1",
                "FAKE_IPTABLES_INSERT_EXIT": insert_exit,
            }
        )
        env.update(extra or {})
        return env

    def run_program(
        self,
        addresses: str = APP_HOST_ADDRESSES,
        *,
        policy_env: Mapping[str, str] | None = None,
        absent: str | None = None,
        drop_iptables: bool = False,
        ip6_present: bool = True,
        stateful: bool = False,
        arguments: Sequence[str] = (),
        docker_user: bool = True,
        rule_present: bool = False,
        insert_exit: str = "0",
        ip6_docker_user: bool = True,
        ip6_docker_user_exit: str | None = None,
        ip_exit: str = "0",
        program: Path = PROGRAM,
        fail_insert: str | None = None,
        seed: Mapping[str, Sequence[str]] | None = None,
        trace: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run the program as a host would, as a separate process.

        A seed is the chains the host already holds before the run, keyed as the fake keys them
        (for example "iptables DOCKER-USER"); a seeded run is stateful.
        """
        if drop_iptables:
            (self.bin_dir / "iptables").unlink()
        if not ip6_present:
            (self.bin_dir / "ip6tables").unlink()
        extra = {
            f"{policy.ENVIRONMENT_PREFIX}{name}": value
            for name, value in (policy_env or {}).items()
        }
        if absent is not None:
            extra["FAKE_ABSENT"] = absent
        if seed is not None:
            self.state_path.write_text(
                json.dumps({key: list(rules) for key, rules in seed.items()}), encoding="utf-8"
            )
        if stateful or seed is not None:
            extra["FAKE_STATE"] = str(self.state_path)
        if fail_insert is not None:
            extra["FAKE_FAIL_INSERT"] = fail_insert
        if trace is not None:
            extra["FAKE_TRACE"] = str(trace)
        env = self.environment(
            addresses,
            docker_user=docker_user,
            rule_present=rule_present,
            insert_exit=insert_exit,
            ip6_docker_user=ip6_docker_user,
            ip6_docker_user_exit=ip6_docker_user_exit,
            ip_exit=ip_exit,
            extra=extra,
        )
        return subprocess.run(  # noqa: S603 -- the interpreter and the program are fixed paths
            [sys.executable, "-I", str(program), *arguments],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    @staticmethod
    def calls(path: Path) -> list[str]:
        """Return the lines a fake logged."""
        if not path.exists():
            return []
        return path.read_text(encoding="utf-8").splitlines()

    def iptables_calls(self) -> list[str]:
        """Return every call the fake iptables saw."""
        return self.calls(self.iptables_log)

    def ip6tables_calls(self) -> list[str]:
        """Return every call the fake ip6tables saw."""
        return self.calls(self.ip6tables_log)

    def inserted(self) -> list[str]:
        """Return the IPv4 inserts."""
        return [call for call in self.iptables_calls() if " -I " in call]

    def inserted6(self) -> list[str]:
        """Return the IPv6 inserts."""
        return [call for call in self.ip6tables_calls() if " -I " in call]

    def inserted_into(self, chain: str) -> list[str]:
        """Return the IPv4 inserts into one chain."""
        return [call for call in self.inserted() if f" -I {chain} " in call]

    def final_chain_order(self, chain: str = "DOCKER-USER") -> list[str]:
        """Return the IPv4 chain's order after the inserts."""
        return replay(self.inserted(), chain)


class OrderTests(PolicyCase):
    """The rules are inserted in the decided order, so the chain ends in it."""

    def test_installs_the_rules_in_the_decided_order(self) -> None:
        result = self.run_program()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.final_chain_order(), SPOOL_RULES)
        self.assertEqual(self.final_chain_order("INPUT"), IPV4_INPUT_RULES)

    def test_a_rerun_on_a_host_with_the_policy_gives_the_same_order_as_a_boot(self) -> None:
        # Only the spool rules are missing: the forward drop must land at position 2,
        # directly under the conntrack accept, not above it.
        result = self.run_program(rule_present=True, absent="mailspool")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(replay(self.inserted(), "DOCKER-USER", EXISTING_POLICY), SPOOL_RULES)

    def test_the_spool_rules_are_written_after_the_conntrack_accept(self) -> None:
        # A failure in the spool calls must never leave the drops without the reply accept
        # ahead of them.
        self.run_program()
        calls = self.inserted()
        conntrack = next(i for i, c in enumerate(calls) if "DOCKER-USER 1 -m conntrack" in c)
        first_spool = next(i for i, c in enumerate(calls) if "br-mailspool" in c)
        self.assertLess(conntrack, first_spool)

    def test_a_failing_spool_insert_leaves_the_conntrack_accept_in_place(self) -> None:
        result = self.run_program(rule_present=True, absent="mailspool", insert_exit="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(
            replay(self.inserted(), "DOCKER-USER", EXISTING_POLICY)[0], EXISTING_POLICY[0]
        )

    def test_conntrack_established_is_evaluated_before_either_drop(self) -> None:
        # The outage the naive form of this policy causes: a published port is a DNAT, so an
        # inbound flow's reply leaves the container with a destination inside the subnet,
        # which the drop matches, and only conntrack state tells that reply apart from a
        # tenant-initiated connection to a co-tenant.
        self.run_program()
        order = self.final_chain_order()
        established = next(i for i, call in enumerate(order) if "ESTABLISHED,RELATED" in call)
        subnet_drop = next(i for i, call in enumerate(order) if "-d 10.20.1.0/24 -j DROP" in call)
        metadata_drop = next(i for i, call in enumerate(order) if "169.254.169.254" in call)
        self.assertLess(established, subnet_drop)
        self.assertLess(established, metadata_drop)

    def test_every_accept_is_written_before_any_drop(self) -> None:
        # A run stopped part-way must not leave drops above the accepts: the replies of
        # established flows would be dropped until a rerun.
        self.run_program()
        calls = self.inserted_into("DOCKER-USER")
        accepts = [i for i, c in enumerate(calls) if c.endswith("-j ACCEPT")]
        drops = [i for i, c in enumerate(calls) if c.endswith("-j DROP")]
        self.assertTrue(accepts and drops)
        self.assertLess(max(accepts), min(drops))

    def test_db1_accept_is_evaluated_before_either_drop(self) -> None:
        self.run_program()
        order = self.final_chain_order()
        database = next(i for i, call in enumerate(order) if "--dport 3306" in call)
        subnet_drop = next(i for i, call in enumerate(order) if "-d 10.20.1.0/24 -j DROP" in call)
        metadata_drop = next(i for i, call in enumerate(order) if "169.254.169.254" in call)
        self.assertLess(database, subnet_drop)
        self.assertLess(database, metadata_drop)

    def test_db1_accept_is_scoped_to_tcp_3306_not_the_whole_host(self) -> None:
        # db1 also carries an exporter and administrative sockets over the same address; the
        # allow-list is this one rule, not the host.
        self.run_program()
        rule = next(call for call in self.inserted() if "10.20.1.20" in call)
        self.assertIn("-p tcp", rule)
        self.assertIn("--dport 3306", rule)

    def test_drop_names_the_subnet_and_the_metadata_address_only(self) -> None:
        # A blanket deny of everything that is not db1 would also catch a tenant's own
        # outbound traffic to the public internet.
        self.run_program()
        drops = [
            call
            for call in self.inserted_into("DOCKER-USER")
            if call.endswith("-j DROP") and "-i " not in call
        ]
        self.assertEqual(len(drops), 2)
        self.assertTrue(any("10.20.1.0/24" in call for call in drops))
        self.assertTrue(any("169.254.169.254" in call for call in drops))


class MailRangeTests(PolicyCase):
    """The host refuses what the mail range sends, except replies, on any bridge."""

    def test_the_range_accept_is_written_before_its_drop(self) -> None:
        # A stop between the two must leave an accept with no drop, never the other way round.
        self.run_program()
        calls = [c for c in self.inserted_into("INPUT") if "10.231.204.0/23" in c]
        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[0].endswith("-j ACCEPT"), calls[0])
        self.assertTrue(calls[1].endswith("-j DROP"), calls[1])

    def test_a_second_run_adds_no_range_rule(self) -> None:
        first = self.run_program(stateful=True)
        self.assertEqual(first.returncode, 0, first.stderr)
        before = len(self.inserted_into("INPUT"))
        second = self.run_program(stateful=True)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(len(self.inserted_into("INPUT")), before)

    def test_a_run_stopped_before_the_drop_leaves_the_accept_and_no_drop(self) -> None:
        result = self.run_program(stateful=True, fail_insert="-s 10.231.204.0/23 -j DROP")
        self.assertNotEqual(result.returncode, 0)
        rules = json.loads(self.state_path.read_text(encoding="utf-8"))["iptables INPUT"]
        self.assertEqual(rules[0], MAIL_RANGE_INPUT_RULES[0])
        self.assertNotIn(MAIL_RANGE_INPUT_RULES[1], rules)
        self.assertEqual(rules[1:], INPUT_RULES)

    def test_a_range_the_host_is_told_is_the_one_its_rules_name(self) -> None:
        result = self.run_program(policy_env={"MAIL_RANGE": "10.250.0.0/24"})
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.inserted_into("INPUT")
        self.assertEqual(len([c for c in calls if " -s 10.250.0.0/24 " in c]), 2)
        self.assertFalse(any("10.231.204.0/23" in c for c in calls))

    def test_a_range_that_is_not_usable_is_refused_before_any_rule(self) -> None:
        for value in (
            "10.231.204.0",
            "10.231.204.1/23",
            "0.0.0.0/0",
            "10.20.0.0/16",
            "10.20.1.0/24",
            "not-a-range",
        ):
            with self.subTest(value=value):
                self.iptables_log.unlink(missing_ok=True)
                result = self.run_program(policy_env={"MAIL_RANGE": value})
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"{policy.ENVIRONMENT_PREFIX}MAIL_RANGE", result.stderr)
                self.assertEqual(self.iptables_calls(), [])

    def test_the_default_range_is_the_mail_spool_range(self) -> None:
        self.assertEqual(policy.DEFAULT_MAIL_RANGE, "10.231.204.0/23")


class IpSixTests(PolicyCase):
    """app1 holds a public IPv6 address, so the spool rules are written for both families."""

    def test_ipv6_forward_drop_sits_above_dockers_own_return(self) -> None:
        # On Docker 27 the chain's only rule is its RETURN; a drop inserted beneath it is
        # never reached, so it must land at position 1.
        result = self.run_program()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            replay(self.inserted6(), "DOCKER-USER", ["-j RETURN"]), [FORWARD_DROP, "-j RETURN"]
        )

    def test_ipv6_forward_drop_works_on_an_empty_chain(self) -> None:
        self.run_program()
        self.assertEqual(replay(self.inserted6(), "DOCKER-USER"), [FORWARD_DROP])

    def test_ipv6_input_pair_is_replies_then_drop(self) -> None:
        self.run_program()
        self.assertEqual(replay(self.inserted6(), "INPUT"), INPUT_RULES)

    def test_ipv4_forward_drop_stays_under_the_conntrack_accept(self) -> None:
        self.run_program(rule_present=True, absent="mailspool")
        self.assertEqual(
            replay(self.inserted(), "DOCKER-USER", EXISTING_POLICY)[:2],
            [EXISTING_POLICY[0], FORWARD_DROP],
        )

    def test_ipv6_rules_name_the_spool_bridge_alone(self) -> None:
        self.run_program()
        self.assertEqual(len(self.inserted6()), 3)
        for call in self.inserted6():
            self.assertIn(" -i br-mailspool", call)

    def test_ipv6_adds_nothing_when_already_present(self) -> None:
        result = self.run_program(rule_present=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.inserted6(), [])

    def test_ipv6_without_a_docker_user_chain_still_gets_the_input_rules(self) -> None:
        result = self.run_program(ip6_docker_user=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(replay(self.inserted6(), "INPUT"), INPUT_RULES)
        self.assertFalse(any("DOCKER-USER" in c for c in self.inserted6()))
        self.assertIn("forward drop skipped", result.stdout)

    def test_a_missing_ip6tables_fails_after_the_ipv4_policy_is_in_place(self) -> None:
        result = self.run_program(ip6_present=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ip6tables is not installed", result.stderr)
        self.assertEqual(self.final_chain_order(), SPOOL_RULES)


class SpoolBridgeTests(PolicyCase):
    """The mail spool's drain bridge may open nothing, forwarded or to the host itself."""

    def test_spool_bridge_forward_drop_is_between_conntrack_and_db1_accept(self) -> None:
        # Above the db1 accept so the spool cannot borrow Ghost's exception, below
        # conntrack so the drain reply on the published port still flows.
        self.run_program()
        order = self.final_chain_order()
        spool = next(i for i, c in enumerate(order) if FORWARD_DROP in c)
        established = next(i for i, c in enumerate(order) if "ESTABLISHED" in c)
        database = next(i for i, c in enumerate(order) if "--dport 3306" in c)
        subnet = next(i for i, c in enumerate(order) if "-d 10.20.1.0/24 -j DROP" in c)
        self.assertLess(established, spool)
        self.assertLess(spool, database)
        self.assertLess(spool, subnet)

    def test_spool_bridge_forward_drop_exists_even_with_no_db_exception(self) -> None:
        result = self.run_program(policy_env={"DB_HOST": ""})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(any(FORWARD_DROP in c for c in self.inserted()))

    def test_spool_bridge_input_returns_replies_before_dropping_the_rest(self) -> None:
        # INPUT sees a connection to the host itself. The reply to the drain request must be
        # accepted ahead of the blanket drop for the bridge.
        self.run_program()
        order = self.final_chain_order("INPUT")
        self.assertEqual(len(order), 4)
        self.assertIn("--ctstate ESTABLISHED,RELATED -j ACCEPT", order[2])
        self.assertEqual(order[3], "-i br-mailspool -j DROP")

    def test_every_spool_rule_matches_the_spool_bridge_interface_alone(self) -> None:
        # The rules reach into INPUT, so each must name one interface or the mail range: an
        # unscoped INPUT drop would cut the host off.
        self.run_program()
        for call in self.inserted_into("INPUT"):
            if "10.231.204.0/23" in call:
                self.assertIn(" -s 10.231.204.0/23 ", call)
                self.assertNotIn(" -i ", call)
            else:
                self.assertIn("-i br-mailspool", call)
        for call in self.inserted():
            if "br-mailspool" in call:
                self.assertIn(" -i br-mailspool", call)

    def test_spool_bridge_name_is_overridable_for_testing(self) -> None:
        result = self.run_program(policy_env={"MAIL_SPOOL_BRIDGE": "br-other"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(any("-i br-other ! -o br-other -j DROP" in c for c in self.inserted()))
        self.assertFalse(any("br-mailspool" in c for c in self.inserted()))

    def test_spool_bridge_is_the_name_the_spool_renderer_gives_it(self) -> None:
        # The fixed name is a contract with the spool renderer's MAIL_SPOOL_DRAIN_BRIDGE; a
        # rename on either side must be loud.
        self.assertEqual(policy.DEFAULT_MAIL_SPOOL_BRIDGE, "br-mailspool")


class ProtectedPortTests(PolicyCase):
    """ops1's published control-plane ports are reachable from the gateway alone."""

    def test_ops1_refuses_every_source_but_the_gateway_on_8300_to_8305(self) -> None:
        result = self.run_program(OPS1_ADDRESSES)
        self.assertEqual(result.returncode, 0, result.stderr)
        order = self.final_chain_order()
        for rule in PROTECTED_PORT_RULES:
            self.assertIn(rule, order)

    def test_ops1_ends_with_exactly_this_chain(self) -> None:
        result = self.run_program(OPS1_ADDRESSES)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.final_chain_order(), OPS1_CHAIN)

    def test_the_status_page_port_is_one_of_the_protected_ports(self) -> None:
        self.assertEqual(
            policy.DEFAULT_PROTECTED_PORTS.split(),
            ["8300", "8301", "8302", "8303", "8304", "8305"],
        )

    def test_the_port_drops_sit_under_the_conntrack_accept_on_a_boot(self) -> None:
        # Above the accept they would drop the replies of the gateway's own allowed
        # connections: the outage, not the tightening.
        self.run_program(OPS1_ADDRESSES)
        order = self.final_chain_order()
        established = next(i for i, c in enumerate(order) if "ESTABLISHED" in c)
        for rule in PROTECTED_PORT_RULES:
            self.assertLess(established, order.index(rule))
        self.assertEqual(established, 0)

    def test_a_rerun_with_only_the_port_drops_missing_keeps_the_accept_first(self) -> None:
        result = self.run_program(OPS1_ADDRESSES, rule_present=True, absent="ctorigdstport")
        self.assertEqual(result.returncode, 0, result.stderr)
        order = replay(self.inserted(), "DOCKER-USER", EXISTING_POLICY)
        self.assertEqual(order[0], EXISTING_POLICY[0])
        for rule in PROTECTED_PORT_RULES:
            self.assertIn(rule, order[:7])

    def test_the_port_drops_name_tcp_and_one_original_port_each_not_the_host(self) -> None:
        # Nextcloud's published port (and every other) must match nothing.
        self.run_program(OPS1_ADDRESSES)
        drops = [c for c in self.inserted() if "ctorigdstport" in c]
        self.assertEqual(len(drops), 6)
        for call in drops:
            self.assertIn("-p tcp", call)
            self.assertIn("--ctorigdst 10.20.1.50", call)
            self.assertNotIn("11000", call)
        for port in ("8300", "8301", "8302", "8303", "8304", "8305"):
            self.assertEqual(len([c for c in drops if f"--ctorigdstport {port} " in c]), 1, port)

    def test_an_ordinary_app_host_gets_no_port_drops(self) -> None:
        # The discriminating case: app1 must not lose anything to ops1's rule.
        for addresses in (APP_HOST_ADDRESSES, APP_HOST_WITH_PUBLIC_IP_ADDRESSES):
            with self.subTest(addresses=addresses):
                self.iptables_log.unlink(missing_ok=True)
                result = self.run_program(addresses)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(any("ctorigdst" in c for c in self.iptables_calls()))

    def test_the_port_drops_are_idempotent(self) -> None:
        result = self.run_program(OPS1_ADDRESSES, rule_present=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.inserted(), [])

    def test_the_gateway_source_exempt_is_the_gateway_address(self) -> None:
        self.run_program(OPS1_ADDRESSES, policy_env={"GATEWAY_IP": "10.20.1.11"})
        self.assertTrue(any("! -s 10.20.1.11 -j DROP" in c for c in self.inserted()))

    def test_protected_address_and_ports_are_overridable_for_testing(self) -> None:
        self.run_program(
            policy_env={"PROTECTED_ADDRESS": "10.20.1.100", "PROTECTED_PORTS": "9001"},
        )
        self.assertTrue(
            any("--ctorigdst 10.20.1.100 --ctorigdstport 9001" in c for c in self.inserted())
        )
        self.assertFalse(any("8301" in c for c in self.inserted()))

    def test_the_protected_address_default_is_ops1s(self) -> None:
        self.assertEqual(policy.DEFAULT_PROTECTED_ADDRESS, "10.20.1.50")
        self.assertEqual(policy.DEFAULT_PROTECTED_PORTS, "8300 8301 8302 8303 8304 8305")

    def test_the_ports_match_the_compose_publishes(self) -> None:
        compose = CONTROL_PLANE_COMPOSE.read_text(encoding="utf-8")
        # The sign-in service listens on 8080 inside its container.
        self.assertIn("'10.20.1.50:8300:8080'", compose)
        for port in ("8301", "8302"):
            self.assertIn(f"'10.20.1.50:{port}:{port}'", compose)


GATEWAY = "10.20.1.10"
SOURCES_THAT_MUST_BE_REFUSED = ("10.20.1.20", "10.20.1.100", "10.20.1.60", "203.0.113.9")


def refused_sources(chain: Sequence[str], port: str) -> list[str]:
    """Return which of the sources are dropped on a port, by reading the chain's own rules.

    A rule of the shape the program writes, ``... --ctorigdstport PORT ! -s GATEWAY -j DROP``,
    drops every source but the one it names; one with no ``! -s`` drops every source. A chain
    with no rule for the port refuses nobody.
    """
    dropped: list[str] = []
    for source in (GATEWAY, *SOURCES_THAT_MUST_BE_REFUSED):
        for rule in chain:
            match = re.fullmatch(
                rf"-p tcp -m conntrack --ctorigdst 10\.20\.1\.50 --ctorigdstport {port} "
                r"(?:! -s (\S+) )?-j DROP",
                rule,
            )
            if match and match.group(1) != source:
                dropped.append(source)
                break
    return dropped


class ReaderPortGuardTests(PolicyCase):
    """The test mail sink reader's port 8305 is refused to every source but the gateway.

    The reader unit publishes 8305 on ops1's private address. Without this guard any host
    on the private network could read the sink. The guard is the one entry in the protected
    list, so each case below breaks that one entry and shows the check naming 8305.
    """

    def assert_8305_refused_to_all_but_the_gateway(self, chain: Sequence[str]) -> None:
        dropped = refused_sources(chain, "8305")
        self.assertNotIn(GATEWAY, dropped, "8305 must stay open to the gateway (edge1)")
        self.assertEqual(
            sorted(dropped),
            sorted(SOURCES_THAT_MUST_BE_REFUSED),
            "port 8305 is not dropped for every source but the gateway",
        )

    def sabotaged_program(self, old: str, new: str) -> Path:
        """Write a copy of the program with one literal changed, and prove the change landed."""
        text = PROGRAM.read_text(encoding="utf-8")
        broken = text.replace(old, new)
        self.assertNotEqual(broken, text, f"the sabotage found nothing to change: {old!r}")
        path = Path(self.tmp.name) / "sabotaged_policy.py"
        path.write_text(broken, encoding="utf-8")
        return path

    def test_8305_is_dropped_for_every_source_but_the_gateway(self) -> None:
        result = self.run_program(OPS1_ADDRESSES)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_8305_refused_to_all_but_the_gateway(self.final_chain_order())
        self.assertEqual(self.final_chain_order().count(PORT_8305), 1)

    def test_a_neighbouring_port_is_not_taken_for_8305(self) -> None:
        # The check reads the port, not a count: 8304's rule refuses nobody on 8305.
        self.assertEqual(refused_sources([PORT_8304], "8305"), [])
        self.assertEqual(
            sorted(refused_sources([PORT_8305], "8305")), sorted(SOURCES_THAT_MUST_BE_REFUSED)
        )

    def test_a_rule_that_exempts_another_source_fails_the_check(self) -> None:
        other = PORT_8305.replace("! -s 10.20.1.10", "! -s 10.20.1.20")
        with self.assertRaises(AssertionError) as caught:
            self.assert_8305_refused_to_all_but_the_gateway([other])
        self.assertIn("8305", str(caught.exception))

    def test_sabotage_8305_removed_from_the_protected_list_is_caught(self) -> None:
        # Red: the one mechanism, the entry in DEFAULT_PROTECTED_PORTS, is taken out. The
        # program still runs and still drops 8300 to 8304, so only this check can see it.
        broken = self.sabotaged_program(
            'DEFAULT_PROTECTED_PORTS = "8300 8301 8302 8303 8304 8305"',
            'DEFAULT_PROTECTED_PORTS = "8300 8301 8302 8303 8304"',
        )
        result = self.run_program(OPS1_ADDRESSES, program=broken)
        self.assertEqual(result.returncode, 0, result.stderr)
        sabotaged_chain = self.final_chain_order()
        self.assertEqual(
            refused_sources(sabotaged_chain, "8304"), refused_sources(sabotaged_chain, "8300")
        )
        self.assertTrue(refused_sources(sabotaged_chain, "8304"))
        with self.assertRaises(AssertionError) as caught:
            self.assert_8305_refused_to_all_but_the_gateway(sabotaged_chain)
        self.assertIn("8305", str(caught.exception))
        # Green: the program as it stands passes the same check.
        self.iptables_log.unlink()
        result = self.run_program(OPS1_ADDRESSES)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_8305_refused_to_all_but_the_gateway(self.final_chain_order())

    def test_sabotage_the_gateway_exemption_dropped_is_caught(self) -> None:
        # Red: a second mechanism. 8305 stays in the list but the source exemption is lost,
        # so the rule drops the gateway too and the edge could no longer reach the reader.
        broken = self.sabotaged_program('        *("!", "-s", settings.gateway_ip),\n', "")
        result = self.run_program(OPS1_ADDRESSES, program=broken)
        self.assertEqual(result.returncode, 0, result.stderr)
        with self.assertRaises(AssertionError) as caught:
            self.assert_8305_refused_to_all_but_the_gateway(self.final_chain_order())
        self.assertIn("8305 must stay open to the gateway", str(caught.exception))


STORAGE_ENV = {"STORAGE_GATEWAY_IP": "10.20.1.202", "STORAGE_GATEWAY_PORT": "8443"}
STORAGE_RULE = "-d 10.20.1.202 -p tcp --dport 8443 -j ACCEPT"
CONNTRACK_RULE = "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
SUBNET_DROP = "-d 10.20.1.0/24 -j DROP"


class StorageGatewayTests(PolicyCase):
    """A host told the storage gateway's address and port gets one accept for that pair alone."""

    def assert_storage_accept_is_one_address_and_port(self, chain: Sequence[str]) -> None:
        accepts = [rule for rule in chain if " ACCEPT" in rule and "--dport 8443" in rule]
        self.assertEqual(accepts, [STORAGE_RULE])

    def sabotaged_program(self, old: str, new: str) -> Path:
        """Write a copy of the program with one literal changed, and prove the change landed."""
        text = PROGRAM.read_text(encoding="utf-8")
        broken = text.replace(old, new)
        self.assertNotEqual(broken, text, f"the sabotage found nothing to change: {old!r}")
        path = Path(self.tmp.name) / "sabotaged_policy.py"
        path.write_text(broken, encoding="utf-8")
        return path

    def test_the_gateway_accept_names_its_address_and_port_only(self) -> None:
        result = self.run_program(policy_env=STORAGE_ENV)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_storage_accept_is_one_address_and_port(self.final_chain_order())

    def test_the_gateway_accept_sits_above_the_subnet_drop_and_under_conntrack(self) -> None:
        result = self.run_program(policy_env=STORAGE_ENV)
        self.assertEqual(result.returncode, 0, result.stderr)
        chain = self.final_chain_order()
        self.assertEqual(chain[0], CONNTRACK_RULE)
        self.assertLess(chain.index(STORAGE_RULE), chain.index(SUBNET_DROP))

    def test_a_host_not_told_the_gateway_writes_no_gateway_rule(self) -> None:
        result = self.run_program()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([rule for rule in self.final_chain_order() if "10.20.1.202" in rule], [])

    def test_the_gateway_address_and_port_are_set_together(self) -> None:
        result = self.run_program(policy_env={"STORAGE_GATEWAY_IP": "10.20.1.202"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("set together or not at all", result.stderr)
        self.assertEqual(self.inserted(), [])

    def test_a_gateway_port_that_is_not_a_port_is_refused_before_any_rule(self) -> None:
        result = self.run_program(
            policy_env={"STORAGE_GATEWAY_IP": "10.20.1.202", "STORAGE_GATEWAY_PORT": "99999"}
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not a usable value", result.stderr)
        self.assertEqual(self.inserted(), [])

    def test_sabotage_the_accept_widened_to_the_subnet_is_caught(self) -> None:
        # Red: the accept names the whole subnet, so every host in it opens 8443 to a tenant.
        broken = self.sabotaged_program(
            "            settings.storage_gateway_ip,\n", "            settings.subnet,\n"
        )
        result = self.run_program(policy_env=STORAGE_ENV, program=broken)
        self.assertEqual(result.returncode, 0, result.stderr)
        with self.assertRaises(AssertionError):
            self.assert_storage_accept_is_one_address_and_port(self.final_chain_order())
        # Green: the program as it stands passes the same check.
        self.iptables_log.unlink()
        result = self.run_program(policy_env=STORAGE_ENV)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_storage_accept_is_one_address_and_port(self.final_chain_order())


class VariantTests(PolicyCase):
    """Self-identification, not a one-off environment variable, decides the variant."""

    def test_self_identified_non_tenant_host_skips_the_db_accept_by_default(self) -> None:
        # ops1 gets this from its own address, with nothing set in its environment at all:
        # the shape every real boot is in, since the unit carries no Environment=.
        result = self.run_program(OPS1_ADDRESSES)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(any("--dport" in call for call in self.inserted()))
        # 8 as for any host with no db1 exception (the mail range's two rules included), plus
        # the six port drops.
        self.assertEqual(len(self.inserted()), 14)

    def test_explicit_db_host_override_wins_over_self_identification(self) -> None:
        # Self-identification is a default, not a lock.
        result = self.run_program(OPS1_ADDRESSES, policy_env={"DB_HOST": "10.20.1.20"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(any("10.20.1.20" in call for call in self.inserted()))
        self.assertEqual(len(self.inserted()), 15)

    def test_ordinary_app_host_is_not_self_identified_as_non_tenant(self) -> None:
        # app1's own address must not trip the default meant for ops1, or every Ghost tenant
        # host silently loses its db1 route.
        result = self.run_program(APP_HOST_ADDRESSES)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(any("10.20.1.20" in call for call in self.inserted()))
        self.assertEqual(len(self.inserted()), 9)

    def test_db_host_and_port_are_overridable_for_testing(self) -> None:
        result = self.run_program(policy_env={"DB_HOST": "10.20.1.99", "DB_PORT": "3307"})
        self.assertEqual(result.returncode, 0, result.stderr)
        rule = next(call for call in self.inserted() if "10.20.1.99" in call)
        self.assertIn("--dport 3307", rule)

    def test_db_host_explicitly_empty_skips_the_db_accept_rule_entirely(self) -> None:
        # An app host with no reason to reach db1 gets a deny-all-to-the-subnet policy with
        # no exception, not a copy of app1's allow-list pointed at nothing.
        result = self.run_program(policy_env={"DB_HOST": ""})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(any("--dport" in call for call in self.inserted()))
        self.assertEqual(len(self.inserted()), 8)
        # The two drops and the conntrack accept still land: the host still needs its own
        # reply traffic to work.
        self.assertTrue(any("10.20.1.0/24" in call for call in self.inserted()))
        self.assertTrue(any("169.254.169.254" in call for call in self.inserted()))
        self.assertTrue(any("ESTABLISHED,RELATED" in call for call in self.inserted()))

    def test_no_db_exception_addresses_is_overridable_for_testing(self) -> None:
        result = self.run_program(policy_env={"NO_DB_EXCEPTION_ADDRESSES": "10.20.1.100"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(any("--dport" in call for call in self.inserted()))
        self.assertEqual(len(self.inserted()), 8)

    def test_subnet_is_overridable_for_testing(self) -> None:
        result = self.run_program(policy_env={"SUBNET": "10.30.1.0/24"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(any("10.30.1.0/24" in call for call in self.inserted()))

    def test_adds_nothing_when_the_rules_are_already_present(self) -> None:
        result = self.run_program(rule_present=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.inserted(), [])
        # One check per rule the program names: the nine IPv4 rules of an app host with db1.
        self.assertEqual(len([c for c in self.iptables_calls() if " -C " in c]), 9)

    def test_fails_when_a_rule_cannot_be_inserted(self) -> None:
        # A host that half-applied its rules has to exit non-zero rather than print its
        # closing summary and let the unit go active with an incomplete policy.
        result = self.run_program(insert_exit="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("app-host isolation applied", result.stdout)

    def test_a_failed_insert_passes_on_the_tools_own_status(self) -> None:
        result = self.run_program(insert_exit="4")
        self.assertEqual(result.returncode, 4)


class IdempotenceTests(PolicyCase):
    """A second run against the chain the first one built changes nothing."""

    def test_a_second_run_inserts_nothing_and_leaves_the_chain_as_it_was(self) -> None:
        for addresses, chain in (
            (OPS1_ADDRESSES, OPS1_CHAIN),
            (APP_HOST_ADDRESSES, SPOOL_RULES),
        ):
            with self.subTest(addresses=addresses):
                self.state_path.unlink(missing_ok=True)
                self.iptables_log.unlink(missing_ok=True)
                self.ip6tables_log.unlink(missing_ok=True)
                first = self.run_program(addresses, stateful=True)
                self.assertEqual(first.returncode, 0, first.stderr)
                state = json.loads(self.state_path.read_text(encoding="utf-8"))
                self.assertEqual(state["iptables DOCKER-USER"], chain)
                self.assertEqual(state["iptables INPUT"], IPV4_INPUT_RULES)
                self.assertEqual(state["ip6tables DOCKER-USER"], [FORWARD_DROP])
                self.iptables_log.unlink()
                self.ip6tables_log.unlink()
                second = self.run_program(addresses, stateful=True)
                self.assertEqual(second.returncode, 0, second.stderr)
                self.assertEqual(self.inserted(), [])
                self.assertEqual(self.inserted6(), [])
                self.assertEqual(json.loads(self.state_path.read_text(encoding="utf-8")), state)


class RefusalTests(PolicyCase):
    """The program stops, and inserts nothing, where the policy does not apply."""

    def test_refuses_the_host_holding_the_gateway_address(self) -> None:
        result = self.run_program(GATEWAY_ADDRESSES)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("estate's gateway address", result.stderr)
        self.assertIn("scoped to app hosts only", result.stderr)
        self.assertEqual(self.inserted(), [])

    def test_a_private_only_host_is_not_treated_as_the_gateway(self) -> None:
        result = self.run_program(APP_HOST_ADDRESSES)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_public_app_host_is_not_treated_as_the_gateway(self) -> None:
        # app1 is created with a public address for CI's SSH deploy path, so "does this host
        # hold any public address" is not a valid test for "is this the gateway".
        result = self.run_program(APP_HOST_WITH_PUBLIC_IP_ADDRESSES)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotEqual(self.inserted(), [])

    def test_the_guards_own_gateway_address_is_overridable_for_testing(self) -> None:
        result = self.run_program(policy_env={"GATEWAY_IP": "10.20.1.100"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("estate's gateway address", result.stderr)

    def test_fails_closed_when_docker_user_chain_is_absent(self) -> None:
        # There is no FORWARD fallback: a policy that bounds container traffic has nothing to
        # bound where Docker is not enforcing through iptables.
        result = self.run_program(docker_user=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no DOCKER-USER chain", result.stderr)
        self.assertIn("no safe substitute", result.stderr)
        self.assertEqual(self.inserted(), [])

    def test_reports_a_missing_iptables_rather_than_failing_as_a_broken_unit(self) -> None:
        result = self.run_program(drop_iptables=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(
            result.stderr.strip(),
            "branchleft-docker-user-policy: iptables is not installed: "
            "apply the host_baseline role first",
        )

    def test_never_targets_the_app_hosts_own_private_address(self) -> None:
        # DOCKER-USER only sees forwarded traffic; a container reaching the app host's own
        # address is delivered locally via INPUT, which this chain never sees. Nothing
        # inserted should name an app-host address as a destination: it would look like a
        # control that bounds a path it cannot.
        self.run_program()
        for call in self.inserted():
            self.assertNotIn("10.20.1.100", call)

    def test_refuses_an_argument(self) -> None:
        result = self.run_program(arguments=["--flush"])
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.iptables_calls(), [])

    def test_refuses_a_value_that_is_not_the_shape_its_name_needs(self) -> None:
        unusable = {
            "SUBNET": "10.20.1.0",
            "DB_PORT": "3306; reboot",
            "GATEWAY_IP": "gateway",
            "PROTECTED_ADDRESS": "10.20.1.50/32",
            "PROTECTED_PORTS": "8300 http",
            "MAIL_SPOOL_BRIDGE": "br mailspool",
            "NO_DB_EXCEPTION_ADDRESSES": "10.20.1.50 nowhere",
            "DB_HOST": "db1",
        }
        for name, value in unusable.items():
            with self.subTest(name=name):
                self.iptables_log.unlink(missing_ok=True)
                result = self.run_program(policy_env={name: value})
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"{policy.ENVIRONMENT_PREFIX}{name}", result.stderr)
                self.assertEqual(self.iptables_calls(), [])


class NoAnswerTests(PolicyCase):
    """A probe that does not finish is no answer: the program stops and inserts nothing."""

    def run_in_process(self, hang: str, addresses: str = APP_HOST_ADDRESSES) -> tuple[int, str]:
        """Run main() with the fakes on PATH, one command hanging, and a one second timeout."""
        env = self.environment(addresses, extra={"FAKE_HANG": hang})
        err = io.StringIO()
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(policy, "COMMAND_TIMEOUT_SECONDS", 1),
            mock.patch.object(sys, "argv", ["policy"]),
            contextlib.redirect_stderr(err),
            contextlib.redirect_stdout(io.StringIO()),
            self.assertRaises(SystemExit) as stopped,
        ):
            policy.main()
        return int(str(stopped.exception.code)), err.getvalue()

    def test_a_check_that_hangs_refuses_and_inserts_nothing_more(self) -> None:
        status, err = self.run_in_process("-C DOCKER-USER -d 169.254.169.254")
        self.assertEqual(status, 1)
        self.assertIn("could not learn", err)
        # The accepts are written first, so the database accept may already be in: no drop is.
        self.assertFalse([c for c in self.inserted() if c.endswith("-j DROP")])

    def test_the_chain_probe_that_hangs_refuses_and_inserts_nothing(self) -> None:
        status, err = self.run_in_process("-S DOCKER-USER")
        self.assertEqual(status, 1)
        self.assertIn("could not learn whether DOCKER-USER exists", err)
        self.assertEqual(self.inserted(), [])

    def test_the_address_list_that_hangs_refuses_and_inserts_nothing(self) -> None:
        self.write_fake("ip", "#!@PY@\nimport time\n\ntime.sleep(60)\n")
        status, err = self.run_in_process("@@never@@")
        self.assertEqual(status, 1)
        self.assertIn("could not learn which addresses it holds", err)
        self.assertEqual(self.iptables_calls(), [])


class FailedProbeTests(PolicyCase):
    """A probe that runs and fails is no answer either: the program stops, not guesses."""

    def test_an_address_probe_that_exits_non_zero_refuses_and_issues_no_rule(self) -> None:
        # ops1's addresses are what ip would print, but it failed: reading that as "no
        # addresses" would make ops1 look like an app host and skip its port drops.
        result = self.run_program(OPS1_ADDRESSES, ip_exit="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("could not learn which addresses it holds", result.stderr)
        self.assertIn("refusing rather than guess", result.stderr)
        self.assertEqual(self.iptables_calls(), [])
        self.assertEqual(self.ip6tables_calls(), [])

    def test_an_address_probe_that_exits_non_zero_with_no_output_refuses(self) -> None:
        for status in ("1", "2", "255"):
            with self.subTest(status=status):
                result = self.run_program("", ip_exit=status)
                self.assertEqual(result.returncode, 1)
                self.assertIn("exited", result.stderr)
                self.assertEqual(self.iptables_calls(), [])
                self.assertEqual(self.ip6tables_calls(), [])

    def test_an_address_probe_that_succeeds_behaves_as_before(self) -> None:
        result = self.run_program(OPS1_ADDRESSES, ip_exit="0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.final_chain_order(), OPS1_CHAIN)

    def test_an_ip6tables_chain_probe_that_fails_for_another_reason_refuses(self) -> None:
        # Only exit 1, "no such chain", means the chain is absent. Anything else is a probe
        # that failed, and skipping the forward drop on it would leave IPv6 open.
        result = self.run_program(ip6_docker_user_exit="4")
        self.assertEqual(result.returncode, 1)
        self.assertIn("could not learn whether ip6tables has a chain", result.stderr)
        self.assertNotIn("forward drop skipped", result.stdout)
        self.assertEqual(self.inserted6(), [])

    def test_an_iptables_spool_chain_probe_that_fails_for_another_reason_refuses(self) -> None:
        # The spool step probes the chain again after the main step found it: a failure
        # now must not skip the IPv4 forward drop.
        calls: list[list[str]] = []

        def fake_run(argv: list[str]) -> subprocess.CompletedProcess[str]:
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 4, "", "")

        err = io.StringIO()
        with (
            mock.patch.object(policy, "run", fake_run),
            mock.patch("shutil.which", return_value="/usr/sbin/iptables"),
            contextlib.redirect_stderr(err),
            contextlib.redirect_stdout(io.StringIO()),
            self.assertRaises(SystemExit) as stopped,
        ):
            policy.ensure_spool_rules("iptables", 2, "br-mailspool")
        self.assertEqual(stopped.exception.code, 1)
        self.assertEqual(len(calls), 1)
        self.assertIn("could not learn whether iptables has a chain", err.getvalue())


DB_RULE = "-d 10.20.1.20 -p tcp --dport 3306 -j ACCEPT"
META_DROP = "-d 169.254.169.254 -j DROP"
# The owned order on an app host told the storage gateway: the reply accept, the spool drop,
# the storage accept, the database accept, then the subnet and metadata drops.
STORAGE_ORDER = [CONNTRACK_RULE, FORWARD_DROP, STORAGE_RULE, DB_RULE, SUBNET_DROP, META_DROP]


class ReconcileTests(PolicyCase):
    """The DOCKER-USER chain ends in the owned order, whatever order a host was left in."""

    def stored(self, key: str = "iptables DOCKER-USER") -> list[str]:
        """Return the chain the fake holds after the run."""
        rules: list[str] = json.loads(self.state_path.read_text(encoding="utf-8"))[key]
        return rules

    def test_a_fresh_host_gets_the_owned_order_with_the_storage_accept(self) -> None:
        result = self.run_program(policy_env=STORAGE_ENV, stateful=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.stored(), STORAGE_ORDER)

    def test_a_rerun_that_adds_the_storage_accept_puts_it_under_the_spool_drop(self) -> None:
        # The host was configured before the storage accept existed. The rerun inserts the
        # accept at the top, and the reconcile must move it under the spool drop.
        result = self.run_program(
            policy_env=STORAGE_ENV, seed={"iptables DOCKER-USER": SPOOL_RULES}
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.stored(), STORAGE_ORDER)

    def test_a_host_already_in_the_wrong_order_is_put_right(self) -> None:
        # The storage accept sits above the conntrack accept, as a rerun on the old program left it.
        wrong = [STORAGE_RULE, CONNTRACK_RULE, FORWARD_DROP, DB_RULE, SUBNET_DROP, META_DROP]
        result = self.run_program(policy_env=STORAGE_ENV, seed={"iptables DOCKER-USER": wrong})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.stored(), STORAGE_ORDER)
        self.assertEqual(sorted(self.stored()), sorted(wrong))

    def test_a_repair_that_would_pass_a_foreign_rule_is_refused_before_any_change(self) -> None:
        # Docker's return sits between the owned drops and the conntrack accept. Moving the
        # drops under the accept would carry them below that return, so the program refuses
        # before it inserts or deletes anything: the chain is left exactly as it was.
        wrong = [FORWARD_DROP, DB_RULE, SUBNET_DROP, META_DROP, "-j RETURN", CONNTRACK_RULE]
        result = self.run_program(seed={"iptables DOCKER-USER": wrong}, stateful=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("-j RETURN", result.stderr)
        self.assertEqual(self.stored(), wrong)
        changes = [
            call
            for call in self.iptables_calls()
            if "DOCKER-USER" in call and (" -I " in call or " -D " in call)
        ]
        self.assertEqual(changes, [])

    def test_a_reconcile_of_a_correct_chain_issues_no_delete_and_no_insert(self) -> None:
        first = self.run_program(policy_env=STORAGE_ENV, stateful=True)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.iptables_log.unlink()
        second = self.run_program(policy_env=STORAGE_ENV, stateful=True)
        self.assertEqual(second.returncode, 0, second.stderr)
        calls = self.iptables_calls()
        self.assertEqual([call for call in calls if " -D " in call or " -I " in call], [])
        self.assertEqual(self.stored(), STORAGE_ORDER)


class ReconcileInvariantTests(PolicyCase):
    """At every step of a run, no DROP the host had is missing, and no owned pair is inverted.

    The chain is recorded after each fake iptables call. A pair of owned rules is exempt only
    where the host was left in the wrong order before the run; everything else must hold at
    every step, not only at the end.
    """

    def snapshots(self, trace: Path) -> list[list[str]]:
        """Return the IPv4 DOCKER-USER chain after each call the fake saw."""
        return [
            json.loads(line)["state"].get("iptables DOCKER-USER", []) for line in self.calls(trace)
        ]

    def assert_invariant(
        self, seed: Sequence[str], owned: Sequence[str], steps: list[list[str]]
    ) -> None:
        """Check every step against the seed and the owned order."""
        seed_at = {rule: number for number, rule in enumerate(seed)}
        drops = [rule for rule in seed if rule.endswith("-j DROP")]
        exempt = {
            (x, y)
            for i, x in enumerate(owned)
            for y in owned[i + 1 :]
            if x in seed_at and y in seed_at and seed_at[y] < seed_at[x]
        }
        owned_drops = {rule for rule in owned if rule.endswith("-j DROP")}
        for step, chain in enumerate(steps):
            for drop in drops:
                self.assertIn(drop, chain, f"step {step}: DROP {drop!r} is absent")
            for i, x in enumerate(owned):
                for y in owned[i + 1 :]:
                    if x not in owned_drops and y not in owned_drops:
                        continue
                    if (x, y) in exempt or x not in chain or y not in chain:
                        continue
                    self.assertLess(
                        chain.index(x),
                        chain.index(y),
                        f"step {step}: {x!r} is not above {y!r}",
                    )
        self.assertEqual(steps[-1], list(owned))

    def check_run(
        self,
        seed: Sequence[str],
        owned: Sequence[str],
        *,
        policy_env: Mapping[str, str] | None = None,
        addresses: str = APP_HOST_ADDRESSES,
    ) -> None:
        trace = Path(self.tmp.name) / "trace.jsonl"
        trace.unlink(missing_ok=True)
        seeded = {"iptables DOCKER-USER": list(seed)} if seed else None
        result = self.run_program(
            addresses, policy_env=policy_env, seed=seeded, stateful=True, trace=trace
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        steps = [list(seed), *self.snapshots(trace)]
        self.assert_invariant(seed, owned, steps)

    def test_fresh_host_keeps_every_step_in_owned_order(self) -> None:
        self.check_run([], STORAGE_ORDER, policy_env=STORAGE_ENV)

    def test_rerun_adding_storage_accept_keeps_every_drop_at_every_step(self) -> None:
        self.check_run(SPOOL_RULES, STORAGE_ORDER, policy_env=STORAGE_ENV)

    def test_storage_accept_misplaced_above_conntrack_is_moved_without_losing_a_drop(self) -> None:
        wrong = [STORAGE_RULE, CONNTRACK_RULE, FORWARD_DROP, DB_RULE, SUBNET_DROP, META_DROP]
        self.check_run(wrong, STORAGE_ORDER, policy_env=STORAGE_ENV)

    def test_ops1_port_8302_misplaced_is_moved_without_losing_any_drop(self) -> None:
        # Port 8302's drop sits directly under the reply accept, above the spool drop and the
        # other port drops it must come after. The reconcile moves it down into its place.
        wrong = [OPS1_CHAIN[0], PORT_8302, *(r for r in OPS1_CHAIN[1:] if r != PORT_8302)]
        self.check_run(wrong, OPS1_CHAIN, addresses=OPS1_ADDRESSES)

    def test_correct_chain_is_not_touched_at_any_step(self) -> None:
        self.check_run(STORAGE_ORDER, STORAGE_ORDER, policy_env=STORAGE_ENV)


class ProgramFileTests(unittest.TestCase):
    """The file is the program the role pins: its interpreter line, its mode and its values."""

    def test_is_the_program_with_the_shebang_and_mode_the_role_pins(self) -> None:
        first = PROGRAM.read_text(encoding="utf-8").splitlines()[0]
        self.assertEqual(first, "#!/usr/bin/python3 -I")
        self.assertEqual(stat.S_IMODE(PROGRAM.stat().st_mode), 0o755)

    def test_the_estate_values_are_the_ones_the_address_plan_gives(self) -> None:
        self.assertEqual(policy.DEFAULT_SUBNET, "10.20.1.0/24")
        self.assertEqual(policy.DEFAULT_GATEWAY_PRIVATE_IP, "10.20.1.10")
        self.assertEqual(policy.DEFAULT_DB_HOST, "10.20.1.20")
        self.assertEqual(policy.DEFAULT_DB_PORT, "3306")
        self.assertEqual(policy.METADATA_ADDRESS, "169.254.169.254")

    def test_no_environment_leaves_every_value_at_the_estates_own(self) -> None:
        settings = policy.read_settings({})
        self.assertEqual(settings.subnet, "10.20.1.0/24")
        self.assertEqual(settings.protected_ports, ("8300", "8301", "8302", "8303", "8304", "8305"))
        self.assertIsNone(settings.db_host_override)

    def test_every_default_passes_its_own_check(self) -> None:
        for name, default, check in (
            ("SUBNET", policy.DEFAULT_SUBNET, policy.is_subnet),
            ("GATEWAY_IP", policy.DEFAULT_GATEWAY_PRIVATE_IP, policy.is_address),
            ("DB_HOST", policy.DEFAULT_DB_HOST, policy.is_address),
            ("DB_PORT", policy.DEFAULT_DB_PORT, policy.is_port),
            ("MAIL_SPOOL_BRIDGE", policy.DEFAULT_MAIL_SPOOL_BRIDGE, policy.BRIDGE_NAME.fullmatch),
            (
                "MAIL_RANGE",
                policy.DEFAULT_MAIL_RANGE,
                lambda value: policy.is_mail_range(value, policy.DEFAULT_SUBNET),
            ),
        ):
            with self.subTest(name=name):
                self.assertTrue(check(default))


class UnitFileTests(unittest.TestCase):
    """The unit is what a later docker.service restart depends on to reassert the policy."""

    def setUp(self) -> None:
        self.lines = [line.strip() for line in UNIT.read_text(encoding="utf-8").splitlines()]

    def test_carries_partof_docker_so_a_restart_of_docker_propagates(self) -> None:
        self.assertIn("PartOf=docker.service", self.lines)

    def test_does_not_upgrade_to_requires_or_bindsto_docker(self) -> None:
        joined = "\n".join(self.lines)
        self.assertNotIn("Requires=docker.service", joined)
        self.assertNotIn("BindsTo=docker.service", joined)

    def test_is_a_remain_after_exit_oneshot(self) -> None:
        self.assertIn("Type=oneshot", self.lines)
        self.assertIn("RemainAfterExit=yes", self.lines)

    def test_runs_the_installed_program_with_no_arguments_and_no_environment(self) -> None:
        self.assertIn("ExecStart=/usr/local/sbin/branchleft-docker-user-policy", self.lines)
        self.assertFalse(any(line.startswith("Environment") for line in self.lines))

    def test_is_the_same_bytes_as_the_copy_the_hand_installer_still_installs(self) -> None:
        # Until that installer is removed, two writers install this unit.
        self.assertEqual(UNIT.read_bytes(), HAND_UNIT.read_bytes())


class SourceTests(unittest.TestCase):
    """The program names no shell and no script due for removal."""

    def test_runs_no_shell(self) -> None:
        text = PROGRAM.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"shell\s*=\s*True|os\.system|os\.popen", text))


class SettingsFileTests(unittest.TestCase):
    """The settings file the program reads its database host from, and a host without it."""

    def setUp(self) -> None:
        self._scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self._scratch.cleanup)
        self.path = str(Path(self._scratch.name) / "policy-db-host")
        self.real_lstat = os.lstat

    def _as_root(self, path: str) -> os.stat_result:
        status = self.real_lstat(path)
        fields = list(status)
        fields[stat.ST_UID] = 0
        fields[stat.ST_GID] = 0
        return os.stat_result(fields)

    def test_no_file_leaves_the_environment_exactly_as_it_was(self) -> None:
        # The behaviour every host without the file has, before the file existed: the environment
        # the unit gives (none of this program's variables) is passed on unchanged, so the program
        # takes its own literal.
        environment = {"PATH": "/usr/bin"}
        got = policy.environment_with_told_host(environment, self.path)
        self.assertEqual(got, environment)
        self.assertIsNone(policy.read_settings(got).db_host_override)

    def test_a_file_gives_its_host_and_an_environment_value_wins(self) -> None:
        Path(self.path).write_text("10.20.1.200\n", encoding="utf-8")
        with mock.patch.object(os, "lstat", side_effect=self._as_root):
            got = policy.environment_with_told_host({}, self.path)
            self.assertEqual(policy.read_settings(got).db_host_override, "10.20.1.200")
            kept = policy.environment_with_told_host(
                {policy.ENVIRONMENT_PREFIX + "DB_HOST": "10.20.1.9"}, self.path
            )
        self.assertEqual(kept[policy.ENVIRONMENT_PREFIX + "DB_HOST"], "10.20.1.9")

    def test_an_empty_file_is_no_database_accept(self) -> None:
        Path(self.path).write_text("\n", encoding="utf-8")
        with mock.patch.object(os, "lstat", side_effect=self._as_root):
            got = policy.environment_with_told_host({}, self.path)
        self.assertEqual(policy.read_settings(got).db_host_override, "")

    def test_a_link_is_refused_and_never_followed(self) -> None:
        target = Path(self._scratch.name) / "elsewhere"
        target.write_text("10.20.1.200\n", encoding="utf-8")
        os.symlink(target, self.path)
        with self.assertRaises(SystemExit):
            policy.read_told_db_host(self.path)

    def test_a_file_another_account_can_write_is_refused(self) -> None:
        Path(self.path).write_text("10.20.1.200\n", encoding="utf-8")

        def group_writable(path: str) -> os.stat_result:
            status = self._as_root(path)
            fields = list(status)
            fields[stat.ST_MODE] = stat.S_IFREG | 0o664
            return os.stat_result(fields)

        with mock.patch.object(os, "lstat", side_effect=group_writable):
            with self.assertRaises(SystemExit):
                policy.read_told_db_host(self.path)


if __name__ == "__main__":
    unittest.main()
