"""Tests for host_secret_values: the values made from host facts, and the refusals."""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import host_look  # noqa: E402
import host_secret_values as hsv  # noqa: E402

LOGIN = "ansible-look"


def key_line(seed: str) -> str:
    """A well-formed ed25519 public line, its key bytes made from a seed (no real key)."""
    key = hashlib.sha256(seed.encode()).digest()
    blob = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + key
    return "ssh-ed25519 " + base64.b64encode(blob).decode()


def facts_for(hosts: tuple[str, ...] = host_look.HOSTS) -> list[hsv.HostFact]:
    return [
        hsv.HostFact(name, f"10.0.0.{index + 10}", key_line(name))
        for index, name in enumerate(hosts)
    ]


class BuildValues(unittest.TestCase):
    def test_every_value_has_the_form_its_reader_expects(self) -> None:
        facts = facts_for()
        values = hsv.build_values(facts, LOGIN, push_names=("app1",), jump_name="edge1")
        self.assertEqual(
            set(values),
            {
                "ANSIBLE_HOSTS",
                "ANSIBLE_KNOWN_HOSTS",
                "SSH_JUMP_HOST",
                "HOST_LOOK_TARGETS",
                "ANSIBLE_PUSH_HOSTS",
            },
        )
        hosts = values["ANSIBLE_HOSTS"].splitlines()
        self.assertEqual(len(hosts), len(host_look.HOSTS))
        for line in hosts:
            self.assertRegex(line, r"^ansible-look@10\.0\.0\.\d+$")
        known = values["ANSIBLE_KNOWN_HOSTS"].splitlines()
        self.assertEqual(len(known), len(host_look.HOSTS))
        for line in known:
            address, _, key = line.partition(" ")
            self.assertRegex(address, r"^10\.0\.0\.\d+$")
            self.assertTrue(key.startswith("ssh-ed25519 "))
        self.assertEqual(
            values["SSH_JUMP_HOST"], "ansible-look@" + facts[host_look.HOSTS.index("edge1")].address
        )
        self.assertEqual(
            values["ANSIBLE_PUSH_HOSTS"],
            "ansible-look@" + facts[host_look.HOSTS.index("app1")].address + "\n",
        )

    def test_look_targets_is_the_json_map_the_look_reads(self) -> None:
        facts = facts_for()
        targets = json.loads(hsv.look_targets(hsv.checked_facts(facts), LOGIN))
        self.assertEqual(set(targets), set(host_look.HOSTS))
        for name, target in targets.items():
            self.assertRegex(target, r"^ansible-look@10\.0\.0\.\d+$", name)

    def test_push_and_jump_are_left_out_when_unused(self) -> None:
        values = hsv.build_values(facts_for(), LOGIN)
        self.assertNotIn("ANSIBLE_PUSH_HOSTS", values)
        self.assertNotIn("SSH_JUMP_HOST", values)

    def test_known_hosts_line_is_address_then_key(self) -> None:
        fact = hsv.HostFact("app1", "10.1.2.3", key_line("app1"))
        self.assertEqual(hsv.known_hosts([fact]), f"10.1.2.3 {key_line('app1')}\n")

    def test_the_output_is_sorted_by_name_not_input_order(self) -> None:
        facts = list(reversed(facts_for()))
        names = [name for name in json.loads(hsv.look_targets(hsv.checked_facts(facts), LOGIN))]
        self.assertEqual(names, sorted(names))


class Refusals(unittest.TestCase):
    def assert_refused(
        self, facts: list[hsv.HostFact], login: str = LOGIN, **kwargs: object
    ) -> str:
        with self.assertRaises(hsv.HostSecretError) as caught:
            hsv.build_values(facts, login, **kwargs)  # type: ignore[arg-type]
        return str(caught.exception)

    def test_a_partial_set_is_refused(self) -> None:
        message = self.assert_refused(facts_for(host_look.HOSTS[:-1]))
        self.assertIn(host_look.HOSTS[-1], message)

    def test_mx1_is_never_named(self) -> None:
        facts = facts_for() + [hsv.HostFact("mx1", "10.9.9.9", key_line("mx1"))]
        self.assert_refused(facts)

    def test_a_duplicate_name_is_refused(self) -> None:
        facts = facts_for() + [hsv.HostFact("app1", "10.9.9.8", key_line("dup"))]
        self.assert_refused(facts)

    def test_a_shared_address_is_refused(self) -> None:
        facts = facts_for()
        facts[1] = hsv.HostFact(facts[1].name, facts[0].address, facts[1].host_key)
        self.assert_refused(facts)

    def test_bad_host_keys_are_refused(self) -> None:
        good = key_line("x")
        rsa_shape = "ssh-rsa " + good.split(" ", 1)[1]
        short = "ssh-ed25519 " + base64.b64encode(b"\x00" * 10).decode()
        wrong_name = base64.b64encode(
            struct.pack(">I", 7) + b"ssh-rsa" + struct.pack(">I", 32) + b"k" * 32 + b"x" * 4
        ).decode()
        for bad in (
            rsa_shape,
            short,
            "ssh-ed25519 not*base64",
            good + " trailing",
            "ssh-ed25519 " + wrong_name,
            "",
        ):
            with self.subTest(bad=bad[:20]):
                facts = facts_for()
                facts[0] = hsv.HostFact(facts[0].name, facts[0].address, bad)
                self.assert_refused(facts)

    def test_bad_addresses_are_refused(self) -> None:
        for bad in ("10.0.0.300", "010.0.0.1", "Host Name", "-bad.example", "a b", "", "x" * 300):
            with self.subTest(bad=bad):
                facts = facts_for()
                facts[0] = hsv.HostFact(facts[0].name, bad, facts[0].host_key)
                self.assert_refused(facts)

    def test_bad_login_is_refused(self) -> None:
        self.assert_refused(facts_for(), login="Root User")

    def test_push_and_jump_must_name_a_host(self) -> None:
        self.assert_refused(facts_for(), push_names=("nope",))
        self.assert_refused(facts_for(), jump_name="nope")


class Loading(unittest.TestCase):
    def test_a_fact_with_extra_fields_is_refused_without_echoing_it(self) -> None:
        text = json.dumps(
            [{"name": "app1", "address": "1.2.3.4", "host_key": "k", "extra": "s3cret"}]
        )
        with self.assertRaises(hsv.HostSecretError) as caught:
            hsv.load_facts(text)
        self.assertNotIn("s3cret", str(caught.exception))

    def test_facts_round_trip(self) -> None:
        text = json.dumps([{"name": "app1", "address": "1.2.3.4", "host_key": key_line("a")}])
        self.assertEqual(hsv.load_facts(text), [hsv.HostFact("app1", "1.2.3.4", key_line("a"))])


class Drift(unittest.TestCase):
    def test_a_host_whose_committed_key_differs_is_named(self) -> None:
        facts = facts_for()
        committed = "# comment\n" + "\n".join(f"{f.name} {f.host_key}" for f in facts[1:]) + "\n"
        self.assertEqual(hsv.look_trust_drift(facts, committed), [facts[0].name])

    def test_matching_committed_file_has_no_drift(self) -> None:
        facts = facts_for()
        committed = "\n".join(f"{f.name} {f.host_key}" for f in facts) + "\n"
        self.assertEqual(hsv.look_trust_drift(facts, committed), [])


if __name__ == "__main__":
    unittest.main()
