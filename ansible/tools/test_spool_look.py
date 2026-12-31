"""Tests for the two ops1 facts behind the owner's spool and drain settings.

`drain-token-hash` prints only the SHA-256 of appt1's drain token, never the token; a token file
that is not exactly 64 lower-case hex digits with no line end is `malformed`. `spool-alias-block`
prints the name of each candidate private block and whether a non-default route of the main table
overlaps it; no address of the host is printed.

The sabotage case: a stand-in that returns the token where its hash belongs is printed by the
check, so the no-token assertion goes red; the real read is green.
"""

from __future__ import annotations

import hashlib
import ipaddress
import secrets
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from unittest import mock

import host_look as look

RUNNER_MUST_NOT_RUN = "a fact or file check must not start a command"


def _no_command(argv: Sequence[str], timeout: int) -> tuple[int, str]:
    raise AssertionError(RUNNER_MUST_NOT_RUN)


def _hex_le(address: str) -> str:
    """The kernel's /proc/net/route word for an IPv4 address: its bytes as a little-endian value."""
    return f"{int.from_bytes(ipaddress.IPv4Address(address).packed, 'little'):08X}"


def _route(dest: str, mask: str, flags: str = "0003") -> str:
    return "\t".join(
        ["eth0", _hex_le(dest), "00000000", flags, "0", "0", "0", _hex_le(mask), "0", "0", "0"]
    )


ROUTE_HEADER = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT"
DEFAULT_ROUTE = "\t".join(
    ["eth0", "00000000", "0101A8C0", "0003", "0", "0", "0", "00000000", "0", "0", "0"]
)


class _RoutesFiles(look.Files):
    """Files whose one fact, the route tables, is the text the test gives."""

    def __init__(self, v4_text: str) -> None:
        super().__init__()
        self._v4_text = v4_text

    def fact(self, name: str) -> look.Raw:
        if name != "routes":
            return super().fact(name)
        return look.Raw(0, ("ok", self._v4_text, "absent", ""))


def _alias_output(*rows: str) -> str:
    text = "\n".join([ROUTE_HEADER, *rows]) + "\n"
    return look.run_check("spool-alias-block", _no_command, _RoutesFiles(text))


def _fields(text: str) -> dict[str, str]:
    return dict(line.split(": ", 1) for line in text.splitlines() if ": " in line)


class CandidateTests(unittest.TestCase):
    def test_each_candidate_is_private_and_clear_of_the_reserved_blocks(self) -> None:
        reserved = [
            ipaddress.IPv4Network("10.20.0.0/16"),
            ipaddress.IPv4Network("172.16.0.0/12"),
            ipaddress.IPv4Network("192.168.0.0/16"),
        ]
        for block in look.SPOOL_ALIAS_CANDIDATES:
            with self.subTest(block=block):
                network = ipaddress.IPv4Network(block)
                self.assertTrue(network.is_private)
                self.assertTrue(network.subnet_of(ipaddress.IPv4Network("10.0.0.0/8")))
                for other in reserved:
                    self.assertFalse(network.overlaps(other))

    def test_the_candidates_do_not_overlap_each_other(self) -> None:
        nets = [ipaddress.IPv4Network(b) for b in look.SPOOL_ALIAS_CANDIDATES]
        for i, first in enumerate(nets):
            for second in nets[i + 1 :]:
                self.assertFalse(first.overlaps(second))


class RouteParseTests(unittest.TestCase):
    def test_a_default_route_and_a_down_route_are_not_destinations(self) -> None:
        text = "\n".join(
            [
                ROUTE_HEADER,
                DEFAULT_ROUTE,
                _route("10.21.0.0", "255.255.255.0", flags="0002"),
            ]
        )
        self.assertEqual(look._v4_destinations(text), [])

    def test_a_route_is_read_as_its_network(self) -> None:
        text = "\n".join([ROUTE_HEADER, _route("172.17.0.0", "255.255.0.0")])
        self.assertEqual(look._v4_destinations(text), [ipaddress.IPv4Network("172.17.0.0/16")])


class SpoolAliasTests(unittest.TestCase):
    def test_a_route_inside_a_candidate_collides_and_the_others_are_clear(self) -> None:
        got = _fields(_alias_output(_route("10.21.0.0", "255.255.255.0")))
        self.assertEqual(got["spool_alias_routes_status"], "ok")
        self.assertEqual(got["spool_alias_candidate_1"], "collides")
        self.assertEqual(got["spool_alias_candidate_2"], "clear")
        self.assertEqual(got["spool_alias_candidate_3"], "clear")

    def test_a_wide_route_that_covers_a_candidate_collides(self) -> None:
        got = _fields(_alias_output(_route("10.0.0.0", "255.0.0.0")))
        self.assertEqual(got["spool_alias_candidate_1"], "collides")

    def test_a_route_beside_the_candidates_is_clear(self) -> None:
        got = _fields(_alias_output(DEFAULT_ROUTE, _route("10.0.0.0", "255.255.0.0")))
        for index in range(1, len(look.SPOOL_ALIAS_CANDIDATES) + 1):
            self.assertEqual(got[f"spool_alias_candidate_{index}"], "clear")

    def test_no_host_address_is_printed(self) -> None:
        text = _alias_output(
            DEFAULT_ROUTE,
            _route("172.17.0.0", "255.255.0.0"),
            _route("10.0.0.0", "255.255.0.0"),
        )
        for plant in ("172.17.0.0", "10.0.0.0", "1.1.168.192"):
            self.assertNotIn(plant, text)

    def test_an_unreadable_route_table_is_unknown_for_every_candidate(self) -> None:
        class Unreadable(look.Files):
            def fact(self, name: str) -> look.Raw:
                return look.Raw(0, ("unreadable", "", "absent", ""))

        got = _fields(look.run_check("spool-alias-block", _no_command, Unreadable()))
        self.assertEqual(got["spool_alias_routes_status"], "unreadable")
        for index in range(1, len(look.SPOOL_ALIAS_CANDIDATES) + 1):
            self.assertEqual(got[f"spool_alias_candidate_{index}"], "unknown")


class DrainTokenTests(unittest.TestCase):
    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.dir = Path(self._dir.name)
        self.token = secrets.token_hex(32)
        self.expected = hashlib.sha256(self.token.encode("ascii")).hexdigest()

    def tearDown(self) -> None:
        self._dir.cleanup()

    def _check(self, path: Path) -> str:
        with mock.patch.dict(look.DRAIN_TOKEN_FILES, {"appt1": str(path)}):
            return look.run_check("drain-token-hash", _no_command, look.Files())

    def test_a_good_token_prints_its_hash_and_never_the_token(self) -> None:
        path = self.dir / "appt1"
        path.write_bytes(self.token.encode("ascii"))
        text = self._check(path)
        got = _fields(text)
        self.assertEqual(got["drain_token_appt1_status"], "ok")
        self.assertEqual(got["drain_token_appt1_sha256"], self.expected)
        self.assertNotIn(self.token, text)

    def test_a_token_with_a_line_end_is_malformed_and_has_no_hash(self) -> None:
        path = self.dir / "appt1"
        path.write_bytes(self.token.encode("ascii") + b"\n")
        got = _fields(self._check(path))
        self.assertEqual(got["drain_token_appt1_status"], "malformed")
        self.assertNotIn("drain_token_appt1_sha256", got)

    def test_an_upper_case_token_is_malformed(self) -> None:
        path = self.dir / "appt1"
        path.write_bytes(self.token.upper().encode("ascii"))
        self.assertEqual(_fields(self._check(path))["drain_token_appt1_status"], "malformed")

    def test_an_absent_file_is_absent(self) -> None:
        got = _fields(self._check(self.dir / "missing"))
        self.assertEqual(got["drain_token_appt1_status"], "absent")

    def test_a_link_is_not_followed_and_is_not_regular(self) -> None:
        real = self.dir / "real"
        real.write_bytes(self.token.encode("ascii"))
        link = self.dir / "appt1"
        link.symlink_to(real)
        text = self._check(link)
        self.assertEqual(_fields(text)["drain_token_appt1_status"], "not-regular")
        self.assertNotIn(self.token, text)

    def test_sabotage_a_token_printed_in_place_of_its_hash_is_caught(self) -> None:
        # Red: a stand-in that hands the token to the formatter prints it, and the printed line
        # is shaped like a hash (64 hex digits), so the schema would accept it. This is the leak
        # the no-token assertion guards against.
        path = self.dir / "appt1"
        path.write_bytes(self.token.encode("ascii"))

        token = self.token

        class Leaky(look.Files):
            def drain_token_hash(self, slug: str) -> look.Raw:
                return look.Raw(0, ("ok", token))

        with mock.patch.dict(look.DRAIN_TOKEN_FILES, {"appt1": str(path)}):
            red = look.run_check("drain-token-hash", _no_command, Leaky())
        self.assertIn(self.token, red, "red: the leak prints the token")
        # Green: the real read prints the hash and not the token.
        green = self._check(path)
        self.assertNotIn(self.token, green)
        self.assertEqual(_fields(green)["drain_token_appt1_sha256"], self.expected)


class DrainTokenSlugTests(unittest.TestCase):
    def test_demo1_drain_token_is_read_and_its_hash_printed(self) -> None:
        # demo1 seeds its hash from this print (the README's owner step), so its token must be
        # named.
        self.assertIn("demo1", look.DRAIN_TOKEN_FILES)
        self.assertEqual(
            look.DRAIN_TOKEN_FILES["demo1"],
            "/etc/branchleft/mail-collector/drain-tokens/demo1",
        )


if __name__ == "__main__":
    unittest.main()
