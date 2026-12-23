"""Tests of the tenants-gateway row: its key, destinations and address, and micros1's far half.

The row is read from the role's own table, and the keys and destinations from the owner's file, so
each test holds the shipped values, not made-up ones. The templates are rendered with jinja2 in
strict mode, as the artifacts test renders them. No key is made or read: every key here is public.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path
from typing import cast

import jinja2
import yaml

ROLE = Path(__file__).resolve().parents[2]
ANSIBLE = ROLE.parents[1]
ROOT = ROLE.parents[2]
TEMPLATES = ROLE / "templates"

GATEWAY = "tenants-gateway"
DB_ROW = "tenants-db"
HOP_SOURCE = "10.20.1.210"
NOLOGIN = "/usr/sbin/nologin"
AUTH_KEYS = "/etc/ssh/branchleft-tenants-path/authorized_keys"
MADE_UP_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHRGw3jEXAMPLEonlyTESTdataXXXXXXXXXXXXXXX"
ADDRESS_PLAN = ROOT / "hetzner-host" / "addressPlan.ts"
RESERVED_BLOCK = re.compile(
    r"export const TENANTS_RESERVED_HOST_IPS = \{(?P<body>.*?)\} as const;", re.S
)
ADDRESS_ENTRY = re.compile(r"(?P<name>\w+):\s*'(?P<ip>\d{1,3}(?:\.\d{1,3}){3})'")


def _table() -> list[dict[str, object]]:
    document = yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
    rows = document["tenants_paths_targets"]
    if not isinstance(rows, list):
        raise TypeError("table-not-list")
    return [dict(row) for row in rows]


def _row(name: str) -> dict[str, object]:
    matches = [row for row in _table() if row["name"] == name]
    if len(matches) != 1:
        raise ValueError(name)
    return matches[0]


def _owner_edget() -> dict[str, object]:
    document = yaml.safe_load((ANSIBLE / "owner_vars" / "edget.yml").read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise TypeError("owner-file-not-mapping")
    return dict(document)


def _environment() -> jinja2.Environment:
    return jinja2.Environment(  # noqa: S701 - plain text, not HTML
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True, trim_blocks=True
    )


def _render(template: str, context: dict[str, object]) -> str:
    source = (TEMPLATES / template).read_text(encoding="utf-8")
    return _environment().from_string(source).render(context)


def _far_rows(rows: list[dict[str, object]], host: str) -> list[dict[str, object]]:
    """The rows the far half of a host writes: its own rows that hold a public key."""
    return [row for row in rows if row["far_host"] == host and row["public_key"]]


def _key_lines(rows: list[dict[str, object]], host: str) -> str:
    return _render(
        "authorized_keys.j2",
        {
            "tenants_paths_far_rows": _far_rows(rows, host),
            "tenants_paths_hop_source": HOP_SOURCE,
            "tenants_paths_nologin": NOLOGIN,
        },
    )


def _drop_in(rows: list[dict[str, object]], host: str) -> str:
    return _render(
        "sshd-drop-in.conf.j2",
        {
            "tenants_paths_user": "tenantspath",
            "tenants_paths_authorized_keys_file": AUTH_KEYS,
            "tenants_paths_far_rows": _far_rows(rows, host),
            "tenants_paths_nologin": NOLOGIN,
        },
    )


def _reserved_addresses() -> dict[str, str]:
    block = RESERVED_BLOCK.search(ADDRESS_PLAN.read_text(encoding="utf-8"))
    if block is None:
        raise ValueError("reserved-addresses-unreadable")
    return {entry["name"]: entry["ip"] for entry in ADDRESS_ENTRY.finditer(block["body"])}


def _controller_entry() -> dict[str, object]:
    entries = cast(list[dict[str, object]], _owner_edget()["ci_jump_keys"])
    controller = [entry for entry in entries if "destinations" in entry]
    if len(controller) != 1:
        raise ValueError("not-one-controller-entry")
    return controller[0]


class GatewayKey(unittest.TestCase):
    def test_the_row_key_is_the_edge_entry_key(self) -> None:
        self.assertEqual(_owner_edget()["edge_entry_key"], _row(GATEWAY)["public_key"])

    def test_the_row_key_is_the_controllers_ci_jump_entry(self) -> None:
        self.assertEqual(_controller_entry()["key"], _row(GATEWAY)["public_key"])

    def test_the_controller_destinations_are_exactly_the_three_tenants_hosts(self) -> None:
        destinations = cast(list[str], _controller_entry()["destinations"])
        self.assertEqual(["10.20.1.200", "10.20.1.201", "10.20.1.202"], sorted(destinations))


class GatewayAddress(unittest.TestCase):
    def test_the_row_address_is_micros1s_in_the_address_plan(self) -> None:
        self.assertEqual(_reserved_addresses()["micros1"], _row(GATEWAY)["address"])

    def test_the_row_forwards_only_its_port_on_its_address(self) -> None:
        row = _row(GATEWAY)
        self.assertEqual(("10.20.1.202", 8444), (row["address"], row["port"]))
        self.assertEqual("127.0.3.202", row["listen"])


class FarFilesAreHeldToTheirRows(unittest.TestCase):
    """One host's far files do not change when another host's row is added or removed."""

    def test_the_db_t1_files_are_the_same_with_and_without_the_gateway_row(self) -> None:
        db = _row(DB_ROW)
        db["public_key"] = MADE_UP_KEY
        gateway = _row(GATEWAY)
        self.assertEqual(_key_lines([db], "dbt1"), _key_lines([db, gateway], "dbt1"))
        self.assertEqual(_drop_in([db], "dbt1"), _drop_in([db, gateway], "dbt1"))

    def test_the_micros1_files_are_the_same_with_and_without_the_db_t1_row(self) -> None:
        db = _row(DB_ROW)
        db["public_key"] = MADE_UP_KEY
        gateway = _row(GATEWAY)
        self.assertEqual(_key_lines([gateway], "micros1"), _key_lines([db, gateway], "micros1"))
        self.assertEqual(_drop_in([gateway], "micros1"), _drop_in([db, gateway], "micros1"))


class MicrosFarHalf(unittest.TestCase):
    def setUp(self) -> None:
        self.rows = _table()

    def test_micros1_renders_exactly_one_key_line_for_this_row(self) -> None:
        lines = [
            text
            for text in _key_lines(self.rows, "micros1").splitlines()
            if text and not text.startswith("#")
        ]
        self.assertEqual(1, len(lines))
        self.assertIn('permitopen="10.20.1.202:8444"', lines[0])
        self.assertIn(cast(str, _row(GATEWAY)["public_key"]).split(" ")[1], lines[0])

    def test_the_micros1_drop_in_permits_10_20_1_202_8444_only(self) -> None:
        text = _drop_in(self.rows, "micros1")
        self.assertIn("PermitOpen 10.20.1.202:8444\n", text)
        self.assertEqual(1, len(re.findall(r"^\s*PermitOpen\s", text, re.M)))
        self.assertIn("ForceCommand /usr/sbin/nologin", text)


if __name__ == "__main__":
    unittest.main()
