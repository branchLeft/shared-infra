"""What the table gives access to, held to a short list, and the tenants-db row's two ends.

Every row of the table lets a key on ops1 open one port of a private host. The list below says
which: a row, an address, a port or a key that is not in it is access nobody has agreed to. The
rows are read from the role's own table and the jump host's keys from the owner's file, so each
test holds the shipped values. Every key here is public.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path
from typing import Final, cast

import jinja2
import yaml

ROLE = Path(__file__).resolve().parents[2]
ANSIBLE = ROLE.parents[1]
ROOT = ROLE.parents[2]

NEW_ACCESS: Final = (
    "new access: the owner's merge. The table opens something this list does not hold. Add it "
    "here in the same change, and say in its pull request that the owner merges it"
)
DATABASE_KEY: Final = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGCJUjnkV/bjV0StsiV0+pyxHn5cPrnZSwX/gtdWrmPU"
)
CONTROLLER_KEY: Final = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH4BMWTrLt4jaXNkHrNI6ELNNRRBbUzK5TpuWOSinHMU"
)
# One entry per row: the host, the address and port the key opens there, and the key.
AGREED: Final[dict[str, tuple[str, str, int, str]]] = {
    "tenants-db": ("dbt1", "10.20.1.200", 3306, DATABASE_KEY),
    "tenants-gateway": ("micros1", "10.20.1.202", 8444, CONTROLLER_KEY),
}

Row = dict[str, object]


def _mapping(path: Path) -> Row:
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise TypeError(path.name)
    return dict(document)


def _table() -> list[Row]:
    rows = cast(list[Row], _mapping(ROLE / "vars" / "main.yml")["tenants_paths_targets"])
    return [dict(row) for row in rows]


def _database(rows: list[Row]) -> Row:
    return next(row for row in rows if row["name"] == "tenants-db")


def _not_agreed(rows: list[Row]) -> list[str]:
    """The names of the rows that open something the list does not hold. A row with no key opens
    nothing, so an empty key is always agreed."""
    found = []
    for row in rows:
        name = str(row["name"])
        opens = (row["far_host"], row["address"], row["port"])
        agreed = AGREED.get(name)
        if agreed is None or opens != agreed[:3] or row["public_key"] not in ("", agreed[3]):
            found.append(name)
    return found


class TheTableOpensOnlyWhatIsAgreed(unittest.TestCase):
    def test_the_shipped_table_opens_only_what_the_list_holds(self) -> None:
        self.assertEqual([], _not_agreed(_table()), NEW_ACCESS)

    def test_the_list_holds_no_row_that_is_gone(self) -> None:
        self.assertEqual(sorted(AGREED), sorted(str(row["name"]) for row in _table()))

    def test_a_row_with_its_key_taken_out_is_agreed(self) -> None:
        rows = _table()
        _database(rows)["public_key"] = ""
        self.assertEqual([], _not_agreed(rows))

    def test_a_new_row_is_named(self) -> None:
        rows = _table()
        rows.append({**_database(rows), "name": "another"})
        self.assertEqual(["another"], _not_agreed(rows))

    def test_another_host_address_port_or_key_is_named(self) -> None:
        for field, value in (
            ("far_host", "appt1"),
            ("address", "10.20.1.201"),
            ("port", 33060),
            ("public_key", CONTROLLER_KEY),
        ):
            with self.subTest(field=field):
                rows = _table()
                _database(rows)[field] = value
                self.assertEqual(["tenants-db"], _not_agreed(rows))


class TheDatabaseRowsTwoEnds(unittest.TestCase):
    def setUp(self) -> None:
        self.row = _database(_table())

    def test_the_jump_host_lets_the_key_through_to_db_t1_and_nowhere_else(self) -> None:
        entries = cast(list[Row], _mapping(ANSIBLE / "owner_vars" / "edget.yml")["ci_jump_keys"])
        mine = [entry for entry in entries if entry["key"] == DATABASE_KEY]
        # A row whose key is taken out is closed at both ends: the jump host's line goes with it.
        wanted = [[self.row["address"]]] if self.row["public_key"] else []
        self.assertEqual(wanted, [entry.get("destinations") for entry in mine])

    def test_the_address_is_db_t1s_in_the_address_plan(self) -> None:
        plan = (ROOT / "hetzner-host" / "addressPlan.ts").read_text(encoding="utf-8")
        found = re.findall(r"\bdbT1:\s*'(\d{1,3}(?:\.\d{1,3}){3})'", plan)
        self.assertEqual([self.row["address"]], found)

    def test_db_t1_gets_one_key_line_for_the_database_port_and_no_command(self) -> None:
        template = (ROLE / "templates" / "authorized_keys.j2").read_text(encoding="utf-8")
        environment = jinja2.Environment(  # noqa: S701 - plain text, not HTML
            undefined=jinja2.StrictUndefined, keep_trailing_newline=True, trim_blocks=True
        )
        text = environment.from_string(template).render(
            tenants_paths_far_rows=[{**self.row, "public_key": DATABASE_KEY}],
            tenants_paths_hop_source="10.20.1.210",
            tenants_paths_nologin="/usr/sbin/nologin",
        )
        lines = [line for line in text.splitlines() if line and not line.startswith("#")]
        self.assertEqual(1, len(lines))
        for part in (
            "restrict,port-forwarding,",
            'permitopen="10.20.1.200:3306"',
            'from="10.20.1.210"',
            'command="/usr/sbin/nologin"',
            DATABASE_KEY,
        ):
            self.assertIn(part, lines[0])
        self.assertEqual(1, lines[0].count("permitopen="))


if __name__ == "__main__":
    unittest.main()
