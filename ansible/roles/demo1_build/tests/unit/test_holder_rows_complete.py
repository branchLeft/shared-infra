"""Every holder row says where the file is, who holds it, what it reaches and what a copy is worth."""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parent.parent.parent
FIELDS = ("name", "path_regex", "owner", "mode", "reaches", "off_host")
NOT_ROWS = "the holder list is not a list of mappings"


def _rows() -> list[dict[str, object]]:
    """The holder rows.

    Raises:
        TypeError: they are not a list of mappings.
    """
    raw = yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
    rows = raw["demo1_build_secret_holders"]
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise TypeError(NOT_ROWS)
    return rows


class RowsAreComplete(unittest.TestCase):
    def test_every_row_fills_every_field(self) -> None:
        for row in _rows():
            for field in FIELDS:
                with self.subTest(row=row.get("name"), field=field):
                    self.assertTrue(str(row.get(field) or "").strip())


if __name__ == "__main__":
    unittest.main()
