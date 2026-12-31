"""The holder list names demo-1's slot Compose file, and only that file.

The host scan (tasks/_holder_scan.yml) refuses a secret-bearing file that no holder row names. The
broker writes /opt/branchleft/demo-1/compose.yml with variable references (never values), and the
content scan flags it, so demo1 refuses to release until a row names it. These tests require the
row to match that file and to leave its neighbours refused.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parent.parent.parent
SLOT_COMPOSE = "/opt/branchleft/demo-1/compose.yml"


def _holder_regex() -> re.Pattern[str]:
    raw = yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
    rows = raw["demo1_build_secret_holders"]
    alternation = "|".join(str(row["path_regex"]) for row in rows)
    return re.compile("^(?:" + alternation + r")\Z")


HOLDER = _holder_regex()


class SlotComposeIsListed(unittest.TestCase):
    def test_demo1_slot_compose_is_named(self) -> None:
        self.assertIsNotNone(HOLDER.match(SLOT_COMPOSE), SLOT_COMPOSE)

    def test_row_stays_narrow(self) -> None:
        self.assertIsNone(HOLDER.match(SLOT_COMPOSE + ".bak"))
        self.assertIsNone(HOLDER.match("/opt/branchleft/demo-1/image.env"))
        self.assertIsNone(HOLDER.match("/opt/branchleft/demo-2/compose.yml"))
        self.assertIsNone(HOLDER.match("/opt/branchleft/demo-10/compose.yml"))


if __name__ == "__main__":
    unittest.main()
