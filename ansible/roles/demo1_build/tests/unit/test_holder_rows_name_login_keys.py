"""The holder list names the login keys demo1's own roles write, so the host scan accepts them.

The host scan (tasks/_holder_scan.yml) refuses an authorized_keys file that no holder row names.
demo1 applies two roles that write one: host_look (the look account's only key, under /home) and
export_bundler (the restricted entry account's key, under /etc/ssh). A first apply writes both, and
the next run's scan then refuses the host, so the apply cannot pass twice.

These tests take the paths from the roles' own variables, build the holder regex the way
vars/main.yml does (an anchored alternation of every row's path_regex), and require each path to
match a row. They also require the row to stay narrow: a neighbouring file is still refused.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parent.parent.parent
ROLES = ROLE.parent


NOT_A_MAPPING = "a role's vars file is not a mapping"
NOT_A_STRING = "the variable is not a string"
NOT_A_LIST = "the holder list is not a list"


def _vars(role: str) -> dict[str, object]:
    """One role's vars file.

    Raises:
        TypeError: the file is not a mapping.
    """
    raw = yaml.safe_load((ROLES / role / "vars" / "main.yml").read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError(NOT_A_MAPPING)
    return raw


def _text(role: str, name: str) -> str:
    """A string variable of a role's vars.

    Raises:
        TypeError: the variable is not a string.
    """
    value = _vars(role)[name]
    if not isinstance(value, str):
        raise TypeError(NOT_A_STRING)
    return value


def _holder_regex() -> re.Pattern[str]:
    """The holder regex, built the way vars/main.yml builds it.

    Raises:
        TypeError: the holder list is not a list.
    """
    rows = _vars("demo1_build")["demo1_build_secret_holders"]
    if not isinstance(rows, list):
        raise TypeError(NOT_A_LIST)
    alternation = "|".join(str(row["path_regex"]) for row in rows)
    return re.compile("^(?:" + alternation + r")\Z")


HOLDER = _holder_regex()
LOOK_KEY = "/home/" + _text("host_look", "host_look_user") + "/.ssh/authorized_keys"
EXPORT_ENTRY_KEY = _text("export_bundler", "export_bundler_entry_authorized_keys_path")


class LoginKeysAreListed(unittest.TestCase):
    def test_host_look_account_key_is_named(self) -> None:
        self.assertIsNotNone(HOLDER.match(LOOK_KEY), LOOK_KEY)

    def test_export_entry_account_key_is_named(self) -> None:
        self.assertIsNotNone(HOLDER.match(EXPORT_ENTRY_KEY), EXPORT_ENTRY_KEY)

    def test_rows_stay_narrow(self) -> None:
        self.assertIsNone(HOLDER.match(LOOK_KEY + ".bak"))
        self.assertIsNone(HOLDER.match("/etc/ssh/branchleft-export-entry/authorized_keys.old"))
        self.assertIsNone(HOLDER.match("/home/ansible-look/.ssh/id_ed25519"))


if __name__ == "__main__":
    unittest.main()
