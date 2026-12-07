"""The file the role takes a delivered DNS value from is the one pull_trigger writes it to.

The two roles may not import each other, so the path is written in both; this holds them equal.
"""

import re
import unittest
from pathlib import Path

ROLES = Path(__file__).resolve().parents[3]
ROLE_VARS = ROLES / "demo1_build" / "vars" / "main.yml"
PROGRAM = ROLES / "pull_trigger" / "files" / "pull_trigger.py"


def only(pattern: str, path: Path) -> str:
    """Return the one match of the pattern's group in the file.

    Raises:
        AssertionError: The file holds none, or more than one.
    """
    found: list[str] = re.findall(pattern, path.read_text(encoding="utf-8"), re.M)
    if len(found) != 1:
        msg = f"{path.name} holds {len(found)} matches of {pattern}"
        raise AssertionError(msg)
    return found[0]


class DeliveredFileTests(unittest.TestCase):
    """The path in the role is the program's directory and a name on its list."""

    def test_the_role_reads_where_the_program_writes(self) -> None:
        directory = only(r'^DELIVERY_DIR: Final = Path\("([^"]+)"\)$', PROGRAM)
        name = only(r'^DELIVERY_NAMES: Final = frozenset\(\{"([^"]+)"\}\)$', PROGRAM)
        delivered = only(r"^demo1_build_dns_delivered_file: (\S+)$", ROLE_VARS)
        self.assertEqual(f"{directory}/{name}", delivered)


if __name__ == "__main__":
    unittest.main()
