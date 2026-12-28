"""The demo bindings switch lives in defaults/, where an owner's vars_files can set it.

A role's vars/ outranks the play's vars_files, so a switch defined in vars/ cannot be turned on from
the owner's file (ops1.yml loads owner_vars that way). The switch is defined in defaults/ and
nowhere in vars/.

Sabotage: move the definition back into vars/main.yml; test_the_switch_has_one_home goes red.
"""

import unittest
from pathlib import Path
from typing import cast

from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
SWITCH = "control_plane_lifecycle_demo_bindings_enabled"


def keys(path: Path) -> dict[str, object]:
    return cast(dict[str, object], YAML(typ="safe").load(path.read_text(encoding="utf-8")))


class BindingsSwitchHomeTests(unittest.TestCase):
    def test_the_switch_is_defined_in_defaults(self) -> None:
        self.assertIn(SWITCH, keys(ROLE / "defaults" / "main.yml"))

    def test_the_switch_has_one_home(self) -> None:
        self.assertNotIn(SWITCH, keys(ROLE / "vars" / "main.yml"))


if __name__ == "__main__":
    unittest.main()
