"""The failure unit: both controller units start it on failure, and the role installs it.

The tests read the real files. A control named here was shown red on a copy without the line and
green on the file as shipped.
"""

import unittest
from pathlib import Path
from typing import cast

from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
FILES = ROLE / "files"
VARS = ROLE / "vars" / "main.yml"
FAILED_UNIT = "provisioning-controller-failed.service"
SERVICES = ("provisioning-controller.service", "provisioning-controller-relay.service")


def role_values() -> dict[str, object]:
    return cast(dict[str, object], YAML(typ="safe").load(VARS.read_text(encoding="utf-8")))


class FailureUnitTest(unittest.TestCase):
    def test_each_controller_unit_names_the_failure_unit_under_unit(self) -> None:
        for name in SERVICES:
            with self.subTest(unit=name):
                text = (FILES / name).read_text(encoding="utf-8")
                unit_section = text.split("[Service]", 1)[0]
                self.assertIn(f"OnFailure={FAILED_UNIT}\n", unit_section)

    def test_the_failure_unit_exists_and_only_logs(self) -> None:
        text = (FILES / FAILED_UNIT).read_text(encoding="utf-8")
        self.assertIn(
            "ExecStart=/usr/bin/logger --priority user.err --tag provisioning-controller-failed ",
            text,
        )
        self.assertFalse(any(line.startswith("OnFailure=") for line in text.splitlines()))
        self.assertNotIn("LoadCredential=", text)

    def test_the_role_installs_the_failure_unit(self) -> None:
        values = role_values()
        self.assertEqual(values["provisioning_controller_host_failed_unit"], FAILED_UNIT)
        units = values["provisioning_controller_host_units"]
        if not isinstance(units, list):
            self.fail("provisioning_controller_host_units is not a list")
        self.assertIn("{{ provisioning_controller_host_failed_unit }}", units)


if __name__ == "__main__":
    unittest.main()
