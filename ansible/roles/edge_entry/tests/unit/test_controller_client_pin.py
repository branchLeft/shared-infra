"""The scenario runs the controller release the controller's host is pinned to, and no other.

The scenario proves that release's client against this role. Its copy of the pin is in
molecule/default/molecule.yml; the pin itself is in the host's owner values. A pin moved in one
place alone fails here, and moving the copy runs the scenario against the new release.
"""

import unittest
from pathlib import Path
from typing import cast

from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
SCENARIO = ROLE / "molecule" / "default" / "molecule.yml"
OWNER_VALUES = ROLE.parents[1] / "owner_vars" / "ops1.yml"
HOST_PREFIX = "provisioning_controller_host_"


def load(path: Path) -> dict[str, object]:
    return cast(dict[str, object], YAML(typ="safe").load(path.read_text(encoding="utf-8")))


def scenario_values() -> dict[str, object]:
    provisioner = cast(dict[str, dict[str, dict[str, object]]], load(SCENARIO)["provisioner"])
    return cast(dict[str, object], provisioner["inventory"]["group_vars"]["all"])


class ControllerClientPinTests(unittest.TestCase):
    def test_the_scenario_runs_the_release_the_host_is_pinned_to(self) -> None:
        scenario, host = scenario_values(), load(OWNER_VALUES)
        for name in ("bundle_url", "bundle_sha256"):
            with self.subTest(name=name):
                pinned = host[f"{HOST_PREFIX}{name}"]
                self.assertTrue(pinned)
                self.assertEqual(scenario[f"scenario_{name}"], pinned)


if __name__ == "__main__":
    unittest.main()
