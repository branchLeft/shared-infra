"""Unit tests for FRONTDOOR_DEMO_ZONE, the front door's demo zone.

The front door refuses to start without this value. It is the zone BROKER_DEMO_ZONE holds in the
broker's env template, so the stack's interpolation file (.env) carries it from that template, and
compose.yml passes it to the frontdoor service. The value is not secret. The write task's content is
templated by Ansible itself (ansible_value), never compared as written.
"""

import re
import unittest
from pathlib import Path
from typing import cast

from ansible_values import ansible_value
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
REPO = ROLE.parents[2]
STACK = REPO / "hetzner" / "control-plane" / "stack"
BROKER_ENV = REPO / "ansible" / "roles" / "broker_deploy" / "templates" / "broker.env.j2"
WRITE_ENV = "Write the stack's interpolation file from whether the provisioning API is enabled"
ZONE = "trypublicpress.co.uk"
ZONE_LINE = f"FRONTDOOR_DEMO_ZONE={ZONE}\n"
# The same pattern vars/main.yml applies to the broker env text for the demo zone.
DEMO_ZONE_PATTERN = r"(?m)(?<=^BROKER_DEMO_ZONE=)[A-Za-z0-9.-]+"


def _load(path: Path) -> object:
    return YAML(typ="safe").load(path.read_text(encoding="utf-8"))


def _write_content() -> str:
    tasks = cast(list[dict[str, object]], _load(ROLE / "tasks" / "main.yml"))
    for task in tasks:
        if task.get("name") == WRITE_ENV:
            copy = cast(dict[str, object], task["ansible.builtin.copy"])
            return str(copy["content"])
    message = f"no task named {WRITE_ENV!r}"
    raise AssertionError(message)


def _vars() -> dict[str, object]:
    return cast(dict[str, object], _load(ROLE / "vars" / "main.yml"))


def _render(zone: str, problem_email: str = "") -> str:
    values: dict[str, object] = {
        "control_plane_project_env_enabled": _vars()["control_plane_project_env_enabled"],
        "control_plane_project_env_disabled": _vars()["control_plane_project_env_disabled"],
        "control_plane_provisioning_enabled": False,
        "control_plane_portal_alpha_owner_subject": "",
        "control_plane_lifecycle_owner_email_pattern": _vars()[
            "control_plane_lifecycle_owner_email_pattern"
        ],
        "control_plane_frontdoor_problem_email": problem_email,
        "control_plane_lifecycle_estate": {"zones": {"demoZone": zone}},
    }
    return str(ansible_value(_write_content(), values))


class FrontDoorDemoZoneTests(unittest.TestCase):
    def test_the_compose_file_passes_the_zone_to_the_front_door_from_the_env_file(self) -> None:
        compose = cast(dict[str, object], _load(STACK / "compose.yml"))
        services = cast(dict[str, dict[str, object]], compose["services"])
        environment = cast(dict[str, str], services["frontdoor"]["environment"])
        self.assertEqual(environment["FRONTDOOR_DEMO_ZONE"], "${FRONTDOOR_DEMO_ZONE:-}")

    def test_the_zone_is_the_one_the_broker_env_template_holds(self) -> None:
        broker_env = BROKER_ENV.read_text(encoding="utf-8")
        match = re.search(DEMO_ZONE_PATTERN, broker_env)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(0) if match else "", ZONE)

    def test_the_env_file_carries_the_zone_as_its_own_line(self) -> None:
        rendered = _render(ZONE)
        self.assertEqual(rendered.count("FRONTDOOR_DEMO_ZONE="), 1)
        self.assertIn(ZONE_LINE, rendered)
        self.assertTrue(rendered.endswith(ZONE_LINE))

    def test_an_empty_zone_writes_no_line(self) -> None:
        self.assertNotIn("FRONTDOOR_DEMO_ZONE", _render(""))

    def test_the_zone_and_the_problem_address_are_on_separate_lines(self) -> None:
        rendered = _render(ZONE, "owner@example.invalid")
        self.assertEqual(
            rendered.splitlines()[-2:],
            [f"FRONTDOOR_DEMO_ZONE={ZONE}", "FRONTDOOR_PROBLEM_EMAIL=owner@example.invalid"],
        )


if __name__ == "__main__":
    unittest.main()
