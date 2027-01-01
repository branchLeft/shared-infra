"""Unit tests for the front door's trial sign-in settings.

With control_plane_break_glass_enabled on, the front door is given the trial zone and a copy of
the break-glass private key it signs trial sign-in links with. The copy is root's, readable by the
image user's group, mounted as a compose secret, and written before the secret-file check. Off, the
copy is empty and neither setting is in the interpolation file, so the front door offers no sign-in.
"""

import unittest
from pathlib import Path
from typing import cast

from ansible_values import ansible_value
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
REPO = ROLE.parents[2]
STACK = REPO / "hetzner" / "control-plane" / "stack"
OWNER = REPO / "ansible" / "owner_vars" / "ops1.yml"
WRITE_ENV = "Write the stack's interpolation file from whether the provisioning API is enabled"
MAKE_KEY = "Make the break-glass key and publish its public half, when the switch is on"
COPY_KEY = "Copy the break-glass key to where the front door reads it"
EMPTY_KEY = "Leave the front door's sign-in key empty while the switch is off"
FILE_CHECK = "Look at each file the stack's compose file names as a secret"
MOUNT = "frontdoor-trial-sign-in-key"
HOST_FILE = "/etc/branchleft/control-plane/frontdoor-trial-sign-in-key"
ZONE = "trypublicpress.co.uk"

Task = dict[str, object]


def _load(path: Path) -> object:
    return YAML(typ="safe").load(path.read_text(encoding="utf-8"))


def _tasks() -> list[Task]:
    return cast("list[Task]", _load(ROLE / "tasks" / "main.yml"))


def _task(name: str) -> Task:
    found = [t for t in _tasks() if t.get("name") == name]
    if len(found) != 1:
        message = f"{len(found)} tasks named {name!r}"
        raise AssertionError(message)
    return found[0]


def _vars() -> dict[str, object]:
    return cast("dict[str, object]", _load(ROLE / "vars" / "main.yml"))


def _render(*, enabled: bool, zone: str = ZONE) -> str:
    copy = cast("dict[str, object]", _task(WRITE_ENV)["ansible.builtin.copy"])
    values: dict[str, object] = {
        "control_plane_project_env_enabled": _vars()["control_plane_project_env_enabled"],
        "control_plane_project_env_disabled": _vars()["control_plane_project_env_disabled"],
        "control_plane_provisioning_enabled": False,
        "control_plane_portal_alpha_owner_subject": "",
        "control_plane_lifecycle_sealed_owner_email": "sealed@example.invalid",
        "control_plane_lifecycle_owner_email_pattern": _vars()[
            "control_plane_lifecycle_owner_email_pattern"
        ],
        "control_plane_frontdoor_problem_email": "owner@example.invalid",
        "control_plane_break_glass_enabled": enabled,
        "control_plane_lifecycle_estate": {"zones": {"demoZone": zone}},
    }
    return str(ansible_value(str(copy["content"]), values))


class FrontDoorTrialSignInTests(unittest.TestCase):
    def test_the_front_door_takes_both_settings_from_the_env_file(self) -> None:
        compose = cast("dict[str, dict[str, Task]]", _load(STACK / "compose.yml"))
        front = compose["services"]["frontdoor"]
        environment = cast("dict[str, str]", front["environment"])
        self.assertEqual(environment["FRONTDOOR_TRIAL_ZONE"], "${FRONTDOOR_TRIAL_ZONE:-}")
        self.assertEqual(
            environment["FRONTDOOR_TRIAL_SIGN_IN_KEY_FILE"],
            "${FRONTDOOR_TRIAL_SIGN_IN_KEY_FILE:-}",
        )
        self.assertIn(MOUNT, cast("list[str]", front["secrets"]))
        self.assertEqual(compose["secrets"][MOUNT]["file"], HOST_FILE)

    def test_no_other_service_mounts_the_sign_in_key(self) -> None:
        compose = cast("dict[str, dict[str, Task]]", _load(STACK / "compose.yml"))
        holders = [
            name
            for name, service in compose["services"].items()
            if MOUNT in cast("list[str]", service.get("secrets", []))
        ]
        self.assertEqual(holders, ["frontdoor"])

    def test_on_the_env_file_names_the_zone_and_the_mounted_key(self) -> None:
        lines = _render(enabled=True).splitlines()
        self.assertIn(f"FRONTDOOR_TRIAL_ZONE={ZONE}", lines)
        self.assertIn(f"FRONTDOOR_TRIAL_SIGN_IN_KEY_FILE=/run/secrets/{MOUNT}", lines)
        self.assertIn("FRONTDOOR_PROBLEM_EMAIL=owner@example.invalid", lines)
        self.assertIn("PORTAL_ALPHA_OWNER_ADDRESS=sealed@example.invalid", lines)

    def test_off_or_with_no_zone_neither_setting_is_written(self) -> None:
        for rendered in (_render(enabled=False), _render(enabled=True, zone="")):
            self.assertNotIn("FRONTDOOR_TRIAL_", rendered)

    def test_on_the_copy_is_made_on_the_host_for_the_image_group_and_never_shown(self) -> None:
        task = _task(COPY_KEY)
        copy = cast("Task", task["ansible.builtin.copy"])
        self.assertEqual(copy["src"], "{{ control_plane_break_glass_key_dir }}/key.pem")
        self.assertIs(copy["remote_src"], True)
        self.assertEqual(copy["dest"], "{{ control_plane_frontdoor_trial_key_file }}")
        self.assertEqual(copy["owner"], "root")
        self.assertEqual(copy["group"], "{{ control_plane_frontdoor_credential_gid | string }}")
        self.assertEqual(copy["mode"], "{{ control_plane_frontdoor_credential_mode }}")
        self.assertIs(task["no_log"], True)
        self.assertIs(task["diff"], False)
        self.assertIn("control_plane_break_glass_enabled | bool", cast("list[str]", task["when"]))
        self.assertEqual(_vars()["control_plane_frontdoor_trial_key_file"], HOST_FILE)

    def test_off_the_file_is_written_empty_so_the_mount_never_meets_a_missing_one(self) -> None:
        task = _task(EMPTY_KEY)
        copy = cast("Task", task["ansible.builtin.copy"])
        self.assertEqual(copy["content"], "")
        self.assertEqual(copy["dest"], "{{ control_plane_frontdoor_trial_key_file }}")
        self.assertEqual(task["when"], "not (control_plane_break_glass_enabled | bool)")

    def test_the_key_is_made_and_copied_before_the_secret_file_check(self) -> None:
        names = [t.get("name") for t in _tasks()]
        check = names.index(FILE_CHECK)
        self.assertLess(names.index(MAKE_KEY), names.index(COPY_KEY))
        self.assertLess(names.index(COPY_KEY), check)
        self.assertLess(names.index(EMPTY_KEY), check)

    def test_ops1_states_the_switch_and_leaves_it_off(self) -> None:
        owner = cast("dict[str, object]", _load(OWNER))
        self.assertIs(owner["control_plane_break_glass_enabled"], False)


if __name__ == "__main__":
    unittest.main()
