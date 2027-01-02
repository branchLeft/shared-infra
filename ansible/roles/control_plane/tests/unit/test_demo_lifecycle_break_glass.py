"""Unit tests for the break-glass public key the demo lifecycle worker reads.

Sign-in links from the trial mail are opened with a break-glass key. The worker checks them with the
PUBLIC half only, which the program reads from the file named by
LIFECYCLE_BREAK_GLASS_PUBLIC_KEY_FILE.
Without that setting the worker never reads the key, so a sign-in link opens nothing.

The wiring: while control_plane_break_glass_enabled is on, the role copies the public half into a
directory of the worker's own, the environment file names the copy at the path the unit mounts, and
the unit mounts that directory read only. The directory always exists (empty while the switch is
off),
so the unit's mount never fails. Off, the environment file names no key at all.

The texts are tested as written in vars/main.yml and tasks/, never as a rendered copy of the shipped
switch alone.
"""

import unittest

from sink_support import (
    MAIN_TASKS,
    _args,
    _mapping,
    _named,
    _resolved_vars,
    _tasks,
    _text,
    _written,
)
from test_demo_lifecycle_arrival import _ansible, _render
from test_demo_lifecycle_worker import _derived_estate

WORKER_TASKS = MAIN_TASKS.parent / "_demo_lifecycle_worker.yml"
UNIT = MAIN_TASKS.parent.parent / "files" / "branchleft-demo-lifecycle.service"
ENV_TASK = "Write the demo lifecycle worker's environment file from its three inputs"
PUBLISH_TASK = "Copy the break-glass public key for the worker, only while the switch is on"
SETTING = "LIFECYCLE_BREAK_GLASS_PUBLIC_KEY_FILE"
MOUNT_PATH = "/run/lifecycle/break-glass"
HOST_DIR = "/etc/branchleft/demo-lifecycle/break-glass"


class BreakGlassEnvTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = str(_written("control_plane_lifecycle_break_glass_env_text"))

    def test_enabled_names_the_setting_at_the_mounted_public_key(self) -> None:
        rendered = _render(
            self.text,
            {
                "control_plane_break_glass_enabled": True,
                "control_plane_lifecycle_break_glass_path": MOUNT_PATH,
            },
        )
        self.assertEqual(rendered.splitlines(), [f"{SETTING}={MOUNT_PATH}/break-glass.pub"])

    def test_disabled_names_no_key_at_all(self) -> None:
        rendered = _render(self.text, {"control_plane_break_glass_enabled": False})
        self.assertNotIn(SETTING, rendered)
        self.assertEqual(rendered.strip(), "")

    def test_the_env_task_writes_this_text_after_the_arrival_text(self) -> None:
        content = str(_args(_named(_tasks(_text(WORKER_TASKS)))[ENV_TASK], "copy")["content"])
        self.assertIn("control_plane_lifecycle_break_glass_env_text", content)
        self.assertLess(
            content.index("control_plane_lifecycle_arrival_env_text"),
            content.index("control_plane_lifecycle_break_glass_env_text"),
        )


class BreakGlassMountTests(unittest.TestCase):
    def test_the_unit_mounts_the_directory_read_only_at_the_path_the_setting_names(self) -> None:
        self.assertEqual(_resolved_vars()["control_plane_lifecycle_break_glass_path"], MOUNT_PATH)
        self.assertIn(f"source={HOST_DIR},target={MOUNT_PATH},readonly", _text(UNIT))

    def test_the_directory_the_role_copies_into_is_the_one_the_unit_mounts(self) -> None:
        values = _resolved_vars()
        self.assertEqual(
            _ansible(
                str(values["control_plane_lifecycle_break_glass_dir"]),
                {"control_plane_lifecycle_config_dir": "/etc/branchleft/demo-lifecycle"},
            ),
            HOST_DIR,
        )


class BreakGlassPublishTests(unittest.TestCase):
    def setUp(self) -> None:
        self.task = _named(_tasks(_text(WORKER_TASKS)))[PUBLISH_TASK]

    def test_the_copy_is_only_while_the_switch_is_on_and_the_account_exists(self) -> None:
        when = str(self.task.get("when", ""))
        self.assertIn("control_plane_break_glass_enabled", when)
        self.assertIn("control_plane_lifecycle_account_present", when)

    def test_the_copy_is_skipped_in_check_mode(self) -> None:
        # The file is absent in check mode (its tasks are skipped), so a copy there fails the plan.
        when = self.task.get("when", [])
        self.assertIn("not ansible_check_mode", str(when))

    def test_the_copy_reads_the_public_file_and_writes_the_worker_copy_owned_by_its_account(
        self,
    ) -> None:
        args = _args(self.task, "copy")
        self.assertTrue(args.get("remote_src"))
        self.assertIn("control_plane_break_glass_public_file", str(args["src"]))
        self.assertIn("control_plane_lifecycle_break_glass_file", str(args["dest"]))
        self.assertIn("control_plane_lifecycle_account.name", str(args["owner"]))


class BreakGlassEstateTests(unittest.TestCase):
    """The estate's break-glass list: absent while the switch is off, the image while it is on."""

    def test_off_the_zones_are_the_four_the_broker_has_always_read(self) -> None:
        zones = _mapping(_derived_estate(break_glass=False)["zones"])
        self.assertEqual(
            sorted(zones), ["demoMailDomain", "demoZone", "ownedDomains", "platformZone"]
        )

    def test_on_the_list_holds_exactly_the_estate_image(self) -> None:
        estate = _derived_estate(break_glass=True)
        zones = _mapping(estate["zones"])
        self.assertEqual(zones["imagesWithBreakGlassAdapter"], [estate["image"]])

    def test_on_the_other_zones_are_unchanged(self) -> None:
        off = _mapping(_derived_estate(break_glass=False)["zones"])
        on = dict(_mapping(_derived_estate(break_glass=True)["zones"]))
        on.pop("imagesWithBreakGlassAdapter")
        self.assertEqual(on, off)

    def test_the_image_is_the_same_with_the_switch_on_or_off(self) -> None:
        self.assertEqual(
            _derived_estate(break_glass=True)["image"],
            _derived_estate(break_glass=False)["image"],
        )


class BreakGlassKeyNotNamedTests(unittest.TestCase):
    """The worker's files name the public copy only, never the private key or its folder."""

    def test_the_worker_tasks_never_name_the_private_key(self) -> None:
        text = _text(WORKER_TASKS)
        self.assertNotIn("control_plane_break_glass_key_dir", text)
        self.assertNotIn("key.pem", text)

    def test_the_unit_never_names_the_private_key(self) -> None:
        text = _text(UNIT)
        self.assertNotIn("break-glass/key", text)
        self.assertNotIn("key.pem", text)

    def test_the_environment_text_never_names_the_private_key(self) -> None:
        text = str(_written("control_plane_lifecycle_break_glass_env_text"))
        self.assertNotIn("key.pem", text)
        self.assertNotIn("control_plane_break_glass_key_dir", text)


if __name__ == "__main__":
    unittest.main()
