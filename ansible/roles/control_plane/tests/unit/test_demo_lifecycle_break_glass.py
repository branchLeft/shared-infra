"""Unit tests for the break-glass public key the demo lifecycle worker reads (workspace#5855).

Sign-in links from the trial mail are opened with a break-glass key. The worker checks them with the
PUBLIC half only, which the program reads from the file named by LIFECYCLE_BREAK_GLASS_PUBLIC_KEY_FILE.
Without that setting the worker never reads the key, so a sign-in link opens nothing.

The wiring: while control_plane_break_glass_enabled is on, the role copies the public half into a
directory of the worker's own, the environment file names the copy at the path the unit mounts, and
the unit mounts that directory read only. The directory always exists (empty while the switch is off),
so the unit's mount never fails. Off, the environment file names no key at all.

The texts are tested as written in vars/main.yml and tasks/, never as a rendered copy of the shipped
switch alone.
"""

import unittest

from sink_support import (
    MAIN_TASKS,
    _args,
    _named,
    _resolved_vars,
    _tasks,
    _text,
    _written,
)

from test_demo_lifecycle_arrival import _ansible, _render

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
        self.assertEqual(
            _resolved_vars()["control_plane_lifecycle_break_glass_path"], MOUNT_PATH
        )
        self.assertIn(
            f"source={HOST_DIR},target={MOUNT_PATH},readonly", _text(UNIT)
        )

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

    def test_the_copy_is_skipped_in_check_mode_because_its_source_is_not_written_there(self) -> None:
        # The key file is written by tasks that check mode skips, so the copy cannot find its source
        # there: a plan with the switch on would fail on every first check (review of workspace#5855).
        self.assertIn("not ansible_check_mode", str(self.task.get("when", "")))

    def test_the_copy_reads_the_public_file_and_writes_the_worker_copy_owned_by_its_account(
        self,
    ) -> None:
        args = _args(self.task, "copy")
        self.assertTrue(args.get("remote_src"))
        self.assertIn("control_plane_break_glass_public_file", str(args["src"]))
        self.assertIn("control_plane_lifecycle_break_glass_file", str(args["dest"]))
        self.assertIn("control_plane_lifecycle_account.name", str(args["owner"]))


if __name__ == "__main__":
    unittest.main()
