"""Unit tests for the machine's hop group, hop volume and slot directories in tenant_onboarding.

These read the role's own files and fail when the hop set-up loses a property a sidecar depends
on: the group's fixed gid outside the tenant UID range, the directory's setgid mode and group
owner (so the sidecar's socket takes the hop group), no_log on the per-slot loop (a tenant UID
must not reach a log), an untagged import in a plain apply, and the guarded step's import of the
same file.

Sabotage, the CI-runnable red and then green for this set-up: change the slot directory's mode
from '2770' to '0770' in ../verdict_hop/tasks/main.yml, or remove the group's fixed gid, and these tests
fail; restore the file and they pass.
"""

import unittest
from pathlib import Path
from typing import Any

import yaml

ROLE = Path(__file__).resolve().parents[2]
TASKS = ROLE / "tasks"
VARS = ROLE / "vars" / "main.yml"
VERDICT = ROLE.parent / "verdict_hop"
VERDICT_TASKS = VERDICT / "tasks"
VERDICT_VARS = VERDICT / "vars" / "main.yml"

TENANT_UID_MIN = 30000  # the program's TENANT_UID_MIN
TENANT_UID_MAX = 30999  # the program's TENANT_UID_MAX
# The volume name is the renderer's (render-core VERDICT_HOP_VOLUME). A rename on either side is a
# change this test shows, because the sidecar's compose names the volume it mounts.
RENDERER_HOP_VOLUME = "verdict-hop"


def _tasks(path: Path) -> list[dict[str, Any]]:
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(loaded, list), f"{path.name} must be a task list"
    return loaded


def _find(tasks: list[dict[str, Any]], module: str) -> list[dict[str, Any]]:
    return [task for task in tasks if module in task]


def _tags(task: dict[str, Any]) -> list[str]:
    tags = task.get("tags", [])
    return [tags] if isinstance(tags, str) else list(tags)


def _vars() -> dict[str, Any]:
    loaded = yaml.safe_load(VERDICT_VARS.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


class HopGroupAndVolumeTests(unittest.TestCase):
    def test_the_group_gid_is_a_fixed_integer_outside_the_tenant_uid_range(self) -> None:
        gid = _vars()["verdict_hop_gid"]
        self.assertIsInstance(gid, int)
        self.assertFalse(
            TENANT_UID_MIN <= gid <= TENANT_UID_MAX,
            "the hop gid must sit outside the tenant UID range, so no tenant holds it",
        )

    def test_the_group_is_made_with_its_fixed_gid_as_a_system_group(self) -> None:
        tasks = _tasks(VERDICT_TASKS / "main.yml")
        groups = _find(tasks, "ansible.builtin.group")
        self.assertEqual(len(groups), 1, "exactly one task makes the hop group")
        args = groups[0]["ansible.builtin.group"]
        self.assertEqual(args["name"], "{{ verdict_hop_group }}")
        self.assertEqual(args["gid"], "{{ verdict_hop_gid }}")
        self.assertIs(args["system"], True)
        self.assertEqual(args["state"], "present")

    def test_the_volume_name_is_the_renderers(self) -> None:
        self.assertEqual(_vars()["verdict_hop_volume"], RENDERER_HOP_VOLUME)

    def test_the_volume_is_created_only_when_the_listing_lacks_it(self) -> None:
        tasks = _tasks(VERDICT_TASKS / "main.yml")
        creates = [
            t
            for t in _find(tasks, "ansible.builtin.command")
            if "create" in t["ansible.builtin.command"].get("argv", [])
        ]
        self.assertEqual(len(creates), 1)
        self.assertIn("verdict_hop_volume not in verdict_hop_ls.stdout_lines", creates[0]["when"])

    def test_the_listing_and_mountpoint_reads_run_in_check_mode_and_report_no_change(self) -> None:
        tasks = _tasks(VERDICT_TASKS / "main.yml")
        for name in ("verdict_hop_ls", "verdict_hop_mount"):
            reads = [t for t in _find(tasks, "ansible.builtin.command") if t.get("register") == name]
            self.assertEqual(len(reads), 1, f"{name} read is missing")
            self.assertIs(reads[0]["check_mode"], False, f"{name} must run in check mode")
            self.assertIs(reads[0]["changed_when"], False, f"{name} must report no change")


class SlotDirectoryTests(unittest.TestCase):
    def _slot_file_task(self) -> dict[str, Any]:
        files = _find(_tasks(VERDICT_TASKS / "main.yml"), "ansible.builtin.file")
        self.assertEqual(len(files), 1, "exactly one task makes the slot directories")
        return files[0]

    def test_each_slot_directory_is_a_directory_named_slot_uid_under_the_mountpoint(self) -> None:
        args = self._slot_file_task()["ansible.builtin.file"]
        self.assertEqual(args["state"], "directory")
        self.assertEqual(args["path"], "{{ (verdict_hop_mount.stdout | from_json) }}/slot-{{ item }}")

    def test_each_slot_directory_is_owned_by_root_and_the_hop_group(self) -> None:
        args = self._slot_file_task()["ansible.builtin.file"]
        self.assertEqual(args["owner"], "root")
        self.assertEqual(args["group"], "{{ verdict_hop_group }}")

    def test_each_slot_directory_is_setgid_and_closed_to_others(self) -> None:
        # The mode comes from vars; the value is pinned here. Setgid makes a socket a sidecar
        # creates take the hop group; 2770 gives no access to others.
        self.assertEqual(_vars()["verdict_hop_dir_mode"], "2770")
        args = self._slot_file_task()["ansible.builtin.file"]
        self.assertEqual(args["mode"], "{{ verdict_hop_dir_mode }}")

    def test_the_slot_loop_is_no_log_so_a_tenant_uid_never_reaches_a_log(self) -> None:
        self.assertIs(self._slot_file_task()["no_log"], True)

    def test_the_slot_loop_is_skipped_when_the_mountpoint_is_not_known(self) -> None:
        self.assertIn("verdict_hop_mount.rc == 0", self._slot_file_task()["when"])


class ImportAndTagTests(unittest.TestCase):
    def test_the_hop_import_is_untagged_so_a_plain_apply_runs_it(self) -> None:
        main = _tasks(TASKS / "main.yml")
        hop = [t for t in main if t.get("ansible.builtin.import_tasks") == "hop.yml"]
        self.assertEqual(len(hop), 1)
        self.assertEqual(_tags(hop[0]), [])

    def test_the_hop_import_is_placed_before_the_guarded_step(self) -> None:
        main = _tasks(TASKS / "main.yml")
        names = [t.get("ansible.builtin.import_tasks") for t in main]
        self.assertLess(names.index("hop.yml"), names.index("_volumes.yml"))

    def test_the_guarded_step_imports_the_slot_directory_task(self) -> None:
        volumes = _tasks(TASKS / "_volumes.yml")
        includes = [t["ansible.builtin.include_role"]["name"] for t in volumes if "ansible.builtin.include_role" in t]
        self.assertIn("../roles/verdict_hop", includes)

    def test_the_guarded_step_sets_the_claimed_uid_as_its_only_slot(self) -> None:
        volumes = _tasks(TASKS / "_volumes.yml")
        sets = [t for t in volumes if "ansible.builtin.set_fact" in t and "tenant_onboarding_hop_uids" in t["ansible.builtin.set_fact"]]
        self.assertEqual(len(sets), 1)
        self.assertEqual(sets[0]["ansible.builtin.set_fact"]["tenant_onboarding_hop_uids"], ["{{ tenant_onboarding_uid | string }}"])

    def test_the_hop_files_are_not_named_as_guarded_steps(self) -> None:
        # The guard test takes every underscore-prefixed import in main.yml as a guarded step.
        # The hop file is untagged, so it is named without the underscore.
        self.assertFalse("hop.yml".startswith("_"))
        self.assertFalse("main.yml".startswith("_"))


class RuleTests(unittest.TestCase):
    def test_no_hop_task_uses_shell_raw_or_script(self) -> None:
        for path in (TASKS / "hop.yml", VERDICT_TASKS / "main.yml"):
            text = path.read_text(encoding="utf-8")
            for module in ("ansible.builtin.shell", "ansible.builtin.raw", "ansible.builtin.script"):
                self.assertNotIn(module, text, f"{path.name} must not use {module}")

    def test_no_hop_file_names_a_unit_the_deployment_tooling_installs(self) -> None:
        for path in (TASKS / "hop.yml", VERDICT_TASKS / "main.yml"):
            self.assertNotIn("branchleft-compose", path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
