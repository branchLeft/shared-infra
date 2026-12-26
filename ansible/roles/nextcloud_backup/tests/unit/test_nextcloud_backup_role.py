"""Unit tests for the nextcloud_backup role: its units, its pinned source and its default-off timer.

Each test reads the role's own files. Without the role's units or defaults the tests fail.
"""

import re
import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parents[2]
UNITS = ROLE / "files"


def _defaults() -> dict[str, object]:
    loaded = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def _unit(name: str) -> str:
    return (UNITS / name).read_text(encoding="utf-8")


class NextcloudBackupRoleTest(unittest.TestCase):
    def test_timer_is_off_by_default(self) -> None:
        defaults = _defaults()
        self.assertIs(defaults["nextcloud_backup_timer_enabled"], False)
        self.assertIs(defaults["nextcloud_backup_timer_may_disable"], False)

    def test_timer_runs_nightly_after_the_state_copy(self) -> None:
        timer = _unit("branchleft-nextcloud-backup.timer")
        self.assertIn("OnCalendar=*-*-* 04:10:00", timer)
        self.assertIn("Persistent=true", timer)
        self.assertIn("WantedBy=timers.target", timer)

    def test_service_runs_only_take_verify_prune_from_the_installed_path(self) -> None:
        service = _unit("branchleft-nextcloud-backup.service")
        exec_lines = [line for line in service.splitlines() if line.startswith("ExecStart=")]
        self.assertEqual(
            exec_lines,
            ["ExecStart=/usr/bin/python3 -I /opt/branchleft/nextcloud-backup/nextcloud_backup.py run"],
        )

    def test_service_never_seals_or_copies_off_host(self) -> None:
        service = _unit("branchleft-nextcloud-backup.service")
        exec_line = next(line for line in service.splitlines() if line.startswith("ExecStart="))
        self.assertNotRegex(exec_line, r"\b(seal|put|age)\b")

    def test_source_is_pinned_to_a_commit_and_a_checksum(self) -> None:
        defaults = _defaults()
        sha = str(defaults["nextcloud_backup_source_sha"])
        sha256 = str(defaults["nextcloud_backup_source_sha256"])
        self.assertRegex(sha, r"^[0-9a-f]{40}$")
        self.assertRegex(sha256, r"^[0-9a-f]{64}$")
        url = str(defaults["nextcloud_backup_source_url"])
        self.assertIn("{{ nextcloud_backup_source_sha }}", url)
        self.assertIn("control/provision/nextcloud_backup.py", url)

    def test_tasks_install_the_units_the_defaults_name(self) -> None:
        tasks = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
        self.assertIsNotNone(re.search(r"nextcloud_backup_timer_unit", tasks))
        self.assertIsNotNone(re.search(r"nextcloud_backup_service_unit", tasks))

    def test_download_waits_for_the_program_directory_so_check_mode_passes(self) -> None:
        # get_url refuses a destination whose directory is missing; check mode does not
        # create the directory, so the download must be guarded by a stat of it.
        loaded = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
        assert isinstance(loaded, list)
        names = [str(task.get("name", "")) for task in loaded if isinstance(task, dict)]
        def module(task: dict) -> str:
            return next((key for key in task if key.split(".")[-1] in ("get_url", "stat")), "")

        download = next(task for task in loaded if isinstance(task, dict)
                        and module(task).endswith("get_url"))
        stat_index = next(i for i, task in enumerate(loaded) if isinstance(task, dict)
                          and module(task).endswith("stat")
                          and task[module(task)].get("path") == "{{ nextcloud_backup_program_dir }}")
        self.assertLess(stat_index, loaded.index(download))
        guard = str(download.get("when", ""))
        self.assertIn("nextcloud_backup_program_dir_stat.stat.exists", guard)
        self.assertTrue(names)


if __name__ == "__main__":
    unittest.main()
