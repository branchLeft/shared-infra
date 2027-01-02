"""Unit tests for files/media_backup_metrics.py and the OnSuccess wiring that starts it.

The two textfile metrics are what MediaBackupNoRecentSuccess reads. These prove the writer's text,
the atomic replace, the command line, and that the service starts the success unit on a clean exit.
"""

import importlib.util
import tempfile
import unittest
from pathlib import Path

ROLE = Path(__file__).resolve().parents[2]
_SPEC = importlib.util.spec_from_file_location("media_backup_metrics", ROLE / "files" / "media_backup_metrics.py")
if _SPEC is None or _SPEC.loader is None:
    raise ImportError("files/media_backup_metrics.py cannot be loaded")
metrics = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(metrics)

SERVICE = (ROLE / "templates" / "branchleft-media-backup.service.j2").read_text(encoding="utf-8")


class TextTests(unittest.TestCase):
    def test_switch_reads_one_when_on_and_zero_when_off(self) -> None:
        self.assertIn("\nbranchleft_media_backup_enabled 1\n", metrics.enabled_text(True))
        self.assertIn("\nbranchleft_media_backup_enabled 0\n", metrics.enabled_text(False))
        self.assertIn("# TYPE branchleft_media_backup_enabled gauge", metrics.enabled_text(True))

    def test_success_is_the_whole_second_of_the_run(self) -> None:
        text = metrics.success_text(1_800_000_000.0)
        self.assertIn("\nbranchleft_media_backup_last_success_timestamp_seconds 1800000000\n", text)
        self.assertIn("# TYPE branchleft_media_backup_last_success_timestamp_seconds gauge", text)


class WriteTests(unittest.TestCase):
    def test_the_command_line_writes_both_files_and_replaces_them_whole(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            self.assertEqual(metrics.main(["switch", "--dir", str(folder), "--enabled", "1"]), 0)
            self.assertIn("branchleft_media_backup_enabled 1", (folder / metrics.ENABLED_FILE).read_text())
            self.assertEqual(metrics.main(["switch", "--dir", str(folder), "--enabled", "0"]), 0)
            self.assertIn("branchleft_media_backup_enabled 0", (folder / metrics.ENABLED_FILE).read_text())
            self.assertEqual(metrics.main(["success", "--dir", str(folder)]), 0)
            self.assertIn(
                "branchleft_media_backup_last_success_timestamp_seconds ",
                (folder / metrics.SUCCESS_FILE).read_text(),
            )
            self.assertEqual([p.name for p in folder.iterdir() if p.name.endswith(".tmp")], [])


class WiringTests(unittest.TestCase):
    def test_the_service_starts_the_success_unit_only_on_a_clean_run(self) -> None:
        # OnSuccess= is the mechanism; a run that exits 1 (a tenant failed) starts nothing.
        self.assertRegex(SERVICE, r"(?m)^OnSuccess=\{\{ media_backup_success_unit \}\}$")

    def test_the_success_unit_writes_the_success_file_as_root(self) -> None:
        unit = (ROLE / "templates" / "branchleft-media-backup-success.service.j2").read_text(encoding="utf-8")
        self.assertIn("success --dir {{ media_backup_metrics_dir }}", unit)
        self.assertNotIn("User=", unit)


if __name__ == "__main__":
    unittest.main()
