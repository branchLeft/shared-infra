"""Unit tests for the warmup_controller role's unit files, pins and schedule.

They read the role's own files and fail when the fail-closed conditions are removed, when the
heartbeat ping is no longer after the controller run, when the schedule drifts, or when a module
has no pinned digest or a digest is malformed.
"""

import re
import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parents[2]
SERVICE = (ROLE / "files" / "warmup-controller.service").read_text(encoding="utf-8")
TIMER = (ROLE / "files" / "warmup-controller.timer").read_text(encoding="utf-8")
VARS = yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))


def _unit_lines(text: str, key: str) -> list[str]:
    return [line.split("=", 1)[1] for line in text.splitlines() if line.startswith(key + "=")]


class ServiceGuardTests(unittest.TestCase):
    def test_all_three_conditions_hold_the_unit(self) -> None:
        conditions = _unit_lines(SERVICE, "ConditionPathExists")
        self.assertIn("/opt/branchleft/warmup-controller/warmup_controller/__main__.py", conditions)
        self.assertIn("/etc/branchleft/warmup-controller/heartbeat.curlrc", conditions)
        self.assertIn("/var/lib/branchleft/warmup-controller/evidence.json", conditions)

    def test_heartbeat_is_sent_only_after_the_controller_run(self) -> None:
        self.assertEqual(len(_unit_lines(SERVICE, "ExecStart")), 1)
        self.assertEqual(len(_unit_lines(SERVICE, "ExecStartPost")), 1)
        self.assertIn("--config /etc/branchleft/warmup-controller/heartbeat.curlrc",
                      _unit_lines(SERVICE, "ExecStartPost")[0])

    def test_no_url_is_written_in_the_unit(self) -> None:
        self.assertIsNone(re.search(r"https?://", SERVICE.replace("raw.githubusercontent", "")))


class ScheduleTests(unittest.TestCase):
    def test_timer_runs_at_0020_utc(self) -> None:
        self.assertEqual(_unit_lines(TIMER, "OnCalendar"), ["*-*-* 00:20:00 UTC"])


class PinTests(unittest.TestCase):
    def test_every_module_has_a_full_sha256_digest(self) -> None:
        digests = VARS["warmup_controller_module_sha256"]
        self.assertEqual(sorted(digests), sorted(VARS["warmup_controller_modules"]))
        for name, digest in digests.items():
            self.assertRegex(digest, r"^[0-9a-f]{64}$", name)

    def test_the_commit_is_a_full_sha(self) -> None:
        self.assertRegex(VARS["warmup_controller_ghost_commit"], r"^[0-9a-f]{40}$")


if __name__ == "__main__":
    unittest.main()
