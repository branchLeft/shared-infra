"""The heartbeat guard of the warm-up controller's service unit.

The dead-man's-switch ping runs only after a decided run, never before it, and the unit is held
inactive until the owner has placed the heartbeat config. The URL is never in the unit.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROLE = Path(__file__).resolve().parents[2]
SERVICE = (ROLE / "files" / "warmup-controller.service").read_text(encoding="utf-8")
CONFIG = "/etc/branchleft/warmup-controller/heartbeat.curlrc"


def _values(key: str) -> list[str]:
    return [line.split("=", 1)[1] for line in SERVICE.splitlines() if line.startswith(key + "=")]


class HeartbeatGuardTests(unittest.TestCase):
    def test_the_unit_is_held_inactive_until_the_heartbeat_config_is_placed(self) -> None:
        self.assertIn(CONFIG, _values("ConditionPathExists"))

    def test_the_ping_is_a_post_step_of_the_one_controller_run(self) -> None:
        self.assertEqual(len(_values("ExecStart")), 1)
        self.assertEqual(len(_values("ExecStartPost")), 1)
        self.assertIn(f"--config {CONFIG}", _values("ExecStartPost")[0])

    def test_no_dead_mans_switch_url_is_written_in_the_unit(self) -> None:
        self.assertIsNone(re.search(r"https?://(?!raw\.githubusercontent)", SERVICE))


if __name__ == "__main__":
    unittest.main()
