"""A plan (check mode) judges the Compose file the apply will place, not the stale one on the host.

Before the fix, the posture check slurped the host's compose.yml in check mode, where the copy
writes nothing, so a host still on the previous release refused the new golden. See workspace#6049.
"""

from __future__ import annotations

import unittest

import yaml  # type: ignore[import-untyped]
from check_enrolment import ROOT

ASSERT = ROOT / "ansible" / "roles" / "demo1_egress_spool" / "tasks" / "_compose_assert.yml"


class PlanJudgesWhatApplyPlaces(unittest.TestCase):
    def test_read_uses_the_golden_in_check_mode(self) -> None:
        tasks = yaml.safe_load(ASSERT.read_text(encoding='utf-8'))
        read = next(t for t in tasks if t.get("name") == "Read the Compose file")
        src = str(read["ansible.builtin.slurp"]["src"])
        self.assertIn("ansible_check_mode", src)
        self.assertIn("demo1_egress_spool_vendored_root", src)
        self.assertIn("demo1_egress_spool_compose_src", src)
        self.assertIn("demo1_egress_spool_compose_dest", src)


if __name__ == "__main__":
    unittest.main()
