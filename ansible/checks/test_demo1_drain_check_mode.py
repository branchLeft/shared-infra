"""A plan (check mode) judges the Compose file the apply will place, not the stale one on the host.

Before the fix, the posture check slurped the host's compose.yml in check mode, where the copy
writes nothing, so a host still on the previous release refused the new golden.
"""

from __future__ import annotations

import unittest

import yaml  # type: ignore[import-untyped]
from check_enrolment import ROOT

ASSERT = ROOT / "ansible" / "roles" / "demo1_egress_spool" / "tasks" / "_compose_assert.yml"


class PlanJudgesWhatApplyPlaces(unittest.TestCase):
    def test_read_uses_the_golden_in_check_mode(self) -> None:
        tasks = yaml.safe_load(ASSERT.read_text(encoding="utf-8"))
        plan_name = "Read the vendored Compose file on the controller (plan)"
        read = next(t for t in tasks if t.get("name") == plan_name)
        src = str(read["ansible.builtin.slurp"]["src"])
        self.assertEqual(read.get("when"), "ansible_check_mode")
        self.assertEqual(read.get("delegate_to"), "localhost")
        self.assertIn("demo1_egress_spool_vendored_root", src)
        self.assertIn("demo1_egress_spool_compose_src", src)

        apply_name = "Read the Compose file on the host (apply)"
        apply_read = next(t for t in tasks if t.get("name") == apply_name)
        self.assertEqual(apply_read.get("when"), "not ansible_check_mode")
        self.assertNotIn("delegate_to", apply_read)
        dest = "{{ demo1_egress_spool_compose_dest }}"
        self.assertEqual(apply_read["ansible.builtin.slurp"]["src"], dest)


if __name__ == "__main__":
    unittest.main()
