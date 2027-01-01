"""The loaded images are named before the roles that use them by name, in the same apply."""

from __future__ import annotations

import unittest
from pathlib import Path

ANSIBLE = Path(__file__).resolve().parents[4]
ROLE_TASKS = ANSIBLE / "roles" / "demo1_image_settle" / "tasks" / "main.yml"


class SettleOrder(unittest.TestCase):
    def test_the_playbook_names_images_before_any_role_that_needs_a_name(self) -> None:
        lines = (ANSIBLE / "playbooks" / "demo1.yml").read_text(encoding="utf-8").splitlines()
        roles = [line.split("../roles/")[1].split()[0] for line in lines if "- role: " in line]
        settle = roles.index("demo1_image_settle")
        for user in ("demo1_build", "demo1_egress_spool", "demo1_gate", "demo1_edge"):
            self.assertLess(settle, roles.index(user), user)

    def test_the_apply_runs_the_tool_after_its_list_and_never_in_check_mode(self) -> None:
        text = ROLE_TASKS.read_text(encoding="utf-8")
        run = text.index("- name: Name the images that are loaded already")
        self.assertLess(text.index("- name: Copy the image list the tool reads"), run)
        block = text[run : text.index("- name: ", run + 10)]
        self.assertIn("- settle-all", block)
        self.assertIn("when: not ansible_check_mode", block)


if __name__ == "__main__":
    unittest.main()
