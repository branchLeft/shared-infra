"""demo1_open rides on one exported value: demo1_build publishes its provision directory as a fact.

The edge role reads that fact when demo1_edge_open is true.
"""

from __future__ import annotations

import unittest
from pathlib import Path

from check_pins import load_yaml

ROOT = Path(__file__).resolve().parents[2]
BUILD_MAIN = ROOT / "ansible" / "roles" / "demo1_build" / "tasks" / "main.yml"
EDGE_DEFAULTS = ROOT / "ansible" / "roles" / "demo1_edge" / "defaults" / "main.yml"


class DemoOpenExportTests(unittest.TestCase):
    def test_demo1_build_exports_its_provision_directory(self) -> None:
        tasks, problem = load_yaml(BUILD_MAIN)
        if problem is not None or not isinstance(tasks, list):
            self.fail(str(problem))
        facts = [
            task["ansible.builtin.set_fact"]
            for task in tasks or []
            if isinstance(task, dict) and "ansible.builtin.set_fact" in task
        ]
        exported = [fact for fact in facts if "demo1_build_release_provision_dir" in fact]
        self.assertEqual(len(exported), 1)
        self.assertIn("demo1_build_provision_dir", exported[0]["demo1_build_release_provision_dir"])

    def test_the_switch_is_off_by_default(self) -> None:
        defaults, problem = load_yaml(EDGE_DEFAULTS)
        if problem is not None or not isinstance(defaults, dict):
            self.fail(str(problem))
        self.assertIs(defaults["demo1_edge_open"], False)
        build, build_problem = load_yaml(
            ROOT / "ansible" / "roles" / "demo1_build" / "defaults" / "main.yml"
        )
        if build_problem is not None or not isinstance(build, dict):
            self.fail(str(build_problem))
        # The edge pin must equal the front door's pin (demo1_build_caddy_image), or the unit and
        # the role disagree.
        self.assertEqual(defaults["demo1_edge_image"], build["demo1_build_caddy_image"])


if __name__ == "__main__":
    unittest.main()
