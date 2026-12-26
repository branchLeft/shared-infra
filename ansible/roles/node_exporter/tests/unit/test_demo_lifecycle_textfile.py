"""The demo lifecycle heartbeat reaches node_exporter: the unit, the role and the worker agree.

The worker writes branchleft_demo_lifecycle.prom into its state directory (control_plane's
control_plane_lifecycle_state_dir). node_exporter reads a textfile only from a directory its unit
names, so that directory must be one of the unit's --collector.textfile.directory flags, made by the
role, and the same path in both copies of the exporter unit. No host, systemd or Ansible run needed.
"""

import re
import unittest
from pathlib import Path

ROLE = Path(__file__).resolve().parents[2]
ROLES = ROLE.parent
FILES = ROLE / "files"
VARS = ROLE / "vars" / "main.yml"
TASKS = ROLE / "tasks" / "_node_exporter.yml"
VERIFY = ROLE / "molecule" / "default" / "verify.yml"
EXPORTER_COPY = FILES / "node-exporter.service"
EXPORTER_UNIT = ROLE.parents[2] / "hetzner" / "provision" / "node-exporter.service"
LIFECYCLE_VARS = ROLES / "control_plane" / "vars" / "main.yml"

DIR_KEY = "node_exporter_demo_lifecycle_textfile_dir"
WORKER_STATE_KEY = "control_plane_lifecycle_state_dir"


class RoleVarNotSetError(AssertionError):
    def __init__(self, key: str) -> None:
        super().__init__(f"{key} is not set")


def role_var(text: str, key: str) -> str:
    match = re.search(rf"^{re.escape(key)}:\s*(\S+)\s*$", text, re.MULTILINE)
    if match is None:
        raise RoleVarNotSetError(key)
    return match.group(1)


class DemoLifecycleTextfileTest(unittest.TestCase):
    def test_the_role_names_the_worker_state_directory(self) -> None:
        worker_dir = role_var(LIFECYCLE_VARS.read_text(), WORKER_STATE_KEY)
        self.assertEqual(role_var(VARS.read_text(), DIR_KEY), worker_dir)

    def test_both_exporter_units_name_it_as_a_textfile_directory(self) -> None:
        worker_dir = role_var(LIFECYCLE_VARS.read_text(), WORKER_STATE_KEY)
        flag = f"--collector.textfile.directory={worker_dir}"
        for unit in (EXPORTER_COPY, EXPORTER_UNIT):
            with self.subTest(unit=str(unit)):
                self.assertIn(flag, unit.read_text().split())

    def test_the_role_makes_the_directory_so_an_empty_host_reads_an_empty_one(self) -> None:
        self.assertIn("{{ " + DIR_KEY + " }}", TASKS.read_text())

    def test_the_molecule_verify_asserts_the_flag(self) -> None:
        self.assertIn("/var/lib/branchleft/demo-lifecycle", VERIFY.read_text())


if __name__ == "__main__":
    unittest.main()
