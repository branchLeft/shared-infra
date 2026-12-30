"""The provisioning controller's stopped-run sample reaches node_exporter.

The pass writes provisioning_controller_run_stopped.prom into the directory the
provisioning_controller_host role owns. node_exporter reads a textfile only from a directory its
unit names, so that directory must be one of the unit's --collector.textfile.directory flags, made
by this role, and the same path in the exporter unit the node_exporter role installs. No host,
systemd or Ansible run needed.
"""

import re
import unittest
from pathlib import Path

ROLE = Path(__file__).resolve().parents[2]
ROLES = ROLE.parent
VARS = ROLE / "vars" / "main.yml"
TASKS = ROLE / "tasks" / "_node_exporter.yml"
EXPORTER_UNIT = ROLE.parents[2] / "hetzner" / "provision" / "node-exporter.service"
CONTROLLER_VARS = ROLES / "provisioning_controller_host" / "vars" / "main.yml"

DIR_KEY = "node_exporter_provisioning_textfile_dir"
CONTROLLER_DIR_KEY = "provisioning_controller_host_metrics_dir"


class RoleVarNotSetError(AssertionError):
    def __init__(self, key: str) -> None:
        super().__init__(f"{key} is not set")


def role_var(text: str, key: str) -> str:
    match = re.search(rf"^{re.escape(key)}:\s*(\S+)\s*$", text, re.MULTILINE)
    if match is None:
        raise RoleVarNotSetError(key)
    return match.group(1)


class ProvisioningTextfileTest(unittest.TestCase):
    def test_the_two_roles_name_the_same_directory(self) -> None:
        self.assertEqual(
            role_var(CONTROLLER_VARS.read_text(), CONTROLLER_DIR_KEY),
            role_var(VARS.read_text(), DIR_KEY),
        )

    def test_the_exporter_unit_names_it_as_a_textfile_directory(self) -> None:
        directory = role_var(VARS.read_text(), DIR_KEY)
        flag = f"--collector.textfile.directory={directory}"
        self.assertIn(flag, EXPORTER_UNIT.read_text().split())

    def test_the_role_makes_the_directory_so_an_empty_host_reads_an_empty_one(self) -> None:
        self.assertIn("{{ " + DIR_KEY + " }}", TASKS.read_text())


if __name__ == "__main__":
    unittest.main()
