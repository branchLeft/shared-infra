"""The enrolment reads the controller's record where the controller's role writes it.

The path is a constant of the root entry program and a variable of provisioning_controller_host.
This test reads that role's real vars file, never a copy, so a later move of either side turns it
red. Run red against the old constant, then green.
"""

import unittest
from pathlib import Path
from typing import cast

import branchleft_enrol_tenant_backup_entry as entry
from ruamel.yaml import YAML

ROLES = Path(__file__).resolve().parents[3]
VARIABLE = "provisioning_controller_host_stack_file"


class RecordPath(unittest.TestCase):
    def test_the_entry_program_reads_the_path_the_controller_role_writes(self) -> None:
        vars_file = ROLES / "provisioning_controller_host" / "vars" / "main.yml"
        with vars_file.open(encoding="utf-8") as handle:
            variables = cast(dict[str, object], YAML(typ="safe").load(handle))
        self.assertEqual(entry.CONTROLLER_STACK, variables[VARIABLE])


if __name__ == "__main__":
    unittest.main()
