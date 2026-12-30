"""Unit tests for the alpha owner's sign-in subject that the tenant portal and the front door read.

The subject arrives as the optional host input `control_plane_portal_alpha_owner_subject`
(host_inputs, ops1, typed once with seed_host_inputs.py --set). It reaches both services as the named
variable PORTAL_ALPHA_OWNER_SUBJECT in their `environment:`, filled from the interpolation file by a
no_log line task. These tests fail when it stops reaching that file, stops being no_log, or stops
being a named variable (env_file is refused by stack_keys_check.py).
"""

import re
import unittest
from pathlib import Path

ROLE = Path(__file__).resolve().parents[2]
REPO = ROLE.parents[2]
KEY = "control_plane_portal_alpha_owner_subject"
VAR = "PORTAL_ALPHA_OWNER_SUBJECT"
COMPOSE = REPO / "hetzner" / "control-plane" / "stack" / "compose.yml"
TASKS = ROLE / "tasks" / "main.yml"
HOST_INPUTS_TASK = REPO / "ansible" / "roles" / "host_inputs" / "tasks" / "main.yml"
HOST_INPUTS_VARS = REPO / "ansible" / "roles" / "host_inputs" / "vars" / "main.yml"


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


class AlphaOwnerSubjectReachesBothServices(unittest.TestCase):
    def test_the_interpolation_line_is_set_from_the_input_without_logging_it(self) -> None:
        tasks = _text(TASKS)
        block = tasks.split("- name: Set the alpha owner's sign-in subject line", 1)[1]
        block = block.split("\n- name:", 1)[0]
        self.assertIn(f"{{{{ {KEY} | default('', true) | string }}}}", block)
        self.assertIn(f"regexp: '^{VAR}='", block)
        self.assertIn("state:", block)
        self.assertIn("no_log: true", block)
        self.assertIn("diff: false", block)

    def test_the_line_task_runs_after_the_interpolation_file_is_written(self) -> None:
        tasks = _text(TASKS)
        self.assertLess(
            tasks.index("- name: Write the stack's interpolation file"),
            tasks.index("- name: Set the alpha owner's sign-in subject line"),
        )

    def test_the_portal_and_the_front_door_take_the_variable_by_name_and_no_env_file(self) -> None:
        compose = _text(COMPOSE)
        self.assertNotIn("env_file", compose)
        for service in ("portal", "frontdoor"):
            body = compose.split(f"\n  {service}:\n", 1)[1]
            block = re.split(r"\n(?=  \S)", body, maxsplit=1)[0]
            self.assertIn(f"      {VAR}: ${{{VAR}:-}}", block, service)

    def test_the_subject_is_an_optional_ops1_input_typed_once_and_escrowed(self) -> None:
        registry = _text(HOST_INPUTS_VARS)
        self.assertIn(f"    {KEY}: all", registry)
        self.assertIn(f"    {KEY}: supplied", registry)
        optional = registry.split("host_inputs_optional_by_host:", 1)[1].split("demo1:", 1)[0]
        self.assertIn(f"    - {KEY}", optional)

    def test_the_host_inputs_loader_sets_the_subject_or_omits_it(self) -> None:
        self.assertIn(
            f"{KEY}: \"{{{{ host_inputs_doc['{KEY}'] | default(omit) }}}}\"",
            _text(HOST_INPUTS_TASK),
        )


if __name__ == "__main__":
    unittest.main()
