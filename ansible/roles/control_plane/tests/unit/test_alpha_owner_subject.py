"""Unit tests for the alpha owner's sign-in subject and address that the portal and front door read.

The subject arrives as the optional host input `control_plane_portal_alpha_owner_subject`
(host_inputs, ops1, typed once with seed_host_inputs.py --set). It reaches both services
as the named variable PORTAL_ALPHA_OWNER_SUBJECT in their `environment:`. The owner's
sealed address reaches the same two services as PORTAL_ALPHA_OWNER_ADDRESS, with no host
input. The one task that writes the interpolation file carries both in the content, under
no_log and diff off. These tests fail when a second writer of that file returns, when a
value leaves the content or stops being no_log, or when a service takes it through
env_file (refused by stack_keys_check.py).
"""

import re
import unittest
from pathlib import Path

from ansible_values import ansible_value
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
REPO = ROLE.parents[2]
KEY = "control_plane_portal_alpha_owner_subject"
VAR = "PORTAL_ALPHA_OWNER_SUBJECT"
COMPOSE = REPO / "hetzner" / "control-plane" / "stack" / "compose.yml"
TASKS = ROLE / "tasks" / "main.yml"
HOST_INPUTS_TASK = REPO / "ansible" / "roles" / "host_inputs" / "tasks" / "main.yml"
HOST_INPUTS_VARS = REPO / "ansible" / "roles" / "host_inputs" / "vars" / "main.yml"
WRITE_TITLE = "- name: Write the stack's interpolation file"


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _task_block(tasks: str, title: str) -> str:
    block = tasks.split(title, 1)[1]
    return block.split("\n- name:", 1)[0]


class AlphaOwnerSubjectReachesBothServices(unittest.TestCase):
    def test_the_subject_is_in_the_interpolation_write_without_logging_or_diffing_it(self) -> None:
        # Whitespace is collapsed so the Jinja can be wrapped across lines inside its tags.
        block = re.sub(r"\s+", " ", _task_block(_text(TASKS), WRITE_TITLE))
        self.assertIn(f"{{% set subject = {KEY} | default('', true) | string %}}", block)
        self.assertIn("PORTAL_ALPHA_OWNER_SUBJECT={{ subject }}", block)
        self.assertIn("{% if subject | length > 0 %}", block)
        self.assertIn("no_log: true", block)
        self.assertIn("diff: false", block)

    def test_the_interpolation_file_has_exactly_one_writer(self) -> None:
        tasks = _text(TASKS)
        writers = [
            chunk
            for chunk in tasks.split("\n- name:")
            if "dest: '{{ control_plane_project_env_file }}'" in chunk
        ]
        self.assertEqual(len(writers), 1)
        self.assertTrue(writers[0].startswith(" Write the stack's interpolation file from whether"))
        self.assertNotIn("lineinfile", tasks)
        bare = tasks.replace("PORTAL_ALPHA_OWNER_SUBJECT={{ subject }}", "")
        self.assertNotIn("PORTAL_ALPHA_OWNER_SUBJECT=", bare)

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


ADDRESS_VAR = "PORTAL_ALPHA_OWNER_ADDRESS"
ADDRESS = "owner+signin@example.invalid"


def _render_env(sealed: str | None, subject: str = "", problem_email: str = "") -> str:
    role_vars = YAML(typ="safe").load(_text(ROLE / "vars" / "main.yml"))
    tasks = YAML(typ="safe").load(_text(TASKS))
    content = next(
        task["ansible.builtin.copy"]["content"]
        for task in tasks
        if str(task.get("name", "")).startswith("Write the stack's interpolation file")
    )
    values: dict[str, object] = {
        "control_plane_provisioning_enabled": False,
        "control_plane_project_env_enabled": role_vars["control_plane_project_env_enabled"],
        "control_plane_project_env_disabled": role_vars["control_plane_project_env_disabled"],
        "control_plane_portal_alpha_owner_subject": subject,
        "control_plane_lifecycle_owner_email_pattern": role_vars[
            "control_plane_lifecycle_owner_email_pattern"
        ],
        "control_plane_frontdoor_problem_email": problem_email,
    }
    if sealed is not None:
        values["control_plane_lifecycle_sealed_owner_email"] = sealed
    return str(ansible_value(content, values))


class AlphaOwnerAddressReachesBothServices(unittest.TestCase):
    def test_the_sealed_address_is_written_as_its_own_line(self) -> None:
        bare = _render_env(None)
        self.assertEqual(_render_env(ADDRESS), f"{bare}{ADDRESS_VAR}={ADDRESS}\n")
        both = _render_env(ADDRESS, "sub-1", "problem@example.invalid")
        self.assertEqual(
            both,
            f"{bare}PORTAL_ALPHA_OWNER_SUBJECT=sub-1\n{ADDRESS_VAR}={ADDRESS}\n"
            "FRONTDOOR_PROBLEM_EMAIL=problem@example.invalid",
        )

    def test_no_line_for_an_absent_or_unplain_sealed_address(self) -> None:
        unplain = (
            None,
            "",
            "owner",
            "o$HOME@example.invalid",
            "owner@example.invalid #x",
            "a@example.invalid\nX=1",
            "'owner'@example.invalid",
        )
        for sealed in unplain:
            with self.subTest(sealed=sealed):
                self.assertNotIn(ADDRESS_VAR, _render_env(sealed))

    def test_the_address_comes_from_the_sealed_fact_alone(self) -> None:
        block = _task_block(_text(TASKS), WRITE_TITLE)
        self.assertIn("control_plane_lifecycle_sealed_owner_email", block)
        self.assertNotIn("demo_lifecycle_owner_email", block)

    def test_the_portal_and_the_front_door_take_the_variable_by_name(self) -> None:
        compose = _text(COMPOSE)
        for service in ("portal", "frontdoor"):
            body = compose.split(f"\n  {service}:\n", 1)[1]
            block = re.split(r"\n(?=  \S)", body, maxsplit=1)[0]
            self.assertIn(f"      {ADDRESS_VAR}: ${{{ADDRESS_VAR}:-}}", block, service)
