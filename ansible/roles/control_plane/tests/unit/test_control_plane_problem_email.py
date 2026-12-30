"""The front door's problem-report address: passed from the owner's host input into the stack.

The address is optional. Unset (the input absent, so the role argument is empty) the interpolation
file has no line for it and the front door's environment gets an empty value, which the application
reads as no address. Set, the line is written to the stack's .env, and the copy task does not print
its diff, because the address must not appear in a plan's output.
"""

import unittest
from collections.abc import Mapping
from pathlib import Path

from jinja2 import Environment, StrictUndefined
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
TASKS = ROLE / "tasks" / "main.yml"
STACK = ROLE / "files" / "stack"
WRITE_INTERPOLATION = (
    "Write the stack's interpolation file from whether the provisioning API is enabled"
)
EMAIL = "problem@example.invalid"
PUBLIC_CONTACT = "contact@branchleft.co.uk"
ENV_LINE = "FRONTDOOR_PROBLEM_EMAIL=" + EMAIL


def _load(path: Path) -> object:
    loaded: object = YAML(typ="safe").load(path.read_text(encoding="utf-8"))
    return loaded


def _write_task() -> Mapping[str, object]:
    tasks = _load(TASKS)
    if not isinstance(tasks, list):
        raise TypeError("tasks/main.yml is not a list")  # noqa: TRY003
    for task in tasks:
        if isinstance(task, dict) and task.get("name") == WRITE_INTERPOLATION:
            return task
    raise LookupError(WRITE_INTERPOLATION)


def _copy_task() -> Mapping[str, object]:
    copy = _write_task()["ansible.builtin.copy"]
    if not isinstance(copy, dict):
        raise TypeError("copy section is not a mapping")  # noqa: TRY003
    return copy


def _render(content: str, email: str | None, subject: str = "") -> str:
    # Ansible renders templates with trim_blocks on (its default): a newline right after a
    # block tag is dropped, so the content must not depend on one.
    environment = Environment(  # noqa: S701 - plain text env file, not HTML
        undefined=StrictUndefined, keep_trailing_newline=True, trim_blocks=True
    )
    environment.filters["ansible.builtin.bool"] = bool
    variables: dict[str, object] = {
        "control_plane_provisioning_enabled": False,
        "control_plane_project_env_enabled": "PROVISIONING_SCALE=1",
        "control_plane_project_env_disabled": "PROVISIONING_SCALE=0",
        "control_plane_portal_alpha_owner_subject": subject,
    }
    if email is not None:
        variables["control_plane_frontdoor_problem_email"] = email
    return environment.from_string(content).render(**variables)


class ProblemEmailTest(unittest.TestCase):
    def test_the_copy_task_does_not_print_its_diff(self) -> None:
        self.assertIs(_write_task().get("diff"), False)

    def test_the_content_has_no_literal_backslash_n(self) -> None:
        # Ansible keeps a backslash-n in a block scalar as two characters, so it would be
        # written into the file as the text "\\n" and not as a line break.
        content = str(_copy_task()["content"])
        self.assertNotIn("\\n", content)

    def test_the_line_is_written_on_its_own_line_when_set(self) -> None:
        content = str(_copy_task()["content"])
        rendered = _render(content, EMAIL)
        self.assertEqual(rendered, "PROVISIONING_SCALE=0\n" + ENV_LINE)

    def test_the_subject_and_the_address_are_each_on_their_own_line(self) -> None:
        content = str(_copy_task()["content"])
        self.assertEqual(
            _render(content, None, "sub-1"),
            "PROVISIONING_SCALE=0\nPORTAL_ALPHA_OWNER_SUBJECT=sub-1",
        )
        self.assertEqual(
            _render(content, EMAIL, "sub-1"),
            "PROVISIONING_SCALE=0\nPORTAL_ALPHA_OWNER_SUBJECT=sub-1\n" + ENV_LINE,
        )

    def test_no_line_is_written_when_unset_or_blank(self) -> None:
        content = str(_copy_task()["content"])
        for email in (None, "", "   "):
            with self.subTest(email=email):
                rendered = _render(content, email)
                self.assertEqual(rendered, "PROVISIONING_SCALE=0")
                self.assertNotIn("FRONTDOOR_PROBLEM_EMAIL", rendered)

    def test_the_front_door_environment_takes_the_value_from_the_interpolation_file(self) -> None:
        compose = _load(STACK / "compose.yml")
        if not isinstance(compose, Mapping):
            self.fail("compose.yml is not a mapping")
        services = compose["services"]
        if not isinstance(services, Mapping):
            self.fail("services is not a mapping")
        environment = services["frontdoor"]["environment"]
        if not isinstance(environment, Mapping):
            self.fail("frontdoor environment is not a mapping")
        self.assertEqual(environment["FRONTDOOR_PROBLEM_EMAIL"], "${FRONTDOOR_PROBLEM_EMAIL:-}")

    def test_the_role_argument_defaults_to_the_public_contact_address(self) -> None:
        specs = _load(ROLE / "meta" / "argument_specs.yml")
        if not isinstance(specs, Mapping):
            self.fail("meta/argument_specs.yml is not a mapping")
        options = specs["argument_specs"]["main"]["options"]
        self.assertEqual(
            options["control_plane_frontdoor_problem_email"]["default"],
            PUBLIC_CONTACT,
        )

    def test_the_default_is_in_the_role_defaults_and_renders_the_line(self) -> None:
        defaults = _load(ROLE / "defaults" / "main.yml")
        if not isinstance(defaults, Mapping):
            self.fail("defaults/main.yml is not a mapping")
        default = defaults["control_plane_frontdoor_problem_email"]
        self.assertEqual(default, PUBLIC_CONTACT)
        content = str(_copy_task()["content"])
        rendered = _render(content, str(default))
        self.assertEqual(
            rendered, "PROVISIONING_SCALE=0\nFRONTDOOR_PROBLEM_EMAIL=" + PUBLIC_CONTACT
        )


if __name__ == "__main__":
    unittest.main()
