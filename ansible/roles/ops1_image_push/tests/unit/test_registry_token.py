"""The ghcr.io read token section: no task shows it, and the config it writes has the agreed shape.

The end-to-end cases (no value, a usable value, the entry removed) run in the Molecule scenario,
which also checks owners, modes and the unit line. This file checks what can be read without a host.
"""

from __future__ import annotations

import base64
import json
import re
import unittest
from pathlib import Path

import yaml  # type: ignore[import-untyped]
from jinja2 import Environment

ROLE = Path(__file__).resolve().parents[2]
TASKS = ROLE / "tasks" / "main.yml"
TEMPLATE = ROLE / "templates" / "ghcr-docker-config.json.j2"
# A made-up value for the template check, never a credential.
FAKE_VALUE = "branchleft-fake-value-0000"  # noqa: S105
TOKEN_FACT = re.compile(r"ops1_image_push_token(?:_slurp)?\b")
TEMPLATE_NAME = "ghcr-docker-config.json.j2"
SECTION = {
    "Read the sealed ghcr.io read token",
    "Hold the token with its surrounding whitespace stripped, for the config only",
    "Refuse a blank ghcr.io read token",
    "Write the docker config for ghcr.io alone, root 0600",
    "Empty what the token read left behind",
}


def _mapping(value: object) -> dict[str, object]:
    """Narrow a parsed value to a mapping, failing the test if it is not one."""
    assert isinstance(value, dict), f"expected a mapping, got {type(value).__name__}"
    return {str(key): item for key, item in value.items()}


def _list(value: object) -> list[object]:
    assert isinstance(value, list), f"expected a list, got {type(value).__name__}"
    return list(value)


def _flat(tasks: object) -> list[dict[str, object]]:
    """Every task in a task list, with each block's children and its always section."""
    found: list[dict[str, object]] = []
    if not isinstance(tasks, list):
        return found
    for task in tasks:
        mapping = _mapping(task)
        if any(key in mapping for key in ("block", "rescue", "always")):
            for key in ("block", "rescue", "always"):
                found.extend(_flat(mapping.get(key, [])))
        else:
            found.append(mapping)
    return found


def _tasks() -> list[dict[str, object]]:
    return _flat(yaml.safe_load(TASKS.read_text(encoding="utf-8")))


def _by_name() -> dict[str, dict[str, object]]:
    return {str(task.get("name")): task for task in _tasks()}


class TokenIsNeverShown(unittest.TestCase):
    def test_every_task_that_touches_the_token_hides_its_output_and_diff(self) -> None:
        touching = [
            task
            for task in _tasks()
            if TOKEN_FACT.search(yaml.safe_dump(task, sort_keys=True))
            or TEMPLATE_NAME in yaml.safe_dump(task, sort_keys=True)
        ]
        self.assertEqual({str(task.get("name")) for task in touching}, SECTION)
        for task in touching:
            with self.subTest(task=task.get("name")):
                self.assertIs(task.get("no_log"), True, f"{task.get('name')!r} shows output")
                self.assertIs(task.get("diff"), False, f"{task.get('name')!r} shows a diff")

    def test_the_always_section_empties_the_token_facts(self) -> None:
        document = yaml.safe_load(TASKS.read_text(encoding="utf-8"))
        emptied: dict[str, object] = {}
        for task in document:
            for item in _list(_mapping(task).get("always", [])):
                facts = _mapping(_mapping(item).get("ansible.builtin.set_fact", {}))
                emptied.update(facts)
        self.assertEqual(emptied.get("ops1_image_push_token"), "")
        self.assertEqual(emptied.get("ops1_image_push_token_slurp"), {})

    def test_no_copy_task_carries_the_token(self) -> None:
        for task in _tasks():
            if "ansible.builtin.copy" in task:
                self.assertNotIn("ops1_image_push_token", str(task["ansible.builtin.copy"]))

    def test_the_config_directory_is_root_0700_and_the_file_root_0600(self) -> None:
        tasks = _by_name()
        directory = _mapping(
            _mapping(tasks["Make the pull's docker config directory, root only"])[
                "ansible.builtin.file"
            ]
        )
        self.assertEqual(directory["mode"], "0700")
        self.assertEqual(directory["owner"], "root")
        config = _mapping(
            _mapping(tasks["Write the docker config for ghcr.io alone, root 0600"])[
                "ansible.builtin.template"
            ]
        )
        self.assertEqual(config["mode"], "0600")
        self.assertEqual(config["owner"], "root")
        self.assertEqual(config["group"], "root")


class ConfigShape(unittest.TestCase):
    def render(self, value: str) -> dict[str, object]:
        env = Environment(autoescape=False)  # noqa: S701 - a JSON template, not HTML
        env.filters["b64encode"] = lambda text: base64.b64encode(text.encode()).decode()
        text = env.from_string(TEMPLATE.read_text(encoding="utf-8")).render(
            ops1_image_push_token=value
        )
        return _mapping(json.loads(text))

    def test_only_ghcr_io_is_named_and_the_auth_is_the_read_user_and_value(self) -> None:
        document = self.render(FAKE_VALUE)
        self.assertEqual(list(document), ["auths"])
        auths = _mapping(document["auths"])
        self.assertEqual(list(auths), ["ghcr.io"])
        auth = base64.b64decode(_mapping(auths["ghcr.io"])["auth"]).decode()  # type: ignore[arg-type]
        self.assertEqual(auth, f"x-access-token:{FAKE_VALUE}")

    def test_no_credential_helper_is_named(self) -> None:
        document = self.render(FAKE_VALUE)
        self.assertNotIn("credsStore", document)
        self.assertNotIn("credHelpers", document)


if __name__ == "__main__":
    unittest.main()
