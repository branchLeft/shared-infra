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
from jinja2.nativetypes import NativeEnvironment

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


class WhichDirectoryThePullUses(unittest.TestCase):
    """The choice and the removal, evaluated as the tasks write them, in every state."""

    DEFAULT = "/default"
    OWN = "/own"

    def evaluate(self, text: str, *, listed: bool, usable: bool, written: bool) -> object:
        env = NativeEnvironment(autoescape=False)  # noqa: S701 - an Ansible expression, not HTML
        env.filters["bool"] = bool
        return env.from_string(text).render(
            ops1_image_push_token_listed=listed,
            ops1_image_push_token_usable=usable,
            ops1_image_push_token_config_stat={"stat": {"exists": written}},
            ops1_image_push_token_docker_dir=self.OWN,
            ops1_image_push_docker_config=self.DEFAULT,
            ansible_check_mode=False,
        )

    def chosen(self, *, listed: bool, usable: bool, written: bool) -> str:
        task = _by_name()[
            "Keep the pull on the directory only while its file is there for this entry"
        ]
        fact = _mapping(task["ansible.builtin.set_fact"])["ops1_image_push_registry_docker_config"]
        return str(self.evaluate(str(fact), listed=listed, usable=usable, written=written)).strip()

    def removed(self, *, listed: bool, usable: bool, written: bool) -> bool:
        task = _by_name()["Remove the pull's docker config once its entry is no longer listed"]
        removal = _mapping(task["ansible.builtin.file"])
        self.assertEqual(removal["state"], "absent")
        self.assertEqual(removal["path"], "{{ ops1_image_push_token_docker_dir }}/config.json")
        return all(
            self.evaluate("{{ " + str(when) + " }}", listed=listed, usable=usable, written=written)
            for when in _list(task["when"])
        )

    def test_a_usable_token_uses_the_written_config(self) -> None:
        for written in (False, True):
            self.assertEqual(self.chosen(listed=True, usable=True, written=written), self.OWN)

    def test_a_listed_but_unusable_token_keeps_an_earlier_file_and_only_then(self) -> None:
        self.assertEqual(self.chosen(listed=True, usable=False, written=True), self.OWN)
        self.assertEqual(self.chosen(listed=True, usable=False, written=False), self.DEFAULT)

    def test_an_entry_no_longer_listed_goes_back_to_the_default(self) -> None:
        for written in (False, True):
            self.assertEqual(self.chosen(listed=False, usable=False, written=written), self.DEFAULT)

    def test_the_file_is_removed_only_when_the_entry_is_no_longer_listed(self) -> None:
        self.assertTrue(self.removed(listed=False, usable=False, written=True))
        self.assertFalse(self.removed(listed=True, usable=False, written=True))
        self.assertFalse(self.removed(listed=True, usable=True, written=True))

    def test_the_unit_reads_the_chosen_directory(self) -> None:
        unit = (ROLE / "templates" / "branchleft-listed-image-push.service.j2").read_text("utf-8")
        line = "Environment=DOCKER_CONFIG={{ ops1_image_push_registry_docker_config }}"
        self.assertIn(line, unit.splitlines())


if __name__ == "__main__":
    unittest.main()
