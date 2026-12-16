"""Unit tests for the host's age identity: the switch, the once-only key and its no_log rules.

The role makes /etc/branchleft/host-age/identity.txt once and publishes only the public half
(README). These tests read the real YAML and hold the shape the behaviour depends on:

- the switch defaults to false and the role includes nothing while it is false
  (test_the_switch_defaults_off, test_the_include_is_gated);
- the identity is made only when it is absent, by age-keygen -o with creates: on the same path
  (test_the_identity_is_made_once);
- no task writes the identity's content, so an identity already there stays byte-identical
  (test_no_task_writes_the_identity_content);
- the key tasks are no_log and diff: false, and only the public file is world-readable
  (test_key_tasks_are_no_log_and_public_only).

Sabotage, red and then green, is recorded in the pull request: set the switch true in defaults;
drop `creates:` or the `not exists` guard from the identity task; add `force: true` or a content
line to the identity file task; drop no_log from the public copy.
"""

import unittest
from pathlib import Path
from typing import cast

import yaml

Node = dict[str, object]

ROLE = Path(__file__).resolve().parents[2]
TASKS = ROLE / "tasks" / "_identity.yml"
MAIN = ROLE / "tasks" / "main.yml"
DEFAULTS = ROLE / "defaults" / "main.yml"
SWITCH = "host_age_identity_enabled"
COMMAND = "ansible.builtin.command"
FILE = "ansible.builtin.file"
COPY = "ansible.builtin.copy"


def load(path: Path) -> object:
    return cast(object, yaml.safe_load(path.read_text(encoding="utf-8")))


def task_list() -> list[Node]:
    document = load(TASKS)
    if not isinstance(document, list):
        message = f"{TASKS} is not a task list"
        raise TypeError(message)
    return cast(list[Node], document)


def named(name_part: str) -> Node:
    found = [task for task in task_list() if name_part in str(task.get("name", ""))]
    if len(found) != 1:
        message = f"expected one task named like {name_part!r}, found {len(found)}"
        raise AssertionError(message)
    return found[0]


class SwitchTests(unittest.TestCase):
    def test_the_switch_defaults_off(self) -> None:
        defaults = load(DEFAULTS)
        assert isinstance(defaults, dict)
        self.assertIs(cast(Node, defaults)[SWITCH], False)

    def test_the_include_is_gated(self) -> None:
        document = load(MAIN)
        assert isinstance(document, list)
        task = cast(list[Node], document)[0]
        self.assertEqual(task["when"], f"{SWITCH} | bool")


class IdentityTests(unittest.TestCase):
    def test_the_identity_is_made_only_when_absent(self) -> None:
        task = named("Make the identity once")
        command = cast(Node, task[COMMAND])
        argv = cast(list[str], command["argv"])
        self.assertEqual(argv[:2], ["age-keygen", "-o"])
        self.assertEqual(command["creates"], "{{ host_age_identity_file }}")
        self.assertIn("not host_age_identity_before.stat.exists", cast(list[str], task["when"]))

    def test_the_identity_is_made_without_printing(self) -> None:
        task = named("Make the identity once")
        self.assertIs(task["no_log"], True)
        self.assertIs(task["diff"], False)

    def test_the_identity_is_made_once(self) -> None:
        make = named("Make the identity once")
        self.assertIn("creates", cast(Node, make[COMMAND]))
        before = named("Look for the identity before anything is made")
        self.assertEqual(before["register"], "host_age_identity_before")


class ExistingIdentityTests(unittest.TestCase):
    def test_no_task_writes_the_identity_content(self) -> None:
        for task in task_list():
            if "ansible.builtin.file" in task or FILE in task:
                args = cast(Node, task[FILE])
                self.assertNotIn("content", args)
                self.assertNotIn("src", args)
                self.assertNotEqual(args.get("state"), "touch")
            if COPY in task:
                self.assertNotIn(
                    "{{ host_age_identity_file }}",
                    str(cast(Node, task[COPY]).get("dest")),
                    task.get("name"),
                )
            if COMMAND in task:
                self.assertNotIn("stdin", cast(Node, task[COMMAND]))

    def test_the_mode_task_never_forces_a_write(self) -> None:
        mode = named("Keep the identity root-only")
        args = cast(Node, mode[FILE])
        self.assertEqual(args["state"], "file")
        self.assertNotIn("force", args)


class PublicHalfTests(unittest.TestCase):
    def test_key_tasks_are_no_log_and_public_only(self) -> None:
        for name_part in (
            "Make the identity once",
            "Keep the identity root-only",
            "Derive the public half",
            "Publish only the public half",
        ):
            with self.subTest(name_part):
                task = named(name_part)
                self.assertIs(task["no_log"], True)
                self.assertIs(task["diff"], False)

    def test_only_the_public_file_is_world_readable(self) -> None:
        publish = cast(Node, named("Publish only the public half")[COPY])
        self.assertEqual(publish["dest"], "{{ host_age_identity_public_file }}")
        self.assertEqual(publish["mode"], "0644")
        identity = cast(Node, named("Keep the identity root-only")[FILE])
        self.assertEqual(identity["mode"], "0600")
        directory = cast(Node, named("Make the directory of the identity")[FILE])
        self.assertEqual(directory["mode"], "0700")


class PublishedNewlineTests(unittest.TestCase):
    """The published public half is the key and exactly one real newline: 63 bytes, not 64."""

    def publish_content(self) -> str:
        content = cast(Node, named("Publish only the public half")[COPY])["content"]
        assert isinstance(content, str)
        return content

    def test_the_newline_is_a_real_newline_not_two_characters(self) -> None:
        content = self.publish_content()
        self.assertTrue(content.endswith("}}\n"), content)
        self.assertNotIn("\\n", content, "a literal backslash-n would publish two extra bytes")

    def test_verify_requires_the_key_and_one_newline_in_63_bytes(self) -> None:
        verify = (ROLE / "molecule" / "default" / "verify.yml").read_text(encoding="utf-8")
        self.assertIn("== 63", verify)
        self.assertIn("{58}\\n\\Z", verify)


if __name__ == "__main__":
    unittest.main()
