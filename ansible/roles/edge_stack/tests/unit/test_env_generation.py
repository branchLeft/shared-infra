"""Unit tests for the generated secrets file: the opt-in, its task order, and its no_log rules.

The role generates /etc/branchleft/edge.env on edge-t only (README, "Generated secrets file").
These tests read the real YAML and hold the shape the behaviour depends on:

- the option defaults to false in the role and is set true only by edget's playbook, so edge1's
  run never includes the generation file (test_only_edget_opts_in, test_the_include_is_gated);
- the generation runs only while the file is absent (test_generation_is_due_only_when_absent);
- the mailbox is checked before anything is written (test_the_mailbox_is_refused_before_a_write);
- the key is made and written by no_log tasks, and the file task is diff: false, owner root,
  mode 0600 and force: false, so an existing file is never overwritten
  (test_the_write_is_no_log_and_once);
- the existing refusal of a wrong owner, mode or kind of file still stands
  (test_the_assertion_still_refuses_owner_mode_and_kind).

Sabotage, red and then green, is recorded in the PR: set edge_stack_generate_env true in the
defaults or in edge1's playbook; drop the `not exists` from the due fact; drop force: false or
no_log from the write; drop the mode assertion from _assert.yml. Each makes one of these tests
fail; restore it and they pass.
"""

import unittest
from pathlib import Path
from typing import cast

import yaml  # type: ignore[import-untyped]

# One parsed YAML mapping. Values stay object until a test narrows them with cast at the point
# it reads them, so no Any is written anywhere.
Node = dict[str, object]

ROLE = Path(__file__).resolve().parents[2]
ANSIBLE = ROLE.parents[1]
GENERATE = ROLE / "tasks" / "_generate_env.yml"
RUN = ROLE / "tasks" / "_run.yml"
ASSERT = ROLE / "tasks" / "_assert.yml"
OPTION = "edge_stack_generate_env"
COPY = "ansible.builtin.copy"
COMMAND = "ansible.builtin.command"
ASSERTION = "ansible.builtin.assert"


def parse(path: Path) -> object:
    """Return the YAML document at path, uninterpreted; each reader narrows it once."""
    return cast(object, yaml.safe_load(path.read_text(encoding="utf-8")))


def mapping(path: Path) -> Node:
    document = parse(path)
    if not isinstance(document, dict):
        message = f"{path} is not a mapping"
        raise TypeError(message)
    return cast(Node, document)


def tasks(path: Path) -> list[Node]:
    document = parse(path)
    if not isinstance(document, list):
        message = f"{path} is not a task list"
        raise TypeError(message)
    return cast(list[Node], document)


def only_task(items: list[Node], module: str) -> Node:
    found = [item for item in items if module in item]
    if len(found) != 1:
        message = f"expected one {module} task, found {len(found)}"
        raise AssertionError(message)
    return found[0]


def checks_of(task: Node) -> list[object]:
    return cast(list[object], cast(Node, task[ASSERTION])["that"])


class DefaultsAndOptIn(unittest.TestCase):
    def test_the_role_defaults_the_option_off_and_the_mailbox_empty(self) -> None:
        defaults = mapping(ROLE / "defaults" / "main.yml")
        self.assertIs(defaults[OPTION], False)
        self.assertEqual(defaults["edge_stack_acme_email"], "")

    def test_the_option_is_a_bool_input_defaulting_false(self) -> None:
        spec = mapping(ROLE / "meta" / "argument_specs.yml")
        main = cast(Node, cast(Node, spec["argument_specs"])["main"])
        option = cast(Node, cast(Node, main["options"])[OPTION])
        self.assertEqual(option["type"], "bool")
        self.assertIs(option["default"], False)

    def test_only_edget_opts_in(self) -> None:
        edget = parse(ANSIBLE / "playbooks" / "edget.yml")
        if not isinstance(edget, list):
            message = "edget.yml is not a play list"
            raise TypeError(message)
        play = cast(Node, edget[0])
        self.assertIs(cast(Node, play["vars"])[OPTION], True)
        edge1_text = (ANSIBLE / "playbooks" / "edge1.yml").read_text(encoding="utf-8")
        self.assertNotIn(OPTION, edge1_text)

    def test_the_mailbox_is_read_from_the_owner_vars_of_edget_only(self) -> None:
        owner = mapping(ANSIBLE / "owner_vars" / "edget.yml")
        self.assertEqual(owner["edge_stack_acme_email"], "acme@branchleft.co.uk")
        edge1_text = (ANSIBLE / "owner_vars" / "edge1.yml").read_text(encoding="utf-8")
        self.assertNotIn("edge_stack_acme_email", edge1_text)


class TheInclude(unittest.TestCase):
    def test_the_include_is_gated_on_the_option_and_runs_before_the_assertions(self) -> None:
        includes = [item for item in tasks(RUN) if "ansible.builtin.include_tasks" in item]
        order = [str(item["ansible.builtin.include_tasks"]) for item in includes]
        generate = includes[order.index("_generate_env.yml")]
        self.assertEqual(generate.get("when"), f"{OPTION} | bool")
        self.assertLess(order.index("_generate_env.yml"), order.index("_assert.yml"))


class TheGeneration(unittest.TestCase):
    def test_generation_is_due_only_when_absent(self) -> None:
        items = tasks(GENERATE)
        due = cast(Node, only_task(items, "ansible.builtin.set_fact")["ansible.builtin.set_fact"])
        self.assertEqual(
            due["edge_stack_env_generate_due"],
            "{{ not edge_stack_env_before.stat.exists }}",
        )
        stat = cast(Node, only_task(items, "ansible.builtin.stat")["ansible.builtin.stat"])
        self.assertIs(stat["follow"], False)

    def test_the_mailbox_is_refused_before_a_write(self) -> None:
        items = tasks(GENERATE)
        assert_index = next(i for i, item in enumerate(items) if ASSERTION in item)
        copy_index = next(i for i, item in enumerate(items) if COPY in item)
        self.assertLess(assert_index, copy_index)
        self.assertTrue(any("is match" in str(check) for check in checks_of(items[assert_index])))

    def test_the_write_is_no_log_and_once(self) -> None:
        items = tasks(GENERATE)
        write = next(item for item in items if COPY in item)
        body = cast(Node, write[COPY])
        self.assertIs(write["no_log"], True)
        self.assertIs(write["diff"], False)
        self.assertIs(body["force"], False)
        self.assertEqual(body["mode"], "0600")
        self.assertEqual((body["owner"], body["group"]), ("root", "root"))
        self.assertEqual(body["dest"], "{{ edge_stack_env_file }}")
        self.assertIn("CROWDSEC_BOUNCER_KEY=", str(body["content"]))
        self.assertIn("ACME_EMAIL={{ edge_stack_acme_email }}", str(body["content"]))

    def test_the_key_is_made_by_a_no_log_command_on_the_host(self) -> None:
        made = next(item for item in tasks(GENERATE) if COMMAND in item)
        self.assertIs(made["no_log"], True)
        argv = cast(list[object], cast(Node, made[COMMAND])["argv"])
        self.assertEqual(argv[:2], ["openssl", "rand"])

    def test_no_generation_write_runs_outside_check_mode(self) -> None:
        for item in tasks(GENERATE):
            if COPY in item or COMMAND in item:
                self.assertIn("ansible_check_mode", str(item["when"]))


class TheRefusalStands(unittest.TestCase):
    def test_the_assertion_still_refuses_owner_mode_and_kind(self) -> None:
        items = tasks(ASSERT)
        env = next(item for item in items if ASSERTION in item and "stat.exists" in str(item))
        checks = " ".join(str(check) for check in checks_of(env))
        needles = (
            "isreg",
            "islnk",
            "pw_name == 'root'",
            "gr_name == 'root'",
            "mode == '0600'",
        )
        for needle in needles:
            self.assertIn(needle, checks)


if __name__ == "__main__":
    unittest.main()
