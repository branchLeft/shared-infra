"""Unit tests for the generated secrets file: the opt-in, the order of its tasks, and their no_log rules.

The role generates /etc/branchleft/edge.env on edge-t only (README, "Generated secrets file"). These
tests read the real YAML and hold the shape the behaviour depends on:

- the option defaults to false in the role and is set true only by edget's playbook, so edge1's run
  never includes the generation file (test_only_edget_opts_in, test_the_include_is_gated);
- the generation runs only while the file is absent (test_generation_is_due_only_when_absent);
- the mailbox is checked before anything is written (test_the_mailbox_is_refused_before_a_write);
- the key is made and written by tasks that are no_log, and the file task is diff: false, owner root,
  mode 0600 and force: false, so an existing file is never overwritten (test_the_write_is_no_log_and_once);
- the existing refusal of a wrong owner, mode or kind of file still stands (test_the_refusal_stands).

Sabotage, the red and then green, recorded in the PR: set edge_stack_generate_env true in defaults
or in edge1's playbook; drop the `not exists` from the due fact; drop force: false or no_log from the
write; drop the mode assertion from _assert.yml. Each makes one of these tests fail; restore it and
they pass.
"""

import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parents[2]
ANSIBLE = ROLE.parents[1]
GENERATE = ROLE / "tasks" / "_generate_env.yml"
RUN = ROLE / "tasks" / "_run.yml"
ASSERT = ROLE / "tasks" / "_assert.yml"
OPTION = "edge_stack_generate_env"


def load(path: Path) -> list[dict[str, object]] | dict[str, object]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def tasks(path: Path) -> list[dict[str, object]]:
    document = load(path)
    if not isinstance(document, list):
        message = f"{path} is not a task list"
        raise TypeError(message)
    return document


def task_named(items: list[dict[str, object]], module: str) -> dict[str, object]:
    found = [item for item in items if module in item]
    if len(found) != 1:
        message = f"expected one {module} task, found {len(found)}"
        raise AssertionError(message)
    return found[0]


class DefaultsAndOptIn(unittest.TestCase):
    def test_the_role_defaults_the_option_off_and_the_mailbox_empty(self) -> None:
        defaults = load(ROLE / "defaults" / "main.yml")
        self.assertIs(defaults[OPTION], False)  # type: ignore[index]
        self.assertEqual(defaults["edge_stack_acme_email"], "")  # type: ignore[index]

    def test_the_option_is_a_bool_input_defaulting_false(self) -> None:
        spec = load(ROLE / "meta" / "argument_specs.yml")
        option = spec["argument_specs"]["main"]["options"][OPTION]  # type: ignore[index]
        self.assertEqual(option["type"], "bool")
        self.assertIs(option["default"], False)

    def test_only_edget_opts_in(self) -> None:
        edget = load(ANSIBLE / "playbooks" / "edget.yml")
        self.assertIs(edget[0]["vars"][OPTION], True)  # type: ignore[index]
        edge1_text = (ANSIBLE / "playbooks" / "edge1.yml").read_text(encoding="utf-8")
        self.assertNotIn(OPTION, edge1_text)

    def test_the_mailbox_is_read_from_the_owner_vars_of_edget_only(self) -> None:
        owner = load(ANSIBLE / "owner_vars" / "edget.yml")
        self.assertEqual(owner["edge_stack_acme_email"], "acme@branchleft.co.uk")  # type: ignore[index]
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
        due = task_named(items, "ansible.builtin.set_fact")["ansible.builtin.set_fact"]
        self.assertEqual(due["edge_stack_env_generate_due"], "{{ not edge_stack_env_before.stat.exists }}")  # type: ignore[index]
        stat = task_named(items, "ansible.builtin.stat")
        self.assertIs(stat["ansible.builtin.stat"]["follow"], False)  # type: ignore[index]

    def test_the_mailbox_is_refused_before_a_write(self) -> None:
        items = tasks(GENERATE)
        names = [str(item.get("name", "")) for item in items]
        assert_index = next(i for i, item in enumerate(items) if "ansible.builtin.assert" in item)
        copy_index = next(i for i, item in enumerate(items) if "ansible.builtin.copy" in item)
        self.assertLess(assert_index, copy_index, names)
        checks = items[assert_index]["ansible.builtin.assert"]["that"]  # type: ignore[index]
        self.assertTrue(any("is match" in str(check) for check in checks))

    def test_the_write_is_no_log_and_once(self) -> None:
        items = tasks(GENERATE)
        write = items[next(i for i, item in enumerate(items) if "ansible.builtin.copy" in item)]
        body = write["ansible.builtin.copy"]  # type: ignore[index]
        self.assertIs(write["no_log"], True)
        self.assertIs(write["diff"], False)
        self.assertIs(body["force"], False)
        self.assertEqual(body["mode"], "0600")
        self.assertEqual((body["owner"], body["group"]), ("root", "root"))
        self.assertEqual(body["dest"], "{{ edge_stack_env_file }}")
        self.assertIn("CROWDSEC_BOUNCER_KEY=", body["content"])
        self.assertIn("ACME_EMAIL={{ edge_stack_acme_email }}", body["content"])

    def test_the_key_is_made_by_a_no_log_command_on_the_host(self) -> None:
        items = tasks(GENERATE)
        made = items[next(i for i, item in enumerate(items) if "ansible.builtin.command" in item)]
        self.assertIs(made["no_log"], True)
        self.assertEqual(made["ansible.builtin.command"]["argv"][:2], ["openssl", "rand"])  # type: ignore[index]

    def test_no_generation_task_runs_in_check_mode(self) -> None:
        for item in tasks(GENERATE):
            if "ansible.builtin.copy" in item or "ansible.builtin.command" in item:
                self.assertIn("ansible_check_mode", str(item["when"]))


class TheRefusalStands(unittest.TestCase):
    def test_the_assertion_still_refuses_owner_mode_and_kind(self) -> None:
        items = tasks(ASSERT)
        env = next(item for item in items if "ansible.builtin.assert" in item and "stat.exists" in str(item))
        checks = " ".join(str(check) for check in env["ansible.builtin.assert"]["that"])  # type: ignore[index]
        for needle in ("isreg", "islnk", "pw_name == 'root'", "gr_name == 'root'", "mode == '0600'"):
            self.assertIn(needle, checks)


if __name__ == "__main__":
    unittest.main()
