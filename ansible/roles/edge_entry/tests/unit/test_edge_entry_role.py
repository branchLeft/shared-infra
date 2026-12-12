"""Unit tests for what the edge_entry role may give one key: constants, key line and order.

The role makes an account whose one key can run one program as root on the public tenant edge. What
that key may do is decided by four short texts: the key line's options and command, the sudoers
grant, the account's password and the order the tasks run in. The program that the line runs has
its own copies of two of the values (the flag and the verbs), and the edge_stack role installs it
at the path this role names, so these tests hold each pair equal.

Sabotage, the red and then green for the change that made them: drop `restrict` from the key
options, widen the sudoers grant to the program with no argument, point the command at a shell,
move the key task before the program check, or let the program accept `routes` over ssh, and a
test here (or the container test beside it) fails; put it back and they pass.
"""

import importlib.util
import json
import re
import sys
import unittest
from pathlib import Path
from types import ModuleType
from typing import cast

import yaml

ROLE = Path(__file__).resolve().parents[2]
REPO = ROLE.parents[2]
PROGRAM = REPO / "hetzner" / "edge-t" / "entry" / "branchleft_edge_entry.py"
EDGE_STACK_VARS = ROLE.parent / "edge_stack" / "vars" / "main.yml"


def load_yaml(path: Path) -> object:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def mapping(path: Path) -> dict[str, object]:
    document = load_yaml(path)
    if not isinstance(document, dict):
        message = f"{path} is not a mapping"
        raise TypeError(message)
    return {str(key): value for key, value in document.items()}


def tasks(path: Path) -> list[dict[str, object]]:
    document = load_yaml(path)
    if not isinstance(document, list):
        message = f"{path} is not a list"
        raise TypeError(message)
    return [
        {str(key): value for key, value in task.items()}
        for task in document
        if isinstance(task, dict)
    ]


def load_program() -> ModuleType:
    spec = importlib.util.spec_from_file_location("branchleft_edge_entry_under_test", PROGRAM)
    if spec is None or spec.loader is None:
        message = f"cannot load {PROGRAM}"
        raise ImportError(message)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


VARS = mapping(ROLE / "vars" / "main.yml")
DEFAULTS = mapping(ROLE / "defaults" / "main.yml")
PROGRAM_MODULE = load_program()
TEMPLATE = (ROLE / "templates" / "authorized_keys.j2").read_text(encoding="utf-8")


def text(name: str) -> str:
    value = VARS[name]
    if not isinstance(value, str):
        message = f"{name} is not a string"
        raise TypeError(message)
    return value


def render(template: str) -> str:
    """Fill the plain `{{ name }}` references of a text from vars/main.yml, as Jinja would."""

    def fill(match: re.Match[str]) -> str:
        name = match.group(1).strip()
        if name == "edge_entry_key":
            return "ssh-ed25519 " + "A" * 68
        return text(name)

    return re.sub(r"\{\{\s*([A-Za-z_]+)\s*\}\}", fill, template)


class ConstantsMatchTheirOtherCopies(unittest.TestCase):
    def test_the_program_path_is_the_one_edge_stack_installs(self) -> None:
        self.assertEqual(
            text("edge_entry_program"), str(mapping(EDGE_STACK_VARS)["edge_stack_entry_program"])
        )

    def test_the_serve_flag_is_the_programs(self) -> None:
        self.assertEqual(text("edge_entry_serve_flag"), PROGRAM_MODULE.SERVE_FLAG)

    def test_the_programs_ssh_request_is_the_two_verbs_and_no_third(self) -> None:
        pattern = PROGRAM_MODULE.SSH_REQUEST
        self.assertIsNotNone(pattern.match("publish blog"))
        self.assertIsNotNone(pattern.match("withdraw blog"))
        self.assertIsNone(pattern.match("routes"))

    def test_the_switch_defaults_to_off_and_the_key_has_no_default(self) -> None:
        self.assertEqual(DEFAULTS, {"edge_entry_enabled": False})


class TheKeyLine(unittest.TestCase):
    def line(self) -> str:
        return render(TEMPLATE).rstrip("\n")

    def test_it_is_one_line_restricted_and_forced_to_sudo_and_the_program_and_the_flag(
        self,
    ) -> None:
        self.assertEqual(
            self.line(),
            'restrict,command="/usr/bin/sudo -n /usr/local/sbin/branchleft-edge-entry'
            ' --from-ssh" ssh-ed25519 ' + "A" * 68,
        )
        self.assertEqual(TEMPLATE.count("\n"), 1)

    def test_the_options_are_restrict_and_nothing_that_gives_a_right_back(self) -> None:
        self.assertEqual(text("edge_entry_key_options"), "restrict")
        for given_back in (
            "permitopen",
            "port-forwarding",
            "pty",
            "agent-forwarding",
            "X11-forwarding",
            "user-rc",
        ):
            self.assertNotIn(given_back, self.line())

    def test_there_is_no_from_option_because_the_address_is_not_in_the_repository(self) -> None:
        self.assertNotIn("from=", self.line())


class TheKeyPattern(unittest.TestCase):
    def accepts(self, line: str) -> bool:
        return re.search(text("edge_entry_key_pattern"), line) is not None

    def test_one_plain_ed25519_key_passes_with_or_without_a_comment(self) -> None:
        body = "AAAAC3NzaC1lZDI1NTE5AAAAI" + "A" * 43
        self.assertTrue(self.accepts(f"ssh-ed25519 {body}"))
        self.assertTrue(self.accepts(f"ssh-ed25519 {body} controller@ops"))

    def test_every_other_shape_is_refused(self) -> None:
        body = "AAAAC3NzaC1lZDI1NTE5AAAAI" + "A" * 43
        for line in (
            "",
            f"ssh-rsa {body}",
            f'command="/bin/sh" ssh-ed25519 {body}',
            f"restrict ssh-ed25519 {body}",
            f"ssh-ed25519 {body}\n",
            f"ssh-ed25519 {body}\nssh-ed25519 {body}",
            f"ssh-ed25519 {body[:-1]}",
            f"ssh-ed25519 {body}A",
            f"ssh-ed25519 {body} comment\nsecond",
            f" ssh-ed25519 {body}",
        ):
            with self.subTest(line=line):
                self.assertFalse(self.accepts(line))


class TheSudoersGrant(unittest.TestCase):
    def test_two_lines_one_grant_of_one_program_with_one_argument(self) -> None:
        lines = [render(str(line)) for line in VARS["edge_entry_sudoers_lines"]]  # type: ignore[attr-defined]
        self.assertEqual(
            lines,
            [
                'Defaults!/usr/local/sbin/branchleft-edge-entry env_keep += "SSH_ORIGINAL_COMMAND"',
                "edge-entry ALL=(root) NOPASSWD: /usr/local/sbin/branchleft-edge-entry --from-ssh",
            ],
        )

    def test_the_grant_has_no_wildcard_alias_or_second_command(self) -> None:
        grant = render(str(VARS["edge_entry_sudoers_lines"][1]))  # type: ignore[index]
        self.assertNotRegex(grant, r"[*,!]|\bALL\b.*\bALL\b.*\bALL\b|SETENV")
        self.assertEqual(grant.count("/"), 4)

    def test_the_file_name_has_no_dot_and_no_trailing_tilde(self) -> None:
        name = text("edge_entry_sudoers_name")
        self.assertNotIn(".", name)
        self.assertFalse(name.endswith("~"))


class TheTasks(unittest.TestCase):
    def test_every_task_is_behind_the_owners_switch_one_way_or_the_other(self) -> None:
        main = tasks(ROLE / "tasks" / "main.yml")
        self.assertEqual(len(main), 2)
        self.assertEqual(main[0]["when"], "edge_entry_enabled | bool")
        self.assertEqual(main[1]["when"], "not (edge_entry_enabled | bool)")
        self.assertEqual(main[1]["ansible.builtin.import_tasks"], "_remove.yml")

    def test_off_removes_the_key_line_first_then_the_grant_then_the_account_and_its_home(
        self,
    ) -> None:
        removal = tasks(ROLE / "tasks" / "_remove.yml")
        names = [str(task["name"]) for task in removal]
        self.assertEqual(
            [
                name
                for name in names
                if name.startswith("Remove the") or name.startswith("Refuse to free")
            ],
            [
                "Remove the entry account's key line, so its key can no longer log in",
                "Remove the entry account's sudoers file",
                "Refuse to free the account while a process still runs as it",
                "Remove the entry account",
                "Remove the account's .ssh directory",
                "Remove the account's home directory",
            ],
        )
        paths = [
            task["ansible.builtin.file"]["path"]  # type: ignore[index]
            for task in removal
            if "ansible.builtin.file" in task
        ]
        self.assertEqual(
            paths,
            [
                "{{ edge_entry_authorized_keys }}",
                "/etc/sudoers.d/{{ edge_entry_sudoers_name }}",
                "{{ edge_entry_ssh_dir }}",
                "{{ edge_entry_home }}",
            ],
        )
        for task in removal:
            if "ansible.builtin.file" in task or "ansible.builtin.user" in task:
                module = (
                    "ansible.builtin.file"
                    if "ansible.builtin.file" in task
                    else "ansible.builtin.user"
                )
                self.assertEqual(task[module]["state"], "absent")  # type: ignore[index]
        user = next(task for task in removal if "ansible.builtin.user" in task)
        self.assertIs(user["ansible.builtin.user"]["remove"], False)  # type: ignore[index]

    def test_nothing_is_removed_before_the_account_is_shown_to_be_the_roles_own(self) -> None:
        removal = tasks(ROLE / "tasks" / "_remove.yml")
        names = [str(task["name"]) for task in removal]
        check = names.index(
            "Refuse an account or a home that this role did not make, before anything is removed"
        )
        for position, task in enumerate(removal):
            if "ansible.builtin.file" in task or "ansible.builtin.user" in task:
                self.assertGreater(position, check, task["name"])
        asserted = json.dumps(removal[check])
        for fact in ("edge_entry_system_uid_max", "edge_entry_comment", "edge_entry_home"):
            self.assertIn(fact, asserted)
        self.assertIn("pw_name == 'root'", asserted)

    def test_the_comment_the_check_wants_is_the_one_the_account_is_made_with(self) -> None:
        made = tasks(ROLE / "tasks" / "_account.yml")[0]["ansible.builtin.user"]
        self.assertEqual(made["comment"], "{{ edge_entry_comment }}")  # type: ignore[index]
        self.assertEqual(made["home"], "{{ edge_entry_home }}")  # type: ignore[index]
        self.assertEqual(VARS["edge_entry_comment"], "Tenant edge entry, forced command")
        self.assertLess(int(str(VARS["edge_entry_system_uid_max"])), 1000)

    def test_processes_of_the_account_are_asked_then_made_to_end_and_the_role_refuses_if_one_stays(
        self,
    ) -> None:
        removal = tasks(ROLE / "tasks" / "_remove.yml")
        names = [str(task["name"]) for task in removal]
        order = [
            "Remove the entry account's sudoers file",
            "Look for processes running as the entry account",
            "Ask them to end",
            "Wait for them to end",
            "Make any that did not end, end",
            "Wait for the last of them",
            "Refuse to free the account while a process still runs as it",
            "Remove the entry account",
        ]
        self.assertEqual(
            [names.index(name) for name in order], sorted(names.index(n) for n in order)
        )
        by_name = dict(zip(names, removal, strict=True))

        def argv(name: str) -> list[str]:
            command = cast(dict[str, list[str]], by_name[name]["ansible.builtin.command"])
            return command["argv"]

        self.assertEqual(argv("Ask them to end")[:2], ["pkill", "-TERM"])
        self.assertEqual(argv("Make any that did not end, end")[:2], ["pkill", "-KILL"])
        for name in (
            "Look for processes running as the entry account",
            "Wait for them to end",
            "Wait for the last of them",
        ):
            self.assertEqual(argv(name)[:2], ["ps", "-U"])
        self.assertIs(
            by_name["Look for processes running as the entry account"]["check_mode"], False
        )
        self.assertEqual(
            by_name["Wait for the last of them"]["until"],
            "(edge_entry_remove_last.stdout_lines | reject('match', '^\\s*Z') | list | length) == 0",
        )

    def test_off_never_touches_what_edge_stack_owns_or_reads_the_key(self) -> None:
        text = (ROLE / "tasks" / "_remove.yml").read_text(encoding="utf-8")
        body = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        for forbidden in (
            "edge_entry_program",
            "edge_entry_key",
            "edge-descriptors",
            "edge-tenants",
            "edge-zones",
            "branchleft/",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, body)

    def test_the_order_is_inputs_program_account_sudoers_and_the_key_last(self) -> None:
        block = cast(list[dict[str, object]], tasks(ROLE / "tasks" / "main.yml")[0]["block"])
        order = [str(item["ansible.builtin.import_tasks"]) for item in block]
        self.assertEqual(
            order, ["_inputs.yml", "_program.yml", "_account.yml", "_sudoers.yml", "_keys.yml"]
        )

    def test_the_account_has_no_usable_password_and_its_task_hides_the_value(self) -> None:
        task = tasks(ROLE / "tasks" / "_account.yml")[0]
        arguments = task["ansible.builtin.user"]
        self.assertEqual(arguments["password"], "*")  # type: ignore[index]
        self.assertEqual(arguments["system"], True)  # type: ignore[index]
        self.assertEqual(arguments["create_home"], False)  # type: ignore[index]
        self.assertTrue(task["no_log"])

    def test_the_home_and_the_ssh_directory_are_roots(self) -> None:
        for task in tasks(ROLE / "tasks" / "_account.yml")[1:]:
            with self.subTest(task=task["name"]):
                arguments = task["ansible.builtin.file"]
                self.assertEqual((arguments["owner"], arguments["group"]), ("root", "root"))  # type: ignore[index]
                self.assertEqual(arguments["mode"], "0755")  # type: ignore[index]

    def test_the_key_file_is_roots_readable_by_the_account_and_hidden(self) -> None:
        (task,) = tasks(ROLE / "tasks" / "_keys.yml")
        arguments = task["ansible.builtin.template"]
        self.assertEqual(arguments["owner"], "root")  # type: ignore[index]
        self.assertEqual(arguments["group"], "{{ edge_entry_user }}")  # type: ignore[index]
        self.assertEqual(arguments["mode"], "0640")  # type: ignore[index]
        self.assertTrue(task["no_log"])
        self.assertIs(task["diff"], False)

    def test_the_sudoers_task_is_checked_by_visudo_strictly_and_its_diff_is_shown(self) -> None:
        (task,) = tasks(ROLE / "tasks" / "_sudoers.yml")
        arguments = task["ansible.builtin.copy"]
        self.assertEqual(arguments["validate"], "/usr/sbin/visudo -csf %s")  # type: ignore[index]
        self.assertEqual(arguments["mode"], "0440")  # type: ignore[index]
        self.assertNotIn("no_log", task)
        self.assertNotIn("diff", task)

    def test_the_role_never_writes_the_program(self) -> None:
        for path in sorted((ROLE / "tasks").glob("*.yml")):
            for task in tasks(path):
                for module in (
                    "ansible.builtin.copy",
                    "ansible.builtin.template",
                    "ansible.builtin.file",
                ):
                    if module in task:
                        arguments = cast(dict[str, object], task[module])
                        dest = str(arguments.get("dest", arguments.get("path", "")))
                        with self.subTest(task=task["name"]):
                            self.assertNotIn("edge_entry_program", dest)

    def test_the_program_check_refuses_a_loose_program_outside_check_mode_only(self) -> None:
        check = tasks(ROLE / "tasks" / "_program.yml")[1]
        conditions = [
            str(item)
            for item in cast(
                list[object], cast(dict[str, object], check["ansible.builtin.assert"])["that"]
            )
        ]
        self.assertTrue(all(item.startswith("ansible_check_mode or ") for item in conditions))
        joined = " ".join(conditions)
        for needed in (
            "exists",
            "isreg",
            "uid == 0",
            "xusr",
            "not edge_entry_program_stat.stat.wgrp",
            "not edge_entry_program_stat.stat.woth",
        ):
            self.assertIn(needed, joined)


if __name__ == "__main__":
    unittest.main()
