"""The role's contract: the switch, the one key line, the one sudoers rule, the inputs, the pins.

The program's own behaviour is `test_tenant_db_depart_entry.py`, and the forced command as a real
sshd serves it is the Molecule scenario's. This file holds what joins them: that the line the key
is installed with, the rule sudo reads and the path the program is installed at name the same
program and nothing else; that the switch is off unless it is turned on, and that off takes the
way in away; and that the values the program copies from the creation role still match it.
"""

from __future__ import annotations

import importlib.util
import re
import sys
import unittest
from pathlib import Path
from types import ModuleType

import jinja2
import tenant_db_depart_entry as entry
import yaml

ROLE = Path(__file__).resolve().parents[2]
ROLES = ROLE.parent
CREATE_ROLE = ROLES / "db_t1_tenant_entry"


def as_dict(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise AssertionError(f"not a mapping: {value!r}")
    return {str(key): item for key, item in value.items()}


def as_list(value: object) -> list[object]:
    if not isinstance(value, list):
        raise AssertionError(f"not a list: {value!r}")
    return value


def as_str(value: object) -> str:
    if not isinstance(value, str):
        raise AssertionError(f"not a string: {value!r}")
    return value


def load(path: Path) -> object:
    parsed: object = yaml.safe_load(path.read_text(encoding="utf-8"))
    return parsed


VARS = as_dict(load(ROLE / "vars" / "main.yml"))
DEFAULTS = as_dict(load(ROLE / "defaults" / "main.yml"))
TASKS = [as_dict(item) for item in as_list(load(ROLE / "tasks" / "main.yml"))]
INPUT_TASKS = [as_dict(item) for item in as_list(load(ROLE / "tasks" / "_inputs.yml"))]
SPECS = as_dict(load(ROLE / "meta" / "argument_specs.yml"))

# A real-shaped ed25519 public key, made for this test and never used anywhere.
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "EXAMPLE" * 6 + "0"
ADDRESS = "192.0.2.10"
PREFIX = "db_t1_tenant_depart_entry_"


def var(name: str) -> str:
    return as_str(VARS[name])


def render(name: str) -> str:
    environment = jinja2.Environment(  # noqa: S701 - plain text files, not HTML
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True
    )
    source = (ROLE / "templates" / name).read_text(encoding="utf-8")
    values: dict[str, object] = {
        **VARS,
        f"{PREFIX}key": KEY,
        f"{PREFIX}address": ADDRESS,
    }
    return environment.from_string(source).render(**values)


def blocks() -> tuple[dict[str, object], dict[str, object]]:
    """The two blocks of tasks/main.yml: the one that installs and the one that takes away."""
    on = next(item for item in TASKS if item["name"] == "Install the departure entry point")
    off = next(item for item in TASKS if item["name"] == "Take the departure entry point away")
    return on, off


def tasks_of(block: dict[str, object]) -> list[dict[str, object]]:
    return [as_dict(item) for item in as_list(block["block"])]


def task(name_part: str) -> dict[str, object]:
    on, off = blocks()
    found = [
        item for item in [*tasks_of(on), *tasks_of(off)] if name_part in str(item.get("name", ""))
    ]
    if len(found) != 1:
        raise AssertionError(f"{len(found)} tasks name {name_part!r}")
    return found[0]


def load_creation_program() -> ModuleType:
    path = CREATE_ROLE / "files" / "tenant_db_entry.py"
    spec = importlib.util.spec_from_file_location("creation_program", path)
    if spec is None or spec.loader is None:
        raise AssertionError("the creation program cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    # A dataclass looks its own module up by name while it is being defined.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class SwitchTests(unittest.TestCase):
    def test_the_switch_is_off_by_default(self) -> None:
        self.assertEqual(DEFAULTS, {f"{PREFIX}enabled": False})

    def test_the_spec_agrees_the_switch_is_a_bool_that_is_off(self) -> None:
        options = as_dict(as_dict(as_dict(SPECS["argument_specs"])["main"])["options"])
        enabled = as_dict(options[f"{PREFIX}enabled"])
        self.assertEqual((enabled["type"], enabled["default"]), ("bool", False))

    def test_the_key_and_the_address_have_no_default_and_the_key_is_hidden(self) -> None:
        options = as_dict(as_dict(as_dict(SPECS["argument_specs"])["main"])["options"])
        for name in (f"{PREFIX}key", f"{PREFIX}address"):
            self.assertNotIn("default", as_dict(options[name]))
        self.assertIs(as_dict(options[f"{PREFIX}key"])["no_log"], True)

    def test_the_role_has_two_blocks_one_for_each_position_and_nothing_outside_them(self) -> None:
        on, off = blocks()
        self.assertEqual(len(TASKS), 2)
        self.assertEqual(on["when"], f"{PREFIX}enabled | bool")
        self.assertEqual(off["when"], f"not ({PREFIX}enabled | bool)")

    def test_off_takes_away_the_key_the_rule_and_the_program_and_makes_nothing(self) -> None:
        _on, off = blocks()
        modules = [as_dict(item).get("ansible.builtin.file", {}) for item in tasks_of(off)]
        self.assertEqual(len(modules), 3)
        self.assertEqual(
            [as_dict(module)["state"] for module in modules], ["absent", "absent", "absent"]
        )
        self.assertEqual(
            [as_dict(module)["path"] for module in modules],
            [
                "{{ " + PREFIX + "authorized_keys_path }}",
                "{{ " + PREFIX + "sudoers_path }}",
                "{{ " + PREFIX + "program_path }}",
            ],
        )

    def test_off_removes_the_key_first_so_the_way_in_closes_before_anything_else(self) -> None:
        _on, off = blocks()
        self.assertIn("departure key", as_str(tasks_of(off)[0]["name"]))

    def test_off_does_not_read_the_inputs(self) -> None:
        _on, off = blocks()
        self.assertNotIn("ansible.builtin.include_tasks", " ".join(str(t) for t in tasks_of(off)))

    def test_on_checks_the_inputs_before_it_changes_anything(self) -> None:
        on, _off = blocks()
        self.assertIn("ansible.builtin.include_tasks", tasks_of(on)[0])
        self.assertEqual(tasks_of(on)[0]["ansible.builtin.include_tasks"], "_inputs.yml")


class InputTests(unittest.TestCase):
    def test_both_inputs_are_checked_for_presence_and_shape(self) -> None:
        for item, name in zip(INPUT_TASKS, ("key", "address"), strict=True):
            conditions = [str(c) for c in as_list(as_dict(item["ansible.builtin.assert"])["that"])]
            self.assertIn(f"{PREFIX}{name} is defined", conditions)
            self.assertTrue(any(f"match({PREFIX}{name}_pattern)" in c for c in conditions))

    def test_the_key_pattern_takes_one_ed25519_key_and_nothing_with_it(self) -> None:
        pattern = re.compile(var("db_t1_tenant_depart_entry_key_pattern"))
        self.assertIsNotNone(pattern.match(KEY))
        for bad in [
            KEY + " comment",
            KEY + "\n",
            KEY + "\n" + KEY,
            'command="id" ' + KEY,
            "ssh-rsa AAAAB3NzaC1yc2E",
            "",
            KEY[:-1],
        ]:
            with self.subTest(bad=bad):
                self.assertIsNone(pattern.match(bad))

    def test_the_address_pattern_takes_one_address_and_no_wildcard_mask_or_list(self) -> None:
        pattern = re.compile(var("db_t1_tenant_depart_entry_address_pattern"))
        self.assertIsNotNone(pattern.match(ADDRESS))
        for bad in [
            "192.0.2.0/24",
            "*",
            "192.0.2.*",
            "192.0.2.10,192.0.2.11",
            "192.0.2.10 ",
            "192.0.2.10\n",
            "192.0.2.256",
            "192.0.2.01",
            "192.0.2",
            "",
            "!192.0.2.10",
        ]:
            with self.subTest(bad=bad):
                self.assertIsNone(pattern.match(bad))


class KeyLineTests(unittest.TestCase):
    def line(self) -> str:
        return render("authorized_keys.j2")

    def test_the_file_is_one_line_with_one_key_and_a_line_break(self) -> None:
        text = self.line()
        self.assertTrue(text.endswith("\n"))
        self.assertEqual(len(text.splitlines()), 1)

    def test_the_line_is_exactly_the_options_the_key_may_have(self) -> None:
        self.assertEqual(
            self.line(),
            'restrict,from="192.0.2.10",'
            'command="/usr/bin/sudo -n /usr/local/sbin/branchleft-tenant-db-depart-entry" '
            f"{KEY}\n",
        )

    def test_it_adds_back_nothing_restrict_takes_away(self) -> None:
        options = self.line().split(" ssh-ed25519 ")[0]
        for forbidden in [
            "pty",
            "port-forwarding",
            "permitopen",
            "permitlisten",
            "agent",
            "X11",
            "user-rc",
            "environment",
            "tunnel",
            "no-",
            "cert-authority",
        ]:
            self.assertNotIn(forbidden, options, forbidden)

    def test_the_command_option_names_the_program_the_role_installs_and_the_rule_allows(
        self,
    ) -> None:
        program = var("db_t1_tenant_depart_entry_program_path")
        self.assertIn(f"{var('db_t1_tenant_depart_entry_sudo_path')} -n {program}", self.line())
        copied = as_dict(task("Install the forced-command program")["ansible.builtin.copy"])
        self.assertEqual(copied["dest"], "{{ db_t1_tenant_depart_entry_program_path }}")
        self.assertIn(f'NOPASSWD: {program} ""', render("sudoers.j2"))

    def test_the_key_is_the_last_thing_the_role_installs(self) -> None:
        on, _off = blocks()
        self.assertIn("Install the departure key", as_str(tasks_of(on)[-1]["name"]))

    def test_the_key_file_is_root_owned_and_not_writable_by_the_account(self) -> None:
        template = as_dict(task("Install the departure key")["ansible.builtin.template"])
        self.assertEqual(template["owner"], "root")
        self.assertEqual(template["mode"], "0640")
        self.assertEqual(template["dest"], "{{ db_t1_tenant_depart_entry_authorized_keys_path }}")

    def test_the_key_tasks_hide_their_result_and_their_diff(self) -> None:
        for part in ("Install the departure key", "Remove the departure key"):
            with self.subTest(task=part):
                self.assertIs(task(part)["no_log"], True)
                self.assertIs(task(part)["diff"], False)

    def test_the_program_copy_hides_its_diff_as_its_sibling_role_does(self) -> None:
        self.assertIs(task("Install the forced-command program")["diff"], False)


class SudoersTests(unittest.TestCase):
    def rules(self) -> list[str]:
        return [
            line
            for line in render("sudoers.j2").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]

    def test_two_lines_and_no_more(self) -> None:
        self.assertEqual(
            self.rules(),
            [
                'Defaults:tenantdbdepart env_keep += "SSH_ORIGINAL_COMMAND"',
                "tenantdbdepart ALL=(root) NOPASSWD: "
                '/usr/local/sbin/branchleft-tenant-db-depart-entry ""',
            ],
        )

    def test_the_rule_names_one_path_with_no_argument_and_no_wildcard(self) -> None:
        rule = self.rules()[1]
        self.assertTrue(rule.endswith(' ""'))
        for forbidden in ["*", "ALL,", ", ", "SETENV", "ALL=(ALL", "NOPASSWD: ALL", "!"]:
            self.assertNotIn(forbidden, rule)

    def test_only_the_request_variable_is_kept_through_sudo(self) -> None:
        kept = [line for line in self.rules() if line.startswith("Defaults")]
        self.assertEqual(len(kept), 1)
        self.assertEqual(re.findall(r'"([^"]+)"', kept[0]), ["SSH_ORIGINAL_COMMAND"])

    def test_the_file_is_checked_with_visudo_and_is_root_only(self) -> None:
        item = as_dict(task("Let the account run the program as root")["ansible.builtin.template"])
        self.assertEqual(item["validate"], "/usr/sbin/visudo -csf %s")
        self.assertEqual((item["owner"], item["group"], item["mode"]), ("root", "root", "0440"))
        self.assertNotIn(".", Path(var("db_t1_tenant_depart_entry_sudoers_path")).name)


class AccountAndFilesTests(unittest.TestCase):
    def test_the_account_has_no_home_made_for_it_and_no_usable_password(self) -> None:
        user = as_dict(
            task("Make the account the departure key logs in as")["ansible.builtin.user"]
        )
        self.assertIs(user["create_home"], False)
        self.assertEqual(user["password"], "*")
        self.assertIs(user["system"], True)

    def test_the_home_and_ssh_directory_are_root_s_and_not_the_account_s(self) -> None:
        directories = as_dict(
            task("Make the account's home and .ssh directory")["ansible.builtin.file"]
        )
        self.assertEqual((directories["owner"], directories["group"]), ("root", "root"))
        self.assertEqual(directories["mode"], "0755")

    def test_the_program_is_root_s_and_is_not_writable_by_anyone_else(self) -> None:
        program = as_dict(task("Install the forced-command program")["ansible.builtin.copy"])
        self.assertEqual(
            (program["owner"], program["group"], program["mode"]), ("root", "root", "0755")
        )
        self.assertTrue(
            (ROLE / "files" / var("db_t1_tenant_depart_entry_program_source")).is_file()
        )

    def test_the_order_is_inputs_account_directories_program_rule_key(self) -> None:
        on, _off = blocks()
        names = [str(item["name"]) for item in tasks_of(on)]
        order = [
            "Refuse an input",
            "Make the account",
            "Make the account's home",
            "Install the forced-command program",
            "Let the account run",
            "Install the departure key",
        ]
        positions = [
            next(i for i, name in enumerate(names) if name.startswith(part)) for part in order
        ]
        self.assertEqual(positions, sorted(positions))

    def test_no_task_runs_a_command_or_a_shell(self) -> None:
        on, off = blocks()
        for item in [*tasks_of(on), *tasks_of(off), *INPUT_TASKS]:
            for module in item:
                self.assertNotIn(module, {"ansible.builtin.command", "ansible.builtin.shell"})
                self.assertNotIn(module, {"command", "shell", "raw", "script"})


class SeparationTests(unittest.TestCase):
    """The departure entry point shares nothing with the creation one but the database."""

    def test_the_account_the_program_the_rule_and_the_home_are_not_the_creation_roles(self) -> None:
        created = as_dict(load(CREATE_ROLE / "vars" / "main.yml"))
        for suffix in ("account", "home", "program_path", "sudoers_path", "authorized_keys_path"):
            with self.subTest(name=suffix):
                self.assertNotEqual(
                    VARS[f"{PREFIX}{suffix}"], created[f"db_t1_tenant_entry_{suffix}"]
                )

    def test_the_program_does_not_accept_the_creation_verb_and_the_creation_one_not_these(
        self,
    ) -> None:
        created = load_creation_program()
        self.assertEqual(created.COMMAND_WORD, "create-tenant-db")
        self.assertNotIn(created.COMMAND_WORD, {entry.DROP_WORD, entry.READ_WORD})
        self.assertIsNone(created.REQUEST_PATTERN.match(f"{entry.DROP_WORD} blog"))
        self.assertIsNone(entry.REQUEST_PATTERN.match(f"{created.COMMAND_WORD} blog"))


class CopiedValuesTests(unittest.TestCase):
    """What the program copies from the creation program (ANS-12) is held equal here."""

    def test_the_name_rule_the_prefix_and_the_limit_are_the_creation_programs(self) -> None:
        created = load_creation_program()
        self.assertEqual(entry.TENANT_NAME_PATTERN.pattern, created.TENANT_NAME_PATTERN.pattern)
        self.assertEqual(entry.TENANT_DB_PREFIX, created.TENANT_DB_PREFIX)
        self.assertEqual(entry.MAX_TENANT_NAME_LENGTH, created.MAX_TENANT_NAME_LENGTH)
        self.assertEqual(entry.MAX_REQUEST_LENGTH, created.MAX_REQUEST_LENGTH)

    def test_the_database_and_account_name_is_the_creation_programs(self) -> None:
        created = load_creation_program()
        for name in ("a", "my-blog", "a--b", "a" * 26):
            self.assertEqual(entry.database_name(name), created.database_name(name))

    def test_the_account_host_the_container_and_the_client_are_the_creation_programs(self) -> None:
        created = load_creation_program()
        for constant in (
            "TENANT_USER_HOST",
            "COMPOSE_PROJECT",
            "COMPOSE_SERVICE",
            "DOCKER",
            "CLIENT_SCRIPT",
            "LOCK_PATH",
            "DOCKER_TIMEOUT_SECONDS",
        ):
            with self.subTest(constant=constant):
                self.assertEqual(getattr(entry, constant), getattr(created, constant))

    def test_the_container_search_is_the_creation_programs(self) -> None:
        created = load_creation_program()
        seen: list[list[str]] = []

        def record(argv: list[str], _stdin: str) -> object:
            seen.append(list(argv))
            raise AssertionError("stop here")

        for module in (created, entry):
            with self.assertRaises(AssertionError):
                module.find_container(record)
        self.assertEqual(seen[0], seen[1])

    def test_the_account_host_is_the_address_plan_s(self) -> None:
        plan = ROLES.parents[1] / "hetzner-host" / "addressPlan.ts"
        text = plan.read_text(encoding="utf-8")
        self.assertRegex(text, rf"appT1:\s*'{re.escape(entry.TENANT_USER_HOST)}'")


if __name__ == "__main__":
    unittest.main()
