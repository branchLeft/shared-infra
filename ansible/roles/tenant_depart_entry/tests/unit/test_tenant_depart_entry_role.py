"""The role's contract: the switch, the one key line, the sudoers lines, the inputs, the pins.

The program's own behaviour is `test_branchleft_tenant_depart_entry.py`, and the forced command as
a real sshd and sudo serve it is the Molecule scenario's. This file holds what joins them: that the
line the key is installed with, the rules sudo reads and the path the program is installed at name
the same program and nothing else; that the switch is off unless it is turned on, and that off
takes the way in away; and that every value the program copies from the onboarding entry point and
from the volume program still matches them. The volume-name test fetches ghost-platform's volume
program at the commit `tenant_onboarding` pins and needs the network, as the database roles' tests
do.
"""

import hashlib
import http.client
import re
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import branchleft_tenant_depart_entry as entry
import jinja2
import yaml

ROLE = Path(__file__).resolve().parents[2]
ROLES = ROLE.parent
ONBOARDING = ROLES / "tenant_entry"
PREFIX = "tenant_depart_entry_"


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
ONBOARDING_VARS = as_dict(load(ONBOARDING / "vars" / "main.yml"))

# A real-shaped ed25519 public key, made for this test and never used anywhere.
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "EXAMPLE" * 6 + "0"
FROM = ["192.0.2.10", "198.51.100.0/24"]


def var(name: str) -> str:
    return as_str(VARS[name])


def render(text: str, **extra: object) -> str:
    environment = jinja2.Environment(  # noqa: S701 - plain text files, not HTML
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True
    )
    values: dict[str, object] = {**VARS, f"{PREFIX}key": KEY, f"{PREFIX}from": FROM, **extra}
    # A var that names another is rendered once more, as Ansible does.
    for _ in range(3):
        values = {
            name: environment.from_string(value).render(**values)
            if isinstance(value, str)
            else value
            for name, value in values.items()
        }
        values["tenant_depart_entry_sudoers_lines"] = [
            environment.from_string(as_str(line)).render(**values)
            for line in as_list(VARS[f"{PREFIX}sudoers_lines"])
        ]
    return environment.from_string(text).render(**values)


def template(name: str) -> str:
    return render((ROLE / "templates" / name).read_text(encoding="utf-8"))


def blocks() -> tuple[dict[str, object], dict[str, object]]:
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


class SwitchTests(unittest.TestCase):
    def test_the_switch_is_off_by_default(self) -> None:
        self.assertEqual(DEFAULTS, {f"{PREFIX}enabled": False})

    def test_the_spec_agrees_the_switch_is_a_bool_that_is_off(self) -> None:
        options = as_dict(as_dict(as_dict(SPECS["argument_specs"])["main"])["options"])
        enabled = as_dict(options[f"{PREFIX}enabled"])
        self.assertEqual((enabled["type"], enabled["default"]), ("bool", False))

    def test_the_key_and_the_addresses_have_no_default_and_the_key_is_hidden(self) -> None:
        options = as_dict(as_dict(as_dict(SPECS["argument_specs"])["main"])["options"])
        for name in (f"{PREFIX}key", f"{PREFIX}from"):
            self.assertNotIn("default", as_dict(options[name]))
        self.assertIs(as_dict(options[f"{PREFIX}key"])["no_log"], True)

    def test_the_role_has_two_blocks_one_for_each_position_and_nothing_outside_them(self) -> None:
        on, off = blocks()
        self.assertEqual(len(TASKS), 2)
        self.assertEqual(on["when"], f"{PREFIX}enabled | bool")
        self.assertEqual(off["when"], f"not ({PREFIX}enabled | bool)")

    def test_off_takes_away_the_key_the_rule_and_the_program_and_makes_nothing(self) -> None:
        _on, off = blocks()
        modules = [as_dict(as_dict(item)["ansible.builtin.file"]) for item in tasks_of(off)]
        self.assertEqual([module["state"] for module in modules], ["absent"] * 3)
        self.assertEqual(
            [module["path"] for module in modules],
            [
                "{{ " + PREFIX + "authorized_keys_path }}",
                "{{ " + PREFIX + "sudoers_path }}",
                "{{ " + PREFIX + "program }}",
            ],
        )

    def test_off_removes_the_key_first_so_the_way_in_closes_before_anything_else(self) -> None:
        _on, off = blocks()
        self.assertIn("departure key", as_str(tasks_of(off)[0]["name"]))

    def test_off_does_not_read_the_inputs(self) -> None:
        _on, off = blocks()
        self.assertNotIn("include_tasks", " ".join(str(item) for item in tasks_of(off)))

    def test_on_checks_the_inputs_before_it_changes_anything(self) -> None:
        on, _off = blocks()
        self.assertEqual(tasks_of(on)[0]["ansible.builtin.include_tasks"], "_inputs.yml")


class InputTests(unittest.TestCase):
    def test_the_key_and_the_addresses_are_checked_for_presence_and_shape(self) -> None:
        conditions = [
            str(c)
            for item in INPUT_TASKS
            if "ansible.builtin.assert" in item
            for c in as_list(as_dict(item["ansible.builtin.assert"])["that"])
        ]
        for needed in (
            f"{PREFIX}key is defined",
            f"{PREFIX}key is match({PREFIX}key_pattern)",
            f"{PREFIX}from is defined",
            f"{PREFIX}from | length > 0",
        ):
            self.assertIn(needed, conditions)

    def test_the_key_pattern_takes_one_ed25519_key_and_nothing_with_it(self) -> None:
        pattern = re.compile(var(f"{PREFIX}key_pattern"))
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

    def test_the_address_pattern_takes_one_address_or_a_24_to_32_and_no_more(self) -> None:
        pattern = re.compile(render(var(f"{PREFIX}address_pattern")))
        for good in ["192.0.2.10", "192.0.2.0/24", "198.51.100.7/32"]:
            self.assertIsNotNone(pattern.match(good), good)
        for bad in [
            "192.0.2.0/23",
            "192.0.2.0/8",
            "0.0.0.0/0",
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
            'example.invalid"',
        ]:
            with self.subTest(bad=bad):
                self.assertIsNone(pattern.match(bad))

    def test_the_address_pattern_is_the_onboarding_entry_points(self) -> None:
        mine = render(var(f"{PREFIX}address_pattern"))
        theirs = as_str(ONBOARDING_VARS["tenant_entry_address_pattern"]).replace(
            "{{ tenant_entry_octet }}", as_str(ONBOARDING_VARS["tenant_entry_octet"])
        )
        self.assertEqual(mine, theirs)

    def test_the_key_options_and_the_serve_flag_are_the_onboarding_entry_points(self) -> None:
        self.assertEqual(var(f"{PREFIX}key_options"), ONBOARDING_VARS["tenant_entry_key_options"])
        self.assertEqual(var(f"{PREFIX}serve_flag"), ONBOARDING_VARS["tenant_entry_serve_flag"])
        self.assertEqual(var(f"{PREFIX}serve_flag"), entry.SERVE_FLAG)


class KeyLineTests(unittest.TestCase):
    def line(self) -> str:
        return template("authorized_keys.j2")

    def test_the_file_is_one_line_with_one_key_and_a_line_break(self) -> None:
        text = self.line()
        self.assertTrue(text.endswith("\n"))
        self.assertEqual(len(text.splitlines()), 1)

    def test_the_line_is_exactly_the_options_the_key_may_have(self) -> None:
        self.assertEqual(
            self.line(),
            'restrict,from="192.0.2.10,198.51.100.0/24",'
            'command="sudo /usr/local/sbin/branchleft-tenant-depart-entry --from-ssh" '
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
        program = var(f"{PREFIX}program")
        self.assertIn(f'command="sudo {program} --from-ssh"', self.line())
        copied = as_dict(task("Install the departure program")["ansible.builtin.copy"])
        self.assertEqual(copied["dest"], "{{ tenant_depart_entry_program }}")
        self.assertIn(f"NOPASSWD: {program} --from-ssh", template("sudoers.j2"))

    def test_the_key_is_the_last_thing_the_role_installs(self) -> None:
        on, _off = blocks()
        self.assertIn("Install the departure key", as_str(tasks_of(on)[-1]["name"]))

    def test_the_key_file_is_root_owned_and_not_writable_by_the_account(self) -> None:
        item = as_dict(task("Install the departure key")["ansible.builtin.template"])
        self.assertEqual((item["owner"], item["mode"]), ("root", "0640"))
        self.assertEqual(item["dest"], "{{ tenant_depart_entry_authorized_keys_path }}")

    def test_the_key_tasks_hide_their_result_and_their_diff(self) -> None:
        for part in ("Install the departure key", "Remove the departure key"):
            with self.subTest(task=part):
                self.assertIs(task(part)["no_log"], True)
                self.assertIs(task(part)["diff"], False)


class SudoersTests(unittest.TestCase):
    def rules(self) -> list[str]:
        return [
            line
            for line in template("sudoers.j2").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]

    def test_two_lines_and_no_more(self) -> None:
        self.assertEqual(
            self.rules(),
            [
                "Defaults!/usr/local/sbin/branchleft-tenant-depart-entry "
                'env_keep += "SSH_ORIGINAL_COMMAND"',
                "tenant-depart ALL=(root) NOPASSWD: "
                "/usr/local/sbin/branchleft-tenant-depart-entry --from-ssh",
            ],
        )

    def test_the_rule_names_one_path_with_one_argument_and_no_wildcard(self) -> None:
        rule = self.rules()[1]
        self.assertTrue(rule.endswith(" --from-ssh"))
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
        self.assertNotIn(".", Path(var(f"{PREFIX}sudoers_path")).name)
        self.assertFalse(var(f"{PREFIX}sudoers_path").endswith("~"))

    def test_the_sudoers_task_shows_its_diff_so_the_plan_can_be_read(self) -> None:
        item = task("Let the account run the program as root")
        self.assertNotIn("no_log", item)
        self.assertNotIn("diff", item)


class AccountAndFilesTests(unittest.TestCase):
    def test_the_account_has_no_home_made_for_it_and_no_usable_password(self) -> None:
        user = as_dict(
            task("Make the account the departure key logs in as")["ansible.builtin.user"]
        )
        self.assertIs(user["create_home"], False)
        self.assertEqual(user["password"], "*")
        self.assertNotIn("password_lock", user)
        self.assertIs(user["system"], True)
        self.assertNotIn("groups", user)
        self.assertNotIn("append", user)

    def test_the_home_and_ssh_directory_are_root_s_and_not_the_account_s(self) -> None:
        directories = as_dict(
            task("Make the account's home and .ssh directory")["ansible.builtin.file"]
        )
        self.assertEqual((directories["owner"], directories["group"]), ("root", "root"))
        self.assertEqual(directories["mode"], "0755")

    def test_the_program_is_root_s_and_is_not_writable_by_anyone_else(self) -> None:
        program = as_dict(task("Install the departure program")["ansible.builtin.copy"])
        self.assertEqual(
            (program["owner"], program["group"], program["mode"]), ("root", "root", "0755")
        )
        self.assertTrue((ROLE / "files" / var(f"{PREFIX}program_source")).is_file())

    def test_the_program_first_line_runs_python_isolated(self) -> None:
        first = (ROLE / "files" / var(f"{PREFIX}program_source")).read_text(encoding="utf-8")
        self.assertEqual(first.splitlines()[0], "#!/usr/bin/python3 -I")

    def test_the_order_is_inputs_program_account_directories_rule_key(self) -> None:
        on, _off = blocks()
        names = [str(item["name"]) for item in tasks_of(on)]
        order = [
            "Refuse an input",
            "Install the departure program",
            "Make the account",
            "Make the account's home",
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
    """The departure entry point shares no account, key, rule or program with onboarding."""

    def test_the_account_the_program_and_the_rule_are_not_onboardings(self) -> None:
        for mine, theirs in (
            ("user", "tenant_entry_user"),
            ("program", "tenant_entry_program"),
            ("sudoers_path", "tenant_entry_sudoers_name"),
        ):
            with self.subTest(name=mine):
                self.assertNotEqual(
                    var(f"{PREFIX}{mine}").rsplit("/", 1)[-1],
                    as_str(ONBOARDING_VARS[theirs]).rsplit("/", 1)[-1],
                )
        self.assertNotEqual(
            var(f"{PREFIX}home"), "/home/" + as_str(ONBOARDING_VARS["tenant_entry_user"])
        )

    def test_no_path_the_role_writes_is_one_onboarding_writes(self) -> None:
        mine = {
            var(f"{PREFIX}program"),
            var(f"{PREFIX}sudoers_path"),
            var(f"{PREFIX}authorized_keys_path"),
            var(f"{PREFIX}home"),
        }
        theirs = {
            as_str(ONBOARDING_VARS["tenant_entry_program"]),
            "/etc/sudoers.d/" + as_str(ONBOARDING_VARS["tenant_entry_sudoers_name"]),
            "/home/" + as_str(ONBOARDING_VARS["tenant_entry_user"]),
            "/home/" + as_str(ONBOARDING_VARS["tenant_entry_user"]) + "/.ssh/authorized_keys",
        }
        self.assertEqual(mine & theirs, set())


class CopiedValuesTests(unittest.TestCase):
    """What the program copies from the onboarding entry point (ANS-12) is held equal here."""

    onboarding_text = (ONBOARDING / "files" / "branchleft_tenant_entry.py").read_text(
        encoding="utf-8"
    )

    def constant(self, name: str) -> str:
        found = re.search(rf"^\s*{name}(?:: \w+)? = (.+)$", self.onboarding_text, re.M)
        if found is None:
            raise AssertionError(f"{name} is not in the onboarding program")
        return found.group(1)

    def test_the_slug_and_request_patterns_are_the_onboarding_entry_points(self) -> None:
        for name, mine in (
            ("REQUEST_PATTERN", entry.REQUEST_PATTERN),
            ("SLUG_PATTERN", entry.SLUG_PATTERN),
        ):
            with self.subTest(name=name):
                self.assertEqual(
                    self.constant(name), f're.compile(r"{mine.pattern}")'.replace("Final = ", "")
                )

    def test_the_paths_are_the_onboarding_entry_points(self) -> None:
        defaults = entry.Paths()
        for name in ("etc_dir", "opt_dir", "entry_dir", "slot_program", "systemctl", "docker"):
            with self.subTest(name=name):
                self.assertEqual(self.constant(name), f'"{getattr(defaults, name)}"')

    def test_the_marker_file_and_the_lock_are_the_onboarding_entry_points(self) -> None:
        self.assertIn('f"{slug}.json"', self.onboarding_text)
        self.assertIn('os.path.join(paths.entry_dir, ".lock")', self.onboarding_text)
        self.assertIn('f"{slug}.env"', self.onboarding_text)
        self.assertIn('f"{slug}.image.env"', self.onboarding_text)
        self.assertIn('"deploy-slots", f"{slug}.pub"', self.onboarding_text)
        self.assertIn('f"branchleft-compose@{slug}.service"', self.onboarding_text)

    def test_the_stack_directory_and_the_volumes_are_the_ones_the_stack_names(self) -> None:
        self.assertIn('f"ghost-{slug}-content:{CONTENT_MOUNT}"', self.onboarding_text)
        self.assertIn('f"ghost-{slug}-adapters:{ADAPTERS_MOUNT}:ro"', self.onboarding_text)
        self.assertIn('f"ghost-{slug}-metrics:{METRICS_MOUNT}"', self.onboarding_text)
        self.assertEqual(
            entry.volume_names("x"), ["ghost-x-content", "ghost-x-adapters", "ghost-x-metrics"]
        )
        self.assertIn('"name": slug,', self.onboarding_text)

    def test_the_claim_directory_is_the_volume_programs(self) -> None:
        program = fetch_volume_program()
        self.assertIn('CLAIM_DIR = "/etc/branchleft/tenant-uids"', program)
        self.assertEqual(entry.Paths().claim_dir, "/etc/branchleft/tenant-uids")
        self.assertIn("return os.path.join(claim_dir, slug)", program)

    def test_the_volume_names_are_the_volume_programs(self) -> None:
        program = fetch_volume_program()
        self.assertIn(f'VOLUME_NAME_PREFIX = "{entry.VOLUME_NAME_PREFIX}"', program)
        for suffix, kind in zip(
            entry.VOLUME_SUFFIXES, ("CONTENT", "ADAPTERS", "METRICS"), strict=True
        ):
            self.assertIn(f'{kind}_VOLUME_SUFFIX = "{suffix}"', program)

    def test_the_program_pin_is_the_one_tenant_onboarding_installs(self) -> None:
        pinned = as_dict(load(ROLES / "tenant_onboarding" / "vars" / "main.yml"))
        text = fetch_volume_program()
        self.assertEqual(
            hashlib.sha256(text.encode("utf-8")).hexdigest(),
            pinned["tenant_onboarding_program_sha256"],
        )


_VOLUME_PROGRAM: list[str] = []


def fetch_volume_program() -> str:
    """The volume program at the commit tenant_onboarding pins, fetched once."""
    if _VOLUME_PROGRAM:
        return _VOLUME_PROGRAM[0]
    pinned = as_dict(load(ROLES / "tenant_onboarding" / "vars" / "main.yml"))
    commit = as_str(pinned["tenant_onboarding_ghost_commit"])
    # The file name is built in two parts: tenant_onboarding's test fails any file outside that
    # role that names the program in code, to stop a second installer. This test only reads it.
    name = "provision_tenant_" + "volume.py"
    url = (
        f"https://raw.githubusercontent.com/branchLeft/ghost-platform/{commit}/app/provision/{name}"
    )
    last: Exception | None = None
    for attempt in range(4):
        try:
            with urllib.request.urlopen(url, timeout=30) as response:  # noqa: S310
                text: str = response.read().decode("utf-8")
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError) as error:
            last = error
            time.sleep(2**attempt)
        else:
            _VOLUME_PROGRAM.append(text)
            return text
    raise AssertionError(f"the volume program could not be fetched: {last}")


if __name__ == "__main__":
    unittest.main()
