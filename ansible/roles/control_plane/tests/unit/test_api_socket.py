"""Holds the provisioning API's database switch, and what it adds, to its design.

The design: the provisioning API is a container of the stack. It reaches the portal database
through a Unix socket in a directory of its own, mounted into the database and into that one
container, as a login of its own that is a member of `portal_provisioning_api` (SELECT only)
and of nothing else. One switch, `control_plane_db_api_enabled`, governs two roles: control_plane_db
(the login and its password file) and this role (the socket directory, the access rule and the
compose override). It is separate from the controller's switch: either may be on without the other.

These tests read the real files of both roles, never a copy. The control each one names was run
red on a sabotaged copy and green on the file as shipped; the pull request records both.
"""

import ast
import re
import sys
import unittest
from pathlib import Path
from typing import cast

import jinja2
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
ROLES = ROLE.parent
ROOT = ROLE.parents[2]
STACK = ROOT / "hetzner" / "control-plane" / "stack"
CONTROLLER_STACK = STACK / "controller"
sys.path.insert(0, str(ROOT / "ansible" / "tests" / "support"))

from socket_rules import hba as rendered_hba  # noqa: E402

SWITCH = "control_plane_db_api_enabled"
LOGIN = "portal_provisioning_api_login"
CONTROLLER_LOGIN = "portal_controller_login"
API_RULE = "local    portal              portal_provisioning_api_login  scram-sha-256"
CONTROLLER_RULE = "local    portal              portal_controller_login        scram-sha-256"


def _mapping(path: Path) -> dict[str, object]:
    return cast(dict[str, object], YAML(typ="safe").load(path.read_text(encoding="utf-8")))


def _vars(role: str) -> dict[str, object]:
    return _mapping(ROLES / role / "vars" / "main.yml")


def _services(path: Path) -> dict[str, dict[str, object]]:
    return cast(dict[str, dict[str, object]], _mapping(path)["services"])


def _rules(text: str) -> list[str]:
    return [line for line in text.splitlines() if line and not line.startswith("#")]


def _command(path: Path) -> list[str]:
    return [str(w) for w in cast(list[object], _services(path)["db"]["command"])]


# What a partial override says again, so the file read alone is as locked down as the base.
LOCK_DOWN = ("read_only", "cap_drop", "security_opt", "mem_limit", "pids_limit", "cpus")


class SwitchTests(unittest.TestCase):
    """One switch, one home, on, and not the controller's."""

    def test_the_switch_is_a_constant_of_control_plane_db_and_is_on(self) -> None:
        self.assertIs(_vars("control_plane_db")[SWITCH], True)
        defaults = _mapping(ROLES / "control_plane_db" / "defaults" / "main.yml")
        self.assertNotIn(SWITCH, defaults)

    def test_control_plane_reads_it_with_default_false_and_defines_no_switch_of_its_own(
        self,
    ) -> None:
        text = (ROLE / "vars" / "main.yml").read_text(encoding="utf-8")
        self.assertFalse([x for x in text.splitlines() if x.startswith(f"{SWITCH}:")])
        enabled = str(_vars("control_plane")["control_plane_api_socket_enabled"])
        self.assertIn(f"{SWITCH} | default(false)", enabled)
        self.assertIn("ansible.builtin.bool", enabled)

    def test_it_is_not_the_controllers_switch(self) -> None:
        enabled = str(_vars("control_plane")["control_plane_api_socket_enabled"])
        self.assertNotIn("controller", enabled)

    def test_the_login_is_kept_only_while_on_and_the_always_kept_list_is_still_the_four(
        self,
    ) -> None:
        db = _vars("control_plane_db")
        text = str(db["control_plane_db_principal_logins"])
        self.assertRegex(
            text,
            r"control_plane_db_api_logins if "
            r"\(control_plane_db_api_enabled \| ansible\.builtin\.bool\) else \[\]",
        )
        self.assertEqual(4, len(cast(list[object], db["control_plane_db_new_logins"])))

    def test_the_login_the_rule_names_is_the_login_the_role_creates(self) -> None:
        self.assertEqual(_vars("control_plane_db")["control_plane_db_api_login"], LOGIN)
        self.assertEqual(
            1,
            len(
                re.findall(
                    rf"^local\s+portal\s+{LOGIN}\s+scram-sha-256$",
                    rendered_hba(controller=False, api=True),
                    re.M,
                )
            ),
        )
        override = _services(CONTROLLER_STACK / "compose.override.api.yml")
        environment = cast(dict[str, object], override["provisioning"]["environment"])
        self.assertEqual(LOGIN, environment["PROVISIONING_REGISTER_DB_USER"])


class CredentialTests(unittest.TestCase):
    """The password is made on the host, never printed, and mounted into one service only."""

    db = _vars("control_plane_db")
    (entry,) = cast(list[dict[str, object]], db["control_plane_db_api_logins"])

    def test_it_is_a_bare_password_owned_and_read_by_the_images_user_alone(self) -> None:
        self.assertEqual("password", self.entry["credential_format"])
        self.assertEqual("1000", self.entry["credential_owner"])
        self.assertEqual("1000", self.entry["credential_group"])
        mode = str(self.entry["credential_mode"])
        # The service refuses a password file that another user owns or can read.
        self.assertEqual("0400", mode)
        self.assertEqual(0, int(mode, 8) & 0o077)
        self.assertEqual("PORTAL_PROVISIONING_API_PASSWORD_FILE", self.entry["env"])

    def test_the_makers_file_is_the_file_the_override_mounts(self) -> None:
        kept = str(self.db["control_plane_db_api_credential_file"])
        self.assertEqual("{{ control_plane_db_config_dir }}/provisioning-api-password", kept)
        self.assertEqual(
            kept.replace("{{ control_plane_db_config_dir }}", "/etc/branchleft/control-plane"),
            _vars("control_plane")["control_plane_api_credential_file"],
        )
        secrets = cast(
            dict[str, dict[str, str]],
            _mapping(CONTROLLER_STACK / "compose.override.api.yml")["secrets"],
        )
        self.assertEqual(
            {
                "provisioning-api-password": {
                    "file": _vars("control_plane")["control_plane_api_credential_file"]
                }
            },
            secrets,
        )

    def test_the_password_is_never_in_an_environment_or_a_command_or_a_log(self) -> None:
        for name in ("compose.override.api.yml", "compose.override.controller-api.yml"):
            with self.subTest(name=name):
                provisioning = _services(CONTROLLER_STACK / name)["provisioning"]
                environment = cast(dict[str, object], provisioning["environment"])
                for key, value in environment.items():
                    # Only a path or a plain setting: the password is named by file.
                    self.assertNotRegex(key, r"PASSWORD$", key)
                    self.assertTrue(
                        not key.endswith("_PASSWORD_FILE")
                        or str(value).startswith("/run/secrets/"),
                        key,
                    )
                self.assertNotIn("command", provisioning)
                self.assertNotIn("env_file", provisioning)

    def test_the_makers_step_that_makes_it_hides_its_result(self) -> None:
        text = (ROLES / "control_plane_db" / "tasks" / "_principals.yml").read_text(
            encoding="utf-8"
        )
        step = text[text.index("- name: Keep the credential of each login the database lacks") :]
        self.assertRegex(step.split("\n    - name:")[0], r"(?m)^      no_log: true$")

    def test_this_role_never_reads_the_file_it_only_looks_for_it(self) -> None:
        text = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
        uses = [line for line in text.splitlines() if "control_plane_api_credential_file" in line]
        self.assertEqual(
            [
                "    path: '{{ control_plane_api_credential_file }}'",
                "      {{ control_plane_api_credential_file }} does not exist. "
                "The control_plane_db role makes it, with the",
            ],
            uses,
        )
        self.assertNotIn(
            "slurp",
            text.split("Look at the provisioning API's password file")[1].split(
                "- name: Look at the compose override"
            )[0],
        )

    def test_only_the_provisioning_service_mounts_it(self) -> None:
        base = cast(dict[str, dict[str, object]], _mapping(STACK / "compose.yml")["services"])
        for name, service in base.items():
            self.assertNotIn(
                "provisioning-api-password",
                [str(s) for s in cast(list[object], service.get("secrets", []))],
                name,
            )
        for name in ("compose.override.api.yml", "compose.override.controller-api.yml"):
            services = _services(CONTROLLER_STACK / name)
            holders = [
                n
                for n, s in services.items()
                if "provisioning-api-password"
                in [str(x) for x in cast(list[object], s.get("secrets", []))]
            ]
            self.assertEqual(["provisioning"], holders)


class HbaTests(unittest.TestCase):
    """One rule for each login whose switch is on; one login's rule never changes another's."""

    base = (STACK / "postgres" / "pg_hba.conf").read_text(encoding="utf-8")

    def test_off_is_the_stacks_file_byte_for_byte(self) -> None:
        self.assertEqual(self.base, rendered_hba(controller=False, api=False))

    def test_the_api_alone_adds_its_one_rule_before_the_rule_that_refuses_everything(self) -> None:
        rendered = rendered_hba(controller=False, api=True)
        self.assertEqual(
            sorted(_rules(self.base) + [API_RULE]),
            sorted(_rules(rendered)),
        )
        lines = _rules(rendered)
        self.assertLess(
            lines.index(API_RULE),
            lines.index("local    all                 all                            reject"),
        )

    def test_the_second_login_leaves_the_firsts_rule_as_it_was(self) -> None:
        controller_only = rendered_hba(controller=True, api=False)
        both = rendered_hba(controller=True, api=True)
        # The controller's stanza, comment and rule, is the same text, once, in both renderings.
        stanza = (CONTROLLER_STACK / "postgres" / "rule-controller.conf").read_text(
            encoding="utf-8"
        )
        self.assertEqual(1, controller_only.count(stanza))
        self.assertEqual(1, both.count(stanza))
        self.assertEqual(sorted(_rules(controller_only) + [API_RULE]), sorted(_rules(both)))
        self.assertEqual(1, both.count(CONTROLLER_RULE))
        # No rule names both logins: a rule for one never admits the other.
        for rule in _rules(both):
            self.assertFalse(LOGIN in rule and CONTROLLER_LOGIN in rule, rule)
        self.assertEqual([CONTROLLER_RULE], [r for r in _rules(both) if CONTROLLER_LOGIN in r])
        self.assertEqual([API_RULE], [r for r in _rules(both) if LOGIN in r])

    def test_each_added_rule_is_local_scram_for_one_login_on_the_portal_database(self) -> None:
        for rule in (API_RULE, CONTROLLER_RULE):
            self.assertEqual(["local", "portal", rule.split()[2], "scram-sha-256"], rule.split())
        both = rendered_hba(controller=True, api=True)
        self.assertNotRegex(both, r"(?m)^[^#\n]*\b(trust|peer|ident|password|md5)\b")


class OverrideTests(unittest.TestCase):
    """The API's override adds one socket directory to the database and to one service."""

    base = _services(STACK / "compose.yml")

    def test_the_api_variant_changes_the_database_and_the_provisioning_service_only(self) -> None:
        override = CONTROLLER_STACK / "compose.override.api.yml"
        self.assertEqual({"services", "secrets"}, set(_mapping(override)))
        services = _services(override)
        self.assertEqual({"db", "provisioning"}, set(services))
        self.assertEqual({"command", "volumes", *LOCK_DOWN}, set(services["db"]))
        self.assertEqual(
            {"environment", "volumes", "secrets", *LOCK_DOWN}, set(services["provisioning"])
        )

    def test_each_variant_says_the_base_services_lock_down_again_unchanged(self) -> None:
        for name in ("compose.override.api.yml", "compose.override.controller-api.yml"):
            services = _services(CONTROLLER_STACK / name)
            for service in ("db", "provisioning"):
                for key in LOCK_DOWN:
                    self.assertEqual(
                        self.base[service][key], services[service][key], f"{name} {service} {key}"
                    )

    def test_the_commands_are_the_base_command_plus_the_one_setting(self) -> None:
        base = [str(w) for w in cast(list[object], self.base["db"]["command"])]
        self.assertEqual(
            base + ["-c", "unix_socket_directories=/var/run/postgresql,/run/provisioning-socket"],
            _command(CONTROLLER_STACK / "compose.override.api.yml"),
        )
        self.assertEqual(
            base
            + [
                "-c",
                "unix_socket_directories=/var/run/postgresql,/run/controller-socket,/run/provisioning-socket",
            ],
            _command(CONTROLLER_STACK / "compose.override.controller-api.yml"),
        )

    def test_the_directory_is_mounted_where_the_setting_and_the_service_name_it(self) -> None:
        directory = str(_vars("control_plane")["control_plane_api_socket_dir"])
        for name in ("compose.override.api.yml", "compose.override.controller-api.yml"):
            services = _services(CONTROLLER_STACK / name)
            db = [str(v) for v in cast(list[object], services["db"]["volumes"])]
            self.assertIn(f"{directory}:/run/provisioning-socket", db)
            # Read-only for the service: connecting to a socket needs no write to its directory.
            volumes = [str(v) for v in cast(list[object], services["provisioning"]["volumes"])]
            self.assertEqual([f"{directory}:/run/provisioning-db-socket:ro"], volumes)
            environment = cast(dict[str, object], services["provisioning"]["environment"])
            self.assertEqual(
                "/run/provisioning-db-socket", environment["PROVISIONING_REGISTER_DB_HOST"]
            )
            self.assertEqual("database", environment["PROVISIONING_TENANT_SOURCE"])
            self.assertEqual("off", environment["PROVISIONING_REGISTER_DB_TLS"])
            self.assertEqual("portal", environment["PROVISIONING_REGISTER_DB_NAME"])

    def test_the_both_variant_keeps_the_controllers_mount_and_the_controller_variant_has_no_api(
        self,
    ) -> None:
        controller = _services(CONTROLLER_STACK / "compose.override.yml")
        self.assertEqual({"db"}, set(controller))
        both = _services(CONTROLLER_STACK / "compose.override.controller-api.yml")
        controller_host = str(_vars("control_plane")["control_plane_controller_socket_dir"])
        self.assertIn(
            f"{controller_host}:/run/controller-socket",
            [str(v) for v in cast(list[object], both["db"]["volumes"])],
        )

    def test_no_variant_publishes_a_port_or_opens_a_capability_or_a_network(self) -> None:
        for name in ("compose.override.api.yml", "compose.override.controller-api.yml"):
            text = (CONTROLLER_STACK / name).read_text(encoding="utf-8")
            for word in (
                "ports:",
                "cap_add",
                "network_mode",
                "privileged",
                "expose:",
                "user:",
                "networks:",
            ):
                self.assertNotRegex(text, rf"(?m)^[^#\n]*{re.escape(word)}", (name, word))

    def test_the_directory_is_the_databases_and_the_images_group_and_closed_to_others(self) -> None:
        variables = _vars("control_plane")
        self.assertEqual("70", variables["control_plane_api_socket_owner"])
        self.assertEqual("1000", variables["control_plane_api_socket_group"])
        mode = int(str(variables["control_plane_api_socket_dir_mode"]), 8)
        self.assertEqual(0o710, mode)
        self.assertEqual(0, mode & 0o007)
        self.assertEqual(0o010, mode & 0o070)
        # It is a directory of its own, not the controller's.
        self.assertNotEqual(
            variables["control_plane_api_socket_dir"],
            variables["control_plane_controller_socket_dir"],
        )


class TaskTests(unittest.TestCase):
    """What the role does for the switch, in order, and nothing with it off."""

    tasks = {
        str(t["name"]): t
        for t in cast(
            list[dict[str, object]],
            YAML(typ="safe").load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")),
        )
        if "name" in t
    }
    ON = "control_plane_api_socket_enabled | ansible.builtin.bool"

    def _named(self, prefix: str) -> dict[str, object]:
        found = [t for n, t in self.tasks.items() if n.startswith(prefix)]
        self.assertEqual(1, len(found), prefix)
        return found[0]

    def test_what_is_made_for_the_switch_is_made_only_when_it_is_on(self) -> None:
        directory = self._named("Make the directory the database's provisioning API socket")
        self.assertEqual(self.ON, directory["when"])
        made = cast(dict[str, object], directory["ansible.builtin.file"])
        self.assertEqual("{{ control_plane_api_socket_dir }}", made["path"])
        self.assertEqual("{{ control_plane_api_socket_owner }}", made["owner"])
        self.assertEqual("{{ control_plane_api_socket_group }}", made["group"])
        self.assertEqual("{{ control_plane_api_socket_dir_mode }}", made["mode"])
        look = self._named("Look at the provisioning API's password file")
        self.assertEqual(self.ON, look["when"])
        refuse = self._named("Refuse the provisioning API's socket while")
        self.assertIn(self.ON, cast(list[str], refuse["when"]))

    def test_the_variant_chosen_matches_the_switches(self) -> None:
        chosen = self._named("Choose the compose override that matches")
        expression = str(
            cast(dict[str, object], chosen["ansible.builtin.set_fact"])[
                "control_plane_controller_override_source"
            ]
        )
        for name in ("both", "controller", "api"):
            self.assertIn(f"control_plane_override_source_{name}", expression)
        self.assertLess(expression.index("_both"), expression.index("_controller"))
        names = list(self.tasks)
        pick = next(i for i, n in enumerate(names) if n.startswith("Choose the compose override"))
        deliver = next(
            i for i, n in enumerate(names) if n.startswith("Deliver the compose override")
        )
        self.assertLess(pick, deliver)

    def test_the_three_variants_are_the_files_the_checksum_list_removes(self) -> None:
        variables = _vars("control_plane")
        listed = str(variables["control_plane_override_shipped_checksums"])
        for key in ("controller", "api", "both"):
            self.assertIn(f"control_plane_override_source_{key}", listed)
            self.assertTrue(
                (ROLE / "files" / str(variables[f"control_plane_override_source_{key}"])).is_file()
            )


if __name__ == "__main__":
    unittest.main()


class HostIdTests(unittest.TestCase):
    """The role refuses the API's socket by name when the host names uid or gid 1000.

    The assert's own expressions and message are rendered here against what `getent` reports, so
    the test judges the task the apply runs, not a copy of its logic.
    """

    tasks = {
        str(t["name"]): t
        for t in cast(
            list[dict[str, object]],
            YAML(typ="safe").load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")),
        )
        if "name" in t
    }
    CHECK = "Refuse the API's socket while a host account or group other than the expected ones"

    def _verdict(
        self, passwd: dict[str, object], group: dict[str, object], allowed: list[str]
    ) -> tuple[bool, str]:
        task = next(t for n, t in self.tasks.items() if n.startswith(self.CHECK))
        env = jinja2.Environment(undefined=jinja2.StrictUndefined)  # noqa: S701
        env.filters["difference"] = lambda a, b: [x for x in a if x not in b]
        context: dict[str, object] = {
            "control_plane_api_uid_1000": {"ansible_facts": {"getent_passwd": passwd}},
            "control_plane_api_gid_1000": {"ansible_facts": {"getent_group": group}},
            "control_plane_api_host_id_1000_allowed_names": allowed,
        }
        for key, expression in cast(dict[str, str], task["vars"]).items():
            context[key] = ast.literal_eval(env.from_string(expression).render(context))
        assertion = cast(dict[str, object], task["ansible.builtin.assert"])
        passed = all(
            env.compile_expression(str(c))(**context) for c in cast(list[str], assertion["that"])
        )
        message = " ".join(env.from_string(str(assertion["fail_msg"])).render(context).split())
        return bool(passed), message

    def test_numbers_nobody_holds_pass(self) -> None:
        self.assertTrue(self._verdict({"1000": None}, {"1000": None}, [])[0])

    def test_an_account_at_uid_1000_is_refused_by_name(self) -> None:
        passed, message = self._verdict({"ubuntu": ["x"]}, {"1000": None}, [])
        self.assertFalse(passed)
        self.assertIn("control_plane[api-id-1000-held]", message)
        self.assertIn("account(s) ubuntu", message)

    def test_a_group_at_gid_1000_is_refused_by_name(self) -> None:
        passed, message = self._verdict({"1000": None}, {"deploy": ["x"]}, [])
        self.assertFalse(passed)
        self.assertIn("group(s) deploy", message)

    def test_a_name_the_owner_lists_passes_and_another_does_not(self) -> None:
        self.assertTrue(self._verdict({"ubuntu": ["x"]}, {"ubuntu": ["x"]}, ["ubuntu"])[0])
        self.assertFalse(self._verdict({"ubuntu": ["x"]}, {"other": ["x"]}, ["ubuntu"])[0])

    def test_the_check_runs_only_with_the_switch_on_and_before_the_directory_is_made(self) -> None:
        names = list(self.tasks)
        on = "control_plane_api_socket_enabled | ansible.builtin.bool"
        for prefix in ("Look at who holds uid 1000", "Look at who holds gid 1000", self.CHECK):
            task = next(t for n, t in self.tasks.items() if n.startswith(prefix))
            self.assertEqual(on, task["when"], prefix)
        check = next(i for i, n in enumerate(names) if n.startswith(self.CHECK))
        made = next(
            i
            for i, n in enumerate(names)
            if n.startswith("Make the directory the database's provisioning API")
        )
        self.assertLess(check, made)

    def test_the_allowed_names_are_deploy_on_ops1_only(self) -> None:
        expression = str(_vars("control_plane")["control_plane_api_host_id_1000_allowed_names"])
        env = jinja2.Environment(undefined=jinja2.StrictUndefined)  # noqa: S701
        on_ops1 = ast.literal_eval(env.from_string(expression).render(enrolled_host="ops1"))
        elsewhere = ast.literal_eval(env.from_string(expression).render(enrolled_host="app1"))
        unset = ast.literal_eval(env.from_string(expression).render())
        self.assertEqual(["deploy"], on_ops1)
        self.assertEqual([], elsewhere)
        self.assertEqual([], unset)
