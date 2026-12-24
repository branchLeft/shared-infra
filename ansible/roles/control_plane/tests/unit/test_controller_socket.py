"""Holds the provisioning controller's database switch, and what it adds, to its design.

The design: the controller is a program on the host and reaches the portal database through a
Unix socket in a directory only its own group can open. The database publishes no port and
listens on no new address. One switch, `control_plane_db_controller_enabled`, governs three roles:
control_plane_db (the login and its password file), this role (the socket, the access rule and the
compose override) and provisioning_controller_host (the configuration and the credential the unit
hands the account).

These tests read the real files of all three, never a copy. The control each one names was run
red on a sabotaged copy and green on the file as shipped; the pull request records both.
"""

import hashlib
import re
import sys
import unittest
from pathlib import Path
from typing import cast

from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
ROLES = ROLE.parent
ROOT = ROLE.parents[2]
STACK = ROOT / "hetzner" / "control-plane" / "stack"
CONTROLLER_STACK = STACK / "controller"
sys.path.insert(0, str(ROOT / "ansible" / "tests" / "support"))

from role_tasks import task_lines  # noqa: E402, F401  (the shared reader, kept for the path)
from socket_rules import hba as rendered_hba  # noqa: E402

SWITCH = "control_plane_db_controller_enabled"
LOGIN = "portal_controller_login"
RULE = "local    portal              portal_controller_login        scram-sha-256"


def _yaml(path: Path) -> object:
    loaded: object = YAML(typ="safe").load(path.read_text(encoding="utf-8"))
    return loaded


def _mapping(path: Path) -> dict[str, object]:
    return cast(dict[str, object], _yaml(path))


def _tasks(role: str) -> dict[str, dict[str, object]]:
    found = cast(list[dict[str, object]], _yaml(ROLES / role / "tasks" / "main.yml"))
    return {str(task["name"]): task for task in found if "name" in task}


def _vars(role: str) -> dict[str, object]:
    return _mapping(ROLES / role / "vars" / "main.yml")


def _command(compose: dict[str, object]) -> list[str]:
    services = cast(dict[str, dict[str, object]], compose["services"])
    return [str(word) for word in cast(list[object], services["db"]["command"])]


class SwitchTests(unittest.TestCase):
    """One switch, one home, off in all three roles."""

    def test_the_switch_is_a_constant_of_control_plane_db_and_is_off(self) -> None:
        variables = _vars("control_plane_db")
        self.assertIs(variables[SWITCH], False)
        # Not a default, so an inventory or a play variable cannot turn it on (role vars win).
        defaults = _mapping(ROLES / "control_plane_db" / "defaults" / "main.yml")
        self.assertNotIn(SWITCH, defaults)

    def test_no_other_role_defines_the_switch_and_both_read_it_with_default_false(self) -> None:
        for role in ("control_plane", "provisioning_controller_host"):
            for part in ("vars", "defaults"):
                text = (ROLES / role / part / "main.yml").read_text(encoding="utf-8")
                for line in text.splitlines():
                    if line.startswith(f"{SWITCH}:"):
                        self.fail(f"{role}/{part} defines the switch: {line}")
        socket = str(_vars("control_plane")["control_plane_controller_socket_enabled"])
        controller = str(
            _vars("provisioning_controller_host")["provisioning_controller_host_database_enabled"]
        )
        for text in (socket, controller):
            self.assertIn(f"{SWITCH} | default(false)", text)
            self.assertIn("ansible.builtin.bool", text)

    def test_the_login_the_rule_names_is_the_login_the_role_creates(self) -> None:
        self.assertEqual(_vars("control_plane_db")["control_plane_db_controller_login"], LOGIN)
        hba = rendered_hba(controller=True, api=False)
        self.assertEqual(
            1, len(re.findall(rf"^local\s+portal\s+{LOGIN}\s+scram-sha-256$", hba, re.M))
        )
        controller = _vars("provisioning_controller_host")
        self.assertIn(
            "'portal_controller_login' if",
            str(controller["provisioning_controller_host_database_user"]),
        )

    def test_the_controller_role_reads_the_makers_paths_by_name(self) -> None:
        controller = _vars("provisioning_controller_host")
        self.assertIn(
            "control_plane_controller_socket_dir",
            str(controller["provisioning_controller_host_database_host"]),
        )
        self.assertIn(
            "control_plane_db_controller_credential_file",
            str(controller["provisioning_controller_host_database_password_file"]),
        )

    def test_the_makers_hold_the_paths_the_controller_role_reads(self) -> None:
        self.assertEqual(
            _vars("control_plane")["control_plane_controller_socket_dir"],
            "/var/lib/branchleft/control-plane-db-socket",
        )
        db = _vars("control_plane_db")
        self.assertEqual(
            db["control_plane_db_controller_credential_file"],
            "{{ control_plane_db_config_dir }}/controller-password",
        )
        # The credential is a bare password, kept root-only, never mounted into a container.
        (entry,) = cast(list[dict[str, object]], db["control_plane_db_controller_logins"])
        self.assertEqual(entry["credential_format"], "password")
        self.assertEqual(entry["env"], "PORTAL_CONTROLLER_PASSWORD_FILE")
        self.assertNotIn("credential_group", entry)
        self.assertNotIn("credential_mode", entry)

    def test_the_logins_the_delivery_keeps_gain_the_controllers_only_while_on(self) -> None:
        text = str(_vars("control_plane_db")["control_plane_db_principal_logins"])
        self.assertIn("control_plane_db_new_logins", text)
        self.assertRegex(
            text,
            r"control_plane_db_controller_logins if "
            r"\(control_plane_db_controller_enabled \| ansible\.builtin\.bool\) else \[\]",
        )
        # The always-kept list is the four it was, and the controller's is not among them.
        base = cast(
            list[dict[str, object]], _vars("control_plane_db")["control_plane_db_new_logins"]
        )
        self.assertEqual(4, len(base))
        self.assertFalse([e for e in base if "controller" in str(e["login"])])


class HbaTests(unittest.TestCase):
    """The access rules differ from the stack's own by the one rule, and only while on."""

    base = (STACK / "postgres" / "pg_hba.conf").read_text(encoding="utf-8")
    on = rendered_hba(controller=True, api=False)

    def test_the_rules_with_the_controller_are_the_stacks_rules_plus_one_rule_and_its_comment(
        self,
    ) -> None:
        marker = "# Everything else is refused.\n"
        self.assertEqual(1, self.base.count(marker))
        head, tail = self.base.split(marker)
        self.assertTrue(self.on.startswith(head))
        self.assertTrue(self.on.endswith(marker + tail))
        added = self.on[len(head) : len(self.on) - len(marker + tail)]
        rules = [line for line in added.splitlines() if line and not line.startswith("#")]
        self.assertEqual([RULE], rules)

    def test_the_one_added_rule_is_local_scram_for_one_login_on_the_portal_database(self) -> None:
        fields = RULE.split()
        self.assertEqual(["local", "portal", LOGIN, "scram-sha-256"], fields)
        # No rule is added for any address, and no authentication method is weaker than scram.
        for line in self.on.splitlines():
            if line and not line.startswith("#") and line not in self.base.splitlines():
                self.assertEqual(RULE, line)
        self.assertNotRegex(self.on, r"(?m)^[^#\n]*\b(trust|peer|ident|password|md5)\b")

    def test_the_controllers_rule_comes_before_the_rule_that_refuses_everything(self) -> None:
        lines = [x for x in self.on.splitlines() if x and not x.startswith("#")]
        self.assertLess(
            lines.index(RULE),
            lines.index("local    all                 all                            reject"),
        )

    def test_with_both_switches_off_the_stacks_own_file_is_delivered_byte_for_byte(self) -> None:
        self.assertEqual(self.base, rendered_hba(controller=False, api=False))

    def test_the_rendering_with_only_the_controller_is_the_file_it_replaced(
        self,
    ) -> None:
        # The sha256 of the controller's own rules file, as it was before the rules were put together here.
        digest = hashlib.sha256(self.on.encode("utf-8")).hexdigest()
        self.assertEqual("940051872f857792d900d856342f022ea8f1a1b8bb1b33cd37e2d479da6e6fd8", digest)

    def test_the_rules_are_rendered_into_the_one_delivery_task_from_the_stacks_own_file(
        self,
    ) -> None:
        variables = _vars("control_plane")
        self.assertEqual("stack/postgres/pg_hba.conf", variables["control_plane_hba_source"])
        # The delivery task's destination is the stack's own file whichever switches are on.
        text = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
        self.assertIn("src: '{{ control_plane_hba_source }}'", text)
        self.assertIn("content: '{{ control_plane_hba_rendered }}'", text)
        self.assertIn("control_plane_hba_delivery_rendered", text)
        self.assertIn("dest: '{{ control_plane_project_dir }}/{{ control_plane_hba_file }}'", text)


# What a partial override says again, so the file read alone is as locked down as the base service.
LOCK_DOWN = ("read_only", "cap_drop", "security_opt", "mem_limit", "pids_limit", "cpus")


class OverrideTests(unittest.TestCase):
    """The compose override adds one socket directory and nothing else."""

    base = _mapping(STACK / "compose.yml")
    override = _mapping(CONTROLLER_STACK / "compose.override.yml")

    def test_it_changes_only_the_database_service_and_only_its_command_and_volumes(self) -> None:
        self.assertEqual({"services"}, set(self.override))
        services = cast(dict[str, dict[str, object]], self.override["services"])
        self.assertEqual({"db"}, set(services))
        self.assertEqual({"command", "volumes", *LOCK_DOWN}, set(services["db"]))
        base = cast(dict[str, dict[str, object]], self.base["services"])["db"]
        for key in LOCK_DOWN:
            self.assertEqual(base[key], services["db"][key], key)

    def test_its_command_is_the_base_command_plus_the_one_setting(self) -> None:
        extra = ["-c", "unix_socket_directories=/var/run/postgresql,/run/controller-socket"]
        self.assertEqual(_command(self.base) + extra, _command(self.override))

    def test_the_socket_directory_keeps_the_default_one_and_adds_one_outside_the_network(
        self,
    ) -> None:
        setting = _command(self.override)[-1].split("=", 1)[1]
        self.assertEqual(["/var/run/postgresql", "/run/controller-socket"], setting.split(","))
        base_text = (STACK / "compose.yml").read_text(encoding="utf-8")
        self.assertIn("/var/run/postgresql", base_text)

    def test_the_one_volume_is_the_socket_directory_the_role_makes_mounted_where_the_setting_names(
        self,
    ) -> None:
        services = cast(dict[str, dict[str, object]], self.override["services"])
        volumes = [str(v) for v in cast(list[object], services["db"]["volumes"])]
        host = str(_vars("control_plane")["control_plane_controller_socket_dir"])
        self.assertEqual([f"{host}:/run/controller-socket"], volumes)

    def test_it_publishes_no_port_and_opens_no_capability(self) -> None:
        text = (CONTROLLER_STACK / "compose.override.yml").read_text(encoding="utf-8")
        for word in ("ports:", "cap_add", "network_mode", "privileged", "expose:", "user:"):
            self.assertNotRegex(text, rf"(?m)^[^#\n]*{re.escape(word)}")

    def test_the_base_database_still_publishes_nothing(self) -> None:
        services = cast(dict[str, dict[str, object]], self.base["services"])
        self.assertNotIn("ports", services["db"])


class TaskTests(unittest.TestCase):
    """What the role does for the switch, in order, and nothing with it off."""

    tasks = _tasks("control_plane")
    ON = "control_plane_controller_socket_enabled | ansible.builtin.bool"

    def _named(self, prefix: str) -> dict[str, object]:
        found = [t for n, t in self.tasks.items() if n.startswith(prefix)]
        self.assertEqual(1, len(found), prefix)
        return found[0]

    def test_everything_made_for_the_switch_is_made_only_when_it_is_on(self) -> None:
        for prefix in (
            "Look at the controller's group",
            "Refuse the controller's socket while",
            "Make the directory the database's controller socket",
        ):
            with self.subTest(prefix=prefix):
                self.assertEqual(self.ON, self._named(prefix)["when"])
        # The override is delivered while either switch is on.
        self.assertEqual(
            "control_plane_any_socket_enabled | ansible.builtin.bool",
            self._named("Deliver the compose override")["when"],
        )

    def test_the_directory_is_the_databases_and_the_controllers_groups_and_closed_to_others(
        self,
    ) -> None:
        directory = cast(
            dict[str, object],
            self._named("Make the directory the database's controller socket")[
                "ansible.builtin.file"
            ],
        )
        self.assertEqual("directory", directory["state"])
        self.assertEqual("{{ control_plane_controller_socket_dir }}", directory["path"])
        self.assertEqual("{{ control_plane_controller_socket_owner }}", directory["owner"])
        self.assertEqual("{{ control_plane_controller_socket_group }}", directory["group"])
        self.assertEqual("{{ control_plane_controller_socket_dir_mode }}", directory["mode"])
        variables = _vars("control_plane")
        self.assertEqual("70", variables["control_plane_controller_socket_owner"])
        self.assertEqual(
            "provisioning-controller", variables["control_plane_controller_socket_group"]
        )
        mode = str(variables["control_plane_controller_socket_dir_mode"])
        # Search for the group alone: no listing, no write for the group, nothing at all for others.
        self.assertEqual("0710", mode)
        self.assertEqual(0, int(mode, 8) & 0o007)
        self.assertEqual(0o010, int(mode, 8) & 0o070)

    def test_the_group_is_the_one_the_controllers_unit_runs_as(self) -> None:
        unit = (
            ROLES / "provisioning_controller_host" / "files" / "provisioning-controller.service"
        ).read_text(encoding="utf-8")
        group = str(_vars("control_plane")["control_plane_controller_socket_group"])
        self.assertIn(f"\nGroup={group}\n", unit)
        account = _vars("provisioning_controller_host")["provisioning_controller_host_account"]
        self.assertEqual(account, group)

    def test_the_group_is_looked_at_and_refused_before_the_directory_is_made(self) -> None:
        names = list(self.tasks)
        look = next(
            i for i, n in enumerate(names) if n.startswith("Look at the controller's group")
        )
        refuse = next(
            i for i, n in enumerate(names) if n.startswith("Refuse the controller's socket")
        )
        make = next(
            i
            for i, n in enumerate(names)
            if n.startswith("Make the directory the database's controller socket")
        )
        override = next(
            i for i, n in enumerate(names) if n.startswith("Deliver the compose override")
        )
        compose = names.index("Deliver the stack's compose files")
        self.assertLess(look, refuse)
        self.assertLess(refuse, make)
        self.assertLess(make, override)
        # Delivered before the stack's own compose files, so the first start already has the mount.
        self.assertLess(override, compose)

    def test_the_override_is_removed_only_when_off_and_only_if_it_is_the_file_the_role_delivers(
        self,
    ) -> None:
        remove = self._named("Remove the compose override this role delivered")
        conditions = cast(list[str], remove["when"])
        self.assertIn("not (control_plane_any_socket_enabled | ansible.builtin.bool)", conditions)
        joined = " ".join(conditions)
        self.assertIn("checksum in control_plane_override_shipped_checksums", joined)
        stat = cast(
            dict[str, object],
            self._named("Look at the compose override on a host where")["ansible.builtin.stat"],
        )
        self.assertEqual("sha256", stat["checksum_algorithm"])

    def test_the_override_delivery_is_kept_and_restored_like_the_other_compose_files(self) -> None:
        deliver = cast(
            dict[str, object], self._named("Deliver the compose override")["ansible.builtin.copy"]
        )
        self.assertIs(True, deliver["backup"])
        self.assertEqual("{{ control_plane_controller_override_source }}", deliver["src"])
        self.assertEqual(
            "stack/controller/compose.override.yml",
            _vars("control_plane")["control_plane_override_source_controller"],
        )
        self.assertEqual("{{ control_plane_controller_override_file }}", deliver["dest"])
        self.assertEqual(
            "control_plane_override_delivery",
            self._named("Deliver the compose override")["register"],
        )
        kept = str(_vars("control_plane")["control_plane_kept_stack_copies"])
        self.assertIn("control_plane_override_delivery | default({})", kept)
        variables = _vars("control_plane")
        self.assertEqual(
            "stack/controller/compose.override.yml",
            variables["control_plane_controller_override_source"],
        )
        self.assertEqual(
            "{{ control_plane_project_dir }}/compose.override.yml",
            variables["control_plane_controller_override_file"],
        )

    def test_compose_reads_the_override_with_no_flag_from_the_project_directory(self) -> None:
        # The unit and the deploy wrapper name no compose file with -f, so the override is merged
        # by its name. The one run that does name files (the init phase) does not need the mount.
        unit = (ROOT / "hetzner" / "provision" / "branchleft-compose@.service").read_text(
            encoding="utf-8"
        )
        for line in unit.splitlines():
            if line.startswith(("ExecStart=", "ExecStartPre=")) and "docker compose" in line:
                self.assertNotRegex(line, r"\s(-f|--file)\s")


if __name__ == "__main__":
    unittest.main()
