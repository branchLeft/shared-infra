"""Unit tests that hold the approvals relay's units and role wiring to the paths they must agree on.

The tests read the real files, never a copy. The drift guard reads the API's compose file from the
shared-infra checkout this role sits in. Each control a test names was run red on a sabotaged copy
and green on the file as shipped (the pull request records both).
"""

import re
import unittest
from pathlib import Path
from typing import cast

from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
FILES = ROLE / "files"
PATH_UNIT = FILES / "provisioning-controller-relay.path"
SERVICE = FILES / "provisioning-controller-relay.service"
TASKS = ROLE / "tasks" / "main.yml"
VARS = ROLE / "vars" / "main.yml"
REPO_COMPOSE = ROLE.parents[2] / "hetzner" / "control-plane" / "stack" / "compose.yml"
API_LEDGER = "/var/lib/branchleft/control-plane/provisioning/approvals.json"


def role_values() -> dict[str, object]:
    """Return the role variables. The relay values are literal, so nothing is rendered."""
    return cast(dict[str, object], YAML(typ="safe").load(VARS.read_text(encoding="utf-8")))


def exec_starts(text: str) -> list[str]:
    """Return the ExecStart lines of a unit, in order."""
    return [ln for ln in text.splitlines() if ln.startswith("ExecStart=")]


OWNERS_SOURCE = "/var/lib/branchleft/control-plane/provisioning/owners.json"


class RelayUnitTests(unittest.TestCase):
    """The path unit and the service agree with each other and with the role variables."""

    def test_the_path_unit_watches_the_api_ledger_and_starts_the_relay(self) -> None:
        text = PATH_UNIT.read_text(encoding="utf-8")
        self.assertIn(f"PathChanged={API_LEDGER}\n", text)
        self.assertIn(f"PathChanged={OWNERS_SOURCE}\n", text)
        self.assertIn("Unit=provisioning-controller-relay.service\n", text)
        self.assertIn("WantedBy=multi-user.target", text)

    def test_the_service_copies_the_api_ledger_into_the_ledger_as_its_account(self) -> None:
        values = role_values()
        line = exec_starts(SERVICE.read_text(encoding="utf-8"))[-1]
        program = values["provisioning_controller_host_relay_program"]
        ledger = values["provisioning_controller_host_approvals_file"]
        account = values["provisioning_controller_host_account"]
        self.assertIn(f"ExecStart={program} ", line)
        self.assertIn(f"--ledger {ledger} ", line)
        self.assertIn(f"--account {account}", line)
        self.assertIn(f"--source {API_LEDGER} ", line)

    def test_the_owners_copy_runs_first_and_its_failure_is_ignored(self) -> None:
        """The owners copy runs first; its failure (the '-') does not stop the approvals."""
        values = role_values()
        lines = exec_starts(SERVICE.read_text(encoding="utf-8"))
        self.assertEqual(len(lines), 2)
        owners_line, approvals_line = lines
        program = values["provisioning_controller_host_relay_program"]
        target = values["provisioning_controller_host_owners_file"]
        account = values["provisioning_controller_host_account"]
        self.assertTrue(owners_line.startswith(f"ExecStart=-{program} "))
        self.assertIn(" --owners ", owners_line)
        self.assertIn(f"--source {OWNERS_SOURCE} ", owners_line)
        self.assertIn(f"--target {target} ", owners_line)
        self.assertIn(f"--account {account}", owners_line)
        self.assertTrue(approvals_line.startswith(f"ExecStart={program} "))
        self.assertNotIn("--owners", approvals_line)

    def test_the_service_is_a_root_oneshot_with_the_sandbox_and_runs_at_boot(self) -> None:
        lines = SERVICE.read_text(encoding="utf-8").splitlines()
        expected = [
            "Type=oneshot",
            "User=root",
            "NoNewPrivileges=yes",
            "PrivateNetwork=yes",
            "ProtectSystem=strict",
            "ReadOnlyPaths=-/var/lib/branchleft/control-plane/provisioning",
            "ReadWritePaths=-/var/lib/branchleft/provisioning-controller",
            "WantedBy=multi-user.target",
        ]
        for line in expected:
            with self.subTest(line):
                self.assertIn(line, lines)

    def test_the_state_paths_are_optional_so_an_absent_dir_does_not_fail(self) -> None:
        """A '-' prefix makes systemd skip a missing path; without it the unit fails at boot."""
        lines = SERVICE.read_text(encoding="utf-8").splitlines()
        for key, path in (
            ("ReadOnlyPaths", "/var/lib/branchleft/control-plane/provisioning"),
            ("ReadWritePaths", "/var/lib/branchleft/provisioning-controller"),
        ):
            with self.subTest(key):
                self.assertIn(f"{key}=-{path}", lines)
                self.assertNotIn(f"{key}={path}", lines)

    def test_the_source_is_the_host_side_of_the_api_state_mount(self) -> None:
        """Drift guard: the API writes where its compose file mounts, and the relay reads there."""
        compose = REPO_COMPOSE.read_text(encoding="utf-8")
        mount = "- /var/lib/branchleft/control-plane/provisioning:/var/lib/provisioning"
        self.assertIn(mount, compose)
        self.assertIn(API_LEDGER, SERVICE.read_text(encoding="utf-8"))

    def test_the_program_file_is_the_one_the_role_installs_at_its_path(self) -> None:
        values = role_values()
        source = values["provisioning_controller_host_relay_source"]
        self.assertTrue((FILES / str(source)).is_file())
        self.assertEqual(
            values["provisioning_controller_host_relay_program"],
            "/opt/branchleft/provisioning-controller/provisioning-controller-relay",
        )


class RoleWiringTests(unittest.TestCase):
    """The role installs the relay and turns it on, apart from the controller's digest."""

    def test_the_relay_units_are_in_the_units_loop_and_not_hidden(self) -> None:
        values = role_values()
        units = cast(list[str], values["provisioning_controller_host_units"])
        self.assertIn("{{ provisioning_controller_host_relay_path_unit }}", units)
        self.assertIn("{{ provisioning_controller_host_relay_service_unit }}", units)
        hidden = cast(list[str], values["provisioning_controller_host_units_hidden"])
        self.assertFalse(any("relay" in name for name in hidden))

    def test_the_relay_path_unit_is_not_a_controller_digest_trigger(self) -> None:
        values = role_values()
        triggers = cast(list[str], values["provisioning_controller_host_triggers"])
        self.assertNotIn("{{ provisioning_controller_host_relay_path_unit }}", triggers)

    def test_the_program_is_installed_from_files_with_its_source_name(self) -> None:
        text = TASKS.read_text(encoding="utf-8")
        self.assertIn("src: '{{ provisioning_controller_host_relay_source }}'", text)
        self.assertIn("dest: '{{ provisioning_controller_host_relay_program }}'", text)

    def test_the_path_unit_is_started_and_the_service_enabled_not_started(self) -> None:
        text = TASKS.read_text(encoding="utf-8")
        start = text.index("Start the approvals relay's path unit")
        enable = text.index("Enable the approvals relay's service")
        self.assertIn("state: started", text[start:enable])
        self.assertIn("enabled: true", text[start:enable])
        self.assertNotIn("state: started", text[enable:])

    def test_the_role_names_no_path_of_the_api_in_its_tasks_or_vars(self) -> None:
        """The other role's path lives in the relay's own unit file, not in the role."""
        text = TASKS.read_text(encoding="utf-8") + VARS.read_text(encoding="utf-8")
        self.assertNotIn("control-plane", text)


class OwnersWiringTests(unittest.TestCase):
    """The ownersFile key is named only behind its gate, and no task handles the file loose."""

    def test_the_gate_is_fixed_in_vars_and_on_with_the_bundle_that_reads_the_key(self) -> None:
        """Code, not an owner input: in vars, and on.

        Its merge follows the owner's bundle pin (owner_vars/ops1.yml).
        """
        values = role_values()
        self.assertIs(values["provisioning_controller_host_owners_key_enabled"], True)

    def test_the_owners_copy_runs_only_when_the_gate_is_on_and_not_in_check_mode(self) -> None:
        """The copy task's when-clause names the gate.

        Off, the copy is skipped (sabotage: drop the gate).
        """
        tasks = cast(
            list[dict[str, object]],
            YAML(typ="safe").load(TASKS.read_text(encoding="utf-8")),
        )
        copies = [
            t
            for t in tasks
            if t.get("name")
            == "Copy the owners file into the controller's inputs before the key names it"
        ]
        self.assertEqual(len(copies), 1)
        when = copies[0].get("when")
        self.assertEqual(
            when,
            [
                "provisioning_controller_host_owners_key_enabled",
                "not ansible_check_mode",
                "not provisioning_controller_host_owners_stat.stat.exists | default(false)",
            ],
        )

    def test_the_config_names_the_owners_file_only_behind_the_gate(self) -> None:
        text = (ROLE / "templates" / "config.json.j2").read_text(encoding="utf-8")
        gate = text.index("{% if provisioning_controller_host_owners_key_enabled %}")
        key = text.index('"ownersFile"')
        self.assertLess(gate, key)
        self.assertIn("{% endif %}", text[key:])
        self.assertNotIn(
            '"ownersFile": {{ provisioning_controller_host_owners_file | to_json }}\n', text
        )

    def test_every_task_that_names_the_owners_file_is_no_log(self) -> None:
        """No address in a log, diff or task output: each task on the owners file hides itself."""
        tasks = cast(
            list[dict[str, object]],
            YAML(typ="safe").load(TASKS.read_text(encoding="utf-8")),
        )
        # A task that names the owners file (its path, its name, or "owners file"). The gate's own
        # boolean check names only the gate and is not a task on the file.
        named = [
            t
            for t in tasks
            if re.search(r"owners_file|owners\.json|owners file", str(t), re.IGNORECASE)
        ]
        self.assertTrue(named)
        for task in named:
            with self.subTest(str(task.get("name"))):
                self.assertIs(task.get("no_log"), True)
                self.assertIs(task.get("diff"), False)

    def test_the_role_never_reads_or_copies_the_owners_file_itself(self) -> None:
        text = TASKS.read_text(encoding="utf-8")
        for module in (
            "slurp",
            "ansible.builtin.slurp",
            "ansible.builtin.fetch",
            "ansible.builtin.copy:\n    src: '{{ provisioning_controller_host_owners_file",
        ):
            self.assertNotIn(module, text)

    def test_the_path_unit_is_copied_on_its_own_and_restarts_when_it_changes(self) -> None:
        text = TASKS.read_text(encoding="utf-8")
        self.assertIn("- Restart the approvals relay's path unit", text)
        self.assertIn("difference(provisioning_controller_host_units_own)", text)
        handlers = (ROLE / "handlers" / "main.yml").read_text(encoding="utf-8")
        self.assertLess(
            handlers.index("Reload systemd manager"),
            handlers.index("Restart the approvals relay's path unit"),
        )
        # The check-mode run never installs the unit, so the restart must not name it there.
        restart = handlers[handlers.index("Restart the approvals relay's path unit") :]
        self.assertIn("when: not ansible_check_mode", restart)
