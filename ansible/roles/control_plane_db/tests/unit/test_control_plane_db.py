"""Unit tests for the control_plane_db role's guards, read from the role's own files.

The container test proves what the steps do. These tests pin the structure that test
cannot see go missing: the closed list of step ids it shares with the gated pull, the
tags that keep a step off a plain apply, the removal of the administrator URL file on
every exit, the no_log on every task that runs a program with a mounted secret, and
the shape of every argument a container is started with. Each fails when the text it
reads changes, so a sabotaged copy of the role goes red here as well.
"""

import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import cast

from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
PULL_TRIGGER = ROLE.parent / "pull_trigger" / "files" / "pull_trigger.py"
PLAYBOOK = ROLE.parents[1] / "playbooks" / "ops1.yml"
OWNER_VARS = ROLE.parents[1] / "owner_vars" / "ops1.yml"
STEPS = ("migrate", "identity", "provision")
Task = dict[str, object]


def _load(path: Path) -> object:
    """Return the parsed YAML of a role file."""
    return cast(object, YAML(typ="safe").load(path.read_text(encoding="utf-8")))


def _tasks(path: Path) -> list[Task]:
    """Return every task of a tasks file, with the tasks of its blocks, in file order."""
    found: list[Task] = []

    def walk(items: object) -> None:
        if not isinstance(items, list):
            return
        for item in items:
            if not isinstance(item, dict):
                continue
            found.append(item)
            for key in ("block", "rescue", "always"):
                walk(item.get(key))

    walk(_load(path))
    return found


def _names(path: Path) -> list[str]:
    """Return the name of every task of a tasks file, in file order."""
    return [str(task.get("name")) for task in _tasks(path)]


def _vars() -> dict[str, object]:
    """Return the role's constants."""
    return cast(dict[str, object], _load(ROLE / "vars" / "main.yml"))


def _text(name: str) -> str:
    """Return the text of a tasks file."""
    return (ROLE / "tasks" / name).read_text(encoding="utf-8")


def _plays() -> list[dict[str, object]]:
    """Return the plays of ops1's playbook."""
    return cast(list[dict[str, object]], _load(PLAYBOOK))


def _module(task: Task) -> str:
    """Return the short module name a task uses, or an empty string."""
    for key in task:
        if str(key).startswith("ansible.builtin."):
            return str(key).rsplit(".", 1)[-1]
    return ""


class StepListTests(unittest.TestCase):
    def test_the_role_and_the_gated_pull_hold_the_same_closed_list_of_steps(self) -> None:
        program = PULL_TRIGGER.read_text(encoding="utf-8")
        match = re.search(r"STEP_IDS: Final = frozenset\(\{([^}]*)\}\)", program)
        if match is None:
            self.fail("the program no longer names its step ids in one line")
        in_program = set(re.findall(r'"([a-z_]+)"', match.group(1)))
        self.assertEqual(in_program, set(STEPS), "the program's step ids and the role's differ")
        self.assertEqual(set(cast(list[str], _vars()["control_plane_db_step_ids"])), set(STEPS))

    def test_the_program_sets_the_tag_prefix_and_variable_this_role_reads(self) -> None:
        program = PULL_TRIGGER.read_text(encoding="utf-8")
        self.assertIn('STEP_TAG_PREFIX: Final = "control_plane_db_"', program)
        self.assertIn('STEP_VARIABLE: Final = "control_plane_db_step"', program)

    def test_the_argument_spec_offers_the_empty_value_and_exactly_those_steps(self) -> None:
        spec = cast(
            dict[str, dict[str, dict[str, dict[str, dict[str, object]]]]],
            _load(ROLE / "meta" / "argument_specs.yml"),
        )
        choices = cast(
            list[str], spec["argument_specs"]["main"]["options"]["control_plane_db_step"]["choices"]
        )
        self.assertEqual(sorted(choices), sorted(["", *STEPS]))


class TagTests(unittest.TestCase):
    def test_each_step_is_imported_with_the_never_tag_and_its_own_tag_and_no_other(self) -> None:
        imports = {
            str(task["name"]): task
            for task in _tasks(ROLE / "tasks" / "main.yml")
            if _module(task) == "import_tasks"
            and task["ansible.builtin.import_tasks"] != "_deliver.yml"
        }
        self.assertEqual(len(imports), len(STEPS))
        for step in STEPS:
            task = imports[f"Guarded step {step}"]
            self.assertEqual(task["tags"], ["never", f"control_plane_db_{step}"], step)
            self.assertEqual(task["ansible.builtin.import_tasks"], f"_{step}.yml")

    def test_no_task_of_the_role_carries_the_always_tag(self) -> None:
        for path in sorted((ROLE / "tasks").glob("*.yml")):
            for task in _tasks(path):
                tags = task.get("tags", [])
                self.assertNotIn("always", tags if isinstance(tags, list) else [tags], path.name)

    def test_a_plain_apply_reaches_no_task_that_runs_a_program(self) -> None:
        main = _tasks(ROLE / "tasks" / "main.yml")
        for task in main:
            if _module(task) != "import_tasks":
                self.assertNotIn(_module(task), {"command", "shell", "raw", "script"}, task["name"])
                self.assertNotIn("docker", str(task), task["name"])


class GuardTests(unittest.TestCase):
    def test_the_guard_compares_the_step_variable_with_the_step_and_checks_its_shape(self) -> None:
        text = _text("_guard.yml")
        self.assertIn("control_plane_db_step == control_plane_db_this_step", text)
        self.assertIn("control_plane_db_step is match(control_plane_db_step_pattern)", text)
        self.assertIn("REFUSED:", text)

    def test_the_guard_comes_before_anything_a_step_does(self) -> None:
        for step in STEPS:
            names = _names(ROLE / "tasks" / f"_{step}.yml")
            self.assertEqual(names[0], "Name the step and its marker", step)
            self.assertEqual(
                names[1], f"Check the request, the image and the marker of {step}", step
            )

    def test_each_step_names_itself_with_its_own_id(self) -> None:
        for step in STEPS:
            sets = [t for t in _tasks(ROLE / "tasks" / f"_{step}.yml") if _module(t) == "set_fact"]
            facts = cast(dict[str, str], sets[0]["ansible.builtin.set_fact"])
            self.assertEqual(facts["control_plane_db_this_step"], step)

    def test_a_step_is_skipped_when_its_marker_exists(self) -> None:
        for step in STEPS:
            text = _text(f"_{step}.yml")
            self.assertIn("when: not control_plane_db_marker_stat.stat.exists", text, step)

    def test_the_marker_is_written_only_after_the_effect_and_every_check_of_its_output(
        self,
    ) -> None:
        before = {
            "migrate": ["Apply the pending migrations", "Refuse a migrate that did not end clean"],
            "identity": [
                "Run the identity reconciler",
                "Refuse a reconciler run that failed or reported drift",
                "Install the identifiers the stack reads",
            ],
            "provision": [
                "Create the portal database, its roles and logins",
                "Refuse a provision that did not end clean",
                "Write the tenant portal's connection URL file",
                "Write the operator console's connection URL file",
            ],
        }
        for step, effects in before.items():
            names = _names(ROLE / "tasks" / f"_{step}.yml")
            marker = [n for n in names if n.startswith("Record that")]
            self.assertEqual(len(marker), 1, step)
            at = names.index(marker[0])
            for effect in effects:
                self.assertIn(effect, names, step)
                self.assertLess(names.index(effect), at, f"{step}: {effect} comes after the marker")
            for name in names[at + 1 :]:
                self.assertTrue(
                    name.startswith(("Remove", "Read whether")),
                    f"{step}: {name} follows the marker",
                )

    def test_the_marker_file_is_root_owned_and_holds_only_its_own_name(self) -> None:
        text = _text("_marker.yml")
        self.assertIn('content: "{{ control_plane_db_marker }}\\n"', text)
        self.assertIn("owner: root", text)
        self.assertIn("group: root", text)
        self.assertIn("mode: '0644'", text)


class CleanupTests(unittest.TestCase):
    def test_the_credential_url_file_a_step_is_given_is_removed_in_an_always_section(self) -> None:
        # migrate is given the migrator's URL and provision the administrator's, and each
        # removes the one it was given on every way out.
        given = {"migrate": "migrator", "provision": "admin"}
        for step, name in given.items():
            blocks = [t for t in _tasks(ROLE / "tasks" / f"_{step}.yml") if "always" in t]
            self.assertEqual(len(blocks), 1, step)
            removals = cast(list[Task], blocks[0]["always"])
            first = removals[0]
            self.assertEqual(
                first["ansible.builtin.file"],
                {"path": f"{{{{ control_plane_db_{name}_url_file }}}}", "state": "absent"},
            )

    def test_the_passwords_are_removed_only_once_provision_is_recorded(self) -> None:
        always = next(t for t in _tasks(ROLE / "tasks" / "_provision.yml") if "always" in t)
        removal = cast(list[Task], always["always"])[-1]
        self.assertEqual(removal["when"], "control_plane_db_marker_after.stat.exists")
        self.assertEqual(len(cast(list[str], removal["loop"])), 4)

    def test_the_working_directory_is_removed_only_when_this_run_made_it(self) -> None:
        always = next(t for t in _tasks(ROLE / "tasks" / "_identity.yml") if "always" in t)
        removal = cast(list[Task], always["always"])[0]
        self.assertEqual(removal["when"], "control_plane_db_work_owned | default(false)")


class SecretHandlingTests(unittest.TestCase):
    def test_a_task_that_runs_a_program_with_a_mounted_secret_has_no_log_and_reads_its_own_exit(
        self,
    ) -> None:
        seen = 0
        for step in STEPS:
            for task in _tasks(ROLE / "tasks" / f"_{step}.yml"):
                text = str(task)
                if _module(task) == "command" and (
                    "provisionMain.js" in text or "dist/cli.js" in text
                ):
                    seen += 1
                    self.assertIs(task.get("no_log"), True, task["name"])
                    self.assertIs(task.get("failed_when"), False, task["name"])
        self.assertEqual(seen, 3)

    def test_every_task_that_reads_or_builds_a_password_has_no_log(self) -> None:
        seen = 0
        for task in _tasks(ROLE / "tasks" / "_provision.yml"):
            text = str(task)
            handles = _module(task) in {"slurp", "set_fact", "copy"} and (
                "password" in text.lower() or "_url" in text.lower() or "url_reads" in text
            )
            if handles and "marker" not in str(task.get("name")).lower():
                seen += 1
                self.assertIs(task.get("no_log"), True, task["name"])
        self.assertGreaterEqual(seen, 7)

    def test_the_url_file_writes_also_turn_the_diff_off(self) -> None:
        writes = [
            t
            for t in _tasks(ROLE / "tasks" / "_provision.yml")
            if "connection URL file" in str(t["name"]) and _module(t) == "copy"
        ]
        self.assertEqual(len(writes), 2)
        for task in writes:
            self.assertIs(task.get("diff"), False, task["name"])

    def test_no_environment_argument_carries_a_secret_by_value(self) -> None:
        allowed = {"NODE_OPTIONS", "ZITADEL_URL"}
        seen = 0
        for step in STEPS:
            for name in re.findall(r"'-e', '(\w+)=", _text(f"_{step}.yml")):
                seen += 1
                self.assertTrue(name.endswith("_FILE") or name in allowed, f"{step}: -e {name}")
        self.assertGreaterEqual(seen, 8)

    def test_a_mounted_secret_file_is_read_only(self) -> None:
        for step in STEPS:
            for mount in re.findall(r"'-v', (.*)", _text(f"_{step}.yml")):
                self.assertTrue(
                    mount.rstrip(",").rstrip().endswith(("':ro',", "':ro'"))
                    or ":ro'" in mount
                    or "/work'" in mount,
                    f"{step}: {mount}",
                )


class PrivilegeTests(unittest.TestCase):
    def test_every_container_runs_as_the_image_user_with_no_capability_and_no_new_privileges(
        self,
    ) -> None:
        limits = cast(list[str], _vars()["control_plane_db_container_limits"])
        self.assertEqual(limits[limits.index("--cap-drop") + 1], "ALL")
        self.assertIn("no-new-privileges:true", limits)
        self.assertEqual(limits[limits.index("--user") + 1], "{{ control_plane_db_image_user }}")
        self.assertEqual(_vars()["control_plane_db_image_user"], "1000:1000")
        for name in ("_migrate.yml", "_provision.yml", "_identity.yml", "_image.yml"):
            self.assertIn("+ control_plane_db_container_limits", _text(name), name)

    def test_no_task_asks_a_container_for_more_privilege(self) -> None:
        for path in sorted((ROLE / "tasks").glob("*.yml")):
            text = path.read_text(encoding="utf-8")
            for flag in (
                "--privileged",
                "--cap-add",
                "--pid",
                "--ipc",
                "--device",
                "--userns",
                "docker.sock",
            ):
                self.assertNotIn(flag, text, f"{path.name} uses {flag}")

    def test_the_input_files_are_group_readable_for_the_image_and_closed_to_everyone_else(
        self,
    ) -> None:
        constants = _vars()
        self.assertEqual(constants["control_plane_db_input_owner"], "root")
        self.assertEqual(constants["control_plane_db_input_gid"], 1000)
        self.assertEqual(constants["control_plane_db_input_mode"], "0640")
        self.assertEqual(constants["control_plane_db_input_dir_mode"], "0750")
        self.assertEqual(int(str(constants["control_plane_db_input_mode"]), 8) & 0o037, 0)
        self.assertEqual(int(str(constants["control_plane_db_input_dir_mode"]), 8) & 0o027, 0)

    def test_the_input_check_compares_owner_group_mode_kind_and_size(self) -> None:
        text = _text("_inputs.yml")
        for needle in (
            "item.stat.isreg",
            "(item.stat.pw_name | default('')) == control_plane_db_input_owner",
            "item.stat.gid == control_plane_db_input_gid",
            "item.stat.mode == control_plane_db_input_mode",
            "item.stat.size > 0",
        ):
            self.assertIn(needle, text)

    def test_a_plain_apply_sets_the_input_directory_from_the_same_constants(self) -> None:
        directory = next(
            t
            for t in _tasks(ROLE / "tasks" / "main.yml")
            if "step inputs in" in str(t["name"]) and _module(t) == "file"
        )
        self.assertEqual(
            directory["ansible.builtin.file"],
            {
                "path": "{{ control_plane_db_input_dir }}",
                "state": "directory",
                "owner": "{{ control_plane_db_input_owner }}",
                "group": "{{ control_plane_db_input_gid }}",
                "mode": "{{ control_plane_db_input_dir_mode }}",
                "follow": False,
            },
        )

    def test_the_two_url_files_each_hold_their_own_login_and_nothing_reads_the_provisioner_login(
        self,
    ) -> None:
        text = _text("_provision.yml")
        self.assertIn("control_plane_db_tenant_login }}:{{ control_plane_db_passwords[0] }}", text)
        self.assertIn("control_plane_db_owner_login }}:{{ control_plane_db_passwords[1] }}", text)
        self.assertIn("control_plane_db_portal_url_file", text)
        self.assertIn('content: "{{ control_plane_db_portal_url }}\\n"', text)
        self.assertIn('content: "{{ control_plane_db_console_url }}\\n"', text)
        self.assertNotIn("provisioner_login", text)
        self.assertNotIn("passwords[2] }}@", text)
        # The migrator's credential is in no standing file: provision writes no URL for it.
        self.assertNotIn("migrator_login", text)
        self.assertNotIn("passwords[3]", text)


REPOSITORY = ROLE.parents[2]
STACK = REPOSITORY / "hetzner" / "control-plane" / "stack"
HBA_CHECK = "Check the database runs on rules that admit the four portal logins"


def _hba_rule_pattern(login: str) -> re.Pattern[str]:
    """Return the pattern the role looks for a login's accepting rule with."""
    constants = _vars()
    return re.compile(
        str(constants["control_plane_db_hba_rule_prefix"])
        + re.escape(login)
        + str(constants["control_plane_db_hba_rule_suffix"])
    )


class DatabaseRulesTests(unittest.TestCase):
    def test_provision_checks_the_database_rules_before_it_looks_at_or_reads_any_input(
        self,
    ) -> None:
        names = _names(ROLE / "tasks" / "_provision.yml")
        check = names.index(HBA_CHECK)
        self.assertLess(
            check, names.index("Check the administrator URL file and the four password files")
        )
        self.assertLess(check, names.index("Read the four passwords"))
        self.assertLess(check, names.index("Look at the two connection URL files"))
        self.assertLess(check, names.index("Create the portal database, its roles and logins"))
        imported = next(
            t for t in _tasks(ROLE / "tasks" / "_provision.yml") if t["name"] == HBA_CHECK
        )
        self.assertEqual(imported["ansible.builtin.import_tasks"], "_hba.yml")

    def test_only_provision_imports_the_check(self) -> None:
        for step in ("migrate", "identity"):
            self.assertNotIn("_hba.yml", _text(f"_{step}.yml"), step)

    def test_the_check_reads_no_input_file_and_no_secret(self) -> None:
        tasks = _tasks(ROLE / "tasks" / "_hba.yml")
        for task in tasks:
            for needle in ("admin_url", "password", "input_dir", "input_files", "url_file"):
                self.assertNotIn(needle, str(task).lower(), f"{task['name']}: {needle}")
        reads = [t for t in tasks if _module(t) == "slurp"]
        self.assertEqual(
            [t["ansible.builtin.slurp"] for t in reads],
            [{"src": "{{ control_plane_db_hba_file }}"}],
        )

    def test_the_running_rules_are_read_from_the_container_and_compared_byte_for_byte(self) -> None:
        tasks = _tasks(ROLE / "tasks" / "_hba.yml")
        reads = [t for t in tasks if _module(t) == "command"]
        self.assertEqual(len(reads), 2)
        command = cast(dict[str, object], reads[0]["ansible.builtin.command"])
        self.assertEqual(
            command["argv"],
            [
                "docker",
                "exec",
                "{{ control_plane_db_hba_container }}",
                "cat",
                "{{ control_plane_db_hba_container_file }}",
            ],
        )
        self.assertIs(command["strip_empty_ends"], False)
        self.assertIs(reads[0]["changed_when"], False)
        text = _text("_hba.yml")
        self.assertIn(
            "control_plane_db_hba_running.stdout == "
            "(control_plane_db_hba_delivered.content | ansible.builtin.b64decode)",
            text,
        )
        self.assertIn("control_plane_db_hba_running.rc == 0", text)
        self.assertIn("REFUSED:", text)

    def test_each_of_the_seven_logins_is_looked_for_in_the_delivered_file(self) -> None:
        checks = [
            t for t in _tasks(ROLE / "tasks" / "_hba.yml") if "accepting rule" in str(t["name"])
        ]
        self.assertEqual(len(checks), 1)
        self.assertEqual(
            checks[0]["loop"],
            "{{ control_plane_db_hba_check_logins | default(control_plane_db_hba_logins) }}",
        )
        self.assertEqual(
            _vars()["control_plane_db_hba_logins"],
            [
                "{{ control_plane_db_tenant_login }}",
                "{{ control_plane_db_owner_login }}",
                "{{ control_plane_db_provisioner_login }}",
                "{{ control_plane_db_migrator_login }}",
                "{{ control_plane_db_documents_reader_login }}",
                "{{ control_plane_db_prospect_login }}",
                "{{ control_plane_db_account_maker_login }}",
            ],
        )
        constants = _vars()
        self.assertEqual(
            constants["control_plane_db_provisioner_login"], "portal_provisioner_login"
        )

    def test_provision_requires_all_seven_logins_and_the_delivery_the_four_it_connects_as(
        self,
    ) -> None:
        """The delivery runs before the role that delivers a changed file, so a rule added in the
        same apply cannot be in the host's copy yet: it checks the logins its own migration uses."""
        provision = next(
            t for t in _tasks(ROLE / "tasks" / "_provision.yml") if t["name"] == HBA_CHECK
        )
        self.assertNotIn("vars", provision)
        constants = _vars()
        self.assertEqual(
            constants["control_plane_db_hba_delivery_logins"],
            [
                "{{ control_plane_db_tenant_login }}",
                "{{ control_plane_db_owner_login }}",
                "{{ control_plane_db_provisioner_login }}",
                "{{ control_plane_db_migrator_login }}",
            ],
        )
        deliver = _text("_deliver.yml")
        self.assertIn(
            "control_plane_db_hba_check_logins: '{{ control_plane_db_hba_delivery_logins }}'",
            deliver,
        )

    def test_the_delivery_check_keeps_the_migration_login_and_the_ones_it_had(self) -> None:
        constants = _vars()
        delivery = set(cast(list[str], constants["control_plane_db_hba_delivery_logins"]))
        all_seven = set(cast(list[str], constants["control_plane_db_hba_logins"]))
        self.assertLess(delivery, all_seven)
        self.assertIn("{{ control_plane_db_migrator_login }}", delivery)
        self.assertNotIn("{{ control_plane_db_documents_reader_login }}", delivery)
        self.assertNotIn("{{ control_plane_db_account_maker_login }}", delivery)

    def test_the_delivered_path_is_the_one_the_control_plane_role_delivers_to(self) -> None:
        control_plane = cast(
            dict[str, object], _load(ROLE.parent / "control_plane" / "vars" / "main.yml")
        )
        self.assertEqual(
            _vars()["control_plane_db_hba_file"],
            f"{control_plane['control_plane_project_dir']}/postgres/pg_hba.conf",
        )

    def test_the_container_and_its_path_are_the_ones_the_compose_file_makes(self) -> None:
        compose = (STACK / "compose.yml").read_text(encoding="utf-8")
        project = re.search(r"^name: (\S+)\s*$", compose, re.MULTILINE)
        mount = re.search(r"^\s+- \./postgres:(/\S+):ro\s*$", compose, re.MULTILINE)
        if project is None or mount is None:
            self.fail(
                "the compose file no longer names its project or mounts the postgres directory"
            )
        self.assertEqual(_vars()["control_plane_db_hba_container"], f"{project.group(1)}-db-1")
        self.assertEqual(
            _vars()["control_plane_db_hba_container_file"], f"{mount.group(1)}/pg_hba.conf"
        )
        self.assertEqual(_vars()["control_plane_db_network"], f"{project.group(1)}_default")

    def test_the_logins_are_the_ones_the_stacks_file_admits_to_the_portal_database(self) -> None:
        text = (STACK / "postgres" / "pg_hba.conf").read_text(encoding="utf-8")
        constants = _vars()
        for name in ("tenant", "owner", "provisioner", "migrator"):
            login = str(constants[f"control_plane_db_{name}_login"])
            self.assertRegex(text, _hba_rule_pattern(login), login)

    def test_the_rule_pattern_matches_an_accepting_rule_and_nothing_else(self) -> None:
        login = "portal_provisioner_login"
        pattern = _hba_rule_pattern(login)
        for good in (
            "host     portal              portal_provisioner_login  samenet   scram-sha-256\n",
            "host portal portal_provisioner_login 10.0.0.0/8 scram-sha-256",
            "host\tportal,zitadel\tportal_provisioner_login\tsamenet\tscram-sha-256  \n",
            "# a comment\nhost zitadel,portal portal_provisioner_login samenet scram-sha-256\n",
        ):
            self.assertRegex(good, pattern)
        for bad in (
            "",
            "# host portal portal_provisioner_login samenet scram-sha-256\n",
            "host portal portal_provisioner_login samenet reject\n",
            "host portal portal_provisioner_login samenet trust\n",
            "host zitadel portal_provisioner_login samenet scram-sha-256\n",
            "host portalx portal_provisioner_login samenet scram-sha-256\n",
            "host portal portal_provisioner_login_x samenet scram-sha-256\n",
            "host portal xportal_provisioner_login samenet scram-sha-256\n",
            "local portal portal_provisioner_login scram-sha-256\n",
            "hostssl portal portal_provisioner_login samenet scram-sha-256\n",
            "host portal portal_owner_login samenet scram-sha-256\n",
        ):
            self.assertNotRegex(bad, pattern)

    def test_the_server_is_asked_what_it_loaded_after_the_container_is_shown_to_hold_the_file(
        self,
    ) -> None:
        tasks = _tasks(ROLE / "tasks" / "_hba.yml")
        names = [str(t["name"]) for t in tasks]
        asks = [
            t
            for t in tasks
            if _module(t) == "command" and "sh" in str(t["ansible.builtin.command"])
        ]
        self.assertEqual(len(asks), 1)
        command = cast(dict[str, object], asks[0]["ansible.builtin.command"])
        self.assertEqual(
            command["argv"],
            [
                "docker",
                "exec",
                "-i",
                "{{ control_plane_db_hba_container }}",
                "sh",
                "-s",
                "--",
                "{{ control_plane_db_hba_container_file }}",
            ],
        )
        self.assertEqual(
            command["stdin"], "{{ lookup('ansible.builtin.file', 'server_loaded_hba.sh') }}"
        )
        self.assertIs(asks[0]["changed_when"], False)
        self.assertEqual(asks[0]["when"], "not ansible_check_mode")
        verdict = next(
            t
            for t in tasks
            if _module(t) == "assert" and "loaded the delivered rules" in str(t["name"])
        )
        body = cast(dict[str, object], verdict["ansible.builtin.assert"])
        self.assertIn("control_plane_db_hba_loaded.rc == 0", cast(list[str], body["that"]))
        self.assertIn("control_plane_db_hba_loaded.stderr", str(body["fail_msg"]))
        self.assertTrue(str(body["fail_msg"]).startswith("REFUSED:"))
        self.assertEqual(verdict["when"], "not ansible_check_mode")
        self.assertLess(names.index(str(asks[0]["name"])), names.index(str(verdict["name"])))
        self.assertLess(
            names.index(
                "Refuse a database that is not running or holds other rules than the delivered file"
            ),
            names.index(str(asks[0]["name"])),
        )

    def test_the_server_read_uses_the_containers_own_credential_and_the_task_names_none(
        self,
    ) -> None:
        script = (ROLE / "files" / "server_loaded_hba.sh").read_text(encoding="utf-8")
        self.assertIn("${POSTGRES_PASSWORD:?", script)
        self.assertNotRegex(script, r"(?m)^\s*set -[a-z]*x|set -o xtrace")
        self.assertNotIn("POSTGRES_PASSWORD", _text("_hba.yml"))

    def test_the_check_names_a_refusal_for_each_way_it_can_stop(self) -> None:
        asserts = [t for t in _tasks(ROLE / "tasks" / "_hba.yml") if _module(t) == "assert"]
        self.assertEqual(len(asserts), 4)
        for task in asserts:
            body = cast(dict[str, object], task["ansible.builtin.assert"])
            self.assertTrue(str(body["fail_msg"]).startswith("REFUSED:"), task["name"])


FAKE_PSQL = """#!/bin/sh
# Answers the three questions the check asks, from the environment, as a server would.
for argument in "$@"; do
    case "$argument" in
        --command=*) text="${argument#--command=}" ;;
    esac
done
case "$text" in
    *pg_hba_file_rules*) printf '%s\\n' "$FAKE_ERRORS" ;;
    *pg_conf_load_time*) printf '%s\\n' "$FAKE_LOADED" ;;
    *hba_file*) printf '%s\\n' "$FAKE_HBA_FILE" ;;
    *) echo "fake psql: unexpected query: $text" >&2; exit 2 ;;
esac
"""
FAKE_STAT = """#!/bin/sh
# The container's stat, for the two times the check reads: modification and change.
case "$2" in
    %Y) printf '%s\\n' "$FAKE_MTIME" ;;
    %Z) printf '%s\\n' "$FAKE_CTIME" ;;
    *) echo "fake stat: unexpected format: $2" >&2; exit 2 ;;
esac
"""
CONTAINER_HBA = "/etc/postgresql-hba/pg_hba.conf"
STAND_IN_CREDENTIAL = "stand-in-credential-for-the-test"


def _run_the_check(
    environment: dict[str, str], arguments: list[str], programs: Path
) -> "subprocess.CompletedProcess[str]":
    """Run the check the way the role does: `sh -s -- <file>`, the script on standard input."""
    for name, body in (("psql", FAKE_PSQL), ("stat", FAKE_STAT)):
        program = programs / name
        program.write_text(body, encoding="utf-8")
        program.chmod(0o755)
    script = (ROLE / "files" / "server_loaded_hba.sh").read_text(encoding="utf-8")
    return subprocess.run(  # noqa: S603 - a fixed shell and stand-in programs, in a temporary directory
        ["/bin/sh", "-s", "--", *arguments],
        input=script,
        capture_output=True,
        text=True,
        env={"PATH": f"{programs}:/usr/bin:/bin", **environment},
        check=False,
        timeout=30,
    )


def _ask_the_server(
    *,
    loaded: int,
    mtime: int = 900,
    ctime: int = 950,
    errors: int = 0,
    hba_file: str = CONTAINER_HBA,
    credential: str = STAND_IN_CREDENTIAL,
) -> "subprocess.CompletedProcess[str]":
    """Ask the check about a stand-in server that reloaded at `loaded`.

    The file it is asked about was changed at `mtime` and `ctime`.
    """
    environment = {
        "FAKE_HBA_FILE": hba_file,
        "FAKE_ERRORS": str(errors),
        "FAKE_LOADED": str(loaded),
        "FAKE_MTIME": str(mtime),
        "FAKE_CTIME": str(ctime),
    }
    if credential:
        environment["POSTGRES_PASSWORD"] = credential
    with tempfile.TemporaryDirectory() as directory:
        return _run_the_check(environment, [CONTAINER_HBA], Path(directory))


class ServerLoadedRulesTests(unittest.TestCase):
    def test_a_server_that_reloaded_after_the_file_last_changed_is_accepted(self) -> None:
        done = _ask_the_server(loaded=1000, mtime=900, ctime=950)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("loaded", done.stdout)

    def test_a_file_delivered_and_not_yet_reloaded_is_refused_by_name(self) -> None:
        # The sabotage case of the issue: deliver, skip the reload.
        done = _ask_the_server(loaded=1000, mtime=1100, ctime=1100)
        self.assertEqual(done.returncode, 1)
        self.assertIn("has not reloaded", done.stderr)

    def test_a_file_whose_inode_changed_after_the_reload_is_refused(self) -> None:
        done = _ask_the_server(loaded=1000, mtime=900, ctime=1100)
        self.assertEqual(done.returncode, 1)
        self.assertIn("has not reloaded", done.stderr)

    def test_a_file_modified_after_the_reload_is_refused_though_its_inode_is_old(self) -> None:
        done = _ask_the_server(loaded=1000, mtime=1100, ctime=950)
        self.assertEqual(done.returncode, 1)
        self.assertIn("has not reloaded", done.stderr)

    def test_a_reload_in_the_same_second_as_the_change_is_refused_not_guessed(self) -> None:
        done = _ask_the_server(loaded=1100, mtime=1100, ctime=1100)
        self.assertEqual(done.returncode, 1)
        self.assertIn("has not reloaded", done.stderr)

    def test_a_file_the_server_cannot_parse_is_refused_though_the_reload_is_late_enough(
        self,
    ) -> None:
        done = _ask_the_server(loaded=2000, errors=2)
        self.assertEqual(done.returncode, 1)
        self.assertIn("does not parse", done.stderr)

    def test_a_server_reading_another_file_than_the_delivered_one_is_refused(self) -> None:
        done = _ask_the_server(loaded=2000, hba_file="/var/lib/postgresql/data/pg_hba.conf")
        self.assertEqual(done.returncode, 1)
        self.assertIn("reads another file", done.stderr)

    def test_a_container_without_its_own_credential_is_refused(self) -> None:
        done = _ask_the_server(loaded=2000, credential="")
        # A shell that meets an unset ${VAR:?} exits non-zero: dash makes it 2, bash makes it 1.
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("POSTGRES_PASSWORD", done.stderr)

    def test_the_credential_is_never_printed(self) -> None:
        for case in (
            _ask_the_server(loaded=2000),
            _ask_the_server(loaded=1000, mtime=1100, ctime=1100),
            _ask_the_server(loaded=2000, errors=1),
        ):
            self.assertNotIn(STAND_IN_CREDENTIAL, case.stdout + case.stderr)

    def test_a_call_with_no_file_path_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            done = _run_the_check({"POSTGRES_PASSWORD": STAND_IN_CREDENTIAL}, [], Path(directory))
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("path of the rules file", done.stderr)


def _step_task(step: str, name: str) -> Task:
    """Return the task of a step with this name, which must be unique in its file.

    Raises:
        AssertionError: The file holds no task of this name, or more than one.
    """
    found = [t for t in _tasks(ROLE / "tasks" / f"_{step}.yml") if t.get("name") == name]
    if len(found) != 1:
        message = f"{step}: expected one task named {name!r}, found {len(found)}"
        raise AssertionError(message)
    return found[0]


def _input_files(step: str, name: str) -> list[str]:
    """Return the input files a step's input check is given."""
    task = _step_task(step, name)
    return cast(dict[str, list[str]], task["vars"])["control_plane_db_input_files"]


def _image_needle(step: str, name: str) -> str:
    """Return the text a step requires the image's program to carry."""
    task = _step_task(step, name)
    return cast(dict[str, str], task["vars"])["control_plane_db_image_needle"]


class MigratorTests(unittest.TestCase):
    """The migration login is not the administrator; migrate is never handed the administrator."""

    def test_the_constants_name_the_login_its_two_inputs_and_the_provision_marker(self) -> None:
        constants = _vars()
        self.assertEqual(constants["control_plane_db_migrator_login"], "portal_migrator_login")
        self.assertEqual(constants["control_plane_db_migrator_password_name"], "migrator-password")
        self.assertEqual(constants["control_plane_db_migrator_url_name"], "migrator-url")
        for kind in ("password", "url"):
            self.assertEqual(
                constants[f"control_plane_db_migrator_{kind}_file"],
                f"{{{{ control_plane_db_input_dir }}}}/"
                f"{{{{ control_plane_db_migrator_{kind}_name }}}}",
            )
        logins = [
            constants[f"control_plane_db_{n}_login"]
            for n in ("tenant", "owner", "provisioner", "migrator")
        ]
        self.assertEqual(len(set(logins)), 4)
        sets = [t for t in _tasks(ROLE / "tasks" / "_provision.yml") if _module(t) == "set_fact"]
        facts = cast(dict[str, str], sets[0]["ansible.builtin.set_fact"])
        self.assertEqual(facts["control_plane_db_marker"], "provision-migrator")

    def test_migrate_is_given_the_migrator_url_file_alone_and_checks_nothing_else(self) -> None:
        self.assertEqual(
            _input_files("migrate", "Check the migrator URL file"),
            ["{{ control_plane_db_migrator_url_file }}"],
        )

    def test_migrate_names_no_administrator_input_anywhere_in_its_tasks(self) -> None:
        for task in _tasks(ROLE / "tasks" / "_migrate.yml"):
            self.assertNotIn("admin", str(task).lower(), str(task.get("name")))

    def test_migrate_mounts_one_read_only_file_and_names_one_input_variable(self) -> None:
        text = _text("_migrate.yml")
        mounts = re.findall(r"'-v', (.*)", text)
        self.assertEqual(len(mounts), 1)
        self.assertIn("control_plane_db_migrator_url_file", mounts[0])
        self.assertIn(":ro'", mounts[0])
        self.assertEqual(
            re.findall(r"'-e', '(\w+)=", text),
            ["PORTAL_MIGRATOR_URL_FILE", "NODE_OPTIONS"],
        )

    def test_the_image_must_carry_the_variable_each_step_reads_for_the_migrator(self) -> None:
        self.assertEqual(
            _image_needle("migrate", "Check the image carries the migrator login"),
            "PORTAL_MIGRATOR_URL_FILE",
        )
        self.assertEqual(
            _image_needle("provision", "Check the image carries the migrator login"),
            "PORTAL_MIGRATOR_PASSWORD_FILE",
        )

    def test_provision_checks_reads_mounts_and_names_the_migrator_password_with_the_others(
        self,
    ) -> None:
        files = _input_files(
            "provision", "Check the administrator URL file and the four password files"
        )
        self.assertEqual(files[-1], "{{ control_plane_db_migrator_password_file }}")
        self.assertEqual(len(files), 5)
        read = _step_task("provision", "Read the four passwords")
        self.assertEqual(read["loop"][-1], "{{ control_plane_db_migrator_password_file }}")  # type: ignore[index]
        self.assertEqual(len(cast(list[str], read["loop"])), 4)
        text = _text("_provision.yml")
        self.assertIn("'-v', control_plane_db_migrator_password_file", text)
        self.assertIn(
            "'-e', 'PORTAL_MIGRATOR_PASSWORD_FILE=/provision/' ~ "
            "control_plane_db_migrator_password_name",
            text,
        )
        self.assertEqual(text.count("'-v', "), 5)

    def test_provision_still_gives_the_program_the_administrator_url_it_needs_for_the_first_steps(
        self,
    ) -> None:
        # Out of scope for this change: the administrator creates the roles and the database.
        self.assertIn(
            "'-e', 'PORTAL_ADMIN_URL_FILE=/provision/' ~ control_plane_db_admin_url_name",
            _text("_provision.yml"),
        )


def _deliver_tasks() -> list[Task]:
    """Return every task of the delivery's file, with the tasks of its blocks, in file order."""
    return _tasks(ROLE / "tasks" / "_deliver.yml")


def _flatten(items: object) -> list[Task]:
    """Return every task under a list of tasks, with the tasks of its blocks, in order."""
    found: list[Task] = []
    if not isinstance(items, list):
        return found
    for item in items:
        if isinstance(item, dict):
            found.append(item)
            for key in ("block", "rescue", "always"):
                found.extend(_flatten(item.get(key)))
    return found


def _deliver_task(name: str) -> Task:
    """Return the delivery's task of this name."""
    return _step_task("deliver", name)


STAGED_RUN = "Run the migration on a staged copy of the credential, and take the copy off the disk"


class DeliveryTests(unittest.TestCase):
    """The owner's ruling of 27 Nov 2026: the delivery migrates, with no step for the owner."""

    def test_a_plain_apply_reaches_the_delivery_only_for_the_deployed_migration_image(
        self,
    ) -> None:
        (task,) = [
            t
            for t in _tasks(ROLE / "tasks" / "main.yml")
            if t.get("ansible.builtin.import_tasks") == "_deliver.yml"
        ]
        self.assertNotIn("tags", task)
        self.assertEqual(
            task["when"],
            [
                "control_plane_db_plain_apply | ansible.builtin.bool",
                "control_plane_db_delivery_image | length > 0",
                "control_plane_db_delivery_image == control_plane_db_apps_image",
            ],
        )

    def test_the_plain_apply_gate_is_a_fact_the_imported_step_cannot_override(self) -> None:
        """The delivery imports migrate with the step key set, so the gate must not read it."""
        tasks = _tasks(ROLE / "tasks" / "main.yml")
        facts = [
            cast(dict[str, str], t["ansible.builtin.set_fact"])
            for t in tasks
            if isinstance(t.get("ansible.builtin.set_fact"), dict)
        ]
        (gate,) = [f for f in facts if "control_plane_db_plain_apply" in f]
        self.assertEqual(gate["control_plane_db_plain_apply"], "{{ control_plane_db_step == '' }}")
        deliver = "Deliver the migrations of the image this apply deploys"
        names = [str(t["name"]) for t in tasks]
        fact_index = [
            i
            for i, t in enumerate(tasks)
            if isinstance(t.get("ansible.builtin.set_fact"), dict)
            and "control_plane_db_plain_apply"
            in cast(dict[str, str], t["ansible.builtin.set_fact"])
        ]
        self.assertLess(fact_index[0], names.index(deliver))
        conditions = cast(list[str], tasks[names.index(deliver)]["when"])
        self.assertNotIn("control_plane_db_step", " ".join(conditions))

    def test_the_deployed_image_is_the_one_the_control_plane_role_gives_the_wrapper(self) -> None:
        constants = _vars()
        self.assertEqual(
            constants["control_plane_db_delivery_image"],
            "{{ control_plane_app_image | default('', true) }}",
        )

    def test_the_delivery_runs_before_the_control_plane_moves_the_stack_onto_the_image(
        self,
    ) -> None:
        roles = [
            str(entry["role"]).rsplit("/", 1)[-1]
            for entry in cast(list[dict[str, object]], _plays()[0]["roles"])
        ]
        self.assertLess(roles.index("control_plane_db"), roles.index("control_plane"))

    def test_the_delivery_goes_in_this_order_and_the_marker_comes_last(self) -> None:
        names = [str(t["name"]) for t in _deliver_tasks()]
        order = [
            "Read the marker of the migration",
            "Look at the database container",
            "Check the database runs on rules that admit the portal logins",
            "Make the migration login and keep its credential, root-only",
            "Refuse a migration login that could not be made",
            "Create the staged copy of the credential, empty, at its final owner and mode",
            "Stage a copy of the credential for the image's user",
            "Run the migrate step's tasks on the staged copy",
            "Remove the staged copy of the credential on every way out",
        ]
        positions = [names.index(name) for name in order]
        self.assertEqual(positions, sorted(positions))

    def test_the_marker_is_the_one_the_migrate_step_writes_so_a_digest_is_migrated_once(
        self,
    ) -> None:
        text = _text("_deliver.yml")
        self.assertIn(
            "'migrate-{{ control_plane_db_apps_image | ansible.builtin.regex_replace", text
        )
        self.assertIn(
            "migrate-{{ control_plane_db_apps_image | ansible.builtin.regex_replace",
            _text("_migrate.yml"),
        )
        self.assertIn("when: not control_plane_db_delivery_marker_stat.stat.exists", text)
        self.assertNotIn("register: control_plane_db_marker_stat", text)

    def test_a_login_the_module_could_not_make_stops_the_delivery_before_anything_is_staged(
        self,
    ) -> None:
        """failed_when false empties `failed`, so the refusal reads what a failure leaves."""
        names = [str(t["name"]) for t in _deliver_tasks()]
        refusal = _deliver_task("Refuse a migration login that could not be made")
        self.assertEqual(
            cast(dict[str, list[str]], refusal["ansible.builtin.assert"])["that"],
            [
                "control_plane_db_login_result.msg is not defined",
                "control_plane_db_login_result.actions is defined",
            ],
        )
        self.assertLess(
            names.index("Refuse a migration login that could not be made"),
            names.index(STAGED_RUN),
        )

    def test_the_migration_login_is_made_with_the_credential_file_root_only(self) -> None:
        task = _deliver_task("Make the migration login and keep its credential, root-only")
        module = cast(dict[str, str], task["control_plane_db_login"])
        self.assertEqual(
            (module["owner"], module["group"], module["mode"]), ("root", "root", "0600")
        )
        self.assertEqual(
            module["credential_file"], "{{ control_plane_db_migrator_credential_file }}"
        )
        self.assertEqual(task["no_log"], True)

    def test_the_standing_credential_is_in_the_configuration_directory_and_never_mounted(
        self,
    ) -> None:
        constants = _vars()
        self.assertEqual(
            constants["control_plane_db_migrator_credential_file"],
            "{{ control_plane_db_config_dir }}/{{ control_plane_db_migrator_credential_name }}",
        )
        for name in sorted(path.name for path in (ROLE / "tasks").glob("*.yml")):
            self.assertNotIn(
                "-v', control_plane_db_migrator_credential_file",
                _text(name).replace('"', "'"),
                name,
            )
            if name != "_deliver.yml":
                self.assertNotIn("control_plane_db_migrator_credential_file", _text(name), name)

    def test_every_task_that_stages_or_makes_the_credential_hides_its_output_and_its_diff(
        self,
    ) -> None:
        for name in (
            "Make the migration login and keep its credential, root-only",
            "Create the staged copy of the credential, empty, at its final owner and mode",
            "Stage a copy of the credential for the image's user",
        ):
            task = _deliver_task(name)
            with self.subTest(task=name):
                self.assertEqual(task.get("no_log"), True)
        for name in (
            "Create the staged copy of the credential, empty, at its final owner and mode",
            "Stage a copy of the credential for the image's user",
        ):
            self.assertEqual(_deliver_task(name).get("diff"), False, name)

    def test_the_staged_copy_is_the_input_file_migrate_checks_and_is_removed_on_every_exit(
        self,
    ) -> None:
        staged = _deliver_task("Stage a copy of the credential for the image's user")
        copy = cast(dict[str, object], staged["ansible.builtin.copy"])
        self.assertEqual(copy["dest"], "{{ control_plane_db_migrator_url_file }}")
        self.assertEqual(copy["src"], "{{ control_plane_db_migrator_credential_file }}")
        self.assertEqual(copy["mode"], "{{ control_plane_db_input_mode }}")
        self.assertEqual(copy["group"], "{{ control_plane_db_input_gid }}")
        block = next(
            t
            for t in _deliver_tasks()
            if "always" in t and "Remove the staged copy" in str(t["always"])
        )
        removal, passwords = cast(list[Task], block["always"])
        # Unconditional: a condition could skip it on the way out that matters.
        self.assertNotIn("when", passwords)
        self.assertNotIn("ignore_errors", passwords)
        removal_file = cast(dict[str, str], removal["ansible.builtin.file"])
        self.assertEqual(removal_file["state"], "absent")
        self.assertEqual(removal_file["path"], "{{ control_plane_db_migrator_url_file }}")
        # And the passwords staged for the logins the principals mode may create.
        passwords_file = cast(dict[str, str], passwords["ansible.builtin.file"])
        self.assertEqual(passwords_file["state"], "absent")
        self.assertEqual(passwords_file["path"], "{{ item.staged }}")

    def test_only_the_delivery_supplies_the_steps_second_key_and_only_as_migrate(self) -> None:
        importing = [
            name
            for name in sorted(path.name for path in (ROLE / "tasks").glob("*.yml"))
            if re.search(r"^\s+control_plane_db_step:", _text(name), re.MULTILINE)
        ]
        self.assertEqual(importing, ["_deliver.yml"])
        self.assertIn("control_plane_db_step: migrate", _text("_deliver.yml"))

    def test_a_plan_stages_nothing_and_starts_no_container_and_says_what_would_be_done(
        self,
    ) -> None:
        outer = _deliver_task(
            "Run the migration on a staged copy of the credential, and take the copy off the disk"
        )
        self.assertEqual(outer["when"], "not ansible_check_mode")
        report = _deliver_task("Report that this image's migrations would be applied")
        self.assertEqual(
            report["when"],
            ["ansible_check_mode", "not control_plane_db_delivery_marker_stat.stat.exists"],
        )
        self.assertEqual(report["changed_when"], True)

    def test_no_case_holds_the_migration_back_and_lets_the_stack_move(self) -> None:
        """Owner's note on PR 1148 (High): a migration that does not complete stops the apply."""
        text = _text("_deliver.yml")
        self.assertNotIn("control_plane_db_delivery_hba_current", text)
        self.assertNotIn("ansible.builtin.debug", text)
        self.assertNotIn("waits for the next apply", text)

    def test_a_pin_that_differs_from_the_migration_image_refuses_before_the_stack_moves(
        self,
    ) -> None:
        """Owner's note of 30 Nov (High): a new image on the old schema must not start."""
        tasks = _tasks(ROLE / "tasks" / "main.yml")
        names = [str(t["name"]) for t in tasks]
        name = "Refuse a control plane image pin that is not the migration image"
        (refusal,) = [t for t in tasks if t.get("name") == name]
        assertion = cast(dict[str, object], refusal["ansible.builtin.assert"])
        self.assertEqual(
            assertion["that"], ["control_plane_db_delivery_image == control_plane_db_apps_image"]
        )
        self.assertEqual(
            refusal["when"],
            [
                "control_plane_db_plain_apply | ansible.builtin.bool",
                "control_plane_db_delivery_image | length > 0",
            ],
        )
        self.assertIn("owner_vars/ops1.yml", str(assertion["fail_msg"]))
        self.assertLess(
            names.index(name), names.index("Deliver the migrations of the image this apply deploys")
        )

    def test_no_refusal_tells_the_operator_to_run_control_plane_alone(self) -> None:
        for name in ("main.yml", "_deliver.yml", "_hba.yml"):
            text = _text(name)
            for phrase in (
                "then apply again",
                "Ask for the control_plane apply",
                "Deliver the\n",
                "Deliver and load",
            ):
                with self.subTest(file=name, phrase=phrase):
                    self.assertNotIn(phrase, text)

    def test_no_prose_still_says_a_plain_apply_waits(self) -> None:
        paths = [
            PLAYBOOK,
            ROLE / "README.md",
            ROLE / "tasks" / "main.yml",
            ROLE / "tasks" / "_deliver.yml",
        ]
        for path in paths:
            text = path.read_text(encoding="utf-8")
            with self.subTest(file=str(path)):
                self.assertNotIn("waits for that apply", text)
                self.assertNotIn("waits and migrates", text)

    def test_every_hold_back_case_is_a_refusal_before_anything_is_staged(self) -> None:
        """Each way the migration can fail to complete ends the play before the stack moves."""
        names = [str(t["name"]) for t in _deliver_tasks()]
        refusals = [
            (
                "Refuse a delivery whose configuration directory "
                "the control_plane role has not made",
                "assert",
            ),
            ("Refuse a database that is not running", "assert"),
            ("Name the access-rule refusal of the migration", "fail"),
            ("Refuse a migration login that could not be made", "assert"),
        ]
        for name, module in refusals:
            with self.subTest(refusal=name):
                task = _deliver_task(name)
                self.assertIn(f"ansible.builtin.{module}", task)
                self.assertLess(names.index(name), names.index(STAGED_RUN))
        migrate_refusal = next(
            t
            for t in _tasks(ROLE / "tasks" / "_migrate.yml")
            if t.get("name") == "Refuse a migrate that did not end clean"
        )
        self.assertIn("ansible.builtin.assert", migrate_refusal)
        self.assertNotIn("ignore_errors", migrate_refusal)

    def test_the_hba_check_refusal_is_a_failure_not_a_skip(self) -> None:
        """The rescue of the access-rule check re-raises as a fail, so the play stops."""
        block = _deliver_task(
            "Refuse a database not running on the access rules the stack delivered"
        )
        self.assertIn("rescue", block)
        (rescue,) = cast(list[Task], block["rescue"])
        self.assertIn("ansible.builtin.fail", rescue)

    def test_a_present_marker_skips_every_task_that_reaches_the_database_or_the_credential(
        self,
    ) -> None:
        """Marker present: the held block (every DB and credential task) runs only for a login."""
        tasks = _deliver_tasks()
        (held,) = [
            t
            for t in tasks
            if t.get("name") == "Migrate this image's database before the stack is moved onto it"
        ]
        self.assertEqual(
            held["when"],
            [
                "(not control_plane_db_delivery_marker_stat.stat.exists)"
                " or (control_plane_db_api_login_due | ansible.builtin.bool)"
                " or (control_plane_db_controller_login_due | ansible.builtin.bool)"
            ],
        )
        inside = {str(t["name"]) for t in _flatten(held["block"])}
        touching = {
            "command",
            "ansible.builtin.command",
            "ansible.builtin.copy",
            "control_plane_db_login",
            "ansible.builtin.import_tasks",
        }
        outside = [
            str(task.get("name"))
            for task in tasks
            if touching & {str(k) for k in task} and str(task.get("name")) not in inside
        ]
        self.assertEqual(outside, [])
        self.assertIn("Refuse a database that is not running", inside)
        self.assertIn(STAGED_RUN, inside)

    def test_the_migration_and_the_deployed_image_cannot_name_different_digests_on_ops1(
        self,
    ) -> None:
        owner = cast(dict[str, object], _load(OWNER_VARS))
        deployed = owner.get("control_plane_app_image")
        if deployed:
            self.assertEqual(deployed, owner["control_plane_db_apps_image"])


class PrincipalsTests(unittest.TestCase):
    """The delivery adds the principals a database from an older image lacks (_principals.yml)."""

    ADD = "Run the principals mode with the administrator's URL on its standard input"

    def _task(self, name: str) -> Task:
        (task,) = [t for t in _tasks(ROLE / "tasks" / "_principals.yml") if t.get("name") == name]
        return task

    def _argv_text(self) -> str:
        module = cast(dict[str, str], self._task(self.ADD)["control_plane_db_admin_run"])
        return module["argv"]

    def test_the_delivery_adds_the_principals_after_staging_and_before_the_migration(self) -> None:
        names = [str(t["name"]) for t in _tasks(ROLE / "tasks" / "_deliver.yml")]
        order = [
            "Stage a copy of the credential for the image's user",
            "Bring the database up to the principals the image's manifest names",
            "Run the migrate step's tasks on the staged copy",
            "Remove the staged copy of the credential on every way out",
        ]
        positions = [names.index(name) for name in order]
        self.assertEqual(positions, sorted(positions))

    def test_the_administrator_url_is_on_standard_input_and_in_no_file_argument_or_variable(
        self,
    ) -> None:
        argv = self._argv_text()
        self.assertIn("'-i'", argv)
        self.assertIn("'PORTAL_ADMIN_URL_FILE=/dev/stdin'", argv)
        text = _text("_principals.yml")
        for forbidden in (
            "control_plane_db_admin_url_file",
            "admin-url",
            "POSTGRES_PASSWORD",
            "slurp",
        ):
            self.assertNotIn(forbidden, text, forbidden)
        # The one mount written here is the migrator's staged URL, read-only; a new login's staged
        # password is added by the variable below, and by it alone.
        self.assertEqual(argv.count("'-v'"), 1)
        self.assertIn("':ro'", argv)
        self.assertNotIn("PASSWORD_FILE", argv)
        self.assertIn("control_plane_db_new_login_args", argv)

    def test_a_login_the_database_lacks_gets_a_kept_credential_before_the_program_is_run(
        self,
    ) -> None:
        names = [str(t["name"]) for t in _tasks(ROLE / "tasks" / "_principals.yml")]
        keep = (
            "Keep the credential of each login the database lacks "
            "and stage its password for the program"
        )
        order = [
            keep,
            "Refuse a login whose credential could not be kept",
            "Work out which password files the program is given",
            self.ADD,
        ]
        self.assertEqual([names.index(n) for n in order], sorted(names.index(n) for n in order))
        task = self._task(order[0])
        module = cast(dict[str, str], task["control_plane_db_new_login"])
        self.assertEqual(task["loop"], "{{ control_plane_db_principal_logins }}")
        self.assertEqual(task["no_log"], True)
        self.assertEqual(task["failed_when"], False)
        # The credential is root-only unless the login's entry names a group and mode, and the
        # staged password is the image user's to read.
        self.assertEqual(
            (module["owner"], module["group"], module["mode"]),
            (
                '{{ item.credential_owner | default("root") }}',
                '{{ item.credential_group | default("root") }}',
                '{{ item.credential_mode | default("0600") }}',
            ),
        )
        logins = cast(list[dict[str, str]], _vars()["control_plane_db_new_logins"])
        for entry in logins:
            if "documents_reader" in entry["login"] or "account_maker" in entry["login"]:
                continue
            self.assertNotIn("credential_group", entry, entry["login"])
            self.assertNotIn("credential_mode", entry, entry["login"])
            self.assertNotIn("credential_owner", entry, entry["login"])
        self.assertEqual(module["staged_mode"], "{{ control_plane_db_input_mode }}")
        self.assertEqual(module["staged_group"], "{{ control_plane_db_input_gid }}")

    def test_only_a_login_the_server_lacked_is_mounted_and_named_to_the_program(self) -> None:
        text = _text("_principals.yml")
        self.assertIn("if r.absent | default(false)", text)
        # The staged names are not the ones the owner places for a full provision.
        variables = _text("../vars/main.yml")
        for owner_placed in ("provisioner-password", "prospect-password"):
            self.assertNotIn(f"staged_name: {owner_placed}", variables)
        self.assertIn("staged_name: provisioner-new-password", variables)
        self.assertIn("staged_name: prospect-new-password", variables)
        self.assertIn("staged_name: documents-reader-new-password", variables)
        self.assertIn("staged_name: account-maker-new-password", variables)

    def test_the_image_user_can_read_the_documents_reader_credential_by_file(
        self,
    ) -> None:
        logins = cast(list[dict[str, str]], _vars()["control_plane_db_new_logins"])
        reader = [e for e in logins if "documents_reader" in e["login"]]
        self.assertEqual(len(reader), 1)
        entry = reader[0]
        self.assertEqual(entry["login"], "{{ control_plane_db_documents_reader_login }}")
        self.assertEqual(
            entry["credential"], "{{ control_plane_db_config_dir }}/documents-reader-database-url"
        )
        self.assertEqual(entry["env"], "PORTAL_DOCUMENTS_READER_PASSWORD_FILE")
        # The image user reads it through a compose secret, as it reads the console's file.
        self.assertEqual(entry["credential_group"], "{{ control_plane_db_input_gid }}")
        self.assertEqual(entry["credential_mode"], "{{ control_plane_db_input_mode }}")
        self.assertEqual(
            _vars()["control_plane_db_documents_reader_login"], "portal_documents_reader_login"
        )

    def test_the_image_user_can_read_the_account_maker_credential_by_file(
        self,
    ) -> None:
        logins = cast(list[dict[str, str]], _vars()["control_plane_db_new_logins"])
        maker = [e for e in logins if "account_maker" in e["login"]]
        self.assertEqual(len(maker), 1)
        entry = maker[0]
        self.assertEqual(entry["login"], "{{ control_plane_db_account_maker_login }}")
        self.assertEqual(
            entry["credential"], "{{ control_plane_db_config_dir }}/account-maker-database-url"
        )
        self.assertEqual(entry["env"], "PORTAL_ACCOUNT_MAKER_PASSWORD_FILE")
        # The program reads it by file as the image user, through the group, as the documents
        # reader's is read.
        self.assertEqual(entry["credential_group"], "{{ control_plane_db_input_gid }}")
        self.assertEqual(entry["credential_mode"], "{{ control_plane_db_input_mode }}")
        self.assertIs(entry["reissue_without_file"], True)
        self.assertEqual(
            _vars()["control_plane_db_account_maker_login"], "portal_account_maker_login"
        )

    def test_only_the_logins_nothing_holds_the_password_of_are_reissued_when_their_file_is_absent(
        self,
    ) -> None:
        keep = (
            "Keep the credential of each login the database lacks "
            "and stage its password for the program"
        )
        module = cast(dict[str, str], self._task(keep)["control_plane_db_new_login"])
        # An entry that does not say so is never reissued.
        self.assertEqual(
            module["reissue_without_file"], "{{ item.reissue_without_file | default(false) }}"
        )
        logins = cast(list[dict[str, object]], _vars()["control_plane_db_new_logins"])
        reissued = sorted(str(e["login"]) for e in logins if e.get("reissue_without_file") is True)
        # The provisioner login is created by a full provision with the password the owner placed
        # and saved, and no URL file is written for it: a login of it with no file is held by them.
        self.assertEqual(
            reissued,
            [
                "{{ control_plane_db_account_maker_login }}",
                "{{ control_plane_db_documents_reader_login }}",
                "{{ control_plane_db_prospect_login }}",
            ],
        )
        for entry in logins:
            if "provisioner" in str(entry["login"]):
                self.assertNotIn("reissue_without_file", entry)

    def test_the_front_doors_credential_is_the_one_kept_credential_a_container_reads(
        self,
    ) -> None:
        """Only the prospect credential is group-readable; the others stay root-only."""
        constants = _vars()
        self.assertEqual(constants["control_plane_db_prospect_credential_owner"], "root")
        self.assertEqual(constants["control_plane_db_prospect_credential_group"], "1000")
        self.assertEqual(constants["control_plane_db_prospect_credential_mode"], "0640")
        self.assertEqual(
            constants["control_plane_db_prospect_credential_file"],
            "{{ control_plane_db_config_dir }}/prospect-database-url",
        )
        entries = cast(list[dict[str, str]], constants["control_plane_db_new_logins"])
        prospect = next(e for e in entries if e["login"].endswith("prospect_login }}"))
        self.assertEqual(prospect["credential"], "{{ control_plane_db_prospect_credential_file }}")
        # The module makes a kept credential root:root 0600 unless the login's entry names a group
        # and mode (the documents reader's does); the front door's entry names none, so the plain
        # apply relaxes it after.
        keep = self._task(
            "Keep the credential of each login the database lacks "
            "and stage its password for the program"
        )
        module = cast(Task, keep["control_plane_db_new_login"])
        self.assertEqual(
            (module["owner"], module["group"], module["mode"]),
            (
                '{{ item.credential_owner | default("root") }}',
                '{{ item.credential_group | default("root") }}',
                '{{ item.credential_mode | default("0600") }}',
            ),
        )

    def test_a_plain_apply_sets_the_front_doors_credential_when_it_exists_and_never_reads_it(
        self,
    ) -> None:
        tasks = {str(t["name"]): t for t in _tasks(ROLE / "tasks" / "main.yml")}
        look = tasks["Look at the credential the front door reads"]
        self.assertEqual(
            look["ansible.builtin.stat"],
            {
                "path": "{{ control_plane_db_prospect_credential_file }}",
                "get_checksum": False,
            },
        )
        fix = tasks["Let the front door's container read its login's credential through the group"]
        self.assertEqual(
            fix["ansible.builtin.file"],
            {
                "path": "{{ control_plane_db_prospect_credential_file }}",
                "state": "file",
                "owner": "{{ control_plane_db_prospect_credential_owner }}",
                "group": "{{ control_plane_db_prospect_credential_group }}",
                "mode": "{{ control_plane_db_prospect_credential_mode }}",
            },
        )
        self.assertEqual(
            fix["when"],
            [
                "control_plane_db_plain_apply | ansible.builtin.bool",
                "control_plane_db_prospect_credential_stat.stat.exists",
            ],
        )
        # A step names a tag and skips both: neither carries the always tag.
        for task in (look, fix):
            self.assertNotIn("tags", task)
        # No other kept credential is ever given a group or mode by a task of this file.
        text = _text("main.yml")
        for other in ("provisioner-database-url", "migrator-database-url"):
            self.assertNotIn(other, text)

    def test_the_staged_passwords_are_taken_off_the_disk_on_every_way_out(self) -> None:
        deliver = _text("_deliver.yml")
        cleanup = deliver.index("Remove the staged passwords of the logins")
        self.assertGreater(cleanup, deliver.index("always:"))
        self.assertIn("loop: '{{ control_plane_db_principal_logins }}'", deliver[cleanup:])

    def test_the_program_runs_with_the_mode_flag_and_the_same_limits_as_every_container(
        self,
    ) -> None:
        argv = self._argv_text()
        self.assertIn("'--add-principals'", argv)
        self.assertIn("control_plane_db_container_limits", argv)
        self.assertIn("control_plane_db_apps_image", argv)

    def test_the_task_that_holds_the_administrator_url_hides_its_output_and_reads_its_own_exit(
        self,
    ) -> None:
        task = self._task(self.ADD)
        self.assertEqual(task["no_log"], True)
        self.assertEqual(task["failed_when"], False)
        refusal = self._task("Refuse a principals run that did not end clean")
        that = cast(dict[str, list[str]], refusal["ansible.builtin.assert"])["that"]
        self.assertEqual(
            that,
            [
                "control_plane_db_principals_run.msg is not defined",
                "control_plane_db_principals_run.rc == 0",
                "'portal principals complete' in control_plane_db_principals_run.stdout_lines",
            ],
        )

    def test_the_step_skips_an_image_without_the_mode_and_does_not_refuse_it(self) -> None:
        import_ = self._task("Look for the principals mode in the image")
        self.assertEqual(
            import_["vars"],
            {
                "control_plane_db_image_needle": "created with the password it was given",
                "control_plane_db_image_optional": True,
            },
        )
        block = self._task("Add the principals the image's manifest names and the database lacks")
        self.assertEqual(
            block["when"], "control_plane_db_image_check.stdout | ansible.builtin.trim == 'true'"
        )
        # The refusal of an image that predates a step stays for every other caller.
        image = _text("_image.yml")
        self.assertIn("control_plane_db_image_optional | default(false)", image)
        for name in ("_migrate.yml", "_provision.yml"):
            self.assertNotIn("control_plane_db_image_optional", _text(name), name)

    def test_no_list_of_principals_is_held_here_because_the_program_holds_the_manifest(
        self,
    ) -> None:
        text = _text("_principals.yml") + (
            ROLE / "library" / "control_plane_db_admin_run.py"
        ).read_text(encoding="utf-8")
        for name in ("portal_prospect", "portal_provisioner", "portal_tenant", "portal_owner"):
            self.assertNotIn(name, text, name)

    def test_a_plan_runs_none_of_it(self) -> None:
        """The delivery stages and runs only outside check mode, and the module runs in none."""
        block = _deliver_task(
            "Run the migration on a staged copy of the credential, and take the copy off the disk"
        )
        self.assertEqual(block["when"], "not ansible_check_mode")
        self.assertIn(
            "supports_check_mode=False",
            (ROLE / "library" / "control_plane_db_admin_run.py").read_text(encoding="utf-8"),
        )


class PatternTests(unittest.TestCase):
    def _pattern(self, name: str) -> re.Pattern[str]:
        return re.compile(str(_vars()[name]))

    def test_an_image_must_carry_a_full_digest_and_nothing_after_it(self) -> None:
        pattern = self._pattern("control_plane_db_image_pattern")
        digest = "a" * 64
        self.assertTrue(pattern.match(f"example.invalid/app@sha256:{digest}"))
        for bad in (
            "example.invalid/app:latest",
            "",
            f"example.invalid/app@sha256:{digest[:63]}",
            f"example.invalid/app@sha256:{digest.upper()}",
            f"example.invalid/app@sha256:{digest}\n",
            f"example.invalid/app@sha256:{digest} extra",
            f"@sha256:{digest}",
        ):
            self.assertFalse(pattern.match(bad), bad)

    def test_a_password_must_be_made_of_url_safe_characters_and_long_enough(self) -> None:
        pattern = self._pattern("control_plane_db_password_pattern")
        self.assertTrue(pattern.match("a" * 24))
        self.assertTrue(pattern.match("Ab0._~-" * 4))
        for bad in (
            "a" * 23,
            "a" * 23 + "@",
            "a" * 23 + "/",
            "a" * 23 + ":",
            "a" * 23 + " ",
            "a" * 24 + "\n",
            "a" * 23 + "%",
        ):
            self.assertFalse(pattern.match(bad), repr(bad))

    def test_a_step_id_is_a_short_lower_case_word_with_no_line_break(self) -> None:
        pattern = self._pattern("control_plane_db_step_pattern")
        for good in STEPS:
            self.assertTrue(pattern.match(good))
        for bad in ("", "Migrate", "migrate\n", "migrate extra", "9migrate", "a" * 33):
            self.assertFalse(pattern.match(bad), repr(bad))

    def test_a_hostname_is_lower_case_labels_joined_by_dots(self) -> None:
        pattern = self._pattern("control_plane_db_hostname_pattern")
        self.assertTrue(pattern.match("identity.example.invalid"))
        for bad in (
            "",
            "UPPER.example",
            "a b",
            "host:8300",
            "a/b",
            "-a.example",
            "a.example\n",
            "a..b",
        ):
            self.assertFalse(pattern.match(bad), repr(bad))


class InterfaceTests(unittest.TestCase):
    def test_the_defaults_and_the_spec_hold_the_same_inputs_and_values(self) -> None:
        defaults = cast(dict[str, object], _load(ROLE / "defaults" / "main.yml"))
        spec = cast(
            dict[str, dict[str, dict[str, dict[str, dict[str, object]]]]],
            _load(ROLE / "meta" / "argument_specs.yml"),
        )
        options = spec["argument_specs"]["main"]["options"]
        self.assertEqual(set(defaults), set(options))
        for name, option in options.items():
            self.assertEqual(defaults[name], option["default"], name)
            self.assertIn("description", option, name)

    def test_no_input_is_a_secret_and_none_has_a_secret_default(self) -> None:
        for name in cast(dict[str, object], _load(ROLE / "defaults" / "main.yml")):
            self.assertNotRegex(name, r"password|token|secret|url_content|key")

    def test_no_work_item_reference_is_in_the_role(self) -> None:
        for path in sorted(ROLE.rglob("*")):
            if path.is_file() and path.suffix in {".yml", ".md", ".py"}:
                self.assertNotRegex(
                    path.read_text(encoding="utf-8"),
                    r"(?i)workspace\#\d|issue #\d|\bws\#\d",
                    str(path),
                )


class IdentityHostnameTests(unittest.TestCase):
    """The identity step refuses every hostname the reconciler is configured with, and none else."""

    def test_the_step_refuses_each_hostname_the_defaults_name(self) -> None:
        defaults = cast(dict[str, object], _load(ROLE / "defaults" / "main.yml"))
        named = cast(dict[str, str], defaults["control_plane_db_identity_hostnames"])
        refusals = [
            task
            for task in _tasks(ROLE / "tasks" / "_identity.yml")
            if task.get("name") == "Refuse a hostname that is empty or not a hostname"
        ]
        self.assertEqual(len(refusals), 1)
        self.assertEqual(set(cast(list[str], refusals[0]["loop"])), set(named))

    def test_the_four_hostnames_are_the_four_the_reconciler_requires(self) -> None:
        defaults = cast(dict[str, object], _load(ROLE / "defaults" / "main.yml"))
        named = cast(dict[str, str], defaults["control_plane_db_identity_hostnames"])
        self.assertEqual(set(named), {"console", "portal", "frontdoor", "identity"})

    def test_the_reconciler_is_handed_the_whole_hostnames_dictionary(self) -> None:
        config = cast(dict[str, object], _vars()["control_plane_db_identity_config_base"])
        self.assertEqual(config["hostnames"], "{{ control_plane_db_identity_hostnames }}")


class SignInUrlTests(unittest.TestCase):
    """The reconciler reaches the sign-in service on loopback, on the host network."""

    def test_the_sign_in_url_is_the_identity_hostname_pinned_to_loopback_on_the_host_network(
        self,
    ) -> None:
        text = _text("_identity.yml")
        self.assertIn("'--network', 'host'", text)
        self.assertIn("control_plane_db_identity_hostnames.identity ~ ':127.0.0.1'", text)
        self.assertIn(
            "'ZITADEL_URL=http://' ~ control_plane_db_identity_hostnames.identity "
            "~ ':' ~ control_plane_db_identity_port",
            text,
        )


class LookLoginGateTests(unittest.TestCase):
    """The look login is off until proven, and the two tasks that change a host wait on the gate."""

    def test_the_look_login_is_off_by_default(self) -> None:
        self.assertIs(_vars()["control_plane_db_look_enabled"], False)

    def test_the_directory_and_the_login_tasks_both_wait_for_the_gate(self) -> None:
        tasks = {str(t["name"]): t for t in _tasks(ROLE / "tasks" / "main.yml")}
        for name in (
            "Make the directory the look login's password file is mounted from",
            "Make the look login, its privileges and its password files",
        ):
            when = cast(list[str], tasks[name]["when"])
            self.assertIn("control_plane_db_look_enabled | ansible.builtin.bool", when, name)


if __name__ == "__main__":
    unittest.main()


class ControllerSwitchTests(unittest.TestCase):
    """The controller's login is kept only while its one switch is on, and the switch is on."""

    def test_the_switch_is_a_constant_and_on(self) -> None:
        self.assertIs(True, _vars()["control_plane_db_controller_enabled"])
        defaults = (ROLE / "defaults" / "main.yml").read_text(encoding="utf-8")
        self.assertNotIn("control_plane_db_controller_enabled", defaults)

    def test_the_logins_kept_are_the_four_unless_the_switch_is_on(self) -> None:
        text = str(_vars()["control_plane_db_principal_logins"])
        self.assertIn("control_plane_db_controller_logins if", text)
        self.assertIn("control_plane_db_controller_enabled | ansible.builtin.bool) else []", text)
        self.assertEqual(4, len(cast(list[object], _vars()["control_plane_db_new_logins"])))


class ApiSwitchTests(unittest.TestCase):
    """The API's login is kept only while its own switch is on, and the switch is on."""

    def test_the_switch_is_a_constant_and_on_and_is_not_the_controllers(self) -> None:
        self.assertIs(True, _vars()["control_plane_db_api_enabled"])
        defaults = (ROLE / "defaults" / "main.yml").read_text(encoding="utf-8")
        self.assertNotIn("control_plane_db_api_enabled", defaults)
        text = str(_vars()["control_plane_db_principal_logins"])
        self.assertIn("control_plane_db_api_logins if", text)
        self.assertIn("control_plane_db_api_enabled | ansible.builtin.bool) else []", text)

    def test_the_apis_entry_is_a_bare_password_for_the_image_user_alone_and_the_four_are_unchanged(
        self,
    ) -> None:
        (entry,) = cast(list[dict[str, str]], _vars()["control_plane_db_api_logins"])
        self.assertEqual("portal_provisioning_api_login", _vars()["control_plane_db_api_login"])
        self.assertEqual("password", entry["credential_format"])
        self.assertEqual(
            ("1000", "1000", "0400"),
            (entry["credential_owner"], entry["credential_group"], entry["credential_mode"]),
        )
        self.assertEqual("PORTAL_PROVISIONING_API_PASSWORD_FILE", entry["env"])
        self.assertEqual("true", str(entry["reissue_without_file"]).lower())
        self.assertEqual(4, len(cast(list[object], _vars()["control_plane_db_new_logins"])))
