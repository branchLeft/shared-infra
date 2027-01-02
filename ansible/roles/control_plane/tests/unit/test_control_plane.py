"""Unit tests for the order and the gates of the control_plane role's tasks.

Each secret is written in two steps: created empty at its final owner and mode, then
filled. The attribute task must sit between the create-empty tasks and the fills, or a
fill leaves content in a file that is still wide. The role also settles its inputs before
its first write and leaves a deployed stack's containers to the unit. These tests read
tasks/main.yml and fail when that order or those gates are lost.
"""

import ast
import base64
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Protocol, cast

from jinja2 import Environment, StrictUndefined
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
TASKS = ROLE / "tasks" / "main.yml"
sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "tests" / "support"))

from role_tasks import all_task_lines, task_lines  # noqa: E402

CREATE_ENV = "Create the environment file empty, if it is absent"
CREATE_KEY = "Create the master key empty, if it is absent"
ATTRIBUTES = "Set the owner, group and mode of each secret file on every run"
FILL_ENV = "Write the environment file's content while the file is empty"
FILL_KEY = "Write the master key's content while the file is empty"

FIRST_WRITE = "Create the host configuration directories of the control plane"
INPUT_REFUSALS = (
    "Refuse an absent or empty environment file when no content was given",
    "Refuse an absent or empty master key when no content was given",
    "Refuse a record with more than one IMAGE line",
    "Refuse a record whose digest differs from the digest the portal container runs",
    "Refuse a run with no image to deploy",
    "Refuse an image that is not pinned by digest",
)
REFUSAL_CODES = (
    "env-missing",
    "masterkey-missing",
    "image-record-duplicate",
    "image-drift",
    "image-missing",
    "image-not-pinned",
)
DOCKER_READS = (
    "Look for the portal container of the stack",
    "Read the image the portal container was created from",
)


def _load(path: Path) -> object:
    """Return a YAML file, parsed."""
    loaded: object = YAML(typ="safe").load(path.read_text(encoding="utf-8"))
    return loaded


def _load_top_level() -> list[dict[str, object]]:
    """Return the top-level tasks of tasks/main.yml, parsed.

    Raises:
        TypeError: the file is not a list.
    """
    loaded = _load(TASKS)
    if not isinstance(loaded, list):
        message = "tasks/main.yml is not a list of tasks"
        raise TypeError(message)
    return [task for task in loaded if isinstance(task, dict)]


def _tasks() -> list[dict[str, object]]:
    """Return the top-level tasks of tasks/main.yml, parsed."""
    return _load_top_level()


def _flat_tasks(tasks: list[dict[str, object]]) -> list[dict[str, object]]:
    """Return the tasks and every task nested in a block, rescue or always, in file order."""
    flat: list[dict[str, object]] = []
    for task in tasks:
        flat.append(task)
        for key in ("block", "rescue", "always"):
            nested = task.get(key)
            if isinstance(nested, list):
                flat.extend(_flat_tasks([item for item in nested if isinstance(item, dict)]))
    return flat


def _names(tasks: object) -> list[str]:
    """Return the names of a list of tasks, or none when the value is not a list."""
    if not isinstance(tasks, list):
        return []
    return [str(item.get("name")) for item in tasks if isinstance(item, Mapping)]


def _section(task: Mapping[str, object], key: str) -> Mapping[str, object]:
    """Return the arguments of a task's module, which the test has just found there.

    Raises:
        TypeError: the task has no such mapping.
    """
    section = task.get(key)
    if not isinstance(section, Mapping):
        message = f"{key} is not a mapping in {task.get('name')!r}"
        raise TypeError(message)
    return section


def _argv(task: Mapping[str, object]) -> list[str]:
    command = task.get("ansible.builtin.command")
    if not isinstance(command, Mapping):
        return []
    argv = command["argv"]
    return [str(word) for word in argv] if isinstance(argv, list) else []


def _conditions(task: Mapping[str, object]) -> list[str]:
    when = task.get("when", [])
    return [str(item) for item in (when if isinstance(when, list) else [when])]


class TaskOrderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.names = [name for name, _ in task_lines(TASKS)]

    def _position(self, name: str) -> int:
        self.assertEqual(
            self.names.count(name), 1, f"{name!r} must appear exactly once in tasks/main.yml"
        )
        return self.names.index(name)

    def test_the_five_secret_tasks_are_all_present(self) -> None:
        for name in (CREATE_ENV, CREATE_KEY, ATTRIBUTES, FILL_ENV, FILL_KEY):
            self.assertIn(name, self.names)

    def test_both_create_empty_tasks_come_before_the_attribute_task(self) -> None:
        attributes = self._position(ATTRIBUTES)
        self.assertLess(
            self._position(CREATE_ENV),
            attributes,
            "the environment file is created after its attributes are set",
        )
        self.assertLess(
            self._position(CREATE_KEY),
            attributes,
            "the master key is created after its attributes are set",
        )

    def test_the_attribute_task_comes_before_both_fills(self) -> None:
        attributes = self._position(ATTRIBUTES)
        self.assertLess(
            attributes,
            self._position(FILL_ENV),
            "the environment file is filled before its attributes are set",
        )
        self.assertLess(
            attributes,
            self._position(FILL_KEY),
            "the master key is filled before its attributes are set",
        )


class InputTests(unittest.TestCase):
    def setUp(self) -> None:
        self.names = [name for name, _ in task_lines(TASKS)]

    def test_every_input_refusal_comes_before_the_first_write(self) -> None:
        first_write = self.names.index(FIRST_WRITE)
        for name in INPUT_REFUSALS:
            self.assertEqual(self.names.count(name), 1, name)
            self.assertLess(self.names.index(name), first_write, f"{name!r} comes after a write")

    def test_the_refusals_name_their_input_and_show_no_value(self) -> None:
        by_name = {str(task.get("name")): task for task in _tasks()}
        for name, needle in zip(INPUT_REFUSALS, REFUSAL_CODES, strict=True):
            task = by_name[name]
            self.assertIn(
                f"control_plane[{needle}]",
                str(_section(task, "ansible.builtin.assert")["fail_msg"]),
            )
            self.assertNotIn("no_log", task, f"{name!r} hides its own message")
        for name in INPUT_REFUSALS[:2]:
            message = str(_section(by_name[name], "ansible.builtin.assert")["fail_msg"])
            self.assertNotIn("control_plane_env_content }}", message)
            self.assertNotIn("control_plane_masterkey }}", message)

    def test_the_direct_compose_tasks_are_gated_on_a_stack_not_yet_deployed(self) -> None:
        gated = 0
        for task in _flat_tasks(_tasks()):
            words = _argv(task)
            direct = words[:2] == ["docker", "compose"]
            stamp = "Record that the init phase has completed" == task.get("name")
            if not direct and not stamp:
                continue
            gated += 1
            self.assertTrue(
                any(
                    "control_plane_deployed" in condition and "not" in condition
                    for condition in _conditions(task)
                ),
                f"{task.get('name')!r} runs without the not-yet-deployed gate",
            )
        self.assertEqual(
            gated, 4, "expected the database start, the init run, its stamp and the sign-in start"
        )

    def test_the_reads_of_the_running_stack_run_in_check_mode_and_change_nothing(self) -> None:
        by_name = {str(task.get("name")): task for task in _tasks()}
        for name in DOCKER_READS:
            task = by_name[name]
            self.assertIs(task.get("check_mode"), False, f"{name!r} is skipped in check mode")
            self.assertIs(task.get("changed_when"), False, f"{name!r} can report a change")
            self.assertEqual(_argv(task)[0], "docker")
            self.assertIn(_argv(task)[1], ("ps", "inspect"), f"{name!r} is not a read")

    def test_only_the_settled_image_is_used_by_the_tasks_that_run_it(self) -> None:
        for task in _flat_tasks(_tasks()):
            command = task.get("ansible.builtin.command")
            if not isinstance(command, dict):
                continue
            used = f"{command} {task.get('environment', '')}"
            self.assertNotIn(
                "control_plane_app_image", used, f"{task.get('name')!r} uses the image as given"
            )


RECORD_FACT = "Take the recorded image if it is pinned by digest"
DUPLICATE_REFUSAL = "Refuse a record with more than one IMAGE line"
DRIFT_REFUSAL = "Refuse a record whose digest differs from the digest the portal container runs"
NO_IMAGE_REFUSAL = "Refuse a run with no image to deploy"
IMAGE_PATTERN = r"\A[a-z0-9][^\s@]*@sha256:[0-9a-f]{64}\Z"
DIGEST_A = "example.invalid/app@sha256:" + "a" * 64
DIGEST_B = "example.invalid/app@sha256:" + "b" * 64


def _regex_search(value: object, pattern: str) -> str | None:
    """Return what ansible.builtin.regex_search returns: the match, its first group, or None."""
    match = re.search(pattern, str(value))
    if match is None:
        return None
    return match.group(1) if match.re.groups else match.group()


def _expression_environment() -> Environment:
    """Return a Jinja environment with the three Ansible names the image conditions use."""
    environment = Environment(undefined=StrictUndefined)  # noqa: S701 (conditions, not HTML)
    environment.filters["ansible.builtin.bool"] = lambda value: str(value).lower() in {"true", "1"}
    environment.filters["ansible.builtin.regex_replace"] = lambda value, pattern, replacement: (
        re.sub(pattern, replacement, str(value))
    )
    environment.filters["ansible.builtin.regex_search"] = _regex_search
    environment.tests["ansible.builtin.match"] = lambda value, pattern: bool(
        re.match(pattern, str(value))
    )
    return environment


def _drift_conditions() -> list[str]:
    """Return the `that` conditions of the drift refusal, as the role writes them.

    Raises:
        TypeError: the conditions are not a list.
    """
    task = {str(item.get("name")): item for item in _tasks()}[DRIFT_REFUSAL]
    conditions = _section(task, "ansible.builtin.assert")["that"]
    if not isinstance(conditions, list):
        message = "the drift refusal's that is not a list"
        raise TypeError(message)
    return [str(condition) for condition in conditions]


class ImageDriftTests(unittest.TestCase):
    """The record and the running portal container must agree before either is used."""

    def setUp(self) -> None:
        self.names = [name for name, _ in task_lines(TASKS)]
        self.environment = _expression_environment()

    def _holds(self, *, given: bool, recorded: str, running: str) -> bool:
        """Evaluate the drift refusal's conditions for one situation: True means no refusal."""
        values = {
            "control_plane_image_given": given,
            "control_plane_recorded_image": recorded,
            "control_plane_running_image": running,
            "control_plane_image_pattern": IMAGE_PATTERN,
        }
        return all(
            bool(self.environment.compile_expression(condition)(**values))
            for condition in _drift_conditions()
        )

    def test_a_record_and_a_running_digest_that_differ_are_refused(self) -> None:
        self.assertFalse(self._holds(given=False, recorded=DIGEST_A, running=DIGEST_B))

    def test_a_record_and_a_running_digest_that_agree_pass(self) -> None:
        self.assertTrue(self._holds(given=False, recorded=DIGEST_A, running=DIGEST_A))

    def test_only_the_digest_is_compared_so_another_name_for_the_same_bytes_passes(self) -> None:
        renamed = "registry.invalid/other@sha256:" + "a" * 64
        self.assertTrue(self._holds(given=False, recorded=DIGEST_A, running=renamed))

    def test_a_pin_given_skips_the_check(self) -> None:
        self.assertTrue(self._holds(given=True, recorded=DIGEST_A, running=DIGEST_B))

    def test_no_record_and_no_running_container_pass(self) -> None:
        self.assertTrue(self._holds(given=False, recorded="", running=DIGEST_B))
        self.assertTrue(self._holds(given=False, recorded=DIGEST_A, running=""))

    def test_a_running_image_that_is_a_tag_is_not_a_digest_to_differ_from(self) -> None:
        self.assertTrue(
            self._holds(given=False, recorded=DIGEST_A, running="example.invalid/app:latest")
        )

    def test_the_refusal_names_both_images_and_no_other_value(self) -> None:
        task = {str(item.get("name")): item for item in _tasks()}[DRIFT_REFUSAL]
        message = str(_section(task, "ansible.builtin.assert")["fail_msg"])
        self.assertIn("control_plane[image-drift]", message)
        self.assertIn("control_plane_recorded_image }}", message)
        self.assertIn("control_plane_running_image }}", message)
        self.assertNotIn("control_plane_env_content", message)
        self.assertNotIn("control_plane_masterkey", message)

    def test_the_drift_refusal_sits_after_both_reads_and_before_the_image_is_used(self) -> None:
        position = self.names.index(DRIFT_REFUSAL)
        self.assertGreater(position, self.names.index(RECORD_FACT))
        self.assertGreater(
            position, self.names.index("Read the image the portal container was created from")
        )
        self.assertLess(position, self.names.index(NO_IMAGE_REFUSAL))

    def test_the_duplicate_refusal_sits_before_the_reads_of_docker(self) -> None:
        position = self.names.index(DUPLICATE_REFUSAL)
        self.assertGreater(position, self.names.index(RECORD_FACT))
        self.assertLess(position, self.names.index("Look for the portal container of the stack"))

    def test_the_duplicate_refusal_counts_every_image_line_not_only_digests(self) -> None:
        by_name = {str(task.get("name")): task for task in _tasks()}
        counted = str(_section(by_name[RECORD_FACT], "ansible.builtin.set_fact"))
        self.assertIn("control_plane_record_image_lines", counted)
        self.assertIn("'^IMAGE='", counted)
        conditions = _section(by_name[DUPLICATE_REFUSAL], "ansible.builtin.assert")["that"]
        self.assertEqual(conditions, ["control_plane_record_image_lines | int <= 1"])

    def test_docker_is_read_whenever_no_pin_is_given(self) -> None:
        template = str(_vars()["control_plane_reads_docker"])
        for given in (True, False):
            for switches in (True, False):
                rendered = self.environment.from_string(template).render(
                    control_plane_bring_up=switches,
                    control_plane_start_units=switches,
                    control_plane_image_given=given,
                    control_plane_recorded_image=DIGEST_A,
                )
                expected = switches or not given
                self.assertEqual(rendered.strip() == "True", expected, (given, switches))


WRAPPER = "Start the stack through the deploy wrapper with the pinned image"
SHOW_WRAPPER_TAIL = (
    "Show the last lines the deploy wrapper printed, with anything secret-shaped withheld"
)
UNIT_ACTIVE = "Refuse a stack unit that is not active after the deploy"
DELIVER_OTHER = "Deliver the stack's other files"
DELIVER_COMPOSE = "Deliver the stack's compose files"
MAKE_SUBDIRECTORIES = "Create the subdirectories of the stack"
RELOAD = "Reload the database so the delivered access rules are the ones in force"
REMOVE_LEGACY = "Remove the access rules file from its old place"
DELIVERY_BLOCK = "Deliver the access rules, and undo the delivery if a step after it fails"
DELIVER_RULES = "Deliver the access rules, keeping the rules they replace"
DROP_KEPT = "Remove the kept access rules, now that the delivered ones are in force"
RESTORE = "Put the kept access rules back on disk, where the database reads them"
RELOAD_KEPT = "Reload the database on the kept access rules"
DROP_RESTORED = "Remove the kept access rules, now that they are back"
REFUSE_UNDONE = "Refuse the delivery after the kept access rules were put back"
STACK = ROLE.parents[2] / "hetzner" / "control-plane" / "stack"
# Words that, in a command of this role, would take a container or a volume away.
DESTRUCTIVE_WORDS = frozenset(
    {"down", "rm", "-v", "--volumes", "--force-recreate", "prune", "kill", "stop"}
)


def _vars() -> dict[str, object]:
    loaded = _load(ROLE / "vars" / "main.yml")
    return {str(key): value for key, value in loaded.items()} if isinstance(loaded, dict) else {}


def _vars_entries(name: str) -> list[dict[str, str]]:
    value = _vars()[name]
    return [entry for entry in value if isinstance(entry, dict)] if isinstance(value, list) else []


def _vars_list(name: str) -> list[str]:
    value = _vars()[name]
    return [str(item) for item in value] if isinstance(value, list) else []


class HbaDeliveryTests(unittest.TestCase):
    """A changed pg_hba.conf must reach the running database with no hand step.

    The file is mounted into the db container as a directory, and the role reloads the
    server after the deploy wrapper on every apply. These tests hold the shape that depends
    on; the real-server test (hetzner/provision/test_control_plane_hba_server.py) holds the
    behaviour, and goes red when the reload is not made.
    """

    def setUp(self) -> None:
        flat = _flat_tasks(_tasks())
        self.names = [str(task.get("name")) for task in flat]
        self.by_name = {str(task.get("name")): task for task in flat}

    def _position(self, name: str) -> int:
        self.assertEqual(self.names.count(name), 1, f"{name!r} must appear exactly once")
        return self.names.index(name)

    def _block(self) -> Mapping[str, object]:
        found = [task for task in _tasks() if task.get("name") == DELIVERY_BLOCK]
        self.assertEqual(len(found), 1, "the access rules are not delivered inside one block")
        return found[0]

    def test_the_rules_are_delivered_with_a_backup_and_outside_the_loop_of_the_other_files(
        self,
    ) -> None:
        # Ansible's own backup keeps the replaced file only when the new one differs, so a
        # second apply of one commit makes no file and reports no change. A hand-made keep
        # step, or a changed_when written to hide one, is what this refuses.
        task = self.by_name[DELIVER_RULES]
        copy = _section(task, "ansible.builtin.copy")
        self.assertIs(copy.get("backup"), True)
        # With no socket switch on the source is the stack's own rules as a file; with one on, a
        # second task delivers them with one rule for each login whose socket is on
        # (test_controller_socket.py). The destination never changes.
        self.assertEqual(copy["src"], "{{ control_plane_hba_source }}")
        self.assertEqual(
            copy["dest"], "{{ control_plane_project_dir }}/{{ control_plane_hba_file }}"
        )
        self.assertEqual(task.get("register"), "control_plane_hba_delivery_plain")
        self.assertNotIn("changed_when", task)
        self.assertEqual(
            task.get("when"), "not (control_plane_any_socket_enabled | ansible.builtin.bool)"
        )
        self.assertIn(DELIVER_RULES, _names(self._block()["block"]))
        self.assertIn(
            "difference(control_plane_stack_files_in_block)",
            str(self.by_name[DELIVER_OTHER]["loop"]),
        )
        self.assertEqual(_vars()["control_plane_hba_file"], "postgres/pg_hba.conf")
        self.assertEqual(_vars_list("control_plane_stack_files_in_block"), ["postgres/pg_hba.conf"])

    def test_a_failed_step_after_the_delivery_puts_the_kept_rules_back_and_reloads(self) -> None:
        block = self._block()
        for name in (DELIVER_RULES, WRAPPER, UNIT_ACTIVE, RELOAD, DROP_KEPT):
            self.assertIn(name, _names(block["block"]), f"{name!r} is outside the block")
        self.assertIn(RESTORE, _names(block.get("rescue")))
        self.assertLess(
            _names(block.get("rescue")).index(RESTORE),
            _names(block.get("rescue")).index(RELOAD_KEPT),
        )
        # The kept rules are dropped before the kept stack files, after the reload that proves them.
        self.assertIn(DROP_KEPT, _names(block["block"]))
        self.assertLess(self._position(RELOAD), self._position(DROP_KEPT))
        restore = self.by_name[RESTORE]
        copy = _section(restore, "ansible.builtin.copy")
        self.assertEqual(copy["src"], "{{ control_plane_hba_delivery.backup_file }}")
        self.assertEqual(
            copy["dest"], "{{ control_plane_project_dir }}/{{ control_plane_hba_file }}"
        )
        self.assertIs(copy.get("remote_src"), True)
        self.assertTrue(
            any("backup_file" in condition for condition in _conditions(restore)),
            "the restore runs with no kept file to put back",
        )
        reload_kept = self.by_name[RELOAD_KEPT]
        self.assertEqual(_argv(reload_kept), _argv(self.by_name[RELOAD]))
        self.assertIs(reload_kept.get("changed_when"), False)
        self.assertIn("control_plane_start_units | ansible.builtin.bool", _conditions(reload_kept))
        self.assertIn("ansible.builtin.fail", self.by_name[REFUSE_UNDONE])
        self.assertIn(
            "control_plane[delivery-undone]",
            str(_section(self.by_name[REFUSE_UNDONE], "ansible.builtin.fail")["msg"]),
        )

    def test_no_task_reports_the_kept_copy_as_unchanged_by_hand(self) -> None:
        for name in (DELIVER_RULES, DROP_KEPT, RESTORE, DROP_RESTORED):
            self.assertNotIn("changed_when", self.by_name[name], f"{name!r} hides its change")

    def test_the_reload_comes_after_the_wrapper_and_after_the_stack_files_are_delivered(
        self,
    ) -> None:
        reload_at = self._position(RELOAD)
        for earlier in (WRAPPER, UNIT_ACTIVE, DELIVER_OTHER, DELIVER_COMPOSE, MAKE_SUBDIRECTORIES):
            self.assertLess(
                self._position(earlier), reload_at, f"the reload comes before {earlier!r}"
            )

    def test_the_reload_runs_the_one_script_in_the_db_container_on_every_apply(self) -> None:
        task = self.by_name[RELOAD]
        self.assertEqual(
            _argv(task),
            ["docker", "exec", "--interactive", "{{ control_plane_db_container }}", "sh", "-s"],
        )
        self.assertEqual(
            _section(task, "ansible.builtin.command")["stdin"],
            "{{ lookup('ansible.builtin.file', 'reload_hba.sh') }}",
        )
        self.assertTrue((ROLE / "files" / "reload_hba.sh").is_file())
        self.assertIs(task.get("changed_when"), False)
        # On every apply: nothing but the units switch decides whether it runs, so an
        # interrupted run, which leaves the file delivered and not loaded, is finished by
        # the next one.
        self.assertEqual(_conditions(task), ["control_plane_start_units | ansible.builtin.bool"])
        self.assertNotIn("register", task)

    def test_the_reload_script_takes_the_password_from_the_container_and_checks_the_reload(
        self,
    ) -> None:
        text = (ROLE / "files" / "reload_hba.sh").read_text(encoding="utf-8")
        self.assertIn('PGPASSWORD="${POSTGRES_PASSWORD:?', text)
        self.assertIn("pg_reload_conf()", text)
        self.assertIn("pg_conf_load_time()", text)
        self.assertIn("pg_hba_file_rules", text)
        self.assertIn("error is not null", text)
        self.assertIn("</dev/null", text, "psql would read the script from standard input")
        # The password is never put on a command line.
        self.assertNotIn("--password", text)
        self.assertNotRegex(text, r"(?m)^\s*(export\s+)?PGPASSWORD=['\"]?[A-Za-z0-9]")

    def test_the_container_is_the_one_compose_names_for_the_database(self) -> None:
        compose = (STACK / "compose.yml").read_text(encoding="utf-8")
        project = re.search(r"^name: (\S+)\s*$", compose, re.MULTILINE)
        if project is None:
            self.fail("the compose file no longer names its project")
        self.assertEqual(_vars()["control_plane_db_container"], f"{project.group(1)}-db-1")

    def test_the_portal_and_console_containers_are_the_ones_compose_names(self) -> None:
        compose = (STACK / "compose.yml").read_text(encoding="utf-8")
        project = re.search(r"^name: (\S+)\s*$", compose, re.MULTILINE)
        if project is None:
            self.fail("the compose file no longer names its project")
        for service in ("portal", "console"):
            self.assertRegex(compose, rf"(?m)^  {service}:\s*$")
            self.assertEqual(
                _vars()[f"control_plane_{service}_container"], f"{project.group(1)}-{service}-1"
            )

    def test_the_legacy_file_is_removed_only_after_the_wrapper(self) -> None:
        self.assertGreater(self._position(REMOVE_LEGACY), self._position(WRAPPER))
        task = self.by_name[REMOVE_LEGACY]
        file_module = _section(task, "ansible.builtin.file")
        self.assertEqual(file_module["state"], "absent")
        self.assertEqual(file_module["path"], "{{ control_plane_legacy_hba_file }}")
        self.assertEqual(_conditions(task), ["control_plane_start_units | ansible.builtin.bool"])
        variables = _vars()
        self.assertEqual(
            variables["control_plane_legacy_hba_file"],
            "{{ control_plane_project_dir }}/pg_hba.conf",
        )
        # The legacy path is not a path the role still delivers.
        self.assertNotIn("pg_hba.conf", _vars_list("control_plane_stack_files"))

    def test_the_rules_are_delivered_into_a_subdirectory_the_role_makes_first(self) -> None:
        variables = _vars()
        self.assertIn("postgres/pg_hba.conf", _vars_list("control_plane_stack_files"))
        self.assertEqual(variables["control_plane_stack_dirs"], ["placement", "postgres"])
        self.assertLess(self._position(MAKE_SUBDIRECTORIES), self._position(DELIVER_OTHER))
        self.assertLess(self._position(MAKE_SUBDIRECTORIES), self._position(DELIVER_COMPOSE))
        for relative in _vars_list("control_plane_stack_files"):
            self.assertTrue(
                (STACK / relative).is_file(), f"{relative} is not in the repository's stack"
            )

    def test_no_task_removes_a_container_or_a_volume(self) -> None:
        # The data lives in the db-data volume. Nothing the role runs may take it away.
        for task in _flat_tasks(_tasks()):
            words = set(_argv(task))
            self.assertEqual(
                words & DESTRUCTIVE_WORDS,
                set(),
                f"{task.get('name')!r} runs a command that can remove a container or a volume",
            )
        text = TASKS.read_text(encoding="utf-8")
        self.assertNotRegex(text, r"(?m)^\s+- ('?)(down|--volumes|-v|--force-recreate)\1\s*$")
        script = (ROLE / "files" / "reload_hba.sh").read_text(encoding="utf-8")
        code = "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))
        self.assertNotRegex(code, r"docker|rm -|--volumes|drop |truncate ")


class WrapperRecordTests(unittest.TestCase):
    """The role reads the deploy wrapper's record, so the path and the key come from its source."""

    def setUp(self) -> None:
        source = ROLE.parents[2] / "hetzner" / "provision" / "branchleft_deploy.py"
        spec = importlib.util.spec_from_file_location("branchleft_deploy", source)
        if spec is None or spec.loader is None:
            self.fail(f"cannot load {source}")
        self.wrapper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.wrapper)

    def test_the_role_reads_the_file_the_wrapper_writes(self) -> None:
        variables = _vars()
        self.assertEqual(
            variables["control_plane_image_record"], self.wrapper.image_env_path("control-plane")
        )

    def test_the_wrapper_writes_the_key_the_role_reads(self) -> None:
        image = "example.invalid/app@sha256:" + "a" * 64
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "control-plane.image.env"
            self.wrapper.write_image_env(str(path), image)
            self.assertEqual(path.read_text(encoding="utf-8"), f"IMAGE={image}\n")
        self.assertIn("^IMAGE=", TASKS.read_text(encoding="utf-8"))


COMPOSE = ROLE.parents[2] / "hetzner" / "control-plane" / "stack" / "compose.yml"
README = ROLE / "README.md"


def _seconds(value: object) -> int:
    """Return a Compose duration such as ``15s`` as whole seconds.

    Raises:
        ValueError: the value is not a whole number of seconds.
    """
    match = re.fullmatch(r"(\d+)s", str(value))
    if match is None:
        message = f"not a whole number of seconds: {value!r}"
        raise ValueError(message)
    return int(match.group(1))


class FirstApplyWindowTests(unittest.TestCase):
    """The README's account of the first apply is derived from the stack, never typed by hand.

    The owner's ruling is that the first apply after the directory mount may interrupt a
    service for no more than 10 seconds. Nothing in the role measures that, so the README must
    not call the interruption brief. It states the least time Compose's own gate takes, which
    comes from the health checks in compose.yml, and these tests fail when the two disagree.
    """

    def setUp(self) -> None:
        loaded = _load(COMPOSE)
        if not isinstance(loaded, Mapping):
            self.fail("compose.yml is not a mapping")
        self.services = loaded["services"]
        self.readme = README.read_text(encoding="utf-8")
        # Docker runs a service's first health probe one interval after it starts.
        db = _seconds(self.services["db"]["healthcheck"]["interval"])
        zitadel = db + _seconds(self.services["zitadel"]["healthcheck"]["interval"])
        apps = zitadel + max(
            _seconds(self.services[name]["healthcheck"]["interval"])
            for name in ("portal", "console")
        )
        self.floors = {"db": db, "zitadel": zitadel, "apps": apps}

    def test_every_dependant_waits_for_a_healthy_database(self) -> None:
        for name in ("zitadel", "portal", "console"):
            self.assertEqual(
                self.services[name]["depends_on"]["db"]["condition"], "service_healthy", name
            )
        for name in ("portal", "console"):
            self.assertEqual(
                self.services[name]["depends_on"]["zitadel"]["condition"], "service_healthy", name
            )

    def test_the_database_mounts_the_rules_as_a_directory(self) -> None:
        mounts = self.services["db"]["volumes"]
        self.assertIn("./postgres:/etc/postgresql-hba:ro", mounts)

    def test_the_readme_does_not_call_the_interruption_brief(self) -> None:
        self.assertNotRegex(self.readme, r"(?i)\ba brief (sign-in|interruption)")

    def test_the_readme_says_the_window_is_not_measured_against_the_ruling(self) -> None:
        self.assertIn("not measured", self.readme)
        self.assertIn("10 seconds", self.readme)

    def test_the_readme_states_the_gate_floors_the_compose_file_gives(self) -> None:
        for label, seconds in self.floors.items():
            self.assertIn(f"gate floor {label}: {seconds} seconds", self.readme)


PROVISIONING_REFUSALS = ("Refuse enabling the provisioning API with no image pin given",)
PROVISIONING_CODES = ("provisioning-image-missing",)
OWNER_STAT = "Look at the owner credential before anything is written"
TENANT_STAT = "Look at the estate tenant key before anything is written"
OWNER_GEN = "Generate the owner credential on the host, once, when its file is absent or empty"
OWNER_WRITE = "Write the owner credential once, root:1000 mode 0440, never over a placed file"
TENANT_GEN = "Generate the estate tenant key on the host, once, when its file is absent or empty"
TENANT_WRITE = "Write the estate tenant key once, root:1000 mode 0440, never over a placed file"
OLD_FILE_REMOVE = "Remove the per-tenant credentials file the estate tenant key replaces"
WRITE_ENV = "Write the stack's interpolation file from whether the provisioning API is enabled"
SET_INPUT_ATTRIBUTES = "Set the owner, group and mode of the provisioning API's input files"


class ProvisioningApiTests(unittest.TestCase):
    """The provisioning API is off until the owner enables it; the switch and the stack agree."""

    def setUp(self) -> None:
        self.names = [name for name, _ in all_task_lines(TASKS)]
        self.by_name = {str(task.get("name")): task for task in _flat_tasks(_tasks())}
        compose = _load(STACK / "compose.yml")
        if not isinstance(compose, Mapping):
            self.fail("compose.yml is not a mapping")
        self.compose_text = (STACK / "compose.yml").read_text(encoding="utf-8")
        self.services = compose["services"]
        self.compose_secrets = compose["secrets"]

    def _mounts(self, service: str) -> dict[str, str]:
        """The service's read-only and writable bind mounts, container path to host path."""
        mounts: dict[str, str] = {}
        for entry in self.services[service].get("volumes", []):
            host, container = str(entry).split(":")[:2]
            mounts[container] = host
        return mounts

    def test_the_switch_is_off_by_default_and_the_defaults_file_says_so(self) -> None:
        defaults = _load(ROLE / "defaults" / "main.yml")
        if not isinstance(defaults, Mapping):
            self.fail("defaults/main.yml is not a mapping")
        self.assertIs(defaults["control_plane_provisioning_enabled"], False)
        self.assertEqual(self.services["provisioning"]["scale"], "${PROVISIONING_SCALE:-0}")

    def test_enabling_is_refused_before_the_first_write_and_names_a_code_and_no_value(self) -> None:
        first_write = self.names.index(FIRST_WRITE)
        for name, code in zip(PROVISIONING_REFUSALS, PROVISIONING_CODES, strict=True):
            self.assertEqual(self.names.count(name), 1, name)
            self.assertLess(self.names.index(name), first_write, f"{name!r} comes after a write")
            task = self.by_name[name]
            self.assertIn(
                f"control_plane[{code}]", str(_section(task, "ansible.builtin.assert")["fail_msg"])
            )
            self.assertIn("control_plane_provisioning_enabled", " ".join(_conditions(task)))
            self.assertNotIn("no_log", task)
        refusal = _section(self.by_name[PROVISIONING_REFUSALS[0]], "ansible.builtin.assert")
        self.assertEqual(refusal["that"], ["control_plane_image_given | ansible.builtin.bool"])

    def test_the_credentials_are_made_only_when_absent_and_never_rewritten(self) -> None:
        for stat in (OWNER_STAT, TENANT_STAT):
            self.assertIs(
                _section(self.by_name[stat], "ansible.builtin.stat")["get_checksum"], False
            )
        for name, stat in ((OWNER_GEN, "owner"), (TENANT_GEN, "tenant")):
            conditions = " ".join(_conditions(self.by_name[name]))
            self.assertIn("control_plane_provisioning_enabled", conditions, name)
            self.assertIn(f"not control_plane_provisioning_{stat}_stat.stat.exists", conditions)
        for name, stat in ((OWNER_WRITE, "owner"), (TENANT_WRITE, "tenant")):
            conditions = " ".join(_conditions(self.by_name[name]))
            self.assertIn(
                f"not control_plane_provisioning_{stat}_stat.stat.exists", conditions, name
            )
            # Filled only while empty: force is on so an empty file is replaced, and the size clause
            # keeps a file that holds a value out of the write.
            self.assertIn(f"control_plane_provisioning_{stat}_stat.stat.size", conditions, name)
            copy = _section(self.by_name[name], "ansible.builtin.copy")
            self.assertIs(copy["force"], True, name)
            self.assertEqual((copy["owner"], copy["group"], copy["mode"]), ("root", "1000", "0440"))
        order = [
            OWNER_STAT,
            TENANT_STAT,
            OWNER_GEN,
            OWNER_WRITE,
            TENANT_GEN,
            TENANT_WRITE,
            OLD_FILE_REMOVE,
            SET_INPUT_ATTRIBUTES,
        ]
        positions = [self.names.index(name) for name in order]
        self.assertEqual(positions, sorted(positions))
        self.assertLess(self.names.index(FIRST_WRITE), positions[0])

    def test_the_values_are_made_by_openssl_and_no_task_that_holds_one_prints_it(self) -> None:
        for name in (OWNER_GEN, TENANT_GEN):
            task = self.by_name[name]
            self.assertEqual(
                _section(task, "ansible.builtin.command")["argv"], ["openssl", "rand", "-hex", "32"]
            )
            self.assertIs(task["check_mode"], False, name)
            self.assertIs(task["no_log"], True, name)
        # ANS-16: the diff is withheld as well as the output, on every task that holds a value.
        for name in (OWNER_GEN, TENANT_GEN, OWNER_WRITE, TENANT_WRITE):
            self.assertIs(self.by_name[name]["diff"], False, name)
            self.assertIs(self.by_name[name]["no_log"], True, name)
        for task in _flat_tasks(_tasks()):
            if any(key in task for key in ("block", "always", "rescue")):
                continue
            text = str(task)
            if "_generated" in text:
                self.assertIs(task.get("no_log"), True, task.get("name"))
            self.assertFalse(
                "debug" in task and "_generated" in str(task["debug"]), task.get("name")
            )

    def test_the_generated_values_are_emptied_in_an_always_section_that_runs_in_check_mode(
        self,
    ) -> None:
        # The generate and write tasks sit in one block so its always section runs after them,
        # also after a failure. The registers hold the generated values, so they are emptied there.
        blocks = [task for task in _load_top_level() if OWNER_GEN in _names(task.get("block"))]
        self.assertEqual(len(blocks), 1, "the generate and write tasks must share one block")
        block = blocks[0]
        inner = _names(block.get("block"))
        for name in (OWNER_GEN, OWNER_WRITE, TENANT_GEN, TENANT_WRITE):
            self.assertIn(name, inner, name)
        always = block.get("always")
        if not isinstance(always, list):
            self.fail("the block has no always section")
        self.assertEqual(len(always), 1, "the always section must hold one clearing task")
        clear = always[0]
        self.assertIs(clear.get("no_log"), True)
        self.assertIs(clear.get("diff"), False)
        self.assertNotIn("check_mode", clear, "the clearing task must run in check mode too")
        self.assertNotIn("when", clear, "the clearing task must not be gated on a run's state")
        self.assertNotIn("debug", clear)
        values = _section(clear, "ansible.builtin.set_fact")
        self.assertEqual(
            set(values),
            {
                "control_plane_provisioning_owner_generated",
                "control_plane_provisioning_tenant_key_generated",
            },
        )
        for value in values.values():
            self.assertEqual(value, {})

    def test_there_is_one_estate_key_and_no_per_tenant_value_is_made_or_placed(self) -> None:
        paths = {entry["path"] for entry in _vars_entries("control_plane_provisioning_input_files")}
        self.assertIn("/etc/branchleft/control-plane/provisioning/tenant/key", paths)
        self.assertNotIn("/etc/branchleft/control-plane/provisioning/tenant/credentials", paths)
        for name in (TENANT_GEN, TENANT_WRITE):
            text = str(self.by_name[name])
            self.assertNotIn("loop", self.by_name[name], name)
            self.assertNotIn("demos.json", text, name)
        copy = _section(self.by_name[TENANT_WRITE], "ansible.builtin.copy")
        self.assertEqual(copy["dest"], "/etc/branchleft/control-plane/provisioning/tenant/key")
        self.assertNotIn("=", str(copy["content"]))
        self.assertNotIn(
            "Read the test tenants from the repository's register of demos", self.names
        )

    def test_the_file_the_key_replaces_is_removed_only_when_enabled(self) -> None:
        task = self.by_name[OLD_FILE_REMOVE]
        file_module = _section(task, "ansible.builtin.file")
        self.assertEqual(file_module["state"], "absent")
        self.assertEqual(
            file_module["path"], "/etc/branchleft/control-plane/provisioning/tenant/credentials"
        )
        self.assertEqual(
            _conditions(task), ["control_plane_provisioning_enabled | ansible.builtin.bool"]
        )

    def test_the_compose_file_and_the_env_file_use_the_key_names_ghost_platform_reads(self) -> None:
        provisioning = self.services["provisioning"]["environment"]
        self.assertEqual(
            provisioning["PROVISIONING_TENANT_KEY_FILE"], "/run/provisioning/tenant/key"
        )
        self.assertNotIn("PROVISIONING_TENANT_CREDENTIALS_FILE", provisioning)
        portal = self.services["portal"]["environment"]
        self.assertEqual(
            portal["PORTAL_PROVISIONING_TENANT_KEY_FILE"],
            "${PORTAL_PROVISIONING_TENANT_KEY_FILE:-}",
        )
        self.assertNotIn("PORTAL_PROVISIONING_CREDENTIALS_FILE", portal)
        enabled = str(_vars()["control_plane_project_env_enabled"])
        self.assertIn("PORTAL_PROVISIONING_TENANT_KEY_FILE=/run/provisioning/tenant/key\n", enabled)
        self.assertNotIn("CREDENTIALS_FILE", enabled)

    def test_the_interpolation_file_is_written_from_the_switch_and_holds_no_secret(self) -> None:
        task = self.by_name[WRITE_ENV]
        copy = _section(task, "ansible.builtin.copy")
        self.assertEqual(copy["dest"], "{{ control_plane_project_env_file }}")
        self.assertEqual(
            _vars()["control_plane_project_env_file"], "{{ control_plane_project_dir }}/.env"
        )
        # The task carries the alpha owner's sign-in subject in its content,
        # so it is no_log and diff-free.
        self.assertIs(task.get("no_log"), True)
        self.assertIs(task.get("diff"), False)
        self.assertIn("control_plane_provisioning_enabled", str(copy["content"]))
        self.assertLess(
            self.names.index(WRITE_ENV),
            self.names.index(
                "Deliver the access rules, and undo the delivery if a step after it fails"
            ),
        )
        enabled = str(_vars()["control_plane_project_env_enabled"])
        disabled = str(_vars()["control_plane_project_env_disabled"])
        self.assertNotRegex(enabled + disabled, r"(?i)password|secret|token|=[0-9a-f]{32,}")
        self.assertIn("PROVISIONING_SCALE=1", enabled)
        self.assertIn("PROVISIONING_SCALE=0", disabled)
        self.assertNotIn("PROVISIONING_URL", disabled)

    def test_every_reference_compose_leaves_empty_is_set_by_the_enabled_file_and_no_other(
        self,
    ) -> None:
        references = set(re.findall(r"\$\{(\w+):-[^}]*\}", self.compose_text))
        provisioning = {name for name in references if "PROVISIONING" in name}
        enabled = {
            line.split("=", 1)[0]
            for line in str(_vars()["control_plane_project_env_enabled"]).splitlines()
            if "=" in line
        }
        self.assertEqual(enabled, provisioning)

    def test_the_documents_gate_is_the_built_module_and_reads_the_documents_reader_login_by_file(
        self,
    ) -> None:
        # The promotion's documents gate. The module is the portal image's build of
        # src/provisioning/documentsGate.ts. The connection file is the documents reader's own
        # secret, the one control_plane_db's provision step writes: a login in the read-only
        # portal_documents_reader role, never the owner login the console holds.
        provisioning = self.services["provisioning"]
        environment = provisioning["environment"]
        self.assertEqual(
            environment["PROVISIONING_DOCUMENTS_GATE_MODULE"],
            "/app/portal/apps/dist/provisioning/documentsGate.js",
        )
        self.assertEqual(
            environment["PROVISIONING_DATABASE_URL_FILE"],
            "/run/secrets/documents-reader-database-url",
        )
        self.assertEqual(provisioning["secrets"], ["documents-reader-database-url"])
        self.assertNotIn("console-database-url", provisioning["secrets"])
        self.assertNotEqual(
            environment["PROVISIONING_DATABASE_URL_FILE"],
            self.services["console"]["environment"]["CONSOLE_DATABASE_URL_FILE"],
        )
        self.assertEqual(
            self.compose_secrets["documents-reader-database-url"]["file"],
            "/etc/branchleft/control-plane/documents-reader-database-url",
        )
        db_vars = (ROLE.parent / "control_plane_db" / "vars" / "main.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("documents-reader-database-url", db_vars)
        self.assertIn("control_plane_db_documents_reader_login", db_vars)
        # The value is never in the environment: only a path to the file that holds it.
        for key, value in environment.items():
            if "DATABASE" in key:
                self.assertTrue(str(value).startswith("/"), key)

    def test_the_urls_the_enabled_file_sets_are_the_service_on_the_stacks_own_network(self) -> None:
        enabled = str(_vars()["control_plane_project_env_enabled"])
        urls = re.findall(r"_PROVISIONING_URL=(\S+)", enabled)
        self.assertEqual(urls, ["http://provisioning:8095"] * 2)
        self.assertEqual(self.services["provisioning"]["environment"]["PORT"], "8095")
        self.assertNotIn("ports", self.services["provisioning"])

    def test_each_application_is_mounted_its_own_credentials_directory_and_never_the_others(
        self,
    ) -> None:
        tenant = "/etc/branchleft/control-plane/provisioning/tenant"
        owner = "/etc/branchleft/control-plane/provisioning/owner"
        portal = {host.removesuffix(":ro") for host in self._mounts("portal").values()}
        console = {host.removesuffix(":ro") for host in self._mounts("console").values()}
        self.assertIn(tenant, self._mounts("portal").values())
        self.assertNotIn(owner, self._mounts("portal").values())
        self.assertIn(owner, self._mounts("console").values())
        self.assertNotIn(tenant, self._mounts("console").values())
        self.assertTrue(portal and console)
        service = set(self._mounts("provisioning").values())
        self.assertLessEqual({tenant, owner}, service)

    def test_every_input_file_is_under_a_directory_the_role_makes_and_the_stack_mounts(
        self,
    ) -> None:
        made = {entry["path"]: entry for entry in _vars_entries("control_plane_host_dirs")}
        mounted = {host: container for container, host in self._mounts("provisioning").items()}
        environment = self.services["provisioning"]["environment"]
        # The owner places the two credentials; the register and the seed are delivered by the role.
        wanted = {
            environment["PROVISIONING_OWNER_CREDENTIAL_FILE"],
            environment["PROVISIONING_TENANT_KEY_FILE"],
        }
        delivered = set()
        for entry in _vars_entries("control_plane_provisioning_delivered_files"):
            directory = entry["path"].rsplit("/", 1)[0]
            self.assertIn(directory, made, entry["path"])
            self.assertIn(directory, mounted, entry["path"])
            delivered.add(mounted[directory] + "/" + entry["path"].rsplit("/", 1)[1])
        self.assertEqual(
            delivered,
            {
                environment["PROVISIONING_DEMOS_FILE"],
                environment["PROVISIONING_DEMOS_FILE"].rsplit("/", 1)[0] + "/seed.json",
            },
        )
        placed = {}
        for entry in _vars_entries("control_plane_provisioning_input_files"):
            directory = entry["path"].rsplit("/", 1)[0]
            self.assertIn(directory, made, entry["path"])
            self.assertIn(directory, mounted, entry["path"])
            placed[mounted[directory] + "/" + entry["path"].rsplit("/", 1)[1]] = entry
        self.assertEqual(set(placed), wanted)
        # A credential is never writable and the container user reads it through the group.
        for path, entry in placed.items():
            if "credential" in path:
                self.assertEqual(
                    (entry["owner"], entry["group"], entry["mode"]), ("root", "1000", "0440")
                )

    def test_the_state_directory_is_the_services_alone_and_private(self) -> None:
        made = {entry["path"]: entry for entry in _vars_entries("control_plane_host_dirs")}
        state = made["/var/lib/branchleft/control-plane/provisioning"]
        self.assertEqual((state["owner"], state["mode"]), ("1000", "0700"))
        self.assertIn(
            "/var/lib/branchleft/control-plane/provisioning", self._mounts("provisioning").values()
        )
        for other in ("portal", "console", "db", "zitadel"):
            self.assertNotIn(
                "/var/lib/branchleft/control-plane/provisioning", self._mounts(other).values()
            )

    def test_the_input_attributes_are_set_only_when_enabled_and_never_touch_content(self) -> None:
        task = self.by_name[SET_INPUT_ATTRIBUTES]
        file_module = _section(task, "ansible.builtin.file")
        self.assertEqual(file_module["state"], "file")
        self.assertNotIn("content", file_module)
        self.assertIn("control_plane_provisioning_enabled", " ".join(_conditions(task)))


INPUT_STAT = "Look at each provisioning API input file before its owner, group and mode are set"
TENANT_WRITE = "Write the estate tenant key once, root:1000 mode 0440, never over a placed file"


class FreshHostCheckModeTests(unittest.TestCase):
    """On a fresh host, check mode writes no credential, so the attribute task skips an absent file.

    The same rule the secret-file attribute task follows: a file the check run has not made is
    skipped there, and a real run, where every file exists by then, sets it. Without the guard a
    fresh host's check run fails with `file (...) is absent, cannot continue`.
    """

    def setUp(self) -> None:
        self.names = [name for name, _ in all_task_lines(TASKS)]
        self.by_name = {str(task.get("name")): task for task in _flat_tasks(_tasks())}

    def test_each_input_file_is_looked_at_after_its_writes_and_before_its_attributes_are_set(
        self,
    ) -> None:
        look = self.names.index(INPUT_STAT)
        self.assertLess(self.names.index(TENANT_WRITE), look)
        self.assertLess(look, self.names.index(SET_INPUT_ATTRIBUTES))
        stat = self.by_name[INPUT_STAT]
        self.assertEqual(_section(stat, "ansible.builtin.stat")["get_checksum"], False)
        self.assertEqual(stat["loop"], "{{ control_plane_provisioning_input_files }}")

    def test_the_attribute_task_reads_the_look_and_skips_an_absent_file_in_check_mode(self) -> None:
        task = self.by_name[SET_INPUT_ATTRIBUTES]
        self.assertEqual(task["loop"], "{{ control_plane_provisioning_input_stats.results }}")
        environment = _expression_environment()
        conditions = [environment.compile_expression(c) for c in _conditions(task)]

        def runs(*, check_mode: bool, exists: bool, enabled: bool = True) -> bool:
            context = {
                "ansible_check_mode": check_mode,
                "control_plane_provisioning_enabled": enabled,
                "item": {"stat": {"exists": exists}},
            }
            return all(bool(condition(**context)) for condition in conditions)

        self.assertFalse(runs(check_mode=True, exists=False), "fresh host, check mode")
        self.assertTrue(runs(check_mode=True, exists=True), "existing file, check mode")
        self.assertTrue(runs(check_mode=False, exists=True), "real run")
        self.assertTrue(runs(check_mode=False, exists=False), "real run, file missing")
        self.assertFalse(runs(check_mode=False, exists=True, enabled=False), "switch off")


SINK_DIR_TASK = "Make the journey directory when a journey test user is declared"
SINK_DIR_STAT = "Look at the journey directory before the mail sink token is written"
SINK_STAT = "Look at the journey mail sink token before anything is written"
SINK_GEN = (
    "Generate the journey mail sink token on the host, once, when its file is absent or empty"
)
SINK_WRITE = "Write the journey mail sink token once, root:root mode 0400, never over a placed file"
SINK_EMPTY = "Empty the generated journey mail sink token from memory after the write"


class _CacheClear(Protocol):
    """The cache_clear of a functools.cache wrapper."""

    def cache_clear(self) -> None: ...


class _WrapperTail(Protocol):
    """The parts of filter_plugins/wrapper_tail.py the tests reach into."""

    WRAPPER: Path
    KEYWORD_NAMES: tuple[str, ...]
    STACK_NAMES: frozenset[str]
    _redactor: _CacheClear

    def wrapper_tail_for_log(self, lines: Iterable[str]) -> str: ...


class _Condition(Protocol):
    """A compiled Jinja condition: called with the variables it reads."""

    def __call__(self, **context: object) -> object: ...


def _sink_conditions(tasks: list[dict[str, object]], name: str) -> list[_Condition]:
    """Compile the `when` list of the named task."""
    task = {str(item.get("name")): item for item in _flat_tasks(tasks)}[name]
    environment = _expression_environment()
    return [environment.compile_expression(c) for c in _conditions(task)]


def _sink_runs(
    conditions: list[_Condition],
    *,
    wanted: bool,
    token_size: int | None,
    directory: bool,
) -> bool:
    """Whether every condition holds for a host with the given token file and directory."""
    context = {
        "control_plane_journey_sink_token_wanted": wanted,
        "control_plane_journey_sink_token_stat": {
            "stat": {"exists": token_size is not None, "size": token_size or 0}
        },
        "control_plane_journey_dir_stat": {"stat": {"exists": directory}},
    }
    return all(bool(condition(**context)) for condition in conditions)


class JourneySinkTokenTests(unittest.TestCase):
    """The journey mail sink token is made on the host once, kept root-only, and never printed."""

    def setUp(self) -> None:
        self.names = [name for name, _ in all_task_lines(TASKS)]
        self.by_name = {str(task.get("name")): task for task in _flat_tasks(_tasks())}

    def test_the_directory_and_the_token_are_root_only(self) -> None:
        directory = _section(self.by_name[SINK_DIR_TASK], "ansible.builtin.file")
        self.assertEqual(
            (directory["state"], directory["owner"], directory["group"], directory["mode"]),
            ("directory", "root", "root", "0700"),
        )
        copy = _section(self.by_name[SINK_WRITE], "ansible.builtin.copy")
        self.assertEqual((copy["owner"], copy["group"], copy["mode"]), ("root", "root", "0400"))
        self.assertEqual(copy["dest"], "{{ control_plane_journey_sink_token_file }}")

    def test_the_value_is_made_by_openssl_and_nothing_that_holds_it_prints_it(self) -> None:
        generate = self.by_name[SINK_GEN]
        self.assertEqual(_argv(generate), ["openssl", "rand", "-hex", "32"])
        self.assertIs(generate["check_mode"], False)
        for name in (SINK_GEN, SINK_WRITE, SINK_EMPTY):
            self.assertIs(self.by_name[name]["no_log"], True, name)
            self.assertIs(self.by_name[name]["diff"], False, name)
        for task in _flat_tasks(_tasks()):
            if any(key in task for key in ("block", "always", "rescue")):
                continue
            if "journey_sink_token_generated" in str(task) and task.get("name") != SINK_EMPTY:
                self.assertIs(task.get("no_log"), True, task.get("name"))
        # The always section empties the register, so a failure cannot leave it for a later task.
        block = next(t for t in _tasks() if SINK_GEN in _names(t.get("block")))
        self.assertEqual(_names(block.get("always")), [SINK_EMPTY])

    def test_the_order_is_directory_then_looks_then_generate_then_write(self) -> None:
        order = [SINK_DIR_TASK, SINK_DIR_STAT, SINK_STAT, SINK_GEN, SINK_WRITE]
        positions = [self.names.index(name) for name in order]
        self.assertEqual(positions, sorted(positions))
        self.assertLess(self.names.index(FIRST_WRITE), positions[0])

    def test_a_token_that_holds_a_value_is_never_rewritten_and_an_empty_one_is_filled(self) -> None:
        tasks = _tasks()
        for name in (SINK_GEN, SINK_WRITE):
            conditions = _sink_conditions(tasks, name)
            held = _sink_runs(conditions, wanted=True, token_size=65, directory=True)
            self.assertFalse(held, f"{name}: a held token must not be rewritten")
            self.assertTrue(_sink_runs(conditions, wanted=True, token_size=None, directory=True))
            self.assertTrue(_sink_runs(conditions, wanted=True, token_size=0, directory=True))
            self.assertFalse(_sink_runs(conditions, wanted=False, token_size=None, directory=True))

    def test_the_write_waits_for_a_directory_in_check_mode_on_a_fresh_host(self) -> None:
        write = _sink_conditions(_tasks(), SINK_WRITE)
        self.assertFalse(_sink_runs(write, wanted=True, token_size=None, directory=False))

    def test_sabotage_a_removed_size_check_rewrites_a_held_token(self) -> None:
        """RED: with the absent-or-empty condition gone, a held token is replaced."""
        text = TASKS.read_text(encoding="utf-8")
        condition = (
            "        - not control_plane_journey_sink_token_stat.stat.exists "
            "or (control_plane_journey_sink_token_stat.stat.size | default(0)) == 0\n"
        )
        self.assertEqual(text.count(condition), 2)
        with tempfile.TemporaryDirectory() as directory:
            mutated = Path(directory) / "main.yml"
            mutated.write_text(text.replace(condition, ""), encoding="utf-8")
            loaded = _load(mutated)
            if not isinstance(loaded, list):
                self.fail("the mutated tasks are not a list")
            tasks = [task for task in loaded if isinstance(task, dict)]
        for name in (SINK_GEN, SINK_WRITE):
            red = _sink_conditions(tasks, name)
            self.assertTrue(_sink_runs(red, wanted=True, token_size=65, directory=True), name)
            green = _sink_conditions(_tasks(), name)
            self.assertFalse(_sink_runs(green, wanted=True, token_size=65, directory=True), name)

    def test_a_host_with_no_journey_user_makes_nothing(self) -> None:
        mine = _load(ROLE / "vars" / "main.yml")
        if not isinstance(mine, Mapping):
            self.fail("vars/main.yml is not a mapping")
        wanted = str(mine["control_plane_journey_sink_token_wanted"])
        self.assertIn("control_plane_db_identity_journey_user | default(none)", wanted)
        environment = _expression_environment()
        template = environment.from_string(wanted)
        self.assertEqual(template.render(control_plane_db_identity_journey_user=None), "False")
        self.assertEqual(
            template.render(control_plane_db_identity_journey_user={"username": "journey-test"}),
            "True",
        )


class StackActiveCheckModeTests(unittest.TestCase):
    """The plan (check mode) runs no deploy wrapper, so it must not assert the stack is active.

    A stack that is down can only be brought up by an apply; a plan that refuses a down stack
    blocks the apply that would fix it (8 Dec: ops1's console stayed down behind its own plan).
    """

    def test_the_active_assert_is_skipped_in_check_mode(self) -> None:
        by_name = {str(task.get("name")): task for task in _flat_tasks(_tasks())}
        task = by_name["Refuse a stack unit that is not active after the deploy"]
        self.assertIn("not ansible_check_mode", _conditions(task))


LOOK_AT_MOUNTS = "Look at each file the stack's compose file names as a secret"
REFUSE_ABSENT_MOUNT = (
    "Refuse a start while a file the stack's compose file names as a secret is absent"
)
COMPOSE_FILES_VAR = "control_plane_compose_secret_files"
COMPOSE_STATS_VAR = "control_plane_compose_secret_stats"


class ComposeSecretFilesPreflightTests(unittest.TestCase):
    """An apply refuses, before anything is delivered, a stack whose secret file is absent.

    8 Dec: a compose file mounted a secret file that the host did not have, the stack failed
    to start inside the deploy wrapper, and the console was down for four hours. The list of
    files comes from compose.yml itself, so a secret added there is checked with no second
    list to keep in step.
    """

    def setUp(self) -> None:
        self.by_name = {str(task.get("name")): task for task in _flat_tasks(_tasks())}
        self.names = [name for name, _ in all_task_lines(TASKS)]
        compose = _load(STACK / "compose.yml")
        if not isinstance(compose, Mapping):
            self.fail("compose.yml is not a mapping")
        self.compose_files = sorted(str(entry["file"]) for entry in compose["secrets"].values())

    def _environment(self) -> Environment:
        environment = _expression_environment()
        environment.globals["lookup"] = lambda plugin, name: (
            (STACK / "compose.yml").read_text(encoding="utf-8")
            if (plugin, name) == ("ansible.builtin.file", "stack/compose.yml")
            else self.fail(f"unexpected lookup {plugin} {name}")
        )
        environment.filters["ansible.builtin.dict2items"] = lambda mapping: [
            {"key": key, "value": value} for key, value in mapping.items()
        ]
        environment.filters["ansible.builtin.from_yaml"] = lambda value: YAML(typ="safe").load(
            value
        )
        return environment

    def _render_paths(self) -> list[str]:
        template = str(_vars()[COMPOSE_FILES_VAR])
        rendered = self._environment().from_string(template).render()
        loaded = YAML(typ="safe").load(rendered)
        return sorted(str(path) for path in loaded)

    def test_the_paths_are_read_from_the_compose_file_the_role_delivers(self) -> None:
        template = str(_vars()[COMPOSE_FILES_VAR])
        self.assertIn("ansible.builtin.file", template)
        self.assertIn("stack/compose.yml", template)
        self.assertEqual(self._render_paths(), self.compose_files)
        self.assertGreaterEqual(len(self.compose_files), 4)

    def test_every_path_is_under_the_control_plane_directory(self) -> None:
        # Every file of compose's top-level secrets is a path under the control-plane directory.
        for path in self._render_paths():
            self.assertTrue(path.startswith("/etc/branchleft/control-plane/"), path)

    def test_the_preflight_runs_before_the_compose_file_is_delivered_and_the_wrapper(self) -> None:
        look = self.names.index(LOOK_AT_MOUNTS)
        refuse = self.names.index(REFUSE_ABSENT_MOUNT)
        self.assertLess(look, refuse)
        self.assertLess(refuse, self.names.index(DELIVER_COMPOSE))
        self.assertLess(refuse, self.names.index(WRAPPER))

    def test_the_look_reads_every_path_without_a_checksum(self) -> None:
        task = self.by_name[LOOK_AT_MOUNTS]
        stat = _section(task, "ansible.builtin.stat")
        self.assertEqual(stat["path"], "{{ item }}")
        self.assertIs(stat["get_checksum"], False)
        self.assertEqual(task["loop"], "{{ " + COMPOSE_FILES_VAR + " }}")
        self.assertEqual(task["register"], COMPOSE_STATS_VAR)

    def _refusal_conditions(self) -> list[str]:
        return _conditions(self.by_name[REFUSE_ABSENT_MOUNT])

    def _refuses(
        self,
        *,
        check_mode: bool,
        start_units: bool,
        present: list[bool],
        deployed: bool = True,
    ) -> bool:
        missing = [
            f"/etc/branchleft/control-plane/f{index}"
            for index, exists in enumerate(present)
            if not exists
        ]
        environment = self._environment()
        for condition in self._refusal_conditions():
            rendered = environment.from_string("{{ " + condition + " }}").render(
                ansible_check_mode=check_mode,
                control_plane_start_units=start_units,
                control_plane_deployed=deployed,
                control_plane_compose_secret_missing=missing,
            )
            if rendered.strip() != "True":
                return False
        return True

    def test_an_apply_refuses_when_any_file_is_absent(self) -> None:
        self.assertTrue(
            self._refuses(check_mode=False, start_units=True, present=[True, False, True])
        )
        self.assertTrue(self._refuses(check_mode=False, start_units=True, present=[False] * 4))

    def test_an_apply_with_every_file_present_goes_on(self) -> None:
        self.assertFalse(self._refuses(check_mode=False, start_units=True, present=[True] * 4))

    def test_a_plan_does_not_fail_over_a_file_this_run_would_create(self) -> None:
        # Check mode creates no file, so an absent one there may be one the apply makes.
        self.assertFalse(self._refuses(check_mode=True, start_units=True, present=[False] * 4))

    def test_a_run_that_starts_no_unit_is_not_refused(self) -> None:
        self.assertFalse(self._refuses(check_mode=False, start_units=False, present=[False] * 4))

    def test_a_host_with_no_deployed_stack_is_not_refused(self) -> None:
        # A first install. The database URLs and the identity outputs are made by control_plane_db
        # steps that need the database and the sign-in service, and only this role's bring-up,
        # which runs after the refusal, starts those on a fresh host. Refusing there would leave
        # the host unable to ever be brought up.
        self.assertFalse(
            self._refuses(check_mode=False, start_units=True, present=[False] * 4, deployed=False)
        )

    def test_the_8_dec_case_is_refused_where_the_stack_runs(self) -> None:
        # The login existed, its file did not, and the portal container ran.
        self.assertTrue(
            self._refuses(
                check_mode=False,
                start_units=True,
                present=[True, True, True, False],
                deployed=True,
            )
        )

    def test_whether_the_stack_is_deployed_is_known_before_the_refusal(self) -> None:
        fact = "Work out whether the stack is deployed and which image this run uses"
        self.assertLess(self.names.index(fact), self.names.index(REFUSE_ABSENT_MOUNT))
        self.assertIn("control_plane_deployed | ansible.builtin.bool", self._refusal_conditions())

    def test_the_message_names_the_missing_paths_and_holds_no_value(self) -> None:
        task = self.by_name[REFUSE_ABSENT_MOUNT]
        message = str(_section(task, "ansible.builtin.fail")["msg"])
        self.assertIn("control_plane[secret-file-missing]", message)
        rendered = (
            self._environment()
            .from_string(message)
            .render(
                control_plane_compose_secret_missing=[
                    "/etc/branchleft/control-plane/a",
                    "/etc/branchleft/control-plane/c",
                ]
            )
        )
        self.assertIn("/etc/branchleft/control-plane/a", rendered)
        self.assertIn("/etc/branchleft/control-plane/c", rendered)
        self.assertNotIn("/etc/branchleft/control-plane/b", rendered)
        self.assertNotIn("content", message)
        self.assertNotIn("checksum", message)


WRITE_INTERPOLATION = (
    "Write the stack's interpolation file from whether the provisioning API is enabled"
)
RESTORE_STACK = "Put the kept stack files back on disk, where the stack reads them"
REMOVE_NEW_OVERRIDE = (
    "Remove the compose override this run made new, where the stack reads the files put back"
)
CLEAR_UNIT = "Clear the stack unit's failed state and its start limit"
PUT_BACK_VERSION_LIST = "Put the version list back as it was before this run"
REMOVE_NEW_VERSION_LIST = "Remove the version list, which was not there before this run"
RESTART_STACK = "Start the stack again on the kept stack files"
DROP_KEPT_STACK = "Remove the kept stack files, now that the delivered ones are in force"
DROP_RESTORED_STACK = "Remove the kept stack files, now that they are back"


class StackFilesKeptOnFailedStartTests(unittest.TestCase):
    """A failed start must leave the previous stack running, not only the previous pin.

    On 8 Dec the compose file was delivered before the deploy wrapper ran. The start failed,
    the wrapper put the previous image pin back, and the previous image then failed too on the
    new compose file: the console answered 502 for about four hours. The compose files and the
    interpolation file are therefore kept when they replace others, and the block's rescue puts
    them back and starts the stack on them.
    """

    def setUp(self) -> None:
        flat = _flat_tasks(_tasks())
        self.by_name = {str(task.get("name")): task for task in flat}
        found = [task for task in _tasks() if task.get("name") == DELIVERY_BLOCK]
        self.assertEqual(len(found), 1)
        self.block = found[0]

    def test_the_compose_files_and_the_interpolation_file_are_delivered_keeping_what_they_replace(
        self,
    ) -> None:
        for name, register in (
            (DELIVER_COMPOSE, "control_plane_compose_delivery"),
            (WRITE_INTERPOLATION, "control_plane_env_delivery"),
        ):
            task = self.by_name[name]
            self.assertIs(_section(task, "ansible.builtin.copy").get("backup"), True, name)
            self.assertEqual(task.get("register"), register, name)
            self.assertNotIn("changed_when", task, f"{name!r} hides its change")
        # The compose files stay out of the plan's diff (ANS-16): that is not undone.
        self.assertIs(self.by_name[DELIVER_COMPOSE].get("diff"), False)

    def test_the_rescue_puts_the_stack_files_back_and_starts_the_stack_before_the_database_reload(
        self,
    ) -> None:
        self.assertEqual(
            _names(self.block.get("rescue")),
            [
                SHOW_WRAPPER_TAIL,
                "Hold a sign-in version change whose start may have reached the database, "
                "and say why",
                RESTORE_STACK,
                PUT_BACK_VERSION_LIST,
                REMOVE_NEW_VERSION_LIST,
                RESTORE,
                REMOVE_NEW_OVERRIDE,
                CLEAR_UNIT,
                RESTART_STACK,
                RELOAD_KEPT,
                DROP_RESTORED_STACK,
                DROP_RESTORED,
                REFUSE_UNDONE,
            ],
        )

    def test_the_restore_copies_each_kept_file_back_to_the_path_it_replaced(self) -> None:
        task = self.by_name[RESTORE_STACK]
        copy = _section(task, "ansible.builtin.copy")
        self.assertEqual(copy["src"], "{{ item.backup_file }}")
        self.assertEqual(copy["dest"], "{{ item.dest }}")
        self.assertIs(copy.get("remote_src"), True)
        self.assertIs(task.get("diff"), False)
        self.assertEqual(task.get("loop"), "{{ control_plane_kept_stack_copies }}")
        self.assertNotIn("changed_when", task)

    def test_the_stack_is_started_again_only_when_a_file_was_put_back_and_the_units_are_on(
        self,
    ) -> None:
        for name in (CLEAR_UNIT, RESTART_STACK):
            task = self.by_name[name]
            conditions = _conditions(task)
            self.assertIn("control_plane_start_units | ansible.builtin.bool", conditions, name)
            self.assertIn("control_plane_kept_stack_copies | length > 0", conditions, name)
            # A failed start here must not stop the rescue: the message below says it.
            self.assertIs(task.get("failed_when"), False, name)
        self.assertEqual(
            _argv(self.by_name[CLEAR_UNIT]),
            ["systemctl", "reset-failed", "{{ control_plane_stack_unit }}"],
        )
        self.assertEqual(
            _argv(self.by_name[RESTART_STACK]),
            ["systemctl", "restart", "{{ control_plane_stack_unit }}"],
        )
        self.assertEqual(self.by_name[RESTART_STACK].get("register"), "control_plane_stack_restart")

    def test_the_kept_files_are_dropped_last_on_success_and_after_the_restore_on_failure(
        self,
    ) -> None:
        self.assertEqual(_names(self.block["block"])[-2:], [DROP_KEPT, DROP_KEPT_STACK])
        for name in (DROP_KEPT_STACK, DROP_RESTORED_STACK):
            task = self.by_name[name]
            self.assertEqual(_section(task, "ansible.builtin.file")["state"], "absent")
            self.assertEqual(
                _section(task, "ansible.builtin.file")["path"], "{{ item.backup_file }}"
            )
            self.assertEqual(task.get("loop"), "{{ control_plane_kept_stack_copies }}")

    def test_the_refusal_says_what_was_put_back_and_whether_the_stack_started(self) -> None:
        message = str(_section(self.by_name[REFUSE_UNDONE], "ansible.builtin.fail")["msg"])
        self.assertTrue(message.lstrip().startswith("control_plane[delivery-undone]"))
        self.assertIn("control_plane_stack_restart", message)

    def test_only_a_file_that_was_replaced_is_a_kept_copy(self) -> None:
        template = str(_vars()["control_plane_kept_stack_copies"])
        environment = Environment(undefined=StrictUndefined)  # noqa: S701 (not HTML)
        kept = {"dest": "/p/compose.yml", "backup_file": "/p/compose.yml.1~"}
        unchanged = {"dest": "/p/compose.init.yml"}
        placement = {
            "dest": "/p/placement/estate.json",
            "backup_file": "/p/placement/estate.json.3~",
        }
        env_kept = {"dest": "/p/.env", "backup_file": "/p/.env.2~"}
        cases: tuple[
            tuple[dict[str, object], dict[str, object], dict[str, str], list[dict[str, str]]], ...
        ] = (
            # Every kind of file replaced.
            (
                {"results": [kept]},
                {"results": [placement]},
                env_kept,
                [kept, placement, env_kept],
            ),
            # Only the placement settings replaced: they are kept on their own.
            ({"results": [unchanged]}, {"results": [placement]}, unchanged, [placement]),
            # Nothing replaced: a second apply of one commit keeps nothing.
            ({"results": [unchanged]}, {"results": [unchanged]}, unchanged, []),
            # First deploy, or check mode: no file to keep, and the registers may be empty.
            ({}, {}, {}, []),
        )
        for compose, other, env, expected in cases:
            rendered = environment.from_string(
                "{{ (" + template.strip().removeprefix("{{").removesuffix("}}") + ") | tojson }}"
            ).render(
                control_plane_compose_delivery=compose,
                control_plane_other_delivery=other,
                control_plane_env_delivery=env,
            )
            self.assertEqual(json.loads(rendered), expected, (compose, other, env))

    def test_the_stacks_other_files_are_kept_when_replaced(self) -> None:
        task = self.by_name[DELIVER_OTHER]
        self.assertIs(_section(task, "ansible.builtin.copy").get("backup"), True)
        self.assertEqual(task.get("register"), "control_plane_other_delivery")


class StackFilesUndoneOnlyForAFailedStartTests(unittest.TestCase):
    """The rescue undoes a start that failed, never a start that went through.

    If the deploy wrapper succeeds (the stack is up and healthy on the new compose files and
    the new pin) and a later step fails, such as the access rules' reload, putting the old
    compose files back under the new image pin would restart a healthy stack onto files it
    was not written for. That run ends red and leaves the running stack alone.
    """

    def setUp(self) -> None:
        self.by_name = {str(task.get("name")): task for task in _flat_tasks(_tasks())}

    def _failed(self, **registers: object) -> bool:
        template = str(_vars()["control_plane_stack_start_failed"])
        environment = Environment(undefined=StrictUndefined)  # noqa: S701 (not HTML)
        environment.filters["ansible.builtin.bool"] = lambda value: (
            str(value).lower()
            in {
                "true",
                "1",
            }
        )
        return environment.from_string(template).render(**registers).strip() == "True"

    def test_the_wrapper_result_is_registered(self) -> None:
        self.assertEqual(self.by_name[WRAPPER].get("register"), "control_plane_wrapper_start")

    def test_the_start_failed_only_when_the_wrapper_did_not_exit_clean(self) -> None:
        # A failure before the wrapper ran (no register), a wrapper that was skipped and a
        # wrapper that failed all leave the stack not started. Only an exit of 0 is a start.
        self.assertTrue(self._failed())
        self.assertTrue(self._failed(control_plane_wrapper_start={"skipped": True}))
        self.assertTrue(self._failed(control_plane_wrapper_start={"rc": 1, "failed": True}))
        self.assertFalse(self._failed(control_plane_wrapper_start={"rc": 0, "failed": False}))

    def test_the_files_are_put_back_and_the_unit_restarted_only_for_a_failed_start(self) -> None:
        for name in (RESTORE_STACK, CLEAR_UNIT, RESTART_STACK):
            self.assertIn(
                "control_plane_stack_start_failed | ansible.builtin.bool",
                _conditions(self.by_name[name]),
                name,
            )

    def test_the_kept_copies_are_removed_whatever_happened(self) -> None:
        self.assertEqual(_conditions(self.by_name[DROP_RESTORED_STACK]), [])

    def test_the_results_of_an_earlier_run_in_the_same_play_are_forgotten(self) -> None:
        # A registered result outlives the role's run for the rest of the play, so a run that
        # fails before the wrapper would read the last run's exit status and leave the
        # old files where they are, or report the last run's restart.
        name = "Forget the results of an earlier run of this role in the same play"
        task = self.by_name[name]
        facts = _section(task, "ansible.builtin.set_fact")
        self.assertEqual(facts["control_plane_wrapper_start"], {})
        self.assertEqual(facts["control_plane_stack_restart"], {})
        names = [str(item.get("name")) for item in _flat_tasks(_tasks())]
        self.assertLess(names.index(name), names.index(DELIVER_COMPOSE))
        self.assertLess(names.index(name), names.index(WRAPPER))

    def test_the_refusal_says_when_the_stack_had_started(self) -> None:
        fail = _section(self.by_name[REFUSE_UNDONE], "ansible.builtin.fail")
        self.assertIn("control_plane_stack_start_failed", str(fail["msg"]))


FRONTDOOR_LOOK = "Look at the front door's database credential and the identity outputs file"
FRONTDOOR_READ = "Read the identity outputs file, which names the prospect application"
FRONTDOOR_UNSAFE = "Work out whether the front door's credential is readable to the image user"
FRONTDOOR_WORK = "Work out which of the front door's inputs are missing"
FRONTDOOR_HELD = "Hold the front door alone while its switch is off or one of its inputs is missing"
FRONTDOOR_SAY = "Say in one line what holds the front door, which no value appears in"
SECRETS_MISSING_FACT = (
    "Work out which secret files the stack names are absent, less the front door's while it is held"
)
FRONTDOOR_REFUSE = (
    "Refuse to start the stack while the front door's credential is not readable to the image user"
)
FRONTDOOR_WARN = (
    "Warn in a plan that the front door's credential is not yet readable to the image user"
)
GOOD_OUTPUTS = (
    '{"ownerOrgId": "1", "projectId": "2", "tenantOrgIds": {}, '
    '"clientIds": {"console": "3", "portal": "4", "prospect": "5"}, "prospectOrgId": "6"}'
)
NO_PROSPECT_OUTPUTS = (
    '{"ownerOrgId": "1", "projectId": "2", "tenantOrgIds": {}, '
    '"clientIds": {"console": "3", "portal": "4"}}'
)


def _frontdoor_environment() -> Environment:
    """Return a Jinja environment with the Ansible filters and tests the front door's list uses."""
    environment = _expression_environment()
    environment.filters["ansible.builtin.bool"] = lambda value: value in (True, "True", "true", 1)
    environment.filters["ansible.builtin.b64decode"] = lambda value: base64.b64decode(
        str(value)
    ).decode("utf-8")
    environment.tests["ansible.builtin.search"] = lambda value, pattern: bool(
        re.search(pattern, str(value))
    )
    environment.tests["match"] = lambda value, pattern: bool(re.match(pattern, str(value)))
    return environment


class FrontDoorInputTests(unittest.TestCase):
    """A stack that is deployed is not restarted onto a front door that cannot start."""

    def setUp(self) -> None:
        self.names = [name for name, _ in all_task_lines(TASKS)]
        self.by_name = {str(task.get("name")): task for task in _flat_tasks(_tasks())}
        self.variables = _vars()

    def _missing(
        self,
        *,
        credential: Mapping[str, object] | None = None,
        outputs: Mapping[str, object] | None = None,
        outputs_text: str = GOOD_OUTPUTS,
    ) -> list[str]:
        """Every input the front door lacks, and the credential the image user cannot read."""
        missing = self._evaluate(
            "missing", credential=credential, outputs=outputs, outputs_text=outputs_text
        )
        unsafe = self._evaluate(
            "unsafe", credential=credential, outputs=outputs, outputs_text=outputs_text
        )
        return missing + unsafe

    def _evaluate(
        self,
        fact: str,
        *,
        credential: Mapping[str, object] | None = None,
        outputs: Mapping[str, object] | None = None,
        outputs_text: str = GOOD_OUTPUTS,
    ) -> list[str]:
        """Evaluate one of the role's own front-door expressions for one state of the two files."""
        good_credential = {"exists": True, "gid": 1000, "mode": "0640"}
        if fact == "missing":
            task, variable = self.by_name[FRONTDOOR_WORK], "control_plane_frontdoor_unconfigured"
        else:
            task, variable = self.by_name[FRONTDOOR_UNSAFE], "control_plane_frontdoor_unsafe"
        expression = str(_section(task, "ansible.builtin.set_fact")[variable])
        context = {
            **self.variables,
            "control_plane_frontdoor_input_stats": {
                "results": [
                    {"stat": credential if credential is not None else good_credential},
                    {"stat": outputs if outputs is not None else {"exists": True}},
                ]
            },
            "control_plane_frontdoor_outputs": {
                "content": base64.b64encode(outputs_text.encode()).decode()
            },
        }
        rendered = _frontdoor_environment().from_string(expression).render(**context)
        found = ast.literal_eval(rendered.strip())
        self.assertIsInstance(found, list)
        return [str(item) for item in found]

    def test_a_credential_and_an_outputs_file_that_are_ready_lack_nothing(self) -> None:
        self.assertEqual(self._missing(), [])

    def test_an_absent_credential_is_named(self) -> None:
        found = self._missing(credential={"exists": False})
        self.assertEqual(len(found), 1)
        self.assertIn("prospect-database-url is absent", found[0])

    def test_a_credential_the_image_user_cannot_read_is_named_by_group_and_mode(self) -> None:
        for credential in (
            {"exists": True, "gid": 0, "mode": "0600"},
            {"exists": True, "gid": 1000, "mode": "0600"},
            {"exists": True, "gid": 0, "mode": "0640"},
        ):
            with self.subTest(credential=credential):
                found = self._missing(credential=credential)
                self.assertEqual(len(found), 1)
                self.assertIn("not readable to the image user", found[0])

    def test_an_absent_outputs_file_is_named(self) -> None:
        found = self._missing(outputs={"exists": False})
        self.assertEqual(len(found), 1)
        self.assertIn("identity-outputs.json is absent", found[0])

    def test_outputs_that_name_no_prospect_application_are_named_and_never_printed(self) -> None:
        for text in (
            NO_PROSPECT_OUTPUTS,
            GOOD_OUTPUTS.replace('"prospectOrgId": "6"', ""),
            "{}",
            "",
        ):
            with self.subTest(text=text):
                found = self._missing(outputs_text=text)
                self.assertEqual(len(found), 1)
                self.assertIn("names no prospect application or organisation", found[0])
                self.assertNotIn('"', found[0])

    def test_an_empty_prospect_identifier_is_not_a_prospect_application(self) -> None:
        empty_client = GOOD_OUTPUTS.replace('"prospect": "5"', '"prospect": ""')
        empty_org = GOOD_OUTPUTS.replace('"prospectOrgId": "6"', '"prospectOrgId": ""')
        for text in (empty_client, empty_org):
            with self.subTest(text=text):
                self.assertEqual(len(self._missing(outputs_text=text)), 1)

    def test_both_things_missing_are_both_named(self) -> None:
        found = self._missing(credential={"exists": False}, outputs={"exists": False})
        self.assertEqual(len(found), 2)

    def test_the_inputs_are_read_before_anything_is_written_and_after_the_stack_is_known(
        self,
    ) -> None:
        order = [
            "Work out whether the stack is deployed and which image this run uses",
            FRONTDOOR_LOOK,
            FRONTDOOR_READ,
            FRONTDOOR_UNSAFE,
            FRONTDOOR_WORK,
            FRONTDOOR_HELD,
            FRONTDOOR_SAY,
            FRONTDOOR_REFUSE,
            FRONTDOOR_WARN,
            FIRST_WRITE,
        ]
        positions = [self.names.index(name) for name in order]
        self.assertEqual(positions, sorted(positions))

    def test_an_unsafe_credential_is_refused_in_an_apply_and_only_warned_in_a_plan(self) -> None:
        refuse = self.by_name[FRONTDOOR_REFUSE]
        warn = self.by_name[FRONTDOOR_WARN]
        self.assertEqual(
            _section(refuse, "ansible.builtin.assert")["that"],
            ["control_plane_frontdoor_unsafe | default([]) | length == 0"],
        )
        self.assertIn(
            "control_plane[frontdoor-credential-unsafe]",
            str(_section(refuse, "ansible.builtin.assert")["fail_msg"]),
        )
        self.assertIn("control_plane_start_units | ansible.builtin.bool", _conditions(refuse))
        self.assertIn("not ansible_check_mode", _conditions(refuse))
        self.assertIn("ansible_check_mode", _conditions(warn))
        self.assertNotIn("failed_when", warn)
        self.assertNotIn("ansible.builtin.assert", warn)

    def test_no_front_door_assert_runs_in_a_plan_and_none_names_the_old_refusal(self) -> None:
        """A plan never fails over the front door: the only assert is the apply's unsafe refusal."""
        asserts = [
            task
            for task in self.by_name.values()
            if "ansible.builtin.assert" in task and "front door" in str(task.get("name", ""))
        ]
        self.assertEqual([str(task["name"]) for task in asserts], [FRONTDOOR_REFUSE])
        for task in asserts:
            self.assertIn("not ansible_check_mode", _conditions(task))
            self.assertNotIn("frontdoor-inputs-missing", str(task))

    def test_a_missing_input_holds_the_front_door_and_nothing_else(self) -> None:
        held = self._held
        self.assertTrue(held(credential={"exists": False}))
        self.assertTrue(held(outputs={"exists": False}))
        self.assertTrue(held(outputs_text=NO_PROSPECT_OUTPUTS))
        self.assertFalse(held())

    def test_the_front_door_stays_held_while_its_switch_is_off_even_with_both_inputs(self) -> None:
        # With the switch off, both inputs present is not enough to start the front door.
        self.assertTrue(self._held(switch_on=False))
        self.assertTrue(
            self._held(credential={"exists": True, "gid": 1000, "mode": "0640"}, switch_on=False)
        )

    def test_the_front_door_switch_defaults_to_off(self) -> None:
        defaults = _load(ROLE / "defaults" / "main.yml")
        if not isinstance(defaults, dict):
            self.fail("defaults/main.yml is not a mapping")
        self.assertIs(defaults["control_plane_frontdoor_switch_on"], False)

    def test_the_front_door_switch_is_not_in_role_vars(self) -> None:
        # A role's vars outrank the owner's vars_files, so a switch there would hold the front
        # door on ops1 whatever owner_vars/ops1.yml sets (the 29 Dec 2026 hold).
        # It stays in defaults/.
        self.assertNotIn("control_plane_frontdoor_switch_on", _vars())

    def test_an_unsafe_credential_does_not_hold_the_front_door_alone(self) -> None:
        # It is refused, which stops the apply before it writes; it is not a missing input.
        self.assertFalse(self._held(credential={"exists": True, "gid": 0, "mode": "0600"}))

    def _held(
        self,
        *,
        credential: Mapping[str, object] | None = None,
        outputs: Mapping[str, object] | None = None,
        outputs_text: str = GOOD_OUTPUTS,
        switch_on: bool = True,
    ) -> bool:
        """Evaluate the held decision the way the role does: any missing input holds it, and so does
        a switch that is off."""
        task = self.by_name[FRONTDOOR_HELD]
        expression = str(_section(task, "ansible.builtin.set_fact")["control_plane_frontdoor_held"])
        unconfigured = self._evaluate(
            "missing", credential=credential, outputs=outputs, outputs_text=outputs_text
        )
        rendered = (
            _frontdoor_environment()
            .from_string(expression)
            .render(
                control_plane_frontdoor_unconfigured=unconfigured,
                control_plane_frontdoor_switch_on=switch_on,
            )
        )
        return rendered.strip() == "True"

    def test_the_switch_file_is_the_held_or_the_on_source_by_the_held_decision(self) -> None:
        for name, source, held in (
            (
                "Deliver the front door's replica count file while it is held",
                "stack/frontdoor.held.yml",
                True,
            ),
            (
                "Deliver the front door's replica count file once it runs",
                "stack/frontdoor.on.yml",
                False,
            ),
        ):
            with self.subTest(source=source):
                task = self.by_name[name]
                copy = _section(task, "ansible.builtin.copy")
                self.assertEqual(copy["src"], source)
                self.assertEqual(
                    copy["dest"],
                    "{{ control_plane_project_dir }}/{{ control_plane_frontdoor_switch_file }}",
                )
                self.assertIs(copy["backup"], True)
                want = "control_plane_frontdoor_held | ansible.builtin.bool"
                self.assertEqual(str(task["when"]), want if held else f"not ({want})")

    def test_the_interpolation_file_carries_no_front_door_line(self) -> None:
        copy = _section(self.by_name[WRITE_INTERPOLATION], "ansible.builtin.copy")
        content = str(copy["content"])
        # The owner's switch-on ruling keeps the scale line out. The problem-report address line is
        # the one front door value the file carries (control_plane_frontdoor_problem_email).
        self.assertNotIn("FRONTDOOR_SCALE", content)
        self.assertNotIn("control_plane_frontdoor_held", content)
        disabled = str(self.variables["control_plane_project_env_disabled"])
        rendered = (
            _frontdoor_environment()
            .from_string(content)
            .render(
                control_plane_provisioning_enabled=False,
                control_plane_project_env_enabled=str(
                    self.variables["control_plane_project_env_enabled"]
                ),
                control_plane_project_env_disabled=disabled,
                # An empty demo zone writes no FRONTDOOR_DEMO_ZONE line
                # (see test_frontdoor_demo_zone.py).
                control_plane_lifecycle_estate={"zones": {"demoZone": ""}},
                # Matches nothing: the owner address line is tested in test_alpha_owner_subject.py.
                control_plane_lifecycle_owner_email_pattern=r"(?!)",
            )
        )
        self.assertEqual(rendered, disabled)

    def test_the_switch_file_is_kept_beside_the_old_one_so_the_rescue_puts_it_back(self) -> None:
        self.assertIn(
            "control_plane_frontdoor_switch_held_delivery",
            str(self.variables["control_plane_kept_stack_copies"]),
        )
        self.assertIn(
            "control_plane_frontdoor_switch_on_delivery",
            str(self.variables["control_plane_kept_stack_copies"]),
        )

    def test_a_held_front_door_leaves_its_own_credential_out_of_the_secret_refusal(self) -> None:
        task = self.by_name[SECRETS_MISSING_FACT]
        expression = str(
            _section(task, "ansible.builtin.set_fact")["control_plane_compose_secret_missing"]
        )
        credential = str(self.variables["control_plane_frontdoor_credential_file"])
        outputs = str(self.variables["control_plane_frontdoor_outputs_file"])
        stats = {
            "results": [
                {"item": credential, "stat": {"exists": False}},
                {"item": outputs, "stat": {"exists": False}},
            ]
        }
        environment = _frontdoor_environment()
        for held, expected in ((True, [outputs]), (False, [credential, outputs])):
            with self.subTest(held=held):
                rendered = environment.from_string(expression).render(
                    control_plane_compose_secret_stats=stats,
                    control_plane_frontdoor_only_secret_files=[credential],
                    control_plane_frontdoor_held=held,
                )
                self.assertEqual(ast.literal_eval(rendered.strip()), expected)

    def test_the_two_reads_change_nothing_and_the_file_content_is_not_logged(self) -> None:
        look = self.by_name[FRONTDOOR_LOOK]
        self.assertIs(_section(look, "ansible.builtin.stat")["get_checksum"], False)
        self.assertIs(self.by_name[FRONTDOOR_READ]["no_log"], True)
        self.assertIs(self.by_name[FRONTDOOR_WORK]["no_log"], True)

    def test_the_credential_the_role_asks_for_is_the_one_the_database_role_makes(self) -> None:
        """A role imports no role, so the copy is pinned here; group and mode once they exist."""
        other = _load(ROLE.parent / "control_plane_db" / "vars" / "main.yml")
        if not isinstance(other, Mapping):
            self.fail("control_plane_db vars is not a mapping")
        entries = [
            entry
            for entry in other["control_plane_db_new_logins"]
            if str(entry["login"]).endswith("prospect_login }}")
        ]
        self.assertEqual(len(entries), 1)
        path = str(entries[0]["credential"])
        for name, value in other.items():
            path = path.replace("{{ " + str(name) + " }}", str(value))
        # One level of indirection is resolved above; the config directory is resolved here.
        path = path.replace(
            "{{ control_plane_db_config_dir }}", str(other["control_plane_db_config_dir"])
        )
        self.assertEqual(self.variables["control_plane_frontdoor_credential_file"], path)
        if "control_plane_db_prospect_credential_group" in other:
            self.assertEqual(
                str(self.variables["control_plane_frontdoor_credential_gid"]),
                str(other["control_plane_db_prospect_credential_group"]),
            )
            self.assertEqual(
                self.variables["control_plane_frontdoor_credential_mode"],
                other["control_plane_db_prospect_credential_mode"],
            )

    def test_the_stack_mounts_exactly_the_files_the_role_checks(self) -> None:
        compose = _load(STACK / "compose.yml")
        if not isinstance(compose, Mapping):
            self.fail("compose.yml is not a mapping")
        secrets = compose["secrets"]
        self.assertEqual(
            secrets["prospect-database-url"]["file"],
            self.variables["control_plane_frontdoor_credential_file"],
        )
        self.assertEqual(
            secrets["identity-outputs"]["file"],
            self.variables["control_plane_frontdoor_outputs_file"],
        )
        frontdoor = compose["services"]["frontdoor"]
        self.assertEqual(
            frontdoor["secrets"],
            [
                "identity-outputs",
                "prospect-database-url",
                "frontdoor-accounts",
                "frontdoor-trial-sign-in-key",
            ],
        )

    def test_the_outputs_pattern_reads_the_keys_the_front_door_reads(self) -> None:
        """ghost-platform portal/apps src/shell/config.ts: prospectOrgId, and clientIds.prospect."""
        pattern = str(self.variables["control_plane_frontdoor_outputs_pattern"])
        self.assertTrue(re.search(pattern, GOOD_OUTPUTS))
        self.assertFalse(re.search(pattern, NO_PROSPECT_OUTPUTS))

    def test_the_memory_floor_is_the_stacks_limits_plus_the_owners_margin(self) -> None:
        compose = _load(STACK / "compose.yml")
        if not isinstance(compose, Mapping):
            self.fail("compose.yml is not a mapping")
        limits = [
            int(str(service["mem_limit"]).removesuffix("m"))
            for service in compose["services"].values()
        ]
        self.assertEqual(len(limits), 6)
        self.assertEqual(
            self.variables["control_plane_min_available_memory_fresh_mib"], sum(limits) + 1000
        )


class WrapperTailTests(unittest.TestCase):
    """The rescue prints the wrapper's last lines through a fail-closed filter."""

    def setUp(self) -> None:
        self.by_name = {str(task.get("name")): task for task in _flat_tasks(_tasks())}
        spec = importlib.util.spec_from_file_location(
            "wrapper_tail", ROLE / "filter_plugins" / "wrapper_tail.py"
        )
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec)
        module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
        spec.loader.exec_module(module)  # type: ignore[union-attr]
        self.filter_module = cast(_WrapperTail, module)

    def _rendered(self, registered: dict[str, object]) -> str:
        expression = str(_section(self.by_name[SHOW_WRAPPER_TAIL], "ansible.builtin.debug")["msg"])
        environment = _frontdoor_environment()
        environment.filters["wrapper_tail_for_log"] = self.filter_module.wrapper_tail_for_log
        return (
            environment.from_string(expression)
            .render(control_plane_wrapper_start=registered)
            .strip()
        )

    def _withheld(self, line: str) -> bool:
        return str(self.filter_module.wrapper_tail_for_log([line])) == "<withheld>"

    def test_the_tail_is_only_printed_for_a_start_that_failed(self) -> None:
        task = self.by_name[SHOW_WRAPPER_TAIL]
        self.assertEqual(task["when"], "control_plane_stack_start_failed | ansible.builtin.bool")

    def test_a_failure_of_the_print_does_not_stop_the_rescue(self) -> None:
        self.assertIs(self.by_name[SHOW_WRAPPER_TAIL].get("failed_when"), False)

    def test_each_blacklist_keyword_is_withheld(self) -> None:
        samples = {
            "pass": "branchleft-deploy: passed the check",
            "secret": "branchleft-deploy: secret rotated",
            "token": "branchleft-deploy: token refused",
            "key": "branchleft-deploy: key missing",
            "credential": "branchleft-deploy: credential refused",
            "cookie": "branchleft-deploy: cookie refused",
            "authoriz": "branchleft-deploy: authorized refused",
            "bearer": "branchleft-deploy: bearer refused",
            "jwt": "branchleft-deploy: jwt refused",
            "pw": "branchleft-deploy: pw refused",
            "://": "branchleft-deploy: fetch ://host refused",
        }
        self.assertEqual(set(samples), set(self.filter_module.KEYWORD_NAMES))
        for keyword, line in samples.items():
            with self.subTest(keyword=keyword):
                self.assertTrue(self._withheld(line))

    def test_each_leak_example_is_withheld(self) -> None:
        leaks = [
            "SMTP_PW=hunter2hunter2",
            "ZITADEL_DB_USER_PWD=hunter2hunter2",
            "JWT=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln",
            "Bearer abcdefghijklmnop",
            "postgres://app:pw=hunter2@db:5432/x",
            'Error response from daemon: invalid value "abc123xyz"',
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7",
            "opaque 9fA3kQz7LmP2xR8T",
            "-----BEGIN " + "PRIVATE KEY-----",
        ]
        for line in leaks:
            with self.subTest(line=line):
                self.assertTrue(self._withheld(line))

    def test_a_line_of_known_safe_shape_is_printed(self) -> None:
        safe = [
            "branchleft-deploy: control-plane pinned to sha256:" + "a" * 64,
            "exit code 1",
            "Container branchleft-portal-1 Running",
        ]
        for line in safe:
            with self.subTest(line=line):
                self.assertEqual(self.filter_module.wrapper_tail_for_log([line]), line)

    def test_a_closed_shape_line_of_a_known_stack_is_printed(self) -> None:
        safe = [
            "exit code 137",
            "exit status 1",
            "branchleft-compose@control-plane.service: active (running)",
            "branchleft-compose@edge-t.service: failed (exited)",
        ]
        for line in safe:
            with self.subTest(line=line):
                self.assertEqual(self.filter_module.wrapper_tail_for_log([line]), line)

    def test_a_planted_secret_appended_to_a_closed_shape_line_is_withheld(self) -> None:
        planted = [
            "exit code 137 hunter2hunter2",
            "exit code 137 SMTP_PW=hunter2hunter2",
            "exit code 137 JWT=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln",
            "branchleft-compose@control-plane.service: active (running) abcdefghijklmnop",
            "branchleft-compose@control-plane.service: active (running) Bearer abcdefghijklmnop",
            "branchleft-compose@control-plane.service: active (running) token=abcdef",
        ]
        for line in planted:
            with self.subTest(line=line):
                self.assertTrue(self._withheld(line))

    def test_a_planted_secret_in_a_closed_shape_slot_is_withheld(self) -> None:
        planted = [
            "branchleft-compose@sk-live-abc123xyz.service: active (running)",
            "branchleft-compose@control-plane.service: active (SMTPpw9Xq)",
            "branchleft-compose@control-plane.service: hunter2hunter2 (running)",
            "exit code hunter2hunter2",
        ]
        for line in planted:
            with self.subTest(line=line):
                self.assertTrue(self._withheld(line))

    def test_the_closed_stack_names_are_the_expected_services_files(self) -> None:
        directory = ROLE.parents[2] / "hetzner" / "provision" / "expected_services"
        names = frozenset(path.stem for path in directory.glob("*.txt"))
        self.assertEqual(self.filter_module.STACK_NAMES, names)

    def test_withheld_lines_count_toward_the_last_twelve(self) -> None:
        lines = [f"line {number}" for number in range(20)] + ["JWT=secret-value"] + ["x" * 500]
        rendered = self._rendered({"stdout_lines": [], "stderr_lines": lines})
        printed = rendered.splitlines()
        self.assertEqual(len(printed), 12)
        self.assertNotIn("line 8", rendered)
        self.assertEqual(printed[-2], "<withheld>")
        self.assertTrue(all(len(line) <= 200 for line in printed))
        self.assertNotIn("secret-value", rendered)

    def test_a_wrapper_that_cannot_load_gives_the_marker_and_raises_nothing(self) -> None:
        original = self.filter_module.WRAPPER
        self.addCleanup(setattr, self.filter_module, "WRAPPER", original)
        self.addCleanup(self.filter_module._redactor.cache_clear)
        self.filter_module.WRAPPER = Path("/nonexistent/branchleft_deploy.py")
        self.filter_module._redactor.cache_clear()
        self.assertEqual(self.filter_module.wrapper_tail_for_log(["exit code 1"]), "<withheld>")

    def test_the_rescue_still_completes_when_the_print_cannot_load_the_wrapper(self) -> None:
        """Run the rescue's print through ansible-playbook with the wrapper file absent.

        The filter sits in a copy whose parent directory holds no hetzner/provision, so the
        wrapper's path does not exist. The task after the print must still run.
        """
        ansible_playbook = Path(sys.executable).with_name("ansible-playbook")
        if not ansible_playbook.exists():
            found = shutil.which("ansible-playbook")
            self.assertIsNotNone(found)
            ansible_playbook = Path(str(found))
        expression = str(_section(self.by_name[SHOW_WRAPPER_TAIL], "ansible.builtin.debug")["msg"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            filter_dir = root / "a" / "b" / "c" / "d" / "filter_plugins"
            filter_dir.mkdir(parents=True)
            shutil.copy(ROLE / "filter_plugins" / "wrapper_tail.py", filter_dir / "wrapper_tail.py")
            marker = root / "after.txt"
            play = [
                {
                    "hosts": "localhost",
                    "gather_facts": False,
                    "connection": "local",
                    "vars": {
                        "control_plane_stack_start_failed": True,
                        "control_plane_wrapper_start": {
                            "stdout_lines": [],
                            "stderr_lines": ["exit code 1", "SMTP_PW=hunter2hunter2"],
                        },
                    },
                    "tasks": [
                        {
                            "name": SHOW_WRAPPER_TAIL,
                            "ansible.builtin.debug": {"msg": expression},
                            "when": "control_plane_stack_start_failed | ansible.builtin.bool",
                            "failed_when": False,
                        },
                        {
                            "name": "The task after the print",
                            "ansible.builtin.copy": {"dest": str(marker), "content": "reached"},
                        },
                    ],
                }
            ]
            playbook = root / "play.yml"
            playbook.write_text(json.dumps(play), encoding="utf-8")
            env = {
                **os.environ,
                "ANSIBLE_FILTER_PLUGINS": str(filter_dir),
                "ANSIBLE_LOCAL_TEMP": str(root / "local-temp"),
                "ANSIBLE_HOST_KEY_CHECKING": "False",
            }
            # The command is this test's own fixed ansible-playbook, not untrusted input.
            result = subprocess.run(  # noqa: S603
                [str(ansible_playbook), "-i", "localhost,", str(playbook)],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=300,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("<withheld>", result.stdout)
            self.assertNotIn("hunter2", result.stdout)
            self.assertEqual(marker.read_text(encoding="utf-8"), "reached")


if __name__ == "__main__":
    unittest.main()
