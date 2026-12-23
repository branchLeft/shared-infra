"""Unit tests for the copy taken before a sign-in service version change,
the undo after a failed start, and the hold that stops an older pin on a changed database.

tasks/_version_copy.yml, tasks/_version_undo.yml, tasks/main.yml and vars/main.yml are read as
YAML, and every expression in them is rendered by ansible-core's own templating (Templar) with
the role's filters, the way the playbook renders it. The rendering happens in a child process
(render_child.py), so this process never loads ansible-core's controller side, which changes how
module warnings are reported in it. No backslash is written or halved by hand here: a test that
renders a regex differently from the playbook would pass while the role is broken. Nothing here
starts a container, a unit or a program.
"""

import ast
import base64
import importlib
import json
import re
import subprocess
import sys
import unittest
from collections.abc import Mapping
from pathlib import Path
from typing import cast

from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
RENDER_CHILD = Path(__file__).resolve().with_name("render_child.py")
TASKS = ROLE / "tasks" / "main.yml"
COPY = ROLE / "tasks" / "_version_copy.yml"
UNDO = ROLE / "tasks" / "_version_undo.yml"
VARS = ROLE / "vars" / "main.yml"
COMPOSE = ROLE.parents[2] / "hetzner" / "control-plane" / "stack" / "compose.yml"
BACKUP_VARS = ROLE.parent / "control_plane_backup" / "vars" / "main.yml"
BACKUP_PROGRAM = (
    ROLE.parent / "control_plane_backup" / "files" / "branchleft_control_plane_backup.py"
)

INCLUDE_COPY = "Take and prove a database copy before a sign-in service version change is delivered"
DELIVER_COMPOSE = "Deliver the stack's compose files"
DELIVERY_BLOCK = "Deliver the access rules, and undo the delivery if a step after it fails"
INCLUDE_HOLD = (
    "Hold a sign-in version change whose start may have reached the database, and say why"
)
KEPT_BACK = "Put the kept stack files back on disk, where the stack reads them"
START = "Take and prove the database copy by starting the backup unit, and wait for it to finish"
REFUSE_MISSING = (
    "Refuse a sign-in version change on a host without the backup unit or its program, "
    "and deliver nothing"
)
STOP_FAILED = "Stop before anything is delivered when the backup unit did not finish cleanly"
STOP_UNPROVEN = (
    "Stop before anything is delivered when the backup unit wrote no proof after this run began"
)
PLAN_LINE = "Say in a plan that a copy will be taken and proven before the sign-in service moves"
NEEDED = "Work out whether a database copy is needed before the sign-in service's version changes"
STAMP = "Name the newest proof written after this run began"
RUNNING = "Take the digest the running sign-in service was created from"
HOLD_STATE = (
    "Say whether the sign-in service started in this run, has never started, or cannot be told"
)
HOLD_FLAG = "Decide whether the undo is held, which is a start that may have reached the database"
CANDIDATE = "Work out whether this start is one the undo must hold, before anything is put back"
STOP_SIGN_IN = (
    "Stop the sign-in service and leave it down, because the database may have been changed"
)
FAIL_HELD = "Hold the change and end the run red, with the sign-in service down and the database up"
LOOK_MARKER = "Look at the version hold marker before anything is delivered"
READ_MARKER = "Read the versions the version hold lists"
LIST_MARKER = "Take the versions the version hold lists, one digest per line"
REFUSE_HELD = "Refuse a sign-in version change while the version hold lists the pin"
ADDITIONS = "Work out the versions the version hold lists after this change"
MARKER_DIR = "Make the directory the version hold lives in"
WRITE_MARKER = "Add the running version to the version hold, before the compose files are delivered"
RESTORE_FACT = "Work out whether the version list must go back to what it was before this run"
PUT_BACK = "Put the version list back as it was before this run"
REFUSE_UNDONE = "Refuse the delivery after the kept access rules were put back"
REMOVE_NEW = "Remove the version list, which was not there before this run"
SNAPSHOT = (
    "Keep the version list as it was before this run, so that a start never made can put it back"
)
DELIVER_HBA = "Deliver the access rules, keeping the rules they replace"
CLEAR_MARKER = "Clear the version hold once the held version has started healthy"
STACK_ACTIVE = "Refuse a stack unit that is not active after the deploy"
DIGEST_THIRD = "sha256:" + "c" * 64

DIGEST_OLD = "sha256:" + "a" * 64
DIGEST_NEW = "sha256:" + "b" * 64
UTC = "2026-12-22T19:30:00"


Task = dict[str, object]


def _load(path: Path) -> object:
    return YAML(typ="safe").load(path.read_text(encoding="utf-8"))


def _task_list(value: object) -> list[Task]:
    if not isinstance(value, list):
        message = "a block's task list is not a list"
        raise TypeError(message)
    return [task for task in value if isinstance(task, dict)]


def _tasks(path: Path) -> list[Task]:
    loaded = _load(path)
    if not isinstance(loaded, list):
        message = f"{path.name} is not a list of tasks"
        raise TypeError(message)
    return _task_list(loaded)


def _by_name(tasks: list[Task]) -> dict[str, Task]:
    return {str(task.get("name")): task for task in tasks}


def _items(value: object) -> list[object]:
    if not isinstance(value, list):
        message = "a module argument that must be a list is not a list"
        raise TypeError(message)
    return value


def _vars() -> dict[str, object]:
    loaded = _load(VARS)
    if not isinstance(loaded, dict):
        message = "vars/main.yml is not a mapping"
        raise TypeError(message)
    return cast(dict[str, object], loaded)


_CHILD: subprocess.Popen[str] | None = None


def _child() -> subprocess.Popen[str]:
    """The render child, started on first use and kept for the module's tests."""
    global _CHILD  # noqa: PLW0603 (one child for the module, closed in tearDownModule)
    if _CHILD is None or _CHILD.poll() is not None:
        _CHILD = subprocess.Popen(  # noqa: S603 (the interpreter running these tests, and a file of this role)
            [sys.executable, str(RENDER_CHILD)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
    return _CHILD


def tearDownModule() -> None:
    global _CHILD  # noqa: PLW0603
    if _CHILD is not None:
        if _CHILD.stdin is not None:
            _CHILD.stdin.close()
        _CHILD.wait(timeout=60)
        _CHILD = None


def _render_raw(template: object, **context: object) -> str:
    """Render a playbook expression with ansible-core's own templating, without stripping it.

    The variables cross to the child as JSON, so each must come back equal after a JSON round trip:
    a tuple, bytes or a non-string key would change its meaning there and is refused here.

    Raises:
        TypeError: a variable does not survive the JSON round trip.
        RuntimeError: the child has no pipes, or it answered nothing.
        AssertionError: the child could not render the template.
    """
    variables = dict(context)
    if json.loads(json.dumps(variables)) != variables:
        message = f"a variable of {template!r} does not survive JSON unchanged"
        raise TypeError(message)
    child = _child()
    if child.stdin is None or child.stdout is None:
        message = "the render child has no pipes"
        raise RuntimeError(message)
    child.stdin.write(json.dumps({"template": str(template), "variables": variables}) + "\n")
    child.stdin.flush()
    line = child.stdout.readline()
    if not line:
        message = f"the render child answered nothing for {template!r}"
        raise RuntimeError(message)
    answer = cast(dict[str, str], json.loads(line))
    if "error" in answer:
        message = f"the render child could not render {template!r}: {answer['error']}"
        raise AssertionError(message)
    return answer["text"]


def _render(template: object, **context: object) -> str:
    """Render a playbook expression with ansible-core's own templating, as a trusted template."""
    return _render_raw(template, **context).strip()


def _true(template: object, **context: object) -> bool:
    return _render(template, **context) == "True"


def _when_true(task: Mapping[str, object], **context: object) -> bool:
    """Whether every condition of the task's `when` holds, with the context given."""
    when = task.get("when", [])
    conditions = when if isinstance(when, list) else [when]
    return all(_true("{{ " + str(condition) + " }}", **context) for condition in conditions)


def _value(task: Mapping[str, object], module: str, key: str) -> object:
    section = task.get(module)
    if not isinstance(section, Mapping):
        message = f"{module} missing in {task.get('name')!r}"
        raise TypeError(message)
    return section.get(key)


def _fact(task: Mapping[str, object], name: str) -> str:
    facts = task.get("ansible.builtin.set_fact")
    if not isinstance(facts, Mapping):
        message = f"{task.get('name')!r} sets no facts"
        raise TypeError(message)
    return str(facts[name])


def _stdout(*lines: str) -> dict[str, object]:
    return {"rc": 0, "stdout": "\n".join(lines), "stdout_lines": list(lines)}


class ControllerSideTests(unittest.TestCase):
    def test_this_process_does_not_load_the_controller_side_of_ansible(self) -> None:
        """Loading ansible-core's controller side sets is_controller for the whole process, and then
        every module warning goes to the display instead of into the module's result. The other
        unit tests of this role read that result, so the rendering stays in the child process."""
        internal = importlib.import_module("ansible.module_utils._internal")
        self.assertIs(getattr(internal, "is_controller"), False)  # noqa: B009 (a module attribute)


class IncludeOrderTests(unittest.TestCase):
    def test_the_copy_is_included_immediately_before_the_first_stack_file_is_delivered(
        self,
    ) -> None:
        names = [str(task.get("name")) for task in _tasks(TASKS)]
        deliver = names.index(DELIVER_COMPOSE)
        # The version list is written just before the compose files are delivered, after the copy.
        self.assertEqual(names[deliver - 1], WRITE_MARKER)
        self.assertEqual(names[deliver - 3], INCLUDE_COPY)
        include = _tasks(TASKS)[deliver - 3]
        self.assertEqual(include["ansible.builtin.include_tasks"], "_version_copy.yml")

    def test_the_undo_is_held_first_in_the_rescue_and_before_the_put_back(self) -> None:
        block = _by_name(_tasks(TASKS))[DELIVERY_BLOCK]
        rescue_tasks = _task_list(block["rescue"])
        rescue = _by_name(rescue_tasks)
        names = [str(task.get("name")) for task in rescue_tasks]
        self.assertEqual(names[1], INCLUDE_HOLD)
        self.assertLess(names.index(INCLUDE_HOLD), names.index(KEPT_BACK))
        self.assertEqual(rescue[INCLUDE_HOLD]["ansible.builtin.include_tasks"], "_version_undo.yml")


class CopyDecisionTests(unittest.TestCase):
    """The copy runs only on a deployed stack whose digests differ, and never in a plan."""

    def setUp(self) -> None:
        self.copy = _by_name(_tasks(COPY))
        self.needed = _fact(self.copy[NEEDED], "control_plane_version_copy_needed")
        self.running_template = _fact(self.copy[RUNNING], "control_plane_zitadel_running_digest")
        self.pinned_template = str(_vars()["control_plane_zitadel_pinned_digest"])

    def _decide(
        self,
        *,
        deployed: bool,
        ids: list[str],
        image: str | None,
        compose_image: str,
    ) -> bool:
        running = _render(
            self.running_template,
            control_plane_zitadel_image={"stdout": image} if image is not None else {},
        )
        pinned = _render(self.pinned_template, control_plane_zitadel_compose_image=compose_image)
        return _true(
            self.needed,
            control_plane_deployed=deployed,
            control_plane_zitadel_ids={"stdout_lines": ids},
            control_plane_zitadel_running_digest=running,
            control_plane_zitadel_pinned_digest=pinned,
        )

    def test_the_running_digest_is_read_from_the_image_the_container_was_created_from(
        self,
    ) -> None:
        self.assertEqual(
            _render(
                self.running_template,
                control_plane_zitadel_image={"stdout": f"example.invalid/app@{DIGEST_OLD}\n"},
            ),
            DIGEST_OLD,
        )
        untagged = {"stdout": "example.invalid/app:v1\n"}
        self.assertEqual(_render(self.running_template, control_plane_zitadel_image=untagged), "")

    def test_the_pinned_digest_is_read_from_the_compose_file_the_role_delivers(self) -> None:
        template = str(_vars()["control_plane_zitadel_compose_image"])
        document = {
            "services": {"zitadel": {"image": f"ghcr.io/zitadel/zitadel:v4.23.2@{DIGEST_NEW}"}}
        }
        compose_image = _render(template, control_plane_zitadel_compose_document=document)
        self.assertEqual(
            _render(self.pinned_template, control_plane_zitadel_compose_image=compose_image),
            DIGEST_NEW,
        )

    def test_a_copy_is_needed_only_when_the_digests_differ_on_a_deployed_stack(self) -> None:
        pin = f"ghcr.io/zitadel/zitadel:v4.23.2@{DIGEST_NEW}"
        cases: tuple[tuple[str, bool, list[str], str, str, bool], ...] = (
            ("different digests", True, ["c1"], f"ghcr.io/x:v1@{DIGEST_OLD}", pin, True),
            ("same digest", True, ["c1"], f"ghcr.io/x:v1@{DIGEST_NEW}", pin, False),
            ("no sign-in container", True, [], f"ghcr.io/x:v1@{DIGEST_OLD}", pin, False),
            ("not deployed", False, [], f"ghcr.io/x:v1@{DIGEST_OLD}", pin, False),
            ("not deployed, even with a container", False, ["c1"], f"x@{DIGEST_OLD}", pin, False),
            ("running image has no digest", True, ["c1"], "ghcr.io/x:v1", pin, True),
            ("pin cannot be read", True, ["c1"], f"x@{DIGEST_OLD}", "", True),
            ("pin has no digest", True, ["c1"], f"x@{DIGEST_OLD}", "ghcr.io/x:v4", True),
        )
        for label, deployed, ids, image, compose_image, expected in cases:
            with self.subTest(label):
                self.assertIs(
                    self._decide(
                        deployed=deployed, ids=ids, image=image, compose_image=compose_image
                    ),
                    expected,
                )

    def test_the_stack_file_lookup_names_the_compose_file_the_role_delivers(self) -> None:
        template = str(_vars()["control_plane_zitadel_compose_document"])
        self.assertIn("'stack/compose.yml'", template)
        self.assertIn("ansible.builtin.from_yaml", template)

    def test_a_new_host_is_not_refused_for_want_of_the_backup_unit(self) -> None:
        refuse = _by_name(_tasks(COPY))[REFUSE_MISSING]
        needed_false = _true(
            self.needed,
            control_plane_deployed=False,
            control_plane_zitadel_ids={"stdout_lines": []},
            control_plane_zitadel_running_digest="",
            control_plane_zitadel_pinned_digest=DIGEST_NEW,
        )
        self.assertFalse(needed_false)
        self.assertFalse(
            _when_true(
                refuse,
                control_plane_version_copy_needed=needed_false,
                ansible_check_mode=False,
            )
        )
        self.assertEqual(
            _true(
                self.needed,
                control_plane_deployed=False,
                control_plane_zitadel_ids={"stdout_lines": ["c"]},
                control_plane_zitadel_running_digest=DIGEST_OLD,
                control_plane_zitadel_pinned_digest=DIGEST_NEW,
            ),
            False,
        )

    def test_a_deployed_stack_with_the_backup_unit_absent_is_refused(self) -> None:
        refuse = _by_name(_tasks(COPY))[REFUSE_MISSING]
        self.assertTrue(
            _when_true(refuse, control_plane_version_copy_needed=True, ansible_check_mode=False)
        )
        that = str(_items(_value(refuse, "ansible.builtin.assert", "that"))[0])
        self.assertIn("selectattr('stat.exists')", that)
        self.assertIn("== 2", that)
        message = str(_value(refuse, "ansible.builtin.assert", "fail_msg"))
        self.assertTrue(message.lstrip().startswith("control_plane[version-copy-missing]"))
        self.assertIn("Nothing was delivered", message)
        self.assertIn("the stack still runs the version it ran", message)


class CheckModeTests(unittest.TestCase):
    """In a plan no copy runs, and one line says a copy will be taken."""

    def setUp(self) -> None:
        self.copy = _by_name(_tasks(COPY))

    def test_the_copy_is_not_started_in_a_plan(self) -> None:
        self.assertFalse(
            _when_true(
                self.copy[START], control_plane_version_copy_needed=True, ansible_check_mode=True
            )
        )
        self.assertTrue(
            _when_true(
                self.copy[START], control_plane_version_copy_needed=True, ansible_check_mode=False
            )
        )
        self.assertFalse(
            _when_true(
                self.copy[START], control_plane_version_copy_needed=False, ansible_check_mode=False
            )
        )

    def test_a_plan_prints_one_line_and_an_apply_prints_the_stamp_instead(self) -> None:
        self.assertTrue(
            _when_true(
                self.copy[PLAN_LINE],
                control_plane_version_copy_needed=True,
                ansible_check_mode=True,
            )
        )
        self.assertFalse(
            _when_true(
                self.copy[PLAN_LINE],
                control_plane_version_copy_needed=True,
                ansible_check_mode=False,
            )
        )
        message = str(_value(self.copy[PLAN_LINE], "ansible.builtin.debug", "msg"))
        self.assertIn(
            "A copy will be taken and proven before the sign-in service moves from digest", message
        )
        self.assertIn("Nothing is copied in a plan", message)

    def test_the_copy_reports_a_change_and_hides_no_output_in_the_job_log(self) -> None:
        start = self.copy[START]
        self.assertIs(start.get("changed_when"), True)
        self.assertIs(start.get("failed_when"), False)
        self.assertNotIn("no_log", start)
        self.assertEqual(
            _value(start, "ansible.builtin.command", "argv"),
            ["systemctl", "start", "{{ control_plane_backup_unit }}"],
        )


class FailedCopyStopsTests(unittest.TestCase):
    """A copy that fails stops the apply before anything is delivered."""

    def setUp(self) -> None:
        self.tasks = _tasks(COPY)

    def _stop_present(self, tasks: list[Task]) -> bool:
        names = [str(task.get("name")) for task in tasks]
        if STOP_FAILED not in names or START not in names:
            return False
        stop = _by_name(tasks)[STOP_FAILED]
        assertion = stop.get("ansible.builtin.assert")
        if not isinstance(assertion, Mapping):
            return False
        that = assertion.get("that")
        if not isinstance(that, list) or not that or "rc == 0" not in str(that[0]):
            return False
        message = str(assertion.get("fail_msg", ""))
        return message.lstrip().startswith("control_plane[version-copy-failed]") and names.index(
            STOP_FAILED
        ) > names.index(START)

    def test_a_failed_copy_stops_before_anything_is_delivered(self) -> None:
        self.assertTrue(self._stop_present(self.tasks))
        stop = _by_name(self.tasks)[STOP_FAILED]
        self.assertTrue(
            _when_true(stop, control_plane_version_copy_needed=True, ansible_check_mode=False)
        )
        self.assertFalse(
            _when_true(stop, control_plane_version_copy_needed=True, ansible_check_mode=True)
        )
        that = str(_items(_value(stop, "ansible.builtin.assert", "that"))[0])
        self.assertTrue(_true("{{ " + that + " }}", control_plane_version_copy_run={"rc": 0}))
        self.assertFalse(_true("{{ " + that + " }}", control_plane_version_copy_run={"rc": 1}))

    def test_the_failure_message_names_the_exit_status_and_says_nothing_was_delivered(self) -> None:
        stop = _by_name(self.tasks)[STOP_FAILED]
        message = str(_value(stop, "ansible.builtin.assert", "fail_msg"))
        self.assertIn("exited {{ control_plane_version_copy_run.rc }}", message)
        self.assertIn("{{ control_plane_version_copy_status.stdout", message)
        self.assertIn("Nothing was delivered", message)
        self.assertIn("the stack still runs the version it ran", message)

    def test_a_copy_with_no_new_proof_stops_before_anything_is_delivered(self) -> None:
        unproven = _by_name(self.tasks)[STOP_UNPROVEN]
        self.assertIn(
            "control_plane_version_copy_stamp | length > 0",
            _items(_value(unproven, "ansible.builtin.assert", "that")),
        )
        self.assertTrue(
            _when_true(unproven, control_plane_version_copy_needed=True, ansible_check_mode=False)
        )

    def test_the_stop_is_found_in_the_loaded_task_list_and_removing_it_is_caught(self) -> None:
        without = [task for task in self.tasks if task.get("name") != STOP_FAILED]
        self.assertFalse(self._stop_present(without))
        self.assertTrue(self._stop_present(self.tasks))


class ProofTests(unittest.TestCase):
    """Only a proof written after this run began counts, so an old copy cannot pass for this one."""

    def setUp(self) -> None:
        self.template = _fact(_by_name(_tasks(COPY))[STAMP], "control_plane_version_copy_stamp")
        self.marks = {
            "files": [
                {"path": "/var/backups/x/20261222T183000Z.proven", "mtime": 1000.0},
                {"path": "/var/backups/x/20261222T190000Z.proven", "mtime": 2000.0},
            ]
        }

    def test_the_newest_proof_written_after_the_start_is_the_stamp_without_its_suffix(self) -> None:
        stamp = _render(
            self.template,
            control_plane_version_copy_marks=self.marks,
            control_plane_version_copy_epoch={"stdout": "1500"},
        )
        self.assertEqual(stamp, "20261222T190000Z")

    def test_no_proof_after_the_start_gives_no_stamp(self) -> None:
        stamp = _render(
            self.template,
            control_plane_version_copy_marks=self.marks,
            control_plane_version_copy_epoch={"stdout": "2500"},
        )
        self.assertEqual(stamp, "")

    def test_no_proof_at_all_gives_no_stamp(self) -> None:
        stamp = _render(
            self.template,
            control_plane_version_copy_marks={"files": []},
            control_plane_version_copy_epoch={"stdout": "1"},
        )
        self.assertEqual(stamp, "")


class PathPinTests(unittest.TestCase):
    """The paths here are the control_plane_backup role's: a pair that drifts fails this test."""

    def setUp(self) -> None:
        self.here = _vars()
        loaded = _load(BACKUP_VARS)
        self.assertIsInstance(loaded, dict)
        self.backup = cast(dict[str, object], loaded)

    def _backup_render(self, value: object) -> str:
        return _render(value, **{key: str(val) for key, val in self.backup.items()})

    def test_the_program_path_is_the_backup_roles(self) -> None:
        self.assertEqual(
            self.here["control_plane_backup_program"],
            self._backup_render(self.backup["control_plane_backup_program_path"]),
        )

    def test_the_unit_and_its_file_are_the_backup_roles(self) -> None:
        self.assertEqual(
            self.here["control_plane_backup_unit"], self.backup["control_plane_backup_service_unit"]
        )
        self.assertEqual(
            self.here["control_plane_backup_unit_file"],
            f"{self.backup['control_plane_backup_unit_dir']}/{self.backup['control_plane_backup_service_unit']}",
        )

    def test_the_store_is_the_backup_roles_and_the_programs_own_constant(self) -> None:
        self.assertEqual(
            self.here["control_plane_backup_store"], self.backup["control_plane_backup_root"]
        )
        match = re.search(
            r'^BACKUP_ROOT = pathlib\.Path\("([^"]+)"\)',
            BACKUP_PROGRAM.read_text(encoding="utf-8"),
            re.M,
        )
        if match is None:
            self.fail("the program has no BACKUP_ROOT constant")
        self.assertEqual(self.here["control_plane_backup_store"], match.group(1))

    def test_the_sign_in_container_name_is_the_compose_default_for_the_project_and_service(
        self,
    ) -> None:
        self.assertEqual(self.here["control_plane_zitadel_container"], "control-plane-zitadel-1")
        self.assertEqual(self.here["control_plane_zitadel_service"], "zitadel")
        self.assertEqual(self.here["control_plane_project_name"], "control-plane")


class UndoStateTests(unittest.TestCase):
    """The undo holds only a start that may have reached the database, for each container state."""

    def setUp(self) -> None:
        undo = _by_name(_tasks(UNDO))
        self.candidate = _fact(undo[CANDIDATE], "control_plane_undo_candidate")
        self.state = _fact(undo[HOLD_STATE], "control_plane_zitadel_start_state")
        self.rows = _fact(
            undo["Read the rows the containers' inspection printed"], "control_plane_undo_rows"
        )
        self.held = _fact(undo[HOLD_FLAG], "control_plane_undo_held")
        self.undo = undo

    def _candidate(self, *, needed: bool, failed: bool, units: bool, proven: bool) -> bool:
        return _true(
            self.candidate,
            control_plane_version_copy_needed=needed,
            control_plane_stack_start_failed=failed,
            control_plane_start_units=units,
            control_plane_previous_version_proven_on_changed_database=proven,
        )

    def _state(
        self, *, candidate: bool, ids: Mapping[str, object], inspect: Mapping[str, object] | None
    ) -> str:
        inspect_context = inspect or {}
        # The rows are the role's own expression, rendered by ansible-core on the inspection output.
        rows = ast.literal_eval(_render(self.rows, control_plane_undo_inspect=inspect_context))
        return _render(
            self.state,
            control_plane_undo_candidate=candidate,
            control_plane_undo_ids=ids,
            control_plane_undo_inspect=inspect_context,
            control_plane_undo_rows=rows,
            control_plane_version_copy_utc={"stdout": UTC},
        )

    def test_the_candidate_needs_a_version_change_a_failed_start_and_the_units_and_no_proven_switch(
        self,
    ) -> None:
        self.assertTrue(self._candidate(needed=True, failed=True, units=True, proven=False))
        self.assertFalse(self._candidate(needed=False, failed=True, units=True, proven=False))
        self.assertFalse(self._candidate(needed=True, failed=False, units=True, proven=False))
        self.assertFalse(self._candidate(needed=True, failed=True, units=False, proven=False))
        for needed in (False, True):
            for failed in (False, True):
                self.assertFalse(
                    self._candidate(needed=needed, failed=failed, units=True, proven=True)
                )

    def test_the_rows_are_the_image_and_the_start_time_of_each_container(self) -> None:
        inspect = _stdout(f"example.invalid/app@{DIGEST_NEW} 2026-12-22T19:31:05")
        self.assertEqual(
            ast.literal_eval(_render(self.rows, control_plane_undo_inspect=inspect)),
            [[f"example.invalid/app@{DIGEST_NEW}", "2026-12-22T19:31:05"]],
        )

    def test_a_container_started_in_this_run_is_started(self) -> None:
        inspect = _stdout(f"example.invalid/app@{DIGEST_NEW} 2026-12-22T19:31:05")
        self.assertEqual(
            self._state(candidate=True, ids=_stdout("c1"), inspect=inspect),
            "started",
        )

    def test_a_container_that_never_started_is_never(self) -> None:
        inspect = _stdout(f"example.invalid/app@{DIGEST_NEW} 0001-01-01T00:00:00")
        self.assertEqual(self._state(candidate=True, ids=_stdout("c1"), inspect=inspect), "never")

    def test_an_older_container_is_never(self) -> None:
        inspect = _stdout(f"example.invalid/app@{DIGEST_OLD} 2026-12-22T18:00:00")
        self.assertEqual(self._state(candidate=True, ids=_stdout("c1"), inspect=inspect), "never")

    def test_no_container_at_all_is_never(self) -> None:
        self.assertEqual(self._state(candidate=True, ids=_stdout(), inspect=None), "never")

    def test_a_listing_or_inspection_that_failed_is_unknown(self) -> None:
        self.assertEqual(
            self._state(candidate=True, ids={"rc": 1, "stdout_lines": []}, inspect=None), "unknown"
        )
        self.assertEqual(
            self._state(candidate=True, ids=_stdout("c1"), inspect={"rc": 1, "stdout": ""}),
            "unknown",
        )

    def test_a_row_missing_for_a_container_is_unknown(self) -> None:
        inspect = _stdout(f"example.invalid/app@{DIGEST_NEW} 0001-01-01T00:00:00")
        self.assertEqual(
            self._state(candidate=True, ids=_stdout("c1", "c2"), inspect=inspect), "unknown"
        )

    def _held(self, *, candidate: bool, state: str) -> bool:
        return _true(
            self.held,
            control_plane_undo_candidate=candidate,
            control_plane_zitadel_start_state=state,
        )

    def test_the_switch_off_holds_a_start_that_may_have_reached_the_database(self) -> None:
        for state, expected in (("started", True), ("unknown", True), ("never", False)):
            with self.subTest(state):
                candidate = self._candidate(needed=True, failed=True, units=True, proven=False)
                self.assertIs(self._held(candidate=candidate, state=state), expected)

    def test_the_switch_on_keeps_the_present_undo_whatever_the_state(self) -> None:
        candidate = self._candidate(needed=True, failed=True, units=True, proven=True)
        for state in ("started", "unknown", "never"):
            with self.subTest(state):
                self.assertIs(self._held(candidate=candidate, state=state), False)

    def test_no_version_change_or_a_clean_start_never_holds(self) -> None:
        for needed, failed in ((False, True), (True, False)):
            candidate = self._candidate(needed=needed, failed=failed, units=True, proven=False)
            self.assertIs(self._held(candidate=candidate, state="started"), False)

    def test_the_switch_is_on_for_the_rehearsed_pin_alone(self) -> None:
        role = _vars()
        switch = role["control_plane_previous_version_proven_on_changed_database"]
        rehearsed = role["control_plane_rehearsed_sign_in_digest"]
        for pinned, expected in ((rehearsed, True), (DIGEST_NEW, False), ("", False)):
            with self.subTest(pinned=pinned):
                self.assertIs(
                    _true(
                        switch,
                        control_plane_zitadel_pinned_digest=pinned,
                        control_plane_rehearsed_sign_in_digest=rehearsed,
                    ),
                    expected,
                )

    def test_the_held_branch_stops_the_container_by_name_and_fails_without_commands_or_paths(
        self,
    ) -> None:
        stop = self.undo[STOP_SIGN_IN]
        self.assertEqual(
            _value(stop, "ansible.builtin.command", "argv"),
            ["docker", "stop", "{{ control_plane_zitadel_container }}"],
        )
        self.assertIs(stop.get("failed_when"), False)
        fail = self.undo[FAIL_HELD]
        message = str(_value(fail, "ansible.builtin.fail", "msg"))
        self.assertTrue(message.lstrip().startswith("control_plane[version-start-failed]"))
        literal = re.sub(r"\{\{.*?\}\}", "", message, flags=re.S)
        self.assertNotIn("/", literal)
        self.assertNotIn("docker", literal)
        self.assertIn("restore in the private runbook", literal)
        self.assertIn("{{ control_plane_version_copy_stamp }}", message)
        self.assertTrue(_when_true(fail, control_plane_undo_held=True))
        self.assertFalse(_when_true(fail, control_plane_undo_held=False))

    def test_the_held_message_says_the_whole_stack_start_failed_not_only_the_sign_in_version(
        self,
    ) -> None:
        # The hold is taken when the stack's start failed, which may be the portal's alone. The
        # message must not say the sign-in version did not start; it says the stack did not start,
        # and that the sign-in service's own log decides whether a restore is needed.
        message = str(_value(self.undo[FAIL_HELD], "ansible.builtin.fail", "msg"))
        self.assertNotIn("the new sign-in service version did not start", message)
        self.assertIn("the stack did not start on the new sign-in service version", message)
        self.assertIn("own log decides whether a restore is needed", message)

    def test_the_sign_in_version_is_a_literal_pin_the_deploy_wrapper_cannot_put_back(self) -> None:
        # The wrapper rolls back by rewriting IMAGE. A sign-in service that read it would start
        # on its previous version there, before this role's rescue runs.
        compose = cast(dict[str, dict[str, dict[str, object]]], _load(COMPOSE))
        image = str(compose["services"][str(_vars()["control_plane_zitadel_service"])]["image"])
        self.assertRegex(image, r"^ghcr\.io/zitadel/zitadel:v[0-9.]+@sha256:[0-9a-f]{64}$")
        self.assertNotIn("$", image)


class VersionHoldTests(unittest.TestCase):
    """The version hold is a list of versions that must not start on the changed database: one
    digest per line, each the version that was running before a change whose start is not yet seen
    healthy. It is written before anything is delivered, an apply refuses a pin that is on the list
    whatever the switch says, and it is removed only when the new version has started
    healthy or the new version's container is seen never to have started."""

    def setUp(self) -> None:
        self.undo = _by_name(_tasks(UNDO))
        self.copy = _by_name(_tasks(COPY))
        self.copy_tasks = _tasks(COPY)
        self.main_block = _task_list(_by_name(_tasks(TASKS))[DELIVERY_BLOCK]["block"])
        self.main = _by_name(self.main_block)
        self.list_template = _fact(self.copy[LIST_MARKER], "control_plane_hold_marker_digests")
        self.additions_template = _fact(self.copy[ADDITIONS], "control_plane_hold_marker_additions")
        self.refuse_expression = self._refuse_expression()
        self.snapshot = self.copy[SNAPSHOT]
        self.top = _by_name(_tasks(TASKS))
        self.rescue_tasks = _task_list(_by_name(_tasks(TASKS))[DELIVERY_BLOCK]["rescue"])
        self.rescue = _by_name(self.rescue_tasks)
        self.restore_expression = _fact(
            self.undo[RESTORE_FACT], "control_plane_hold_marker_restore"
        )

    def _refuse_expression(self) -> str:
        that = _value(self.copy[REFUSE_HELD], "ansible.builtin.assert", "that")
        return str(that[0]) if isinstance(that, list) else str(that)

    def _listed(self, content: str | None) -> list[str]:
        """The digests the role's own list expression reads from the marker's content."""
        if content is None:
            return []
        encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
        rendered = _render(
            self.list_template,
            control_plane_hold_marker_content={"content": encoded},
        )
        return cast(list[str], ast.literal_eval(rendered))

    def _refused(self, *, content: str | None, pinned: str) -> bool:
        # The switch is given as true throughout: it must never lift a hold.
        return not _true(
            "{{ " + self.refuse_expression + " }}",
            control_plane_hold_marker_stat={"stat": {"exists": content is not None}},
            control_plane_hold_marker_digests=self._listed(content),
            control_plane_zitadel_pinned_digest=pinned,
            control_plane_previous_version_proven_on_changed_database=True,
        )

    def _additions(self, listed: list[str], running: str) -> list[str]:
        rendered = _render(
            self.additions_template,
            control_plane_hold_marker_digests=listed,
            control_plane_zitadel_running_digest=running,
        )
        return cast(list[str], ast.literal_eval(rendered))

    # --- the list is read one digest per line, and junk is not a digest ---

    def test_the_marker_lists_one_digest_per_line_and_ignores_what_is_not_a_digest(self) -> None:
        self.assertEqual(
            self._listed(f"{DIGEST_OLD}\n{DIGEST_NEW}\n"),
            [DIGEST_OLD, DIGEST_NEW],
        )
        self.assertEqual(self._listed(f"  {DIGEST_OLD}  \njunk\n"), [DIGEST_OLD])
        self.assertEqual(self._listed("junk\n"), [])
        self.assertEqual(self._listed(""), [])

    # --- the seven cases the coordinator named ---

    def test_killed_mid_run_then_a_revert_to_the_old_pin_is_refused(self) -> None:
        self.assertTrue(self._refused(content=f"{DIGEST_OLD}\n", pinned=DIGEST_OLD))

    def test_held_then_a_newer_pin_is_allowed(self) -> None:
        self.assertFalse(self._refused(content=f"{DIGEST_OLD}\n", pinned=DIGEST_NEW))

    def test_held_newer_fails_too_then_a_revert_to_either_older_pin_is_refused(self) -> None:
        listed = f"{DIGEST_OLD}\n{DIGEST_NEW}\n"
        self.assertTrue(self._refused(content=listed, pinned=DIGEST_OLD))
        self.assertTrue(self._refused(content=listed, pinned=DIGEST_NEW))

    def test_the_same_new_pin_again_is_allowed_when_only_the_old_version_is_listed(self) -> None:
        self.assertFalse(self._refused(content=f"{DIGEST_OLD}\n", pinned=DIGEST_NEW))

    def test_a_fix_forward_to_a_third_pin_is_allowed(self) -> None:
        listed = f"{DIGEST_OLD}\n{DIGEST_NEW}\n"
        self.assertFalse(self._refused(content=listed, pinned=DIGEST_THIRD))

    def test_a_junk_marker_refuses_every_pin(self) -> None:
        for content in ("junk\n", ""):
            for pinned in (DIGEST_OLD, DIGEST_NEW, DIGEST_THIRD):
                with self.subTest(content=content, pinned=pinned):
                    self.assertTrue(self._refused(content=content, pinned=pinned))

    def test_a_held_version_is_refused_even_when_its_own_change_was_rehearsed(self) -> None:
        rehearsed = str(_vars()["control_plane_rehearsed_sign_in_digest"])
        self.assertTrue(self._refused(content=f"{rehearsed}\n", pinned=rehearsed))

    def test_no_marker_refuses_nothing(self) -> None:
        self.assertFalse(self._refused(content=None, pinned=DIGEST_OLD))

    # --- what is written, before anything is delivered ---

    def test_the_running_version_is_added_and_no_listed_line_is_dropped(self) -> None:
        self.assertEqual(self._additions([], DIGEST_OLD), [DIGEST_OLD])
        self.assertEqual(self._additions([DIGEST_OLD], DIGEST_NEW), [DIGEST_OLD, DIGEST_NEW])
        self.assertEqual(
            self._additions([DIGEST_OLD, DIGEST_NEW], DIGEST_NEW),
            [DIGEST_OLD, DIGEST_NEW],
        )
        self.assertEqual(self._additions([DIGEST_OLD], DIGEST_OLD), [DIGEST_OLD])
        self.assertEqual(self._additions([DIGEST_OLD], ""), [DIGEST_OLD])

    def _before(self, *, exists: bool, content: str | None) -> tuple[bool, str]:
        """The snapshot of the list before this run, as the role's own set_fact renders it."""
        stat = {"stat": {"exists": exists}}
        slurped = (
            {} if content is None else {"content": base64.b64encode(content.encode()).decode()}
        )
        present = _render(
            _fact(self.snapshot, "control_plane_hold_marker_before_present"),
            control_plane_hold_marker_stat=stat,
            control_plane_hold_marker_content=slurped,
        )
        text = _render_raw(
            _fact(self.snapshot, "control_plane_hold_marker_before_text"),
            control_plane_hold_marker_content=slurped,
        )
        return present == "True", text

    def _restore(self, *, changed: bool, candidate: bool, state: str) -> bool:
        return _true(
            self.restore_expression,
            control_plane_hold_marker_write={"changed": changed},
            control_plane_undo_candidate=candidate,
            control_plane_zitadel_start_state=state,
        )

    def _put_back(self, before_text: str) -> str:
        return _render_raw(
            _value(self.rescue[PUT_BACK], "ansible.builtin.copy", "content"),
            control_plane_hold_marker_before_text=before_text,
        )

    def test_the_marker_file_holds_one_digest_per_line(self) -> None:
        write = self.top[WRITE_MARKER]
        content = _value(write, "ansible.builtin.copy", "content")
        newline = _vars()["control_plane_newline"]
        self.assertEqual(newline, "\n")
        rendered = _render_raw(
            content,
            control_plane_hold_marker_additions=[DIGEST_OLD, DIGEST_NEW],
            control_plane_newline=newline,
        )
        self.assertEqual(rendered.splitlines(), [DIGEST_OLD, DIGEST_NEW])
        self.assertEqual(
            _render(
                content,
                control_plane_hold_marker_additions=[DIGEST_OLD],
                control_plane_newline=newline,
            ),
            DIGEST_OLD,
        )

    def test_the_write_comes_after_the_copy_and_before_the_first_compose_delivery(self) -> None:
        names = [str(task.get("name")) for task in _tasks(TASKS)]
        self.assertLess(names.index(INCLUDE_COPY), names.index(MARKER_DIR))
        self.assertLess(names.index(MARKER_DIR), names.index(WRITE_MARKER))
        self.assertLess(names.index(WRITE_MARKER), names.index(DELIVER_COMPOSE))
        self.assertNotIn(WRITE_MARKER, [str(task.get("name")) for task in self.main_block])
        self.assertNotIn(WRITE_MARKER, [str(task.get("name")) for task in self.copy_tasks])

    def test_the_write_is_made_only_for_a_version_change_with_a_proof_and_the_switch_off(
        self,
    ) -> None:
        write = self.top[WRITE_MARKER]
        ok = {
            "control_plane_version_copy_needed": True,
            "ansible_check_mode": False,
            "control_plane_previous_version_proven_on_changed_database": False,
            "control_plane_version_copy_stamp": "20261222T190000Z",
            "control_plane_hold_marker_additions": [DIGEST_OLD],
        }
        self.assertTrue(_when_true(write, **ok))
        self.assertFalse(_when_true(write, **{**ok, "control_plane_hold_marker_additions": []}))
        self.assertFalse(_when_true(write, **{**ok, "control_plane_version_copy_needed": False}))
        self.assertFalse(_when_true(write, **{**ok, "ansible_check_mode": True}))
        proven = {**ok, "control_plane_previous_version_proven_on_changed_database": True}
        self.assertFalse(_when_true(write, **proven))
        self.assertFalse(_when_true(write, **{**ok, "control_plane_version_copy_stamp": ""}))

    def test_the_directory_of_the_marker_is_made_before_it_is_written(self) -> None:
        directory = self.top[MARKER_DIR]
        self.assertEqual(_value(directory, "ansible.builtin.file", "state"), "directory")

    # --- what the list was before this run, and putting it back exactly ---

    def test_the_list_before_this_run_is_kept_exactly_or_its_absence_is(self) -> None:
        self.assertEqual(
            self._before(exists=True, content=f"{DIGEST_OLD}\n"), (True, f"{DIGEST_OLD}\n")
        )
        self.assertEqual(self._before(exists=False, content=None), (False, ""))

    def test_a_first_hold_that_never_started_leaves_no_file(self) -> None:
        present, _text = self._before(exists=False, content=None)
        self.assertFalse(present)
        self.assertTrue(self._restore(changed=True, candidate=True, state="never"))
        remove = self.rescue[REMOVE_NEW]
        self.assertEqual(_value(remove, "ansible.builtin.file", "state"), "absent")
        self.assertEqual(
            _value(remove, "ansible.builtin.file", "path"),
            "{{ control_plane_version_hold_marker }}",
        )
        restore_flag = {
            "control_plane_hold_marker_restore": True,
            "control_plane_hold_marker_before_present": False,
        }
        self.assertTrue(_when_true(remove, **restore_flag))
        self.assertFalse(_when_true(self.rescue[PUT_BACK], **restore_flag))

    def test_a_failure_between_the_write_and_the_block_keeps_the_hold(self) -> None:
        # Nothing between the write and the delivery block has a rescue, so no undo runs. The new
        # compose file may already be on disk, so the list keeps the running version.
        tasks = _tasks(TASKS)
        names = [str(task.get("name")) for task in tasks]
        between = tasks[names.index(WRITE_MARKER) + 1 : names.index(DELIVERY_BLOCK)]
        self.assertIn(DELIVER_COMPOSE, [str(task.get("name")) for task in between])
        self.assertFalse(any("rescue" in task for task in between))
        self.assertFalse(self._restore(changed=True, candidate=False, state="never"))
        self.assertEqual(self._additions([], DIGEST_OLD), [DIGEST_OLD])

    def test_the_list_goes_back_only_after_the_earlier_compose_files_are_back_in_place(
        self,
    ) -> None:
        names = [str(task.get("name")) for task in self.rescue_tasks]
        self.assertLess(names.index(KEPT_BACK), names.index(PUT_BACK))
        self.assertLess(names.index(KEPT_BACK), names.index(REMOVE_NEW))

    def test_the_restore_is_made_only_when_the_new_version_never_started(self) -> None:
        cases: tuple[tuple[str, bool, bool, str, bool], ...] = (
            ("write not made", False, True, "never", False),
            ("no start, so the compose file may be on disk", True, False, "never", False),
            ("the new version is seen running", True, True, "started", False),
            ("the new version never started", True, True, "never", True),
            ("state unknown: kept", True, True, "unknown", False),
        )
        for label, changed, candidate, state, expected in cases:
            with self.subTest(label):
                self.assertIs(
                    self._restore(changed=changed, candidate=candidate, state=state),
                    expected,
                )

    def test_the_high_case_a_revert_to_the_old_pin_is_refused_after_a_newer_pin_never_started(
        self,
    ) -> None:
        # Step 1: the new version (NEW1) is held. No list was there before; the old version (OLD)
        # was running. NEW1's start reached the database, so the list stays as the write left it.
        self.assertEqual(self._additions([], DIGEST_OLD), [DIGEST_OLD])
        self.assertFalse(self._restore(changed=True, candidate=True, state="started"))
        self.assertTrue(self._refused(content=f"{DIGEST_OLD}\n", pinned=DIGEST_OLD))
        # Step 2: a newer pin (NEW2) is applied. The list before this run is [OLD]; NEW1 is running.
        # The write adds NEW1, so the list is [OLD, NEW1], and NEW2's container never starts.
        before_present, before_text = self._before(exists=True, content=f"{DIGEST_OLD}\n")
        self.assertTrue(before_present)
        self.assertEqual(
            self._additions(self._listed(f"{DIGEST_OLD}\n"), DIGEST_NEW), [DIGEST_OLD, DIGEST_NEW]
        )
        self.assertTrue(self._restore(changed=True, candidate=True, state="never"))
        # The list goes back to exactly [OLD], and a revert to OLD is refused, not allowed.
        restored = self._put_back(before_text)
        self.assertEqual(restored, f"{DIGEST_OLD}\n")
        self.assertTrue(self._refused(content=restored, pinned=DIGEST_OLD))

    # --- what the run says when the previous version was started again by itself ---

    def test_an_automatic_way_back_names_the_versions_the_copy_and_the_restore(self) -> None:
        message = _value(self.rescue[REFUSE_UNDONE], "ansible.builtin.fail", "msg")
        change: dict[str, object] = {
            "control_plane_stack_start_failed": True,
            "control_plane_start_units": True,
            "control_plane_stack_restart": {"rc": 0},
            "control_plane_version_copy_needed": True,
            "control_plane_zitadel_running_digest": DIGEST_OLD,
            "control_plane_zitadel_pinned_digest": DIGEST_NEW,
            "control_plane_version_copy_stamp": "20261222T190000Z",
        }
        said = _render(message, **change)
        for part in (DIGEST_OLD, DIGEST_NEW, "20261222T190000Z", "restore in the private runbook"):
            self.assertIn(part, said)
        no_change = _render(message, **{**change, "control_plane_version_copy_needed": False})
        self.assertNotIn("sign-in service", no_change)

    # --- the undo's removal of the list, replaced by the restore above ---

    # --- clearing, after the new version has started healthy ---

    def test_the_marker_is_cleared_when_the_wrapper_exits_clean_for_any_pin(self) -> None:
        clear = self.main[CLEAR_MARKER]
        self.assertEqual(_value(clear, "ansible.builtin.file", "state"), "absent")
        self.assertEqual(
            _value(clear, "ansible.builtin.file", "path"),
            "{{ control_plane_version_hold_marker }}",
        )
        started = {
            "control_plane_start_units": True,
            "ansible_check_mode": False,
            "control_plane_wrapper_start": {"rc": 0},
        }
        self.assertTrue(_when_true(clear, **started))
        self.assertFalse(_when_true(clear, **{**started, "control_plane_wrapper_start": {"rc": 1}}))
        self.assertFalse(_when_true(clear, **{**started, "ansible_check_mode": True}))
        self.assertFalse(_when_true(clear, **{**started, "control_plane_start_units": False}))

    def test_the_clear_runs_after_the_stack_unit_is_seen_active(self) -> None:
        names = [str(task.get("name")) for task in self.main_block]
        self.assertLess(names.index(STACK_ACTIVE), names.index(CLEAR_MARKER))

    # --- the refusal's message and the path ---

    def test_the_refusal_says_plainly_what_to_do_and_that_the_runbook_clears_the_hold(self) -> None:
        message = str(_value(self.copy[REFUSE_HELD], "ansible.builtin.assert", "fail_msg"))
        self.assertTrue(message.lstrip().startswith("control_plane[version-held]"))
        literal = re.sub(r"\{\{.*?\}\}", "", message, flags=re.S)
        self.assertIn("Nothing was delivered", literal)
        self.assertIn("restore", literal)
        self.assertIn("the private runbook clears this hold", literal)
        self.assertIn(
            "If the held version's container never started, the private runbook clears the hold "
            "without a restore.",
            literal,
        )
        self.assertNotIn("/", literal)
        self.assertNotIn("docker", literal)

    def test_the_marker_path_is_a_constant_in_the_role_vars(self) -> None:
        self.assertEqual(
            _vars()["control_plane_version_hold_marker"],
            "/var/lib/branchleft/control-plane/version-hold",
        )


if __name__ == "__main__":
    unittest.main()
