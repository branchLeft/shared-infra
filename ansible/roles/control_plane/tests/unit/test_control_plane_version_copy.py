"""Unit tests for the copy taken before a sign-in service version change,
the undo after a failed start, and the hold that stops an older pin on a changed database.

tasks/_version_copy.yml, tasks/_version_undo.yml, tasks/main.yml and vars/main.yml are read as
YAML, and every expression in them is rendered by ansible-core's own templating (Templar) with
the role's filters, the way the playbook renders it. No backslash is written or halved by hand
here: a test that renders a regex differently from the playbook would pass while the role is
broken. Nothing here starts a container, a unit or a program.
"""

import ast
import re
import unittest
from collections.abc import Mapping
from pathlib import Path
from typing import Any, cast

from ansible.parsing.dataloader import DataLoader  # type: ignore[import-untyped]
from ansible.template import Templar, trust_as_template  # type: ignore[import-untyped]
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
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
HOLD_MARKER = "Record the version hold, so a later apply refuses a pin other than the held version"
REFUSE_HELD = "Refuse a sign-in version change while the version hold stands for another pin"
CLEAR_MARKER = "Clear the version hold once the held version has started healthy"
LOOK_MARKER = "Look at the version hold marker before anything is delivered"
READ_MARKER = "Read the held version from the version hold marker"
STACK_ACTIVE = "Refuse a stack unit that is not active after the deploy"

DIGEST_OLD = "sha256:" + "a" * 64
DIGEST_NEW = "sha256:" + "b" * 64
UTC = "2026-12-22T19:30:00"


def _load(path: Path) -> object:
    return YAML(typ="safe").load(path.read_text(encoding="utf-8"))


def _tasks(path: Path) -> list[dict[str, Any]]:
    loaded = _load(path)
    if not isinstance(loaded, list):
        message = f"{path.name} is not a list of tasks"
        raise TypeError(message)
    return [task for task in loaded if isinstance(task, dict)]


def _by_name(tasks: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {str(task.get("name")): task for task in tasks}


def _vars() -> dict[str, Any]:
    loaded = _load(VARS)
    if not isinstance(loaded, dict):
        message = "vars/main.yml is not a mapping"
        raise TypeError(message)
    return cast(dict[str, Any], loaded)


def _render(template: object, **context: object) -> str:
    """Render a playbook expression with ansible-core's own templating, as a trusted template."""
    templar = Templar(loader=DataLoader(), variables=dict(context))
    return str(templar.template(trust_as_template(str(template)))).strip()


def _true(template: object, **context: object) -> bool:
    return _render(template, **context) == "True"


def _when_true(task: Mapping[str, Any], **context: object) -> bool:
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


def _fact(task: Mapping[str, Any], name: str) -> str:
    facts = task.get("ansible.builtin.set_fact")
    if not isinstance(facts, Mapping):
        message = f"{task.get('name')!r} sets no facts"
        raise TypeError(message)
    return str(facts[name])


def _stdout(*lines: str) -> dict[str, Any]:
    return {"rc": 0, "stdout": "\n".join(lines), "stdout_lines": list(lines)}


class IncludeOrderTests(unittest.TestCase):
    def test_the_copy_is_included_immediately_before_the_first_stack_file_is_delivered(
        self,
    ) -> None:
        names = [str(task.get("name")) for task in _tasks(TASKS)]
        deliver = names.index(DELIVER_COMPOSE)
        self.assertEqual(names[deliver - 1], INCLUDE_COPY)
        include = _tasks(TASKS)[deliver - 1]
        self.assertEqual(include["ansible.builtin.include_tasks"], "_version_copy.yml")

    def test_the_undo_is_held_first_in_the_rescue_and_before_the_put_back(self) -> None:
        block = _by_name(_tasks(TASKS))[DELIVERY_BLOCK]
        rescue = _by_name(block["rescue"])
        names = [str(task.get("name")) for task in block["rescue"]]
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
        that = str(refuse["ansible.builtin.assert"]["that"][0])
        self.assertIn("selectattr('stat.exists')", that)
        self.assertIn("== 2", that)
        message = str(refuse["ansible.builtin.assert"]["fail_msg"])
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
        message = str(self.copy[PLAN_LINE]["ansible.builtin.debug"]["msg"])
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
            start["ansible.builtin.command"]["argv"],
            ["systemctl", "start", "{{ control_plane_backup_unit }}"],
        )


class FailedCopyStopsTests(unittest.TestCase):
    """A copy that fails stops the apply before anything is delivered."""

    def setUp(self) -> None:
        self.tasks = _tasks(COPY)

    def _stop_present(self, tasks: list[dict[str, Any]]) -> bool:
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
        that = str(stop["ansible.builtin.assert"]["that"][0])
        self.assertTrue(_true("{{ " + that + " }}", control_plane_version_copy_run={"rc": 0}))
        self.assertFalse(_true("{{ " + that + " }}", control_plane_version_copy_run={"rc": 1}))

    def test_the_failure_message_names_the_exit_status_and_says_nothing_was_delivered(self) -> None:
        message = str(_by_name(self.tasks)[STOP_FAILED]["ansible.builtin.assert"]["fail_msg"])
        self.assertIn("exited {{ control_plane_version_copy_run.rc }}", message)
        self.assertIn("{{ control_plane_version_copy_status.stdout", message)
        self.assertIn("Nothing was delivered", message)
        self.assertIn("the stack still runs the version it ran", message)

    def test_a_copy_with_no_new_proof_stops_before_anything_is_delivered(self) -> None:
        unproven = _by_name(self.tasks)[STOP_UNPROVEN]
        self.assertIn(
            "control_plane_version_copy_stamp | length > 0",
            unproven["ansible.builtin.assert"]["that"],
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
        self, *, candidate: bool, ids: dict[str, Any], inspect: dict[str, Any] | None
    ) -> str:
        inspect_context = inspect or {}
        # The rows are the role's own expression, rendered by ansible-core on the inspection output.
        rows = ast.literal_eval(
            _render(self.rows, control_plane_undo_inspect=inspect_context)
        )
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

    def test_the_switch_is_off_today(self) -> None:
        self.assertIs(_vars()["control_plane_previous_version_proven_on_changed_database"], False)

    def test_the_held_branch_stops_the_container_by_name_and_fails_without_commands_or_paths(
        self,
    ) -> None:
        stop = self.undo[STOP_SIGN_IN]
        self.assertEqual(
            stop["ansible.builtin.command"]["argv"],
            ["docker", "stop", "{{ control_plane_zitadel_container }}"],
        )
        self.assertIs(stop.get("failed_when"), False)
        fail = self.undo[FAIL_HELD]
        message = str(fail["ansible.builtin.fail"]["msg"])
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
        message = str(self.undo[FAIL_HELD]["ansible.builtin.fail"]["msg"])
        self.assertNotIn("the new sign-in service version did not start", message)
        self.assertIn("the stack did not start on the new sign-in service version", message)
        self.assertIn("own log decides whether a restore is needed", message)

    def test_the_sign_in_version_is_a_literal_pin_the_deploy_wrapper_cannot_put_back(self) -> None:
        # The wrapper rolls back by rewriting IMAGE. A sign-in service that read it would start
        # on its previous version there, before this role's rescue runs.
        compose = cast(dict[str, Any], _load(COMPOSE))
        image = str(compose["services"][_vars()["control_plane_zitadel_service"]]["image"])
        self.assertRegex(image, r"^ghcr\.io/zitadel/zitadel:v[0-9.]+@sha256:[0-9a-f]{64}$")
        self.assertNotIn("$", image)


class VersionHoldTests(unittest.TestCase):
    """A held start leaves a marker. While the marker names another pin, a later apply stops before
    anything is delivered, so an older pin is never started on the changed database. The marker is
    cleared once the held version has started healthy."""

    def setUp(self) -> None:
        self.undo = _by_name(_tasks(UNDO))
        self.copy = _by_name(_tasks(COPY))
        self.main_block = _by_name(_tasks(TASKS))[DELIVERY_BLOCK]["block"]
        self.main = _by_name(self.main_block)
        self.proven = _vars()["control_plane_previous_version_proven_on_changed_database"]

    def test_the_hold_writes_the_marker_with_the_held_pin_before_it_fails(self) -> None:
        names = [str(task.get("name")) for task in _tasks(UNDO)]
        self.assertIn(HOLD_MARKER, names)
        self.assertLess(names.index(HOLD_MARKER), names.index(FAIL_HELD))
        marker = self.undo[HOLD_MARKER]
        self.assertEqual(
            _value(marker, "ansible.builtin.copy", "dest"),
            "{{ control_plane_version_hold_marker }}",
        )
        self.assertEqual(
            _value(marker, "ansible.builtin.copy", "content"),
            "{{ control_plane_zitadel_pinned_digest }}",
        )
        self.assertTrue(
            _when_true(marker, control_plane_undo_held=True)
        )
        self.assertFalse(
            _when_true(marker, control_plane_undo_held=False)
        )

    def test_the_marker_path_is_a_constant_in_the_role_vars(self) -> None:
        self.assertEqual(
            _vars()["control_plane_version_hold_marker"],
            "/var/lib/branchleft/control-plane/version-hold",
        )

    def test_the_marker_is_read_before_anything_is_delivered(self) -> None:
        names = [str(task.get("name")) for task in _tasks(COPY)]
        self.assertIn(LOOK_MARKER, names)
        self.assertIn(READ_MARKER, names)
        self.assertLess(names.index(READ_MARKER), names.index(REFUSE_HELD))
        include = _by_name(_tasks(TASKS))[INCLUDE_COPY]
        self.assertEqual(include["ansible.builtin.include_tasks"], "_version_copy.yml")

    def _refused(self, *, exists: bool, held: str, pinned: str, proven: bool) -> bool:
        refuse = self.copy[REFUSE_HELD]
        that = refuse["ansible.builtin.assert"]["that"]
        expression = str(that[0]) if isinstance(that, list) else str(that)
        return not _true(
            "{{ " + expression + " }}",
            control_plane_hold_marker_stat={"stat": {"exists": exists}},
            control_plane_hold_marker_digest=held,
            control_plane_zitadel_pinned_digest=pinned,
            control_plane_previous_version_proven_on_changed_database=proven,
        )

    def test_a_marker_for_another_pin_refuses_an_apply(self) -> None:
        self.assertTrue(
            self._refused(exists=True, held=DIGEST_NEW, pinned=DIGEST_OLD, proven=self.proven)
        )

    def test_the_held_pin_itself_is_applied_as_before(self) -> None:
        self.assertFalse(
            self._refused(exists=True, held=DIGEST_NEW, pinned=DIGEST_NEW, proven=self.proven)
        )

    def test_no_marker_refuses_nothing(self) -> None:
        self.assertFalse(
            self._refused(exists=False, held="", pinned=DIGEST_OLD, proven=self.proven)
        )

    def test_the_proven_switch_lets_an_older_pin_through(self) -> None:
        self.assertFalse(
            self._refused(exists=True, held=DIGEST_NEW, pinned=DIGEST_OLD, proven=True)
        )

    def test_a_marker_with_no_readable_digest_refuses_any_pin(self) -> None:
        self.assertTrue(
            self._refused(exists=True, held="", pinned=DIGEST_NEW, proven=self.proven)
        )

    def test_the_refusal_says_plainly_what_to_do_and_names_no_path_or_command(self) -> None:
        refuse = self.copy[REFUSE_HELD]
        message = str(refuse["ansible.builtin.assert"]["fail_msg"])
        self.assertTrue(message.lstrip().startswith("control_plane[version-held]"))
        literal = re.sub(r"\{\{.*?\}\}", "", message, flags=re.S)
        self.assertIn("Nothing was delivered", literal)
        self.assertIn("restore", literal)
        self.assertNotIn("/", literal)
        self.assertNotIn("docker", literal)

    def test_the_marker_is_cleared_only_after_the_held_version_has_started_healthy(self) -> None:
        clear = self.main[CLEAR_MARKER]
        self.assertEqual(
            _value(clear, "ansible.builtin.file", "state"), "absent"
        )
        self.assertEqual(
            _value(clear, "ansible.builtin.file", "path"),
            "{{ control_plane_version_hold_marker }}",
        )
        started = {
            "control_plane_start_units": True,
            "ansible_check_mode": False,
            "control_plane_wrapper_start": {"rc": 0},
            "control_plane_hold_marker_digest": DIGEST_NEW,
            "control_plane_zitadel_pinned_digest": DIGEST_NEW,
        }
        self.assertTrue(_when_true(clear, **started))
        self.assertFalse(_when_true(clear, **{**started, "control_plane_wrapper_start": {"rc": 1}}))
        self.assertFalse(
            _when_true(clear, **{**started, "control_plane_hold_marker_digest": DIGEST_OLD})
        )
        self.assertFalse(_when_true(clear, **{**started, "ansible_check_mode": True}))

    def test_the_clear_runs_after_the_stack_unit_is_seen_active(self) -> None:
        names = [str(task.get("name")) for task in self.main_block]
        self.assertLess(names.index(STACK_ACTIVE), names.index(CLEAR_MARKER))


if __name__ == "__main__":
    unittest.main()
