"""Unit tests for the identity reconciler's task file and its place in the role.

The reconciler runs in the gated apply, with the sign-in service's token as a mounted file it reads
itself. These tests read tasks/_identity.yml and fail when the rules that keep that safe are lost:
the token is never read, passed or printed; drift and failure skip the install of the identifiers
and are recorded so the run ends red after the other roles; a plan runs nothing; a changed
identifiers file restarts the portal and the console and nothing else does; and the one include sits
where the stack is up and Nextcloud is not yet compared. The scenario `identity` proves the same by
running the role.
"""

import json
import re
import subprocess
import sys
import unittest
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

import jinja2
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
ROLES = ROLE.parent
IDENTITY = ROLE / "tasks" / "_identity.yml"
MAIN = ROLE / "tasks" / "main.yml"

RUN = "Run the identity reconciler against the sign-in service on this host"
DRIFT = "Refuse drift between the sign-in service and the committed configuration"
FAILED = "Refuse a reconciler run that did not end clean"
INSTALL = "Install the identifiers the stack reads"
RESTART = "Restart the portal and the console on the identifiers, only when the file changed"
STARTED_PORTAL = "Read the start time of the portal (read only)"
STARTED_CONSOLE = "Read the start time of the console (read only)"
DUE = "Decide whether the portal or the console started before the identifiers file last changed"
TENANTS = "Refuse identifiers that would drop a tenant the installed identifiers name"
RECORD = "Record that the identity step did not complete, so the run ends red after the other roles"
INCLUDE = "Run the identity reconciler"
ENABLED = "control_plane_identity_enabled | ansible.builtin.bool"
OUTER_WHEN = (
    "control_plane_identity_enabled | ansible.builtin.bool"
    " or control_plane_identity_check_supported | ansible.builtin.bool"
)
HOST_REFUSAL = "Refuse the identity configuration when a hostname is empty or not a hostname"
SAY_PLAN = "Say that a plan does not run the identity reconciler"
STAT = "Look at the service account's token and its directory"
CHECK_CODE = "Show the identity check's exit code and what it means, when the switch is off"
UNREAD = "Say that the identity list could not be read, in a run that does not enable the step"
COMPARE = "Record Nextcloud after the deploy and fail if it changed"
ISOLATION = "Apply the isolation policy when its reconciler or its unit changed"
CHECK_BLOCK = (
    "Check the identity configuration against the sign-in service, read-only, on a supported image"
)
CHECK_RUN = "Run the identity reconciler's --check on the configuration it reads on stdin"
CHECK_SHOW = "Show what the identity check finds for each object"
CHECK_DRIFT = "Refuse a plan that finds drift or an object the reconciler would create"
CHECK_FAILED = "Refuse a plan whose identity check did not run clean"
CHECK_GATE = "Check the identity configuration only when its image is on the host"
CHECK_IMAGE = "Look for the check image on this host"
CHECK_IMAGE_SKIP = "Say that the check is skipped because its image is not on the host"
APPLY_BLOCK = (
    "Reconcile the identity configuration, then clear the scratch directory and the run's output"
)
PAT_REFUSAL = (
    "Refuse a service account token that is absent, a link, not the image user's, or open to others"
)
PAT_LOOK = "Look at the service account's token as the sign-in service left it"
PAT_CLOSE = "Close the service account's token to every account but the image user's"
CHECK_FORGET = "Remove what an earlier run's identity check found"
CHECK_LEAVE = "Leave what the identity check found for host-look, as kinds alone"
CHECK_WHEN = (
    "(control_plane_identity_check_supported | ansible.builtin.bool"
    " and (ansible_check_mode or not control_plane_identity_enabled | ansible.builtin.bool))"
    " or control_plane_identity_enabled | ansible.builtin.bool"
)
PLAN_ON = "control_plane_identity_enabled | ansible.builtin.bool and ansible_check_mode"
CHECK_PRE = "Refuse an apply whose identity pre-check does not read clean"
APPLY_WHEN = "not ansible_check_mode and control_plane_identity_enabled | ansible.builtin.bool"
PRE_CHECKS_WHEN = (
    "not ansible_check_mode or control_plane_identity_check_supported | ansible.builtin.bool"
    " or control_plane_identity_enabled | ansible.builtin.bool"
)
# The outcome record: one small file the look reads. Its writes report no change and never change
# how the step ends, so they are quiet too.
REMOVE_RECORD = "Remove the identity outcome record an earlier run left"
WRITE_RUNNING = "Write the identity outcome record as running, before anything can fail"
WRITE_CLEAN = "Write the identity outcome record as clean"
WRITE_FAILED = "Write the identity outcome record of the failed task"
KEEP_KINDS = "Keep the kinds and the exit code of the reconciler's run, for the outcome record"
RESET = "Reset the outcome facts of this run, before anything can fail"
RECORD_WRITES = (REMOVE_RECORD, WRITE_RUNNING, WRITE_CLEAN, WRITE_FAILED)

# The tasks that make and remove the scratch directory report no change, because it is not state of
# the host. The plan's check run reads the instance and changes nothing, so it reports no change
# either, and nor does the file that says what the check found. No other task of the file may.
QUIET = {
    "Make the scratch directory for the reconciler's configuration and outputs",
    "Write the reconciler's configuration",
    "Remove the scratch directory",
    CHECK_RUN,
    CHECK_IMAGE,
    *RECORD_WRITES,
    STARTED_PORTAL,
    STARTED_CONSOLE,
    CHECK_FORGET,
    CHECK_LEAVE,
}


def _load(path: Path) -> object:
    loaded: object = YAML(typ="safe").load(path.read_text(encoding="utf-8"))
    return loaded


def _tasks(path: Path) -> list[dict[str, object]]:
    loaded = _load(path)
    if not isinstance(loaded, list):
        message = f"{path.name} is not a list of tasks"
        raise TypeError(message)
    return [task for task in loaded if isinstance(task, dict)]


def _flat(tasks: list[dict[str, object]]) -> list[dict[str, object]]:
    """Return the tasks and every task nested in a block, rescue or always, in file order."""
    flat: list[dict[str, object]] = []
    for task in tasks:
        flat.append(task)
        for key in ("block", "rescue", "always"):
            nested = task.get(key)
            if isinstance(nested, list):
                flat.extend(_flat([item for item in nested if isinstance(item, dict)]))
    return flat


def _section(task: Mapping[str, object], key: str) -> Mapping[str, object]:
    """Return a task's module arguments.

    Raises:
        TypeError: the task has no mapping under that key.
    """
    section = task.get(key)
    if not isinstance(section, Mapping):
        message = f"{task.get('name')} has no {key} mapping"
        raise TypeError(message)
    return section


def _by_name() -> dict[str, dict[str, object]]:
    return {str(task.get("name")): task for task in _flat(_tasks(IDENTITY))}


def _vars() -> Mapping[str, object]:
    """Return the constants the file's outer block defines.

    Raises:
        TypeError: the block holds no vars.
    """
    outer = _tasks(IDENTITY)[0]
    block_vars = outer.get("vars")
    if not isinstance(block_vars, Mapping):
        message = "the outer block holds no vars"
        raise TypeError(message)
    return block_vars


def _text() -> str:
    return IDENTITY.read_text(encoding="utf-8")


def _pattern(name: str) -> re.Pattern[str]:
    return re.compile(str(_vars()[name]))


class PlacementTests(unittest.TestCase):
    def test_main_includes_the_file_once_between_the_policy_and_the_nextcloud_comparison(
        self,
    ) -> None:
        names = [str(task.get("name")) for task in _tasks(MAIN)]
        self.assertEqual(names.count(INCLUDE), 1)
        imports = [
            task
            for task in _tasks(MAIN)
            if task.get("ansible.builtin.import_tasks") == "_identity.yml"
        ]
        self.assertEqual(len(imports), 1, "the file must be imported exactly once")
        position = names.index(INCLUDE)
        self.assertGreater(position, names.index(ISOLATION))
        self.assertEqual(position + 1, names.index(COMPARE))

    def test_the_include_carries_no_tag_so_a_step_request_never_runs_it(self) -> None:
        include = next(task for task in _tasks(MAIN) if task.get("name") == INCLUDE)
        self.assertNotIn("tags", include)

    def test_the_switch_is_off_by_default_and_documented(self) -> None:
        defaults = _load(ROLE / "defaults" / "main.yml")
        self.assertIsInstance(defaults, Mapping)
        assert isinstance(defaults, Mapping)  # noqa: S101 - narrows the type for mypy
        self.assertIs(defaults["control_plane_identity_enabled"], False)
        specs = _load(ROLE / "meta" / "argument_specs.yml")
        assert isinstance(specs, Mapping)  # noqa: S101
        option = specs["argument_specs"]["main"]["options"]["control_plane_identity_enabled"]
        self.assertEqual(option["type"], "bool")
        self.assertIs(option["default"], False)

    def test_the_whole_file_runs_when_enabled_or_when_the_check_is_supported(self) -> None:
        self.assertEqual(_tasks(IDENTITY)[0].get("when"), OUTER_WHEN)


class TokenTests(unittest.TestCase):
    """The service account's token is a file the reconciler reads; this role never does."""

    def test_the_run_task_mounts_the_token_file_read_only_and_names_its_path_alone(self) -> None:
        run = str(_by_name()[RUN]["ansible.builtin.command"])
        self.assertIn("control_plane_identity_pat_file ~ ':/state/reconciler.pat:ro'", run)
        self.assertIn("'ZITADEL_TOKEN_FILE=/state/reconciler.pat'", run)
        self.assertNotIn("ZITADEL_TOKEN=", run)

    def test_the_run_task_hides_its_result_and_prints_only_status_lines(self) -> None:
        run = _by_name()[RUN]
        self.assertIs(run.get("no_log"), True)
        self.assertIs(run.get("failed_when"), False)
        shown = str(_by_name()["Show what the reconciler did to each object"])
        self.assertIn("control_plane_identity_status_lines", shown)
        self.assertNotIn("stdout", shown)
        self.assertNotIn("stderr", shown)

    def test_no_task_reads_the_token_or_the_reconciler_output_into_a_variable(self) -> None:
        text = _text()
        for needle in ("lookup(", "ansible.builtin.shell", "ansible.builtin.raw"):
            self.assertNotIn(needle, text)
        # The only file this role reads is the identifiers file, before and after the run, for
        # its tenant list. Never the token or the reconciler's output.
        slurps = [task for task in _flat(_tasks(IDENTITY)) if "ansible.builtin.slurp" in task]
        self.assertEqual(len(slurps), 2)
        for task in slurps:
            source = str(task["ansible.builtin.slurp"])
            self.assertTrue(
                "control_plane_identity_outputs_file" in source
                or source.endswith("/outputs.json'}"),
                source,
            )
            self.assertNotIn("pat_file", source)
            self.assertNotIn("password", source)
            self.assertIs(task.get("no_log"), True, task.get("name"))
        for task in _flat(_tasks(IDENTITY)):
            if "ansible.builtin.stat" in task:
                stat = task["ansible.builtin.stat"]
                self.assertIsInstance(stat, Mapping)
                assert isinstance(stat, Mapping)  # noqa: S101
                self.assertIs(stat.get("get_checksum"), False, task.get("name"))

    def test_the_run_output_is_emptied_from_memory_in_the_always_section(self) -> None:
        outer = _tasks(IDENTITY)[0]["block"]
        assert isinstance(outer, list)  # noqa: S101
        inner = next(task for task in outer if task.get("name", "").startswith("Reconcile"))
        always = [str(task.get("name")) for task in inner["always"]]
        self.assertIn("Empty the reconciler's output from memory", always)
        emptied = next(
            task for task in inner["always"] if task["name"].startswith("Empty the reconciler")
        )
        self.assertIs(emptied["no_log"], True)

    def test_the_container_runs_as_the_image_user_with_no_added_privilege(self) -> None:
        run = str(_by_name()[RUN]["ansible.builtin.command"])
        for needle in (
            "'--user', control_plane_identity_image_user",
            "'--cap-drop', 'ALL'",
            "'no-new-privileges:true'",
            "'--pull', 'never'",
            "'--memory', '256m'",
        ):
            self.assertIn(needle, run)

    def test_the_token_and_its_directory_must_be_closed_before_the_reconciler_runs(self) -> None:
        names = list(_by_name())
        refusal = (
            "Refuse a service account token that is absent, a link, "
            "not the image user's, or open to others"
        )
        self.assertLess(names.index(refusal), names.index(RUN))
        condition = str(_by_name()[refusal]["ansible.builtin.assert"])
        self.assertIn("== '0600'", condition)
        self.assertIn("== '0700'", condition)
        self.assertIn("isreg", condition)

    def test_the_token_is_only_ever_narrowed_and_only_from_the_mode_the_service_makes(self) -> None:
        by_name = _by_name()
        close = _section(by_name[PAT_CLOSE], "ansible.builtin.file")
        self.assertEqual(
            close,
            {
                "path": "{{ control_plane_identity_pat_file }}",
                "state": "file",
                "mode": "0600",
                "follow": False,
            },
        )
        names = list(by_name)
        self.assertLess(names.index(PAT_LOOK), names.index(PAT_CLOSE))
        self.assertLess(names.index(PAT_CLOSE), names.index(STAT))
        folder = {"exists": True, "isdir": True, "mode": "0700"}
        good = {"exists": True, "isreg": True, "uid": 1000, "mode": "0644"}
        cases: tuple[tuple[dict[str, object], dict[str, object], bool, bool], ...] = (
            (folder, good, False, True),
            (folder, good, True, False),
            (folder, {**good, "mode": "0600"}, False, False),
            (folder, {**good, "mode": "0666"}, False, False),
            (folder, {**good, "mode": "0640"}, False, False),
            (folder, {**good, "uid": 0}, False, False),
            (folder, {**good, "isreg": False}, False, False),
            (folder, {"exists": False}, False, False),
            ({**folder, "mode": "0755"}, good, False, False),
            ({**folder, "isdir": False}, good, False, False),
            ({"exists": False}, {"exists": False}, False, False),
        )
        conditions = by_name[PAT_CLOSE]["when"]
        assert isinstance(conditions, list)  # noqa: S101
        for directory, stat, plan, expected in cases:
            context = {
                "ansible_check_mode": plan,
                "control_plane_identity_pat_made": {
                    "results": [{"stat": directory}, {"stat": stat}]
                },
                "control_plane_identity_image_user": "1000:1000",
            }
            with self.subTest(directory=directory, stat=stat, plan=plan):
                self.assertIs(all(_holds(str(c), context) for c in conditions), expected)
        # No other task sets a mode, an owner or any content on the token.
        for task in _flat(_tasks(IDENTITY)):
            for module in ("ansible.builtin.file", "ansible.builtin.copy"):
                if module in task and task.get("name") != PAT_CLOSE:
                    self.assertNotIn("pat_", str(task[module]), task.get("name"))


class DriftAndFailureTests(unittest.TestCase):
    def test_drift_and_failure_are_refused_before_the_identifiers_are_installed(self) -> None:
        names = list(_by_name())
        self.assertLess(names.index(RUN), names.index(DRIFT))
        self.assertLess(names.index(DRIFT), names.index(FAILED))
        self.assertLess(names.index(FAILED), names.index(TENANTS))
        self.assertLess(names.index(TENANTS), names.index(INSTALL))

    def test_the_identifiers_are_installed_with_the_stated_owner_and_mode_and_then_only_restarts(
        self,
    ) -> None:
        inner = next(
            task
            for task in _flat(_tasks(IDENTITY))
            if str(task.get("name", "")).startswith("Reconcile the identity configuration")
        )
        block = inner["block"]
        assert isinstance(block, list)  # noqa: S101
        names = [task["name"] for task in block]
        # The clean outcome record is written after the restart, and is the last task of the apply.
        self.assertEqual([block[-2]["name"], block[-1]["name"]], [RESTART, WRITE_CLEAN])
        self.assertLess(names.index(INSTALL), names.index(STARTED_PORTAL))
        self.assertLess(names.index(STARTED_PORTAL), names.index(STARTED_CONSOLE))
        self.assertLess(names.index(STARTED_CONSOLE), names.index(DUE))
        self.assertLess(names.index(DUE), names.index(RESTART))
        install = next(task for task in block if task["name"] == INSTALL)["ansible.builtin.copy"]
        self.assertEqual(install["owner"], "root")
        self.assertEqual(str(install["group"]), "1000")
        self.assertEqual(install["mode"], "0640")
        self.assertIs(install["remote_src"], True)
        self.assertEqual(install["dest"], "{{ control_plane_identity_outputs_file }}")
        self.assertEqual(
            next(task for task in block if task["name"] == INSTALL)["register"],
            "control_plane_identity_installed",
        )

    def test_the_two_refusals_judge_the_drift_lines_and_the_exit_status(self) -> None:
        by_name = _by_name()
        drift = by_name[DRIFT]["ansible.builtin.assert"]
        failed = by_name[FAILED]["ansible.builtin.assert"]
        assert isinstance(drift, Mapping)  # noqa: S101
        assert isinstance(failed, Mapping)  # noqa: S101
        self.assertEqual(
            drift["that"],
            [
                "control_plane_identity_run.stdout_lines | default([]) "
                "| select('match', control_plane_identity_drift_pattern) | list | length == 0"
            ],
        )
        self.assertEqual(failed["that"], ["control_plane_identity_run.rc | default(-1) == 0"])

    def test_the_drift_refusal_names_its_code_and_has_no_no_log(self) -> None:
        drift = _by_name()[DRIFT]
        self.assertIn("control_plane[identity-drift]", str(drift["ansible.builtin.assert"]))
        self.assertNotIn("no_log", drift)
        self.assertIn("control_plane[identity-failed]", str(_by_name()[FAILED]))

    def test_the_patterns_read_the_reconcilers_lines_as_the_program_prints_them(self) -> None:
        status = _pattern("control_plane_identity_status_pattern")
        change = _pattern("control_plane_identity_change_pattern")
        drift = _pattern("control_plane_identity_drift_pattern")
        printed = [
            "created   organisation owner",
            "unchanged application portal",
            "updated   smtp provider",
            "drift     application portal (redirect URIs differ from the configured hostnames)",
        ]
        for line in printed:
            self.assertTrue(status.match(line), line)
        self.assertEqual([bool(change.match(line)) for line in printed], [True, False, True, False])
        self.assertEqual([bool(drift.match(line)) for line in printed], [False, False, False, True])

    def test_the_patterns_withhold_any_line_that_could_quote_a_token(self) -> None:
        status = _pattern("control_plane_identity_status_pattern")
        for line in (
            "request failed: 500 for Authorization: Bearer abc",
            "debug: token=abc",
            "Error: created",
            "    at fetch (node:internal)",
            "drift",
            "",
        ):
            self.assertFalse(status.match(line), line)

    def test_a_status_line_is_printed_as_its_status_kind_and_name_alone(self) -> None:
        detail = str(_vars()["control_plane_identity_detail_pattern"])
        for line, shown in (
            ("created   organisation owner", "created organisation owner"),
            (
                "drift     application portal (redirect URIs differ from the configured hostnames)",
                "drift application portal",
            ),
            (
                "updated   grant tenant-demo-tenant (roles: a, b, c)",
                "updated grant tenant-demo-tenant",
            ),
            ("unchanged application Staff console", "unchanged application Staff console"),
            ("unchanged application Staff console (detail)", "unchanged application Staff console"),
        ):
            self.assertEqual(re.sub(detail, r"\1 \2 \3", line), shown, line)
        lines = str(_vars()["control_plane_identity_status_lines"])
        self.assertIn("regex_replace', control_plane_identity_detail_pattern", lines)

    def test_only_the_scratch_tasks_report_no_change(self) -> None:
        quiet = {
            str(task["name"])
            for task in _flat(_tasks(IDENTITY))
            if task.get("changed_when") is False
        }
        self.assertEqual(quiet, QUIET)


class PlanTests(unittest.TestCase):
    def test_a_plan_runs_nothing_and_says_so(self) -> None:
        by_name = _by_name()
        says = by_name["Say that a plan does not run the identity reconciler"]
        self.assertEqual(
            says["when"],
            "ansible_check_mode and not control_plane_identity_check_supported"
            " | ansible.builtin.bool and not control_plane_identity_enabled | ansible.builtin.bool",
        )
        work = by_name[
            "Reconcile the identity configuration, then clear the scratch directory "
            "and the run's output"
        ]
        self.assertEqual(work["when"], APPLY_WHEN)

    def test_the_hostnames_are_refused_only_when_the_switch_is_on(self) -> None:
        refusal = _by_name()[
            "Refuse the identity configuration when a hostname is empty or not a hostname"
        ]
        self.assertEqual(refusal["when"], ENABLED)
        self.assertIn("control_plane[identity-hostname]", str(refusal["ansible.builtin.assert"]))


def _block_names(name: str) -> list[str]:
    """Return the names of the tasks in the block named `name`, in file order."""
    block = next(task for task in _flat(_tasks(IDENTITY)) if task.get("name") == name)
    nested = block["block"]
    assert isinstance(nested, list)  # noqa: S101
    return [str(task.get("name")) for task in _flat([t for t in nested if isinstance(t, dict)])]


class CheckPlanTests(unittest.TestCase):
    """A plan runs the reconciler's read-only --check on a supported image, reading its config on
    stdin, and writes nothing to the host. Without the switch a plan runs nothing."""

    def test_the_check_is_on_by_default_exactly_while_the_reconciler_is_off(self) -> None:
        defaults = _load(ROLE / "defaults" / "main.yml")
        assert isinstance(defaults, Mapping)  # noqa: S101
        default = str(defaults["control_plane_identity_check_supported"])
        self.assertEqual(
            default, "{{ not (control_plane_identity_enabled | ansible.builtin.bool) }}"
        )
        for enabled in (True, False):
            context = {"control_plane_identity_enabled": enabled}
            self.assertIs(_holds(default.strip("{} "), context), not enabled)
        specs = _load(ROLE / "meta" / "argument_specs.yml")
        assert isinstance(specs, Mapping)  # noqa: S101
        options = specs["argument_specs"]["main"]["options"]
        option = options["control_plane_identity_check_supported"]
        self.assertEqual(option["type"], "bool")
        self.assertNotIn("default", option)

    def test_the_check_block_runs_in_a_plan_with_the_reconciler_off_or_before_an_apply(
        self,
    ) -> None:
        block = next(task for task in _flat(_tasks(IDENTITY)) if task.get("name") == CHECK_BLOCK)
        # The folded YAML scalar keeps its line breaks; Jinja reads them as spaces.
        self.assertEqual(" ".join(str(block["when"]).split()), CHECK_WHEN)
        self.assertEqual(
            _block_names(CHECK_BLOCK),
            [
                CHECK_IMAGE,
                CHECK_IMAGE_SKIP,
                CHECK_GATE,
                CHECK_RUN,
                CHECK_SHOW,
                CHECK_CODE,
                CHECK_DRIFT,
                CHECK_FAILED,
                CHECK_PRE,
            ],
        )
        names = list(_by_name())
        self.assertLess(names.index(CHECK_BLOCK), names.index(RUN))

    def test_the_check_run_is_read_only_and_reads_its_configuration_on_stdin(self) -> None:
        check = _by_name()[CHECK_RUN]
        self.assertIs(check["check_mode"], False)
        self.assertIs(check["changed_when"], False)
        self.assertIs(check["failed_when"], False)
        self.assertIs(check["no_log"], True)
        command = _section(check, "ansible.builtin.command")
        self.assertEqual(
            command["stdin"],
            "{{ control_plane_identity_config | ansible.builtin.to_json(sort_keys=True) }}",
        )
        run = str(command)
        self.assertIn("'-i'", run)
        self.assertIn("'--check'", run)
        self.assertIn("'/dev/stdin'", run)
        self.assertIn("control_plane_identity_pat_file ~ ':/state/reconciler.pat:ro'", run)
        self.assertIn("'ZITADEL_TOKEN_FILE=/state/reconciler.pat'", run)
        self.assertNotIn("ZITADEL_TOKEN=", run)
        # --check refuses an outputs path, and the scratch directory is not part of a plan.
        self.assertNotIn("outputs.json", run)
        self.assertNotIn("/work", run)
        self.assertNotIn("control_plane_identity_work_dir", run)
        self.assertIn("'--cap-drop', 'ALL'", run)
        self.assertIn("'--pull', 'never'", run)

    def test_the_check_block_writes_nothing_to_the_host_and_skips_install_and_restart(self) -> None:
        for name in (
            "Make the scratch directory for the reconciler's configuration and outputs",
            "Write the reconciler's configuration",
            INSTALL,
            RESTART,
            "Read the identifiers the reconciler wrote (identifiers only, no secret)",
            "Reconcile the identity configuration, then clear the scratch directory and the run's "
            "output",
        ):
            self.assertNotIn(name, _block_names(CHECK_BLOCK), name)
        modules = ("ansible.builtin.copy", "ansible.builtin.file", "ansible.builtin.template")
        for task in _flat(_tasks(IDENTITY)):
            if task.get("name") in _block_names(CHECK_BLOCK):
                for module in modules:
                    self.assertNotIn(module, task, task.get("name"))

    def test_the_check_refusals_judge_the_exit_status_and_name_their_codes(self) -> None:
        by_name = _by_name()
        drift = by_name[CHECK_DRIFT]["ansible.builtin.assert"]
        failed = by_name[CHECK_FAILED]["ansible.builtin.assert"]
        assert isinstance(drift, Mapping)  # noqa: S101
        assert isinstance(failed, Mapping)  # noqa: S101
        self.assertEqual(drift["that"], ["control_plane_identity_check.rc | default(-1) != 3"])
        self.assertEqual(failed["that"], ["control_plane_identity_check.rc | default(-1) == 0"])
        self.assertIn("control_plane[identity-drift]", str(drift["fail_msg"]))
        self.assertIn("control_plane[identity-check]", str(failed["fail_msg"]))
        self.assertNotIn("no_log", by_name[CHECK_DRIFT])
        self.assertEqual(by_name[CHECK_DRIFT]["when"], PLAN_ON)
        self.assertEqual(by_name[CHECK_FAILED]["when"], PLAN_ON)

    def test_the_check_lines_are_the_three_words_and_the_summary(self) -> None:
        pattern = _pattern("control_plane_identity_check_pattern")
        for line in (
            "as-wanted organisation owner",
            "would-create application portal",
            "differs grant tenant-demo-tenant",
            "summary 3 as-wanted, 0 would-create, 1 differs",
        ):
            self.assertTrue(pattern.match(line), line)
        for line in (
            "unchanged application portal",
            "created organisation owner",
            "drift application portal",
            "request failed: as-wanted",
            "",
        ):
            self.assertFalse(pattern.match(line), line)

    def test_the_check_shows_only_its_status_lines(self) -> None:
        shown = _by_name()[CHECK_SHOW]["ansible.builtin.debug"]
        assert isinstance(shown, Mapping)  # noqa: S101
        self.assertEqual(shown["msg"], "{{ control_plane_identity_check_lines }}")

    def test_the_token_reads_run_in_a_plan_only_when_the_check_is_supported(
        self,
    ) -> None:
        by_name = _by_name()
        self.assertEqual(by_name[PAT_REFUSAL]["when"], PRE_CHECKS_WHEN)
        names = list(by_name)
        self.assertLess(names.index(PAT_REFUSAL), names.index(CHECK_BLOCK))
        self.assertLess(names.index(PAT_REFUSAL), names.index(RUN))


class CheckInAnApplyTests(unittest.TestCase):
    """An apply with the reconciler off runs the read-only check and never the reconciler."""

    def test_which_part_runs_in_each_combination(self) -> None:
        by_name = _by_name()
        # (plan, enabled, supported) -> (the check runs, the reconciler runs)
        expected = {
            (True, True, True): (True, False),
            (True, True, False): (True, False),
            (True, False, True): (True, False),
            (True, False, False): (False, False),
            (False, True, True): (True, True),
            (False, True, False): (True, True),
            (False, False, True): (True, False),
            (False, False, False): (False, False),
        }
        for (plan, enabled, supported), (checks, reconciles) in expected.items():
            context = {
                "ansible_check_mode": plan,
                "control_plane_identity_enabled": enabled,
                "control_plane_identity_check_supported": supported,
            }
            with self.subTest(plan=plan, enabled=enabled, supported=supported):
                outer = _holds(str(_tasks(IDENTITY)[0]["when"]), context)
                check = _holds(str(by_name[CHECK_BLOCK]["when"]), context)
                apply = _holds(str(by_name[APPLY_BLOCK]["when"]), context)
                self.assertIs(outer and check, checks)
                self.assertIs(outer and apply, reconciles)

    def test_every_task_that_writes_to_the_service_sits_in_the_guarded_block(self) -> None:
        self.assertIn(RUN, _block_names(APPLY_BLOCK))
        commands = {
            str(task["name"])
            for task in _flat(_tasks(IDENTITY))
            if "ansible.builtin.command" in task
        }
        guarded = {RUN, RESTART, STARTED_PORTAL, STARTED_CONSOLE}
        self.assertEqual(commands, guarded | {CHECK_IMAGE, CHECK_RUN})
        # Outside the block that asks for the switch, only the check and the look for its image.
        self.assertEqual(commands - set(_block_names(APPLY_BLOCK)), {CHECK_IMAGE, CHECK_RUN})

    def test_an_earlier_answer_is_removed_before_anything_can_fail(self) -> None:
        self.assertEqual(list(_by_name())[1], CHECK_FORGET)
        forget = _by_name()[CHECK_FORGET]
        self.assertEqual(forget["when"], "not ansible_check_mode")
        self.assertEqual(_section(forget, "ansible.builtin.file")["state"], "absent")

    def test_the_record_holds_the_exit_code_and_kinds_alone(self) -> None:
        record = _section(_by_name()[CHECK_LEAVE], "ansible.builtin.copy")
        self.assertEqual(
            (record["owner"], record["group"], record["mode"]), ("root", "root", "0600")
        )
        self.assertEqual(
            str(record["content"]).split(),
            (
                "{{ {'exit': control_plane_identity_check.rc, "
                "'create': control_plane_identity_check_create, "
                "'differs': control_plane_identity_check_differs} "
                "| ansible.builtin.to_json(sort_keys=True) }}"
            ).split(),
        )
        create = _pattern("control_plane_identity_create_kind_pattern")
        differs = _pattern("control_plane_identity_differs_kind_pattern")
        self.assertEqual(create.sub(r"\1", "would-create application Name One"), "application")
        self.assertEqual(differs.sub(r"\1", "differs grant tenant-example"), "grant")
        for line in ("as-wanted role x", "summary 1 as-wanted", "would-create Bad x", "differs"):
            self.assertIsNone(create.match(line), line)
            self.assertIsNone(differs.match(line), line)

    def test_the_record_is_left_only_by_an_apply_that_ran_the_check(self) -> None:
        self.assertEqual(
            _by_name()[CHECK_LEAVE]["when"],
            [
                "not ansible_check_mode",
                "not control_plane_identity_enabled | ansible.builtin.bool",
                "(control_plane_identity_check | default({})).rc is defined",
            ],
        )


def _ctx(rc: int | None, differs: list[str]) -> dict[str, object]:
    check: dict[str, object] = {} if rc is None else {"rc": rc}
    return {"control_plane_identity_check": check, "control_plane_identity_check_differs": differs}


class PreCheckApplyTests(unittest.TestCase):
    """An apply with the switch on runs the read-only check first, and the reconciler only after a
    clean reading. Each test here fails if the pre-check is taken out of the file."""

    @staticmethod
    def _passes(context: Mapping[str, object]) -> bool:
        assertion = _section(_by_name()[CHECK_PRE], "ansible.builtin.assert")
        that = assertion["that"]
        assert isinstance(that, list)  # noqa: S101
        return all(
            bool(_ENV.compile_expression(str(item))(**context)) for item in that
        )

    def test_a_dirty_check_refuses_and_the_reconciler_never_runs(self) -> None:
        dirty = [
            _ctx(3, ["differs grant t"]),
            _ctx(0, ["differs grant t"]),
            _ctx(1, []),
            _ctx(4, []),
            _ctx(2, []),
            # The image is not on the host: no check ran, so there is no exit code to read.
            _ctx(None, []),
        ]
        for context in dirty:
            with self.subTest(context=context):
                self.assertFalse(self._passes(context))
        names = list(_by_name())
        # The refusal sits before the apply block, and nothing between them can swallow it.
        self.assertLess(names.index(CHECK_PRE), names.index(APPLY_BLOCK))
        self.assertLess(names.index(CHECK_PRE), names.index(RUN))
        pre = _by_name()[CHECK_PRE]
        self.assertNotIn("ignore_errors", pre)
        self.assertNotIn("failed_when", pre)

    def test_a_clean_check_runs_the_reconciler(self) -> None:
        clean = [
            _ctx(0, []),
            # Exit 3 with only objects the reconciler would create is clean: it creates them.
            _ctx(3, []),
        ]
        for context in clean:
            with self.subTest(context=context):
                self.assertTrue(self._passes(context))
        self.assertIn(RUN, self._running_apply(enabled=True))
        self.assertIn(CHECK_PRE, self._running_apply(enabled=True))

    def test_a_switch_off_apply_runs_neither_the_pre_check_nor_the_reconciler(self) -> None:
        running = _leaves(_tasks(IDENTITY), _context(False, False, True)) & KEY_TASKS
        self.assertNotIn(CHECK_PRE, running)
        self.assertNotIn(RUN, running)

    @staticmethod
    def _running_apply(*, enabled: bool) -> set[str]:
        found = _leaves(_tasks(IDENTITY), _context(False, enabled, True))
        return found & KEY_TASKS


class OrderingAndImageTests(unittest.TestCase):
    """The plan's check inspects its image first; the runs keep the flags that keep them safe."""

    def test_the_check_image_is_inspected_first_and_read_only(self) -> None:
        image = _section(_by_name()[CHECK_IMAGE], "ansible.builtin.command")
        self.assertEqual(
            image["argv"], ["docker", "image", "inspect", "{{ control_plane_effective_image }}"]
        )
        self.assertIs(_by_name()[CHECK_IMAGE]["check_mode"], False)
        self.assertIs(_by_name()[CHECK_IMAGE]["changed_when"], False)
        self.assertIs(_by_name()[CHECK_IMAGE]["failed_when"], False)
        names = _block_names(CHECK_BLOCK)
        self.assertLess(names.index(CHECK_IMAGE), names.index(CHECK_RUN))

    def test_a_missing_image_skips_the_check_and_does_not_fail_the_plan(self) -> None:
        skip = _by_name()[CHECK_IMAGE_SKIP]
        self.assertEqual(skip["when"], "control_plane_identity_check_image.rc | default(-1) != 0")
        self.assertEqual(
            _section(_by_name()[CHECK_IMAGE_SKIP], "ansible.builtin.debug")["msg"],
            "check skipped: image not on host",
        )
        gate = next(task for task in _flat(_tasks(IDENTITY)) if task.get("name") == CHECK_GATE)
        self.assertEqual(gate["when"], "control_plane_identity_check_image.rc | default(-1) == 0")
        self.assertEqual(
            _block_names(CHECK_GATE), [CHECK_RUN, CHECK_SHOW, CHECK_CODE, CHECK_DRIFT, CHECK_FAILED]
        )

    def test_the_runs_remove_their_container_and_join_the_host_network(self) -> None:
        for name in (RUN, CHECK_RUN):
            run = str(_section(_by_name()[name], "ansible.builtin.command"))
            self.assertIn("'--rm'", run, name)
            self.assertIn("'--network', 'host'", run, name)


class ConstantsTests(unittest.TestCase):
    """A role imports no role, so what both roles must agree on is held equal here."""

    def setUp(self) -> None:
        loaded = _load(ROLES / "control_plane_db" / "vars" / "main.yml")
        assert isinstance(loaded, Mapping)  # noqa: S101
        self.db = loaded
        control = _load(ROLE / "vars" / "main.yml")
        assert isinstance(control, Mapping)  # noqa: S101
        self.control = control
        self.constants = _vars()

    def test_the_paths_the_two_roles_use_for_one_file_are_the_same(self) -> None:
        stack = str(self.db["control_plane_db_stack_state_dir"])
        self.assertEqual(self.constants["control_plane_identity_state_dir"], stack)
        self.assertEqual(
            self.constants["control_plane_identity_pat_file"],
            "{{ control_plane_identity_pat_dir }}/reconciler.pat",
        )
        self.assertEqual(
            self.db["control_plane_db_pat_file"],
            "{{ control_plane_db_stack_state_dir }}/zitadel-state/reconciler.pat",
        )
        self.assertEqual(
            self.constants["control_plane_identity_pat_dir"],
            "{{ control_plane_identity_state_dir }}/zitadel-state",
        )
        config_dir = str(self.db["control_plane_db_config_dir"])
        self.assertEqual(
            self.constants["control_plane_identity_outputs_file"],
            f"{config_dir}/identity-outputs.json",
        )
        self.assertEqual(
            self.db["control_plane_db_outputs_file"],
            "{{ control_plane_db_config_dir }}/identity-outputs.json",
        )

    def test_the_port_the_user_and_the_hostname_pattern_match(self) -> None:
        for mine, theirs in (
            ("control_plane_identity_port", "control_plane_db_identity_port"),
            ("control_plane_identity_image_user", "control_plane_db_image_user"),
            ("control_plane_identity_hostname_pattern", "control_plane_db_hostname_pattern"),
        ):
            self.assertEqual(self.constants[mine], self.db[theirs], mine)

    def test_the_port_is_the_one_the_stack_publishes_for_the_sign_in_service(self) -> None:
        compose = (
            ROLE.parents[2] / "hetzner" / "control-plane" / "stack" / "compose.yml"
        ).read_text(encoding="utf-8")
        self.assertIn(f":{self.constants['control_plane_identity_port']}:", compose)

    def test_the_four_hostnames_are_the_ones_the_reconciler_requires(self) -> None:
        self.assertEqual(
            self.constants["control_plane_identity_hostname_keys"],
            ["console", "portal", "frontdoor", "identity"],
        )

    def test_the_two_roles_read_the_same_play_variables_for_the_configuration(self) -> None:
        for name in (
            "control_plane_db_identity_hostnames",
            "control_plane_db_identity_tenants",
        ):
            self.assertIn(name, str(_vars()))


if __name__ == "__main__":
    unittest.main()


class KeepGoingTests(unittest.TestCase):
    """A failure of the step is recorded, the other roles run, and the run ends red at its end."""

    def test_the_outer_block_records_any_failure_and_lets_the_role_go_on(self) -> None:
        outer = _tasks(IDENTITY)[0]
        rescue = outer.get("rescue")
        assert isinstance(rescue, list)  # noqa: S101
        self.assertEqual(rescue[0]["name"], RECORD)
        fact = rescue[0]["ansible.builtin.set_fact"]
        self.assertEqual(list(fact), ["control_plane_identity_problem"])
        text = str(fact["control_plane_identity_problem"])
        self.assertIn("control_plane[identity-step]", text)
        self.assertIn("ansible_failed_task.name", text)
        self.assertIn("ansible_failed_result.msg", text)
        # The refusals fail the task as they always did; it is the outer block that carries on.
        for name in (DRIFT, FAILED, TENANTS):
            self.assertNotIn("ignore_errors", _by_name()[name])
            self.assertNotIn("failed_when", _by_name()[name])

    def test_the_rescue_leaves_the_identifiers_file_alone(self) -> None:
        outer = _tasks(IDENTITY)[0]
        rescue = outer["rescue"]
        assert isinstance(rescue, list)  # noqa: S101
        for task in rescue:
            self.assertNotIn("ansible.builtin.command", task)
            if "ansible.builtin.copy" in task:
                # The rescue writes the outcome record and nothing else, never the identifiers file.
                copy = _section(task, "ansible.builtin.copy")
                self.assertEqual(copy["dest"], RECORD_FILE, task.get("name"))

    def test_the_problem_fact_is_never_set_to_a_value_that_holds_the_reconciler_output(
        self,
    ) -> None:
        text = str(_by_name()[RECORD])
        self.assertNotIn("control_plane_identity_run", text)
        self.assertNotIn("stdout", text)


FILE_CHANGED_AT = datetime(2026, 12, 23, 0, 0, 10, 250000, tzinfo=UTC).timestamp()

# Ansible's own templar, in a process of its own. Importing it here would load Ansible's controller
# code, and from then on every module test in the same process sends its warnings to the display of
# the controller, not to the module's answer (test_control_plane_preflight.py reads them there).
RENDER = """
import json, sys
from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar, trust_as_template
given = json.load(sys.stdin)
templar = Templar(loader=DataLoader())
templar.available_variables = variables = given["variables"]
for name, value in given["vars"].items():
    variables[name] = templar.template(trust_as_template(value))
    templar.available_variables = variables
print(json.dumps(templar.template(trust_as_template(given["expression"]))))
"""


def _restart_due(
    portal: str, console: str, *, mtime: float = FILE_CHANGED_AT, rc: int = 0
) -> object:
    """Evaluate the decision task of the role file itself, with the same Ansible templar a run uses.

    The two readings are the registers of the two read-only inspect tasks, as a run makes them.

    Raises:
        AssertionError: the templar could not evaluate the task.
    """
    task = _by_name()[DUE]["ansible.builtin.set_fact"]
    assert isinstance(task, Mapping)  # noqa: S101
    expression = str(task["control_plane_identity_restart_due"])
    variables: dict[str, object] = {
        "control_plane_identity_portal_started": {"rc": rc, "stdout": portal},
        "control_plane_identity_console_started": {"rc": rc, "stdout": console},
        "control_plane_identity_outputs_now": {"stat": {"mtime": mtime}},
        "control_plane_identity_outputs_file": "/etc/control-plane/identity-outputs.json",
    }
    steps = _by_name()[DUE]["vars"]
    assert isinstance(steps, Mapping)  # noqa: S101
    given = {
        "variables": variables,
        "vars": {str(name): str(value) for name, value in steps.items()},
        "expression": expression,
    }
    done = subprocess.run(  # noqa: S603 - this interpreter, a fixed program
        [sys.executable, "-c", RENDER],
        input=json.dumps(given),
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode != 0:
        raise AssertionError(done.stderr)
    answer: object = json.loads(done.stdout)
    return answer


class RestartDecisionTests(unittest.TestCase):
    """The decision, evaluated from the task file, on docker's own time forms."""

    def test_both_containers_started_before_the_file_changed_is_due(self) -> None:
        self.assertIs(
            _restart_due("2026-12-23T00:00:09.123456789Z", "2026-12-23T00:00:08.5Z"), True
        )
        self.assertIs(
            _restart_due("2026-12-23T00:00:09.123456789Z", "2026-12-23T00:00:09.123456789Z"), True
        )

    def test_both_containers_started_after_the_file_changed_is_not_due(self) -> None:
        self.assertIs(
            _restart_due("2026-12-23T00:00:10.5Z", "2026-12-23T00:00:11.000000001Z"), False
        )

    def test_one_container_started_before_the_file_changed_is_due(self) -> None:
        self.assertIs(_restart_due("2026-12-23T00:00:10.5Z", "2026-12-23T00:00:09.2Z"), True)
        self.assertIs(_restart_due("2026-12-23T00:00:09.2Z", "2026-12-23T00:00:10.5Z"), True)

    def test_a_container_never_started_is_due(self) -> None:
        self.assertIs(_restart_due("0001-01-01T00:00:00Z", "0001-01-01T00:00:00Z"), True)

    def test_a_trimmed_fraction_before_the_change_is_due(self) -> None:
        # .2 is 200 ms, before the change at 250 ms: a text compare without padding gets this wrong.
        self.assertIs(_restart_due("2026-12-23T00:00:10.2Z", "2026-12-23T00:00:10.2Z"), True)

    def test_nanoseconds_just_before_the_change_are_due(self) -> None:
        self.assertIs(
            _restart_due("2026-12-23T00:00:10.249999999Z", "2026-12-23T00:00:10.5Z"), True
        )

    def test_a_failed_read_is_due(self) -> None:
        self.assertIs(_restart_due("", "", rc=1), True)


class RestartTests(unittest.TestCase):
    def test_the_restart_is_only_for_a_due_restart_and_names_the_two_containers(self) -> None:
        restart = _by_name()[RESTART]
        self.assertEqual(
            _section(restart, "ansible.builtin.command")["argv"],
            [
                "docker",
                "restart",
                "{{ control_plane_portal_container }}",
                "{{ control_plane_console_container }}",
            ],
        )
        self.assertEqual(
            restart["when"], "control_plane_identity_restart_due | ansible.builtin.bool"
        )
        self.assertIs(restart["changed_when"], True)

    def test_nothing_else_in_the_file_restarts_or_recreates_a_container(self) -> None:
        for task in _flat(_tasks(IDENTITY)):
            # The outcome task names the restart word of the record; it restarts nothing.
            if task.get("name") in (RESTART, WRITE_FAILED) or "block" in task:
                continue
            text = str(task)
            self.assertNotIn("'restart'", text, task.get("name"))
            self.assertNotIn("state': 'restarted'", text, task.get("name"))
            self.assertNotIn("'up'", text, task.get("name"))


_ENV = jinja2.Environment(autoescape=True)  # the rendered lines hold no character it would escape
# ansible.builtin.bool is an Ansible filter; plain Jinja has the same test under the name `bool`.
_ENV.filters["bool"] = lambda value: value is True or str(value).lower() in ("true", "yes", "1")

KEY_TASKS = frozenset(
    (
        HOST_REFUSAL,
        SAY_PLAN,
        STAT,
        PAT_REFUSAL,
        CHECK_IMAGE,
        CHECK_IMAGE_SKIP,
        CHECK_RUN,
        CHECK_SHOW,
        CHECK_CODE,
        CHECK_DRIFT,
        CHECK_FAILED,
        CHECK_PRE,
        RUN,
        DRIFT,
        FAILED,
        TENANTS,
        INSTALL,
        RESTART,
    )
)


def _holds(expression: str, context: Mapping[str, object]) -> bool:
    """Evaluate a task's `when` as Jinja would. A fact a run-time register sets is not in the
    context, so its expression cannot be decided here and the task counts as one that may run."""
    try:
        compiled = _ENV.compile_expression(expression.replace("ansible.builtin.bool", "bool"))
        return bool(compiled(**context))
    except jinja2.TemplateError:
        return True


def _leaves(tasks: list[dict[str, object]], context: Mapping[str, object]) -> set[str]:
    """Return the names of the tasks that would run under the context, in plan or apply alike.

    A block's `always` runs whenever the block is entered. Its `rescue` is not walked: it runs only
    after a failure, and its own test judges it.
    """
    running: set[str] = set()
    for task in tasks:
        when = task.get("when")
        if when is not None and not _holds(str(when), context):
            continue
        block = task.get("block")
        if isinstance(block, list):
            running |= _leaves([t for t in block if isinstance(t, dict)], context)
            always = task.get("always")
            if isinstance(always, list):
                running |= _leaves([t for t in always if isinstance(t, dict)], context)
            continue
        running.add(str(task.get("name")))
    return running


def _context(check_mode: bool, enabled: bool, supported: bool) -> dict[str, object]:
    # The image is on the host, so the check runs; the rest of the context is the two switches.
    return {
        "ansible_check_mode": check_mode,
        "control_plane_identity_enabled": enabled,
        "control_plane_identity_check_supported": supported,
        "control_plane_identity_check_image": {"rc": 0},
        # Set during the run. True here: a restart that is due must still need an apply.
        "control_plane_identity_restart_due": True,
    }


class SwitchTableTests(unittest.TestCase):
    """Which tasks run, for each of the four combinations of the two switches, in a plan and in an
    apply. The table is read from the file's own `when` strings, so a condition edited there is
    caught here."""

    def _running(self, check_mode: bool, enabled: bool, supported: bool) -> set[str]:
        found = _leaves(_tasks(IDENTITY), _context(check_mode, enabled, supported))
        return found & KEY_TASKS

    def test_a_plan_with_the_switch_off_and_the_check_supported_runs_the_check_and_shows_it(
        self,
    ) -> None:
        self.assertEqual(
            self._running(True, False, True),
            {STAT, PAT_REFUSAL, CHECK_IMAGE, CHECK_RUN, CHECK_SHOW, CHECK_CODE},
        )

    def test_a_plan_or_apply_with_the_switch_off_and_no_check_runs_nothing(self) -> None:
        self.assertEqual(self._running(True, False, False), set())
        self.assertEqual(self._running(False, False, False), set())

    def test_a_plan_with_the_switch_on_and_the_check_supported_runs_the_refusing_check(
        self,
    ) -> None:
        self.assertEqual(
            self._running(True, True, True),
            {
                HOST_REFUSAL,
                STAT,
                PAT_REFUSAL,
                CHECK_IMAGE,
                CHECK_RUN,
                CHECK_SHOW,
                CHECK_DRIFT,
                CHECK_FAILED,
            },
        )

    def test_an_apply_with_the_switch_on_runs_the_reconciler_whatever_the_check_says(self) -> None:
        expected = {
            HOST_REFUSAL,
            STAT,
            PAT_REFUSAL,
            CHECK_IMAGE,
            CHECK_RUN,
            CHECK_SHOW,
            CHECK_PRE,
            RUN,
            DRIFT,
            FAILED,
            TENANTS,
            INSTALL,
            RESTART,
        }
        self.assertEqual(self._running(False, True, False), expected)
        self.assertEqual(self._running(False, True, True), expected)

    def test_an_apply_with_the_switch_off_runs_the_check_and_never_the_reconciler(self) -> None:
        self.assertEqual(
            self._running(False, False, True),
            {STAT, PAT_REFUSAL, CHECK_IMAGE, CHECK_RUN, CHECK_SHOW, CHECK_CODE},
        )


class ExitCodeLineTests(unittest.TestCase):
    def _line(self, rc: int) -> str:
        msg = str(_section(_by_name()[CHECK_CODE], "ansible.builtin.debug")["msg"])
        return _ENV.from_string(msg).render(control_plane_identity_check={"rc": rc})

    def test_each_named_exit_code_says_what_it_means_and_other_codes_are_unexpected(self) -> None:
        meanings = {
            0: "all as wanted",
            3: "something would be created or differs",
            4: "the sign-in service could not be read",
            2: "the configuration is unusable",
            7: "unexpected",
        }
        for rc, meaning in meanings.items():
            self.assertEqual(self._line(rc), f"identity check exit {rc}: {meaning}")


class SwitchRescueTests(unittest.TestCase):
    """A failed task in a plan with the switch off records nothing and prints one plain line."""

    def _rescue_running(self, enabled: bool) -> set[str]:
        outer = _tasks(IDENTITY)[0]
        rescue = outer["rescue"]
        assert isinstance(rescue, list)  # noqa: S101
        return _leaves(
            [t for t in rescue if isinstance(t, dict)],
            {"control_plane_identity_enabled": enabled, "ansible_check_mode": False},
        )

    def test_the_switch_on_records_the_problem_and_the_switch_off_only_says_it_could_not_read(
        self,
    ) -> None:
        self.assertEqual(
            self._rescue_running(True),
            {RECORD, "Say now that the identity step did not complete", WRITE_FAILED},
        )
        self.assertEqual(self._rescue_running(False), {UNREAD})

    def test_the_switch_off_line_names_the_failed_task_and_never_prints_its_result(self) -> None:
        rescue = _tasks(IDENTITY)[0]["rescue"]
        assert isinstance(rescue, list)  # noqa: S101
        unread = next(t for t in rescue if t.get("name") == UNREAD)
        msg = str(_section(unread, "ansible.builtin.debug")["msg"])
        self.assertIn("ansible_failed_task.name", msg)
        self.assertNotIn("ansible_failed_result", msg)
        self.assertNotIn("control_plane_identity_problem", msg)


RECORD_FILE = "{{ control_plane_identity_state_dir }}/identity-outcome.json"
RECORD_BLOCK_TASKS = {REMOVE_RECORD, WRITE_RUNNING, WRITE_CLEAN}
RECORD_RESCUE_TASKS = {WRITE_FAILED}
WORDS = {"running", "clean", "hostname", "token", "drift", "failed", "tenants", "restart", "other"}
# The status-line filters Ansible provides, for rendering the record's expressions here.
_JINJA = jinja2.Environment(autoescape=True)  # compiles expressions only; nothing is escaped
_JINJA.filters["regex_replace"] = lambda value, pattern, repl: re.sub(pattern, repl, value)
_JINJA.tests["match"] = lambda value, pattern: re.match(pattern, value) is not None


def _rescue_tasks() -> list[dict[str, object]]:
    rescue = _tasks(IDENTITY)[0]["rescue"]
    assert isinstance(rescue, list)  # noqa: S101
    return [t for t in rescue if isinstance(t, dict)]


def _rescue_by_name(name: str) -> dict[str, object]:
    return next(t for t in _rescue_tasks() if t.get("name") == name)


def _outcome_words() -> dict[str, str]:
    words = _vars()["control_plane_identity_outcome_words"]
    if not isinstance(words, Mapping):
        message = "the outcome map is not a mapping"
        raise TypeError(message)
    return {str(k): str(v) for k, v in words.items()}


def _evaluate(expression: object, **context: object) -> object:
    """Render one Ansible `{{ expression }}` value as Ansible does, with the given facts.

    Ansible doubles every backslash of an expression before Jinja reads it, so a backreference in a
    YAML block is written with one.

    Raises:
        TypeError: the value is not a `{{ ... }}` expression.
    """
    text = str(expression).strip()
    if not (text.startswith("{{") and text.endswith("}}")):
        message = f"not a template expression: {text}"
        raise TypeError(message)
    compiled = _JINJA.compile_expression(text[2:-2].strip().replace("\\", "\\\\"))
    return compiled(**{**dict(_vars()), **context})


class OutcomeRecordTests(unittest.TestCase):
    """The identity outcome record: one small file the step writes and the look reads."""

    def test_every_word_in_the_map_names_a_task_of_the_file(self) -> None:
        self.assertEqual(set(_outcome_words()) - set(_by_name()), set())

    def test_every_refusal_of_the_step_has_an_outcome_word(self) -> None:
        refusals = {
            str(task.get("name"))
            for task in _flat(_tasks(IDENTITY))
            if str(task.get("name", "")).startswith("Refuse")
        }
        self.assertGreater(len(refusals), 5)
        self.assertEqual(refusals - set(_outcome_words()), set())

    def test_the_map_gives_the_six_refusal_words_and_no_other(self) -> None:
        words = _outcome_words()
        self.assertEqual(
            set(words.values()), {"hostname", "token", "drift", "failed", "tenants", "restart"}
        )
        self.assertTrue(set(words.values()) <= WORDS)
        self.assertEqual(words[HOST_REFUSAL], "hostname")
        self.assertEqual(words[PAT_REFUSAL], "token")
        self.assertEqual(words[DRIFT], "drift")
        self.assertEqual(words[FAILED], "failed")
        self.assertEqual(words[TENANTS], "tenants")
        self.assertEqual(words[RESTART], "restart")

    def test_the_rescue_derives_the_word_from_the_failed_task_name_through_the_map(self) -> None:
        value = str(_section(_rescue_by_name(WRITE_FAILED), "vars"))
        self.assertIn("control_plane_identity_outcome_words", value)
        self.assertIn("ansible_failed_task.name", value)
        self.assertIn("'other'", value)

    def test_the_record_is_root_0600_in_the_state_directory_with_three_keys(self) -> None:
        for name in (REMOVE_RECORD, WRITE_RUNNING, WRITE_CLEAN, WRITE_FAILED):
            with self.subTest(name=name):
                task = _by_name().get(name) or _rescue_by_name(name)
                copy = _section(task, "ansible.builtin.copy") if name != REMOVE_RECORD else None
                if copy is None:
                    self.assertEqual(_section(task, "ansible.builtin.file")["path"], RECORD_FILE)
                    continue
                self.assertEqual(copy["dest"], RECORD_FILE)
                self.assertEqual(copy["owner"], "root")
                self.assertEqual(copy["group"], "root")
                self.assertEqual(copy["mode"], "0600")
                content = str(copy["content"])
                for key in ("outcome", "kinds", "exit"):
                    self.assertIn(f"'{key}'", content)
                self.assertNotIn("stdout", content)
                self.assertNotIn("control_plane_identity_run.", content)

    def test_the_record_tasks_run_only_in_an_apply_with_the_switch_on(self) -> None:
        for check_mode in (True, False):
            for enabled in (True, False):
                with self.subTest(check_mode=check_mode, enabled=enabled):
                    context = _context(check_mode, enabled, supported=True)
                    block = _leaves(_tasks(IDENTITY), context) & RECORD_BLOCK_TASKS
                    rescue = (
                        _leaves(
                            _rescue_tasks(),
                            {**context, "control_plane_identity_enabled": enabled},
                        )
                        & RECORD_RESCUE_TASKS
                    )
                    expected = not check_mode and enabled
                    self.assertEqual(block, RECORD_BLOCK_TASKS if expected else set())
                    self.assertEqual(rescue, RECORD_RESCUE_TASKS if expected else set())

    def test_no_record_write_reports_a_change_or_can_fail_the_step(self) -> None:
        for name in (REMOVE_RECORD, WRITE_RUNNING, WRITE_CLEAN, WRITE_FAILED):
            with self.subTest(name=name):
                task = _by_name().get(name) or _rescue_by_name(name)
                self.assertIs(task.get("changed_when"), False)
                self.assertIs(task.get("failed_when"), False)

    def test_the_running_record_is_removed_and_written_before_the_first_refusal(self) -> None:
        names = list(_by_name())
        self.assertLess(names.index(RESET), names.index(REMOVE_RECORD))
        self.assertLess(names.index(REMOVE_RECORD), names.index(WRITE_RUNNING))
        self.assertLess(names.index(WRITE_RUNNING), names.index(HOST_REFUSAL))
        content = str(_section(_by_name()[WRITE_RUNNING], "ansible.builtin.copy")["content"])
        self.assertIn("'running'", content)

    def test_the_kinds_and_exit_are_kept_after_the_run_and_reset_at_the_start(self) -> None:
        names = list(_by_name())
        self.assertLess(names.index(RUN), names.index(KEEP_KINDS))
        self.assertLess(names.index(KEEP_KINDS), names.index(DRIFT))
        reset = _section(_by_name()[RESET], "ansible.builtin.set_fact")
        self.assertIsNone(reset["control_plane_identity_run_exit"])
        self.assertEqual(reset["control_plane_identity_run_kinds_drift"], [])
        self.assertEqual(reset["control_plane_identity_run_kinds_changed"], [])
        keep = _section(_by_name()[KEEP_KINDS], "ansible.builtin.set_fact")
        self.assertIn("control_plane_identity_run.rc", str(keep["control_plane_identity_run_exit"]))
        self.assertIs(_by_name()[KEEP_KINDS].get("no_log"), True)

    def test_the_clean_record_is_written_last_in_the_apply_and_names_no_kinds(self) -> None:
        apply_names = _block_names(APPLY_BLOCK)
        self.assertEqual(apply_names[-1], WRITE_CLEAN)
        self.assertGreater(apply_names.index(WRITE_CLEAN), apply_names.index(RESTART))
        content = str(_section(_by_name()[WRITE_CLEAN], "ansible.builtin.copy")["content"])
        self.assertIn("'outcome': 'clean'", content)
        self.assertIn("'kinds': []", content)

    def test_the_kinds_expressions_give_kinds_and_never_a_name_or_detail(self) -> None:
        lines = [
            "unchanged project Newsroom",
            "drift application Staff console [roles: admin]",
            "drift smtp Mailer (host mail.example.test)",
            "updated organisation Gazette",
            "created user alice",
            "drift policy Default policy",
            "drift widget Strange thing (x)",
            "error something Secretname",
            "drift Application Capital",
            "drift application",
        ]
        keep = _section(_by_name()[KEEP_KINDS], "ansible.builtin.set_fact")
        context = {"control_plane_identity_run": {"stdout_lines": lines}}
        drift = _evaluate(keep["control_plane_identity_run_kinds_drift"], **context)
        changed = _evaluate(keep["control_plane_identity_run_kinds_changed"], **context)
        self.assertEqual(drift, ["application", "policy", "smtp", "widget"])
        self.assertEqual(
            changed, ["application", "organisation", "policy", "smtp", "user", "widget"]
        )
        shown = f"{drift} {changed}"
        for needle in ("Staff", "Mailer", "mail.example", "Gazette", "alice", "Secretname"):
            self.assertNotIn(needle, shown)
        self.assertNotIn("Capital", shown)

    def test_the_record_of_a_failure_names_the_word_and_the_kinds_of_the_failed_task(self) -> None:
        held = _section(_rescue_by_name(WRITE_FAILED), "vars")
        for task, word, kinds in (
            (DRIFT, "drift", ["application"]),
            (FAILED, "failed", ["user"]),
            (TENANTS, "tenants", ["user"]),
            (RESTART, "restart", ["user"]),
            (PAT_REFUSAL, "token", []),
            (HOST_REFUSAL, "hostname", []),
            ("A task the map does not name", "other", []),
        ):
            with self.subTest(task=task):
                outcome = _evaluate(
                    held["control_plane_identity_outcome"], ansible_failed_task={"name": task}
                )
                self.assertEqual(outcome, word)
                found = _evaluate(
                    held["control_plane_identity_outcome_kinds"],
                    control_plane_identity_outcome=outcome,
                    control_plane_identity_run_kinds_drift=["application"],
                    control_plane_identity_run_kinds_changed=["user"],
                )
                self.assertEqual(found, kinds)


OPS1 = ROLE.parents[1] / "playbooks" / "ops1.yml"


def _task_passes(name: str, context: Mapping[str, object]) -> bool:
    """Whether every expression of a named task's assert holds under the context."""
    assertion = _section(_by_name()[name], "ansible.builtin.assert")
    that = assertion["that"]
    assert isinstance(that, list)  # noqa: S101
    return all(bool(_ENV.compile_expression(str(item))(**context)) for item in that)


class Ops1EndsRedTests(unittest.TestCase):
    """ops1's play ends red when the identity step did not complete. Its last task fails on the
    problem the role recorded; without that post task a refused pre-check ends the apply green."""

    def test_ops1_post_task_fails_on_the_identity_problem(self) -> None:
        plays = _load(OPS1)
        assert isinstance(plays, list)  # noqa: S101
        play = next(
            p
            for p in plays
            if isinstance(p, Mapping)
            and any(
                isinstance(r, Mapping) and str(r.get("role", "")).endswith("roles/control_plane")
                for r in p.get("roles", [])
            )
        )
        fails = [
            t
            for t in play.get("post_tasks", [])
            if isinstance(t, Mapping)
            and isinstance(t.get("ansible.builtin.fail"), Mapping)
            and t["ansible.builtin.fail"].get("msg") == "{{ control_plane_identity_problem }}"
        ]
        self.assertEqual(len(fails), 1)
        self.assertIn("control_plane_identity_problem", str(fails[0].get("when")))


class SafeUpdateTests(unittest.TestCase):
    """A change the reconciler makes safely in an apply (the login policy, the public registration
    restriction) is reported as differs by check.ts. The apply lets exactly those through; any other
    difference refuses. A plan refuses exactly what the apply would refuse."""

    def test_the_apply_lets_through_only_the_policy_and_restriction_updates(self) -> None:
        for kinds in (["policy"], ["restriction"], ["policy", "restriction"]):
            with self.subTest(kinds=kinds):
                self.assertTrue(PreCheckApplyTests._passes(_ctx(3, kinds)))
        for kinds in (["smtp"], ["application"], ["grant"], ["policy", "grant"]):
            with self.subTest(kinds=kinds):
                self.assertFalse(PreCheckApplyTests._passes(_ctx(3, kinds)))

    def test_the_plan_refuses_only_what_the_apply_would_refuse(self) -> None:
        cases = ((3, ["policy"], True), (3, [], True), (0, [], True), (3, ["smtp"], False))
        for rc, kinds, ok in cases:
            with self.subTest(rc=rc, kinds=kinds):
                self.assertIs(_task_passes(CHECK_DRIFT, _ctx(rc, kinds)), ok)
        self.assertTrue(_task_passes(CHECK_FAILED, _ctx(3, [])))
        self.assertFalse(_task_passes(CHECK_FAILED, _ctx(4, [])))

    def test_a_plan_with_the_switch_on_runs_the_check_whether_or_not_it_is_supported(self) -> None:
        self.assertEqual(self._running(True, True, False), self._running(True, True, True))
        self.assertNotIn(SAY_PLAN, self._running(True, True, False))

    @staticmethod
    def _running(check_mode: bool, enabled: bool, supported: bool) -> set[str]:
        return _leaves(_tasks(IDENTITY), _context(check_mode, enabled, supported)) & KEY_TASKS
