"""Unit tests for the identity reconciler's task file and its place in the role.

The reconciler runs in the gated apply, with the sign-in service's token as a mounted file it reads
itself. These tests read tasks/_identity.yml and fail when the rules that keep that safe are lost:
the token is never read, passed or printed; drift and failure skip the install of the identifiers
and are recorded so the run ends red after the other roles; a plan runs nothing; a changed
identifiers file restarts the portal and the console and nothing else does; and the one include sits
where the stack is up and Nextcloud is not yet compared. The scenario `identity` proves the same by
running the role.
"""

import re
import unittest
from collections.abc import Mapping
from pathlib import Path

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
TENANTS = "Refuse identifiers that would drop a tenant the installed identifiers name"
RECORD = "Record that the identity step did not complete, so the run ends red after the other roles"
JOURNEY_COPIES = (
    "Install a journey password an earlier run left, root-only, never over an installed one",
    "Install the journey password file root-only",
)
INCLUDE = "Run the identity reconciler"
COMPARE = "Record Nextcloud after the deploy and fail if it changed"
ISOLATION = "Apply the isolation policy when its reconciler or its unit changed"
CHECK_BLOCK = (
    "Check the identity configuration against the sign-in service, in a plan on a supported image"
)
CHECK_RUN = "Run the identity reconciler's --check on the configuration it reads on stdin"
CHECK_SHOW = "Show what the identity check finds for each object"
CHECK_DRIFT = "Refuse a plan that finds drift or an object the reconciler would create"
CHECK_FAILED = "Refuse a plan whose identity check did not run clean"
CHECK_GATE = "Check the identity configuration only when its image is on the host"
CHECK_IMAGE = "Look for the check image on this host"
CHECK_IMAGE_SKIP = "Say that the check is skipped because its image is not on the host"
CHECK_JOURNEY_STAT = "Look for the installed journey password file, for the plan's check"
APPLY_BLOCK = (
    "Reconcile the identity configuration, then clear the scratch directory and the run's output"
)
APPLY_JOURNEY_STAT = "Look for the installed journey password file"
WRITE_CONFIG = "Write the reconciler's configuration"
EARLIER_INSTALL = (
    "Install a journey password an earlier run left, root-only, never over an installed one"
)
PAT_REFUSAL = (
    "Refuse a service account token that is absent, a link, not the image user's, or open to others"
)
PRE_CHECKS_WHEN = (
    "not ansible_check_mode or control_plane_identity_check_supported | ansible.builtin.bool"
)
# The tasks that make and remove the scratch directory report no change, because it is not state of
# the host. The plan's check run reads the instance and changes nothing, so it reports no change
# either. No other task of the file may.
QUIET = {
    "Make the scratch directory for the reconciler's configuration and outputs",
    "Write the reconciler's configuration",
    "Remove the scratch directory",
    CHECK_RUN,
    CHECK_IMAGE,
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

    def test_the_whole_file_is_gated_on_the_switch(self) -> None:
        self.assertEqual(
            _tasks(IDENTITY)[0].get("when"), "control_plane_identity_enabled | ansible.builtin.bool"
        )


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
        # its tenant list. Never the token, the journey password or the reconciler's output.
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
        self.assertEqual([block[-2]["name"], block[-1]["name"]], [INSTALL, RESTART])
        install = block[-2]["ansible.builtin.copy"]
        self.assertEqual(install["owner"], "root")
        self.assertEqual(str(install["group"]), "1000")
        self.assertEqual(install["mode"], "0640")
        self.assertIs(install["remote_src"], True)
        self.assertEqual(install["dest"], "{{ control_plane_identity_outputs_file }}")
        self.assertEqual(block[-2]["register"], "control_plane_identity_installed")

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
            " | ansible.builtin.bool",
        )
        work = by_name[
            "Reconcile the identity configuration, then clear the scratch directory "
            "and the run's output"
        ]
        self.assertEqual(work["when"], "not ansible_check_mode")

    def test_the_hostnames_are_checked_in_a_plan_too(self) -> None:
        refusal = _by_name()[
            "Refuse the identity configuration when a hostname is empty or not a hostname"
        ]
        self.assertNotIn("when", refusal)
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

    def test_the_check_switch_is_off_by_default_and_documented(self) -> None:
        defaults = _load(ROLE / "defaults" / "main.yml")
        assert isinstance(defaults, Mapping)  # noqa: S101
        self.assertIs(defaults["control_plane_identity_check_supported"], False)
        specs = _load(ROLE / "meta" / "argument_specs.yml")
        assert isinstance(specs, Mapping)  # noqa: S101
        options = specs["argument_specs"]["main"]["options"]
        option = options["control_plane_identity_check_supported"]
        self.assertEqual(option["type"], "bool")
        self.assertIs(option["default"], False)

    def test_the_check_block_runs_only_in_a_plan_on_a_supported_image(self) -> None:
        block = next(task for task in _flat(_tasks(IDENTITY)) if task.get("name") == CHECK_BLOCK)
        self.assertEqual(
            block["when"],
            "ansible_check_mode and control_plane_identity_check_supported | ansible.builtin.bool",
        )
        self.assertEqual(
            _block_names(CHECK_BLOCK),
            [
                CHECK_IMAGE,
                CHECK_IMAGE_SKIP,
                CHECK_JOURNEY_STAT,
                CHECK_GATE,
                CHECK_RUN,
                CHECK_SHOW,
                CHECK_DRIFT,
                CHECK_FAILED,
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

    def test_the_token_and_journey_reads_run_in_a_plan_only_when_the_check_is_supported(
        self,
    ) -> None:
        by_name = _by_name()
        self.assertEqual(by_name[PAT_REFUSAL]["when"], PRE_CHECKS_WHEN)
        names = list(by_name)
        self.assertLess(names.index(PAT_REFUSAL), names.index(CHECK_BLOCK))
        self.assertLess(names.index(PAT_REFUSAL), names.index(RUN))


class OrderingAndImageTests(unittest.TestCase):
    """The apply's journey reads keep their main order; the plan's check has its own read, its
    image is checked first, and the runs keep the flags that keep them safe."""

    def test_the_apply_reads_the_installed_journey_file_after_the_earlier_install(self) -> None:
        names = _block_names(APPLY_BLOCK)
        self.assertIn(APPLY_JOURNEY_STAT, names)
        self.assertLess(names.index(WRITE_CONFIG), names.index(APPLY_JOURNEY_STAT))
        self.assertLess(names.index(EARLIER_INSTALL), names.index(APPLY_JOURNEY_STAT))
        self.assertLess(names.index(APPLY_JOURNEY_STAT), names.index(RUN))

    def test_the_apply_journey_stat_is_not_at_the_outer_level(self) -> None:
        outer_block = _tasks(IDENTITY)[0].get("block")
        assert isinstance(outer_block, list)  # noqa: S101
        outer = [str(task.get("name")) for task in outer_block if isinstance(task, dict)]
        self.assertNotIn(APPLY_JOURNEY_STAT, outer)

    def test_the_plan_reads_the_installed_journey_file_with_its_own_stat(self) -> None:
        self.assertIn(CHECK_JOURNEY_STAT, _block_names(CHECK_BLOCK))
        self.assertNotIn(CHECK_JOURNEY_STAT, _block_names(APPLY_BLOCK))
        check_run = str(_section(_by_name()[CHECK_RUN], "ansible.builtin.command"))
        apply_run = str(_section(_by_name()[RUN], "ansible.builtin.command"))
        self.assertIn("control_plane_identity_check_journey_stat.stat.exists", check_run)
        self.assertNotIn("control_plane_identity_journey_installed_stat", check_run)
        self.assertIn("control_plane_identity_journey_installed_stat.stat.exists", apply_run)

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
            _block_names(CHECK_GATE), [CHECK_RUN, CHECK_SHOW, CHECK_DRIFT, CHECK_FAILED]
        )

    def test_the_runs_remove_their_container_and_join_the_host_network(self) -> None:
        for name in (RUN, CHECK_RUN):
            run = str(_section(_by_name()[name], "ansible.builtin.command"))
            self.assertIn("'--rm'", run, name)
            self.assertIn("'--network', 'host'", run, name)

    def test_the_journey_password_is_mounted_read_only_in_both_runs(self) -> None:
        mount = (
            "control_plane_identity_journey_password_file ~ ':/journey/' "
            "~ control_plane_identity_journey_password_name ~ ':ro'"
        )
        for name in (RUN, CHECK_RUN):
            self.assertIn(mount, str(_section(_by_name()[name], "ansible.builtin.command")), name)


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

    def test_the_port_the_user_the_journey_password_and_the_hostname_pattern_match(self) -> None:
        for mine, theirs in (
            ("control_plane_identity_port", "control_plane_db_identity_port"),
            ("control_plane_identity_image_user", "control_plane_db_image_user"),
            (
                "control_plane_identity_journey_password_name",
                "control_plane_db_journey_password_name",
            ),
            ("control_plane_identity_hostname_pattern", "control_plane_db_hostname_pattern"),
        ):
            self.assertEqual(self.constants[mine], self.db[theirs], mine)
        self.assertEqual(
            self.control["control_plane_journey_dir"], self.db["control_plane_db_journey_dir"]
        )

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
            "control_plane_db_identity_journey_user",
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
            self.assertNotIn("ansible.builtin.copy", task)
            self.assertNotIn("ansible.builtin.command", task)

    def test_the_problem_fact_is_never_set_to_a_value_that_holds_the_reconciler_output(
        self,
    ) -> None:
        text = str(_by_name()[RECORD])
        self.assertNotIn("control_plane_identity_run", text)
        self.assertNotIn("stdout", text)


class RestartTests(unittest.TestCase):
    def test_the_restart_is_only_for_a_changed_file_and_names_the_two_containers(self) -> None:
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
            restart["when"], "control_plane_identity_installed is ansible.builtin.changed"
        )
        self.assertIs(restart["changed_when"], True)

    def test_nothing_else_in_the_file_restarts_or_recreates_a_container(self) -> None:
        for task in _flat(_tasks(IDENTITY)):
            if task.get("name") == RESTART or "block" in task:
                continue
            text = str(task)
            self.assertNotIn("'restart'", text, task.get("name"))
            self.assertNotIn("state': 'restarted'", text, task.get("name"))
            self.assertNotIn("'up'", text, task.get("name"))


class JourneyPasswordTests(unittest.TestCase):
    """Both copies of the journey test user's password hide it from the log and from a diff."""

    def test_both_copies_have_no_log_and_no_diff(self) -> None:
        by_name = _by_name()
        for name in JOURNEY_COPIES:
            task = by_name[name]
            self.assertIs(task.get("no_log"), True, f"{name}: no_log was removed")
            self.assertIs(task.get("diff"), False, f"{name}: diff: false was removed")

    def test_no_other_task_copies_a_journey_password(self) -> None:
        copies = [
            str(task.get("name"))
            for task in _flat(_tasks(IDENTITY))
            if "ansible.builtin.copy" in task
            and "journey_password_file" in str(_section(task, "ansible.builtin.copy").get("dest"))
        ]
        self.assertEqual(sorted(copies), sorted(JOURNEY_COPIES))
        for task in _flat(_tasks(IDENTITY)):
            module = task.get("ansible.builtin.copy")
            if isinstance(module, Mapping) and "journey" in str(module.get("src", "")):
                self.assertIn(task.get("name"), JOURNEY_COPIES)
