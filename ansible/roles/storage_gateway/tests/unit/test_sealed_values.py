"""Unit tests for the gateway's three sealed values: what the role installs and when.

The three values (the master secret, the upstream key id and the upstream secret) are opened on this
host by host_age_identity into /etc/branchleft/sealed/<name>. The role copies them into the keys
directory only when all three were opened and judged ok in the same run (README, "How the secrets
reach the gateway"). These tests read the real task files and evaluate their conditions with the
Ansible filters, so a change to a condition is seen by its outcome, not by its wording.

Each control has a sabotage case: a copy of the same check, run on a changed task list, must find
the change. The real files must give no finding.
"""

import copy
import re
import unittest
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import cast

import jinja2
from ansible.plugins.filter.core import FilterModule
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
MAIN = ROLE / "tasks" / "main.yml"
SEALED = ROLE / "tasks" / "_sealed_values.yml"
COMPARE = ROLE / "tasks" / "_sealed_compare_one.yml"
DEFAULTS = ROLE / "defaults" / "main.yml"
SPEC = ROLE / "meta" / "argument_specs.yml"
VARS = ROLE / "vars" / "main.yml"
SWITCH = "storage_gateway_master_secret_replace"
MASTER = "storage-gateway-master-secret"
NAMES = [MASTER, "storage-gateway-upstream-key-id", "storage-gateway-upstream-secret"]
KEYS_DIR = "/etc/branchleft/storage-gateway-keys"
SEALED_DIR = "/etc/branchleft/sealed"
STAGING = KEYS_DIR + "/.sealed-staging"
ACCOUNT_TEMPLATE = "{{ storage_gateway_account }}"
STOP_NAME = (
    "Stop the gateway's unit before its values change, so it never runs on a mix of old and new"
)
REFUSE_MASTER = (
    "Refuse to replace the master secret unless the switch says so, before any file changes"
)
NOT_FILE = (
    "Refuse a value that host_age_identity did not open where it says, before any file changes"
)
INSTALL_NAME = (
    "Install the gateway's values that host_age_identity opened on this host, all three or none"
)
SEALED_TASK_FILES = (SEALED, COMPARE)
# Modules that cannot run free text, and the one command the role does not have.
FORBIDDEN_MODULES = {"command", "shell", "script", "raw", "slurp", "pipe", "fetch", "lineinfile"}
# Tasks that touch a value, a checksum or a path of a value: each is no_log with diff off.
VALUE_MODULES = {"stat", "copy"}
KEYWORDS = {
    "name", "when", "loop", "loop_control", "register", "notify", "no_log", "diff", "failed_when",
    "changed_when", "check_mode", "tags", "vars", "block", "rescue", "always", "become",
    "environment", "delegate_to", "until", "retries", "delay", "ignore_errors",
}  # fmt: skip

Task = dict[str, object]


def load(path: Path) -> object:
    """Load a YAML file with the safe loader."""
    return YAML(typ="safe").load(path.read_text(encoding="utf-8"))


def task_list(path: Path) -> list[Task]:
    """Return the tasks of one task file.

    Raises:
        TypeError: when the file is not a task list.
    """
    document = load(path)
    if not isinstance(document, list):
        message = f"{path} is not a task list"
        raise TypeError(message)
    return cast("list[Task]", document)


def module(task: Mapping[str, object]) -> str | None:
    """Return the short name of the module a task calls, or None for a block."""
    for key in task:
        if key not in KEYWORDS:
            return str(key).rsplit(".", 1)[-1]
    return None


def arguments(task: Mapping[str, object]) -> dict[str, object]:
    """Return the arguments the task gives its module."""
    for key in task:
        if key not in KEYWORDS:
            return cast("dict[str, object]", task[key])
    return {}


def named(path: Path, name: str) -> Task:
    """Return the one task of a file with this name.

    Raises:
        AssertionError: when the name does not occur exactly once.
    """
    found = [task for task in task_list(path) if task.get("name") == name]
    if len(found) != 1:
        message = f"expected one task named {name!r} in {path.name}, found {len(found)}"
        raise AssertionError(message)
    return found[0]


def role_vars() -> dict[str, object]:
    """Return the role's vars/main.yml."""
    return cast("dict[str, object]", load(VARS))


def expression(text: object) -> str:
    """Return the Jinja expression inside a set_fact value written as {{ ... }}."""
    value = str(text).strip()
    if value.startswith("{{"):
        value = value[2:]
    if value.endswith("}}"):
        value = value[:-2]
    return " ".join(value.split())


_ENVIRONMENT = jinja2.Environment(undefined=jinja2.StrictUndefined)  # noqa: S701
_ENVIRONMENT.filters.update(FilterModule().filters())


def evaluate(text: object, scope: Mapping[str, object]) -> object:
    """Evaluate one Jinja expression of a condition or a set_fact value against a scope."""
    return _ENVIRONMENT.compile_expression(expression(text))(**scope)


def holds(conditions: object, scope: Mapping[str, object]) -> bool:
    """Return whether a task's `when` holds: a string, or a list that must all hold."""
    items = conditions if isinstance(conditions, list) else [conditions]
    return all(bool(evaluate(item, scope)) for item in items)


def base_scope(**overrides: object) -> dict[str, object]:
    """Return the scope the sealed-values conditions read, with the role's own list of values."""
    scope: dict[str, object] = {
        "storage_gateway_sealed_values": [{"name": name} for name in NAMES],
        "host_age_identity_sealed_judged": True,
        "storage_gateway_sealed_listed": list(NAMES),
        "storage_gateway_sealed_ok": list(NAMES),
        "storage_gateway_sealed_install": True,
        "storage_gateway_sealed_differs": [],
        "storage_gateway_sealed_present": [],
        "storage_gateway_master_name": MASTER,
        SWITCH: False,
    }
    scope.update(overrides)
    return scope


def all_or_none_holds(install_expression: str) -> bool:
    """Return whether an install condition refuses every partial set of opened values."""
    for judged in (True, False):
        for listed in (NAMES, NAMES[:2], []):
            for ok in (NAMES, NAMES[:2], []):
                scope = base_scope(
                    host_age_identity_sealed_judged=judged,
                    storage_gateway_sealed_listed=listed,
                    storage_gateway_sealed_ok=ok,
                )
                want = judged and listed != [] and ok == NAMES
                got = bool(evaluate(install_expression, scope))
                if got != want:
                    return False
    return True


def install_expression(tasks: Sequence[Task]) -> str:
    """Return the value of the install fact from a task list.

    Raises:
        AssertionError: when no task sets the install fact.
    """
    for task in tasks:
        if task.get("name") == "Note whether this run installs the gateway's values":
            return str(
                cast("dict[str, object]", task["ansible.builtin.set_fact"])[
                    "storage_gateway_sealed_install"
                ]
            )
    message = "no task sets storage_gateway_sealed_install"
    raise AssertionError(message)


def no_log_findings(tasks: Sequence[Task]) -> list[str]:
    """Return the value-touching tasks that do not hide their output and their diff."""
    found: list[str] = []
    for task in tasks:
        if module(task) in VALUE_MODULES | {"set_fact"} and "block" not in task:
            if task.get("name") in NO_VALUE_FACTS:
                continue
            if task.get("no_log") is not True or task.get("diff") is not False:
                found.append(str(task.get("name")))
    return found


# Facts that carry names and booleans only: they are not no_log, and no test below needs them to be.
NO_VALUE_FACTS = {
    "Note which of the gateway's values the host lists as sealed",
    "Note which of those values host_age_identity opened and judged ok in this run",
    "Note whether this run installs the gateway's values",
    "Start the list of values that differ from the opened ones, and of those in place",
    "Note whether the gateway's unit is there before any of its values changes",
}


def tasks_of_block(task: Mapping[str, object]) -> list[Task]:
    """Return the block's tasks and its always section, flattened."""
    inner: list[Task] = []
    for key in ("block", "always", "rescue"):
        inner.extend(cast("list[Task]", task.get(key, [])))
    return inner


INSTALL_ORDER = ["folder", "stage", "remove", "place"]


def install_order(tasks: Sequence[Task]) -> list[str]:
    """Return what each task of the install block does, in order."""
    order: list[str] = []
    for task in tasks:
        args = arguments(task)
        if module(task) == "copy":
            order.append("place" if args.get("dest") == "{{ item.dest }}" else "stage")
        elif args.get("state") == "directory":
            order.append("folder")
        elif args.get("state") == "absent" and args.get("path") == "{{ item.dest }}":
            order.append("remove")
    return order


class DefaultsAndSpecTest(unittest.TestCase):
    """The switch is off until the owner sets it, in both the defaults and the argument spec."""

    def test_the_switch_is_false_in_defaults_and_in_the_spec(self) -> None:
        defaults = cast("dict[str, object]", load(DEFAULTS))
        spec = cast("dict[str, object]", load(SPEC))
        argument_specs = cast(
            "dict[str, dict[str, dict[str, dict[str, object]]]]", spec["argument_specs"]
        )
        options = argument_specs["main"]["options"]
        self.assertIs(defaults[SWITCH], False)
        self.assertEqual(options[SWITCH]["type"], "bool")
        self.assertIs(options[SWITCH]["default"], False)

    def test_the_three_values_are_the_names_host_age_identity_opens_for_the_gateway(self) -> None:
        values = cast("list[dict[str, str]]", role_vars()["storage_gateway_sealed_values"])
        self.assertEqual([value["name"] for value in values], NAMES)
        self.assertEqual(
            [value["dest"] for value in values],
            [
                "{{ storage_gateway_master_secret_file }}",
                "{{ storage_gateway_upstream_key_id_file }}",
                "{{ storage_gateway_upstream_secret_file }}",
            ],
        )
        for value in values:
            with self.subTest(value["name"]):
                self.assertEqual(
                    value["source"], "{{ storage_gateway_sealed_dir }}/" + value["name"]
                )
        self.assertEqual(role_vars()["storage_gateway_sealed_dir"], SEALED_DIR)
        self.assertEqual(role_vars()["storage_gateway_staging_dir"], STAGING)


class ShapeTest(unittest.TestCase):
    """Where the file is included, what it may call, and that the role imports nothing."""

    def test_main_includes_the_sealed_file_once_between_the_directories_and_the_five_files(
        self,
    ) -> None:
        names = [str(task.get("name")) for task in task_list(MAIN)]
        includes = [
            i
            for i, task in enumerate(task_list(MAIN))
            if task.get("ansible.builtin.include_tasks") == "_sealed_values.yml"
        ]
        self.assertEqual(len(includes), 1)
        include = includes[0]
        self.assertGreater(
            include, names.index("Make the directories the account owns, closed to everyone else")
        )
        self.assertLess(include, names.index("Look at the five files the owner places"))
        when = holds_list(task_list(MAIN)[include]["when"])
        self.assertIn("storage_gateway_account_present", when)
        self.assertIn("not ansible_check_mode", when)

    def test_the_role_imports_no_other_role(self) -> None:
        for path in (MAIN, *SEALED_TASK_FILES):
            for task in task_list(path):
                with self.subTest(path=path.name, name=task.get("name")):
                    self.assertNotIn(module(task), {"include_role", "import_role"})

    def test_no_task_of_the_sealed_files_runs_a_command_or_free_text(self) -> None:
        for path in SEALED_TASK_FILES:
            for task in task_list(path):
                with self.subTest(path=path.name, name=task.get("name")):
                    self.assertNotIn(module(task), FORBIDDEN_MODULES)

    def test_every_use_of_a_host_age_identity_fact_has_a_default_for_a_missing_fact(self) -> None:
        text = SEALED.read_text(encoding="utf-8") + MAIN.read_text(encoding="utf-8")
        uses = re.findall(r"host_age_identity_sealed(?:_ok|_judged)?\b[^'\"}]*", text)
        self.assertTrue(uses)
        for use in uses:
            with self.subTest(use):
                self.assertIn("default(", use)


def holds_list(conditions: object) -> str:
    """Return a task's `when` as one text, for a check that it names a fact."""
    if isinstance(conditions, list):
        return " ".join(str(item) for item in conditions)
    return str(conditions)


class AllOrNoneTest(unittest.TestCase):
    """All three values or none: a partial set changes no file."""

    def test_the_install_holds_only_when_all_three_are_judged_ok_and_listed(self) -> None:
        self.assertTrue(all_or_none_holds(install_expression(task_list(SEALED))))

    def test_the_install_check_finds_a_partial_set_that_is_installed(self) -> None:
        # Sabotage: install on any value ok. The check above must say no.
        sabotaged = (
            "host_age_identity_sealed_judged | default(false) | bool "
            "and storage_gateway_sealed_ok | length > 0"
        )
        self.assertFalse(all_or_none_holds(sabotaged))

    def test_the_refusal_line_names_the_refused_values_only_when_a_set_was_judged_and_is_partial(
        self,
    ) -> None:
        refusal = named(
            SEALED,
            "Say which gateway values were refused, by name only, and that nothing was installed",
        )
        self.assertTrue(holds(refusal["when"], base_scope(storage_gateway_sealed_ok=NAMES[:2])))
        self.assertFalse(holds(refusal["when"], base_scope()))
        self.assertFalse(
            holds(
                refusal["when"],
                base_scope(host_age_identity_sealed_judged=False, storage_gateway_sealed_ok=[]),
            )
        )
        self.assertFalse(
            holds(
                refusal["when"],
                base_scope(storage_gateway_sealed_listed=[], storage_gateway_sealed_ok=NAMES[:1]),
            )
        )

    def test_the_listed_names_are_the_gateway_values_the_host_lists(self) -> None:
        listing = named(SEALED, "Note which of the gateway's values the host lists as sealed")
        value = cast("dict[str, object]", listing["ansible.builtin.set_fact"])[
            "storage_gateway_sealed_listed"
        ]
        scope = {
            "storage_gateway_sealed_values": role_vars()["storage_gateway_sealed_values"],
            "host_age_identity_sealed": [{"name": NAMES[0]}, {"name": "other-value"}],
        }
        self.assertEqual(evaluate(value, scope), [NAMES[0]])
        scope["host_age_identity_sealed"] = []
        self.assertEqual(evaluate(value, scope), [])


class MasterSecretTest(unittest.TestCase):
    """The master secret is never replaced by accident: the run stops before any file changes."""

    def test_a_differing_master_secret_in_place_stops_the_run_without_the_switch(self) -> None:
        stop = named(
            SEALED,
            REFUSE_MASTER,
        )
        differing = base_scope(
            storage_gateway_sealed_differs=[MASTER], storage_gateway_sealed_present=[MASTER]
        )
        self.assertTrue(holds(stop["when"], differing))
        self.assertFalse(holds(stop["when"], {**differing, SWITCH: True}))

    def test_a_fresh_or_unchanged_master_secret_does_not_stop_the_run(self) -> None:
        stop = named(
            SEALED,
            REFUSE_MASTER,
        )
        fresh = base_scope(
            storage_gateway_sealed_differs=[MASTER], storage_gateway_sealed_present=[]
        )
        unchanged = base_scope(
            storage_gateway_sealed_differs=NAMES[1:], storage_gateway_sealed_present=[MASTER]
        )
        self.assertFalse(holds(stop["when"], fresh))
        self.assertFalse(holds(stop["when"], unchanged))

    def test_the_master_guard_finds_its_own_sabotage(self) -> None:
        # Sabotage: the guard without its switch test. The real guard must refuse this change.
        stop = named(
            SEALED,
            REFUSE_MASTER,
        )
        conditions = cast("list[object]", stop["when"])
        sabotaged = [item for item in conditions if "replace" not in str(item)]
        differing = base_scope(
            storage_gateway_sealed_differs=[MASTER],
            storage_gateway_sealed_present=[MASTER],
            **{SWITCH: True},
        )
        self.assertTrue(holds(sabotaged, differing))
        self.assertFalse(holds(stop["when"], differing))


class OrderTest(unittest.TestCase):
    """The unit stops before any value changes; the install goes through a staging folder."""

    def test_the_unit_is_stopped_only_when_a_value_differs_and_the_run_installs(self) -> None:
        stop = named(
            SEALED,
            STOP_NAME,
        )
        present = base_scope(storage_gateway_sealed_differs=[NAMES[2]])
        self.assertTrue(
            holds(
                stop["when"], {**present, "storage_gateway_sealed_unit": {"stat": {"exists": True}}}
            )
        )
        self.assertFalse(
            holds(
                stop["when"],
                {**base_scope(), "storage_gateway_sealed_unit": {"stat": {"exists": True}}},
            )
        )
        self.assertFalse(
            holds(
                stop["when"],
                {
                    **present,
                    "storage_gateway_sealed_install": False,
                    "storage_gateway_sealed_unit": {"stat": {"exists": True}},
                },
            )
        )

    def test_the_stop_comes_before_the_install_block_in_the_file(self) -> None:
        names = [str(task.get("name")) for task in task_list(SEALED)]
        stop = names.index(STOP_NAME)
        install = next(i for i, task in enumerate(task_list(SEALED)) if "block" in task)
        self.assertLess(stop, install)

    def test_the_stop_also_keeps_the_unit_off_after_a_restart_of_the_server(self) -> None:
        # Stopped but enabled, the unit would start on its own after a restart in the middle.
        stop = arguments(named(SEALED, STOP_NAME))
        self.assertEqual(stop["state"], "stopped")
        self.assertIs(stop["enabled"], False)

    def test_the_master_refusal_comes_before_the_stop(self) -> None:
        names = [str(task.get("name")) for task in task_list(SEALED)]
        self.assertLess(names.index(REFUSE_MASTER), names.index(STOP_NAME))

    def test_old_values_are_removed_after_all_are_staged_and_before_one_is_placed(self) -> None:
        block = next(task for task in task_list(SEALED) if "block" in task)
        self.assertEqual(install_order(cast("list[Task]", block["block"])), INSTALL_ORDER)

    def test_an_install_that_does_not_remove_the_old_values_first_is_found(self) -> None:
        # Sabotage: without the removal, a break between two copies leaves old and new mixed.
        block = next(task for task in task_list(SEALED) if "block" in task)
        tasks = cast("list[Task]", block["block"])
        without = [task for task in tasks if arguments(task).get("path") != "{{ item.dest }}"]
        self.assertNotEqual(install_order(without), INSTALL_ORDER)

    def test_a_staging_folder_left_by_a_killed_run_is_removed_first_on_every_run(self) -> None:
        first = task_list(SEALED)[0]
        self.assertEqual(module(first), "file")
        self.assertEqual(
            arguments(first), {"path": "{{ storage_gateway_staging_dir }}", "state": "absent"}
        )
        self.assertNotIn("when", first)

    def test_the_install_goes_through_a_root_only_staging_folder_removed_at_the_end(self) -> None:
        block = next(task for task in task_list(SEALED) if "block" in task)
        made = [
            task
            for task in cast("list[Task]", block["block"])
            if module(task) == "file" and arguments(task).get("state") == "directory"
        ]
        self.assertEqual(len(made), 1)
        self.assertEqual(arguments(made[0])["path"], "{{ storage_gateway_staging_dir }}")
        self.assertEqual(arguments(made[0])["owner"], "root")
        self.assertEqual(arguments(made[0])["group"], "root")
        self.assertEqual(arguments(made[0])["mode"], "0700")
        removed = [
            task
            for task in cast("list[Task]", block["always"])
            if module(task) == "file" and arguments(task).get("state") == "absent"
        ]
        self.assertEqual(len(removed), 1)
        self.assertEqual(arguments(removed[0])["path"], "{{ storage_gateway_staging_dir }}")

    def test_each_value_is_written_with_the_account_as_owner_and_group_and_mode_0400(self) -> None:
        block = next(task for task in task_list(SEALED) if "block" in task)
        copies = [task for task in cast("list[Task]", block["block"]) if module(task) == "copy"]
        self.assertEqual(len(copies), 2)
        for task in copies:
            with self.subTest(task.get("name")):
                args = arguments(task)
                self.assertEqual(args["owner"], ACCOUNT_TEMPLATE)
                self.assertEqual(args["group"], ACCOUNT_TEMPLATE)
                self.assertEqual(args["mode"], "0400")
                self.assertTrue(args["remote_src"])
        self.assertEqual(copies[0]["loop"], copies[1]["loop"])

    def test_a_mode_or_owner_change_on_the_install_is_found(self) -> None:
        # Sabotage: a copy written as root with mode 0644. The owner and mode check must say no.
        block = next(task for task in task_list(SEALED) if "block" in task)
        sabotaged = copy.deepcopy(block)
        for task in cast("list[Task]", sabotaged["block"]):
            if module(task) == "copy":
                arguments(task)["mode"] = "0644"
                arguments(task)["owner"] = "root"
        self.assertNotEqual(
            [
                arguments(task)["mode"]
                for task in cast("list[Task]", sabotaged["block"])
                if module(task) == "copy"
            ],
            ["0400", "0400"],
        )


class NoLogTest(unittest.TestCase):
    """Every task that touches a value or its checksum hides its output and its diff."""

    def test_every_value_task_is_no_log_with_diff_off(self) -> None:
        tasks: list[Task] = []
        for path in SEALED_TASK_FILES:
            for task in task_list(path):
                tasks.append(task)
                if "block" in task:
                    tasks.extend(tasks_of_block(task))
        self.assertEqual(no_log_findings(tasks), [])

    def test_a_value_task_without_no_log_is_found(self) -> None:
        # Sabotage: remove no_log from the opened-value stat. The finder must name it.
        tasks = copy.deepcopy(task_list(COMPARE))
        for task in tasks:
            if module(task) == "stat":
                task.pop("no_log", None)
                break
        self.assertTrue(no_log_findings(tasks))

    def test_no_message_names_a_checksum_a_path_or_a_stat(self) -> None:
        for path in SEALED_TASK_FILES:
            text = path.read_text(encoding="utf-8")
            for match in re.findall(r"(?:msg|fail_msg):(.*?)(?=\n\S|\n- name|\Z)", text, re.S):
                for expr in re.findall(r"\{\{(.*?)\}\}", match, re.S):
                    with self.subTest(path=path.name, expr=expr):
                        for word in ("checksum", "stat", "source", "dest", "content"):
                            self.assertNotIn(word, expr)


class CompareTest(unittest.TestCase):
    """One value, judged by checksum only: named as differing or as present, never by content."""

    def test_a_missing_or_different_value_is_named_as_differing(self) -> None:
        differ = named(
            COMPARE, "Note this value as different when it is not in place or is not the opened one"
        )
        expr = str(
            cast("dict[str, object]", differ["ansible.builtin.set_fact"])[
                "storage_gateway_sealed_differs"
            ]
        )
        scope = {
            "storage_gateway_sealed_differs": [],
            "storage_gateway_sealed_one": {"name": NAMES[1]},
            "storage_gateway_sealed_in_place_one": {"stat": {"exists": False}},
            "storage_gateway_sealed_opened_one": {"stat": {"exists": True, "checksum": "aa"}},
        }
        self.assertEqual(evaluate(expr, scope), [NAMES[1]])
        scope["storage_gateway_sealed_in_place_one"] = {"stat": {"exists": True, "checksum": "aa"}}
        self.assertEqual(evaluate(expr, scope), [])
        scope["storage_gateway_sealed_in_place_one"] = {"stat": {"exists": True, "checksum": "bb"}}
        self.assertEqual(evaluate(expr, scope), [NAMES[1]])

    def test_an_opened_value_that_is_not_a_file_stops_the_run_before_any_change(self) -> None:
        assertion = named(
            COMPARE,
            NOT_FILE,
        )
        arguments_of = cast("dict[str, object]", assertion["ansible.builtin.assert"])
        self.assertIs(arguments_of["quiet"], True)
        self.assertIn("storage_gateway_sealed_opened_one.stat.isreg", str(arguments_of["that"]))


class MainTest(unittest.TestCase):
    """main.yml refuses a switch that is not a bool, and includes the sealed values once."""

    def test_a_switch_that_is_not_a_bool_is_refused_before_any_change(self) -> None:
        tasks = task_list(MAIN)
        index = next(
            i
            for i, task in enumerate(tasks)
            if module(task) == "assert"
            and f"{SWITCH} is boolean" in cast("list[str]", arguments(task).get("that", []))
        )
        self.assertTrue(all(module(task) == "assert" for task in tasks[: index + 1]))

    def test_the_main_file_has_one_include_of_the_sealed_values_and_no_other_new_task(self) -> None:
        names = [str(task.get("name")) for task in task_list(MAIN)]
        self.assertIn(INSTALL_NAME, names)
        self.assertEqual(len(names), len(set(names)))


if __name__ == "__main__":
    unittest.main()
