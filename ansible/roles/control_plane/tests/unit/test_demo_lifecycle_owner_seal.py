"""Unit tests for the sealed owner address of the demo lifecycle worker.

The owner's address may arrive sealed, in a root-only file made earlier in the play, instead
of from the host's inputs. These tests read tasks/main.yml and vars/main.yml and hold these rules:
the sealed file is read whenever it is a regular file, also when the host's inputs give an
address; the sealed address is taken only when it matches the one-address pattern; the trial mail
list reads the sealed fact alone; a value that does not match never stops the play and is never
printed; and the read is read-only, so check mode runs it too.

Sabotage: test_sabotage_the_pattern_check_is_missing breaks the match and names the test that fails.
"""

import base64
import unittest
from collections.abc import Mapping

from ansible.parsing.dataloader import DataLoader
from ansible.plugins.loader import init_plugin_loader
from ansible.template import Templar, trust_as_template
from sink_support import MAIN_TASKS, ROLE, VARS, _mapping, _named, _tasks, _text, _yaml

SEAL_FILE = "/etc/branchleft/sealed/demo-lifecycle-owner-email"
REFUSE_OWNER = "Refuse an owner address that is set and is not one plain address"
SEAL_STAT = "Look for the sealed owner address file"
SEAL_RESET = "Set the sealed owner address to empty before the sealed file is read"
SEAL_READ = "Read the sealed owner address when the sealed file is there"
SEAL_TAKE = "Take the sealed owner address only when it is one plain address"
SEAL_COPY = "Take the sealed owner address for the worker when the host's inputs give none"
SEAL_REFUSED = "Say the sealed owner address was refused, never its value"
DEBUG_TEXT = "the sealed owner address is not one plain address and is not used"
OWNER = "control_plane_lifecycle_owner_email"
SEALED = "control_plane_lifecycle_sealed_owner_email"
SET_INPUT = "Set the worker's owner address from the host's input, or empty when none is given"


def _main_tasks(text: str | None = None) -> list[Mapping[str, object]]:
    return _tasks(text if text is not None else _text(MAIN_TASKS))


def _task(name: str, tasks: list[Mapping[str, object]] | None = None) -> Mapping[str, object]:
    return _named(tasks if tasks is not None else _main_tasks())[name]


def _when(task: Mapping[str, object]) -> str:
    value = task.get("when", [])
    items = value if isinstance(value, list) else [value]
    return "\n".join(str(item) for item in items)


class SealedOwnerOrderTests(unittest.TestCase):
    def test_the_seal_tasks_come_before_the_owner_refusal(self) -> None:
        names = [str(task.get("name")) for task in _main_tasks()]
        refusal = names.index(REFUSE_OWNER)
        for name in (SEAL_STAT, SEAL_RESET, SEAL_READ, SEAL_TAKE, SEAL_COPY, SEAL_REFUSED):
            with self.subTest(name):
                self.assertLess(names.index(name), refusal)

    def test_the_file_path_is_the_fixed_one_in_vars(self) -> None:
        self.assertIn(
            f"control_plane_lifecycle_sealed_owner_email_file: {SEAL_FILE}\n", _text(VARS)
        )


class SealedOwnerReadTests(unittest.TestCase):
    def test_the_file_is_read_whenever_it_is_a_regular_file(self) -> None:
        # Read also when the host's inputs give an address: the list must hold the sealed one then.
        when = _when(_task(SEAL_READ))
        self.assertNotIn("owner_email", when)
        self.assertIn("control_plane_sealed_owner_email_stat.stat.exists", when)
        self.assertIn("control_plane_sealed_owner_email_stat.stat.isreg", when)

    def test_the_read_and_the_take_never_show_a_value(self) -> None:
        for name in (SEAL_STAT, SEAL_RESET, SEAL_READ, SEAL_TAKE, SEAL_COPY):
            with self.subTest(name):
                task = _task(name)
                self.assertIs(task.get("no_log"), True, name)
                self.assertIs(task.get("diff"), False, name)

    def test_the_refusal_message_names_no_variable_and_no_value(self) -> None:
        # The debug line prints a constant. It is not no_log: it carries no value and no variable.
        msg = str(_mapping(_task(SEAL_REFUSED)["ansible.builtin.debug"])["msg"])
        for token in ("{{", "control_plane_", "demo_lifecycle", "raw", "content", "b64"):
            self.assertNotIn(token, msg, token)

    def test_the_stat_does_not_follow_a_link(self) -> None:
        stat_args = _mapping(_task(SEAL_STAT)["ansible.builtin.stat"])
        self.assertIs(stat_args["follow"], False)
        self.assertEqual(stat_args["path"], "{{ control_plane_lifecycle_sealed_owner_email_file }}")

    def test_the_read_is_a_slurp_of_the_fixed_file_only(self) -> None:
        self.assertEqual(
            _mapping(_task(SEAL_READ)["ansible.builtin.slurp"])["src"],
            "{{ control_plane_lifecycle_sealed_owner_email_file }}",
        )

    def test_the_sealed_fact_is_reset_to_empty_on_every_run(self) -> None:
        task = _task(SEAL_RESET)
        self.assertEqual(_mapping(task["ansible.builtin.set_fact"]), {SEALED: ""})


class SealedOwnerMatchTests(unittest.TestCase):
    def test_the_sealed_fact_is_set_only_when_it_matches_the_pattern(self) -> None:
        task = _task(SEAL_TAKE)
        self.assertEqual(_mapping(task["ansible.builtin.set_fact"]).keys(), {SEALED})
        when = _when(task)
        self.assertIn("control_plane_sealed_owner_email_raw.content is defined", when)
        self.assertIn("is match(control_plane_lifecycle_owner_email_pattern)", when)

    def test_the_copy_takes_the_sealed_address_only_when_no_input_gives_one(self) -> None:
        task = _task(SEAL_COPY)
        self.assertEqual(_mapping(task["ansible.builtin.set_fact"]).keys(), {OWNER})
        when = _when(task)
        self.assertIn("(control_plane_lifecycle_owner_email | length) == 0", when)
        self.assertIn("(control_plane_lifecycle_sealed_owner_email | length) > 0", when)

    def test_the_debug_line_says_it_is_not_used_and_never_names_the_value(self) -> None:
        task = _task(SEAL_REFUSED)
        debug = _mapping(task["ansible.builtin.debug"])
        self.assertEqual(str(debug["msg"]), DEBUG_TEXT)
        self.assertNotIn("content", str(debug["msg"]))
        when = _when(task)
        self.assertIn("is not match(control_plane_lifecycle_owner_email_pattern)", when)

    def test_no_assert_is_reached_with_a_bad_sealed_value(self) -> None:
        # Every assert before the worker's refusals must not depend on the sealed value. The owner
        # refusal only sees an address set from the inputs, and the seal sets only a matching one.
        for task in _main_tasks():
            if "ansible.builtin.assert" in task:
                self.assertNotIn(
                    "sealed", str(task.get("name")).lower(), "an assert names the sealed value"
                )
        refusal = _task(REFUSE_OWNER)
        assertion = _mapping(refusal["ansible.builtin.assert"])
        self.assertIn("(demo_lifecycle_owner_email | default('')) | length == 0", str(assertion))

    def test_sabotage_the_pattern_check_is_missing(self) -> None:
        """Take the pattern out of the take task: the set would then accept any value. Shown red by
        removing the match from a copy of the text, which this test then refuses."""
        text = _text(MAIN_TASKS)
        broken = text.replace(
            "      (control_plane_sealed_owner_email_raw.content | ansible.builtin.b64decode"
            " | ansible.builtin.trim)\n"
            "      is match(control_plane_lifecycle_owner_email_pattern)\n",
            "      control_plane_sealed_owner_email_raw.content is defined\n",
        )
        self.assertNotEqual(text, broken, "the sabotage must change the text")
        with self.assertRaises(AssertionError):
            self._assert_take_is_pattern_checked(_main_tasks(broken))

    def _assert_take_is_pattern_checked(self, tasks: list[Mapping[str, object]]) -> None:
        self.assertIn(
            "is match(control_plane_lifecycle_owner_email_pattern)",
            _when(_task(SEAL_TAKE, tasks)),
            "the address is taken without the one-address pattern check",
        )


def _value(values: Mapping[str, object], expression: str) -> object:
    """Evaluate one expression with Ansible's own templating, as the task would."""
    loader = DataLoader()
    loader.set_basedir(str(ROLE))
    return Templar(loader=loader, variables=dict(values)).template(
        trust_as_template("{{ " + expression + " }}")
    )


def _holds(values: Mapping[str, object], task: Mapping[str, object]) -> bool:
    """Whether every `when:` of the task holds, evaluated with Ansible's templating."""
    conditions = task.get("when", [])
    items = conditions if isinstance(conditions, list) else [conditions]
    return all(bool(_value(values, str(item))) for item in items)


def _templated(values: Mapping[str, object], task: Mapping[str, object], fact: str) -> object:
    value = _mapping(task["ansible.builtin.set_fact"])[fact]
    loader = DataLoader()
    loader.set_basedir(str(ROLE))
    return Templar(loader=loader, variables=dict(values)).template(trust_as_template(str(value)))


def _owner_run(
    values: dict[str, object], tasks: Mapping[str, Mapping[str, object]]
) -> tuple[object, object]:
    """Run the owner tasks in the play's order. Returns the copy's address and the sealed fact."""
    init_plugin_loader()
    run = dict(values)
    run[OWNER] = _templated(run, tasks[SET_INPUT], OWNER)
    run[SEALED] = _templated(run, tasks[SEAL_RESET], SEALED)
    if _holds(run, tasks[SEAL_READ]):
        run["control_plane_sealed_owner_email_raw"] = {"content": run["_sealed_b64"]}
    if _holds(run, tasks[SEAL_TAKE]):
        run[SEALED] = _templated(run, tasks[SEAL_TAKE], SEALED)
    if _holds(run, tasks[SEAL_COPY]):
        run[OWNER] = _templated(run, tasks[SEAL_COPY], OWNER)
    return run[OWNER], run[SEALED]


class SealedOwnerTemplatingTests(unittest.TestCase):
    """The real when: and value expressions of the owner tasks, run by Ansible's templating."""

    def setUp(self) -> None:
        self.tasks = _named(_tasks(_text(MAIN_TASKS)))
        self.pattern = str(
            _mapping(_yaml(_text(VARS)))["control_plane_lifecycle_owner_email_pattern"]
        )

    def _run(
        self, host_input: str | None, sealed: str | None, **extra: object
    ) -> tuple[object, object]:
        values: dict[str, object] = {
            "control_plane_lifecycle_owner_email_pattern": self.pattern,
            "control_plane_sealed_owner_email_stat": {
                "stat": {"exists": sealed is not None, "isreg": sealed is not None}
            },
            "_sealed_b64": base64.b64encode((sealed or "").encode()).decode(),
            **extra,
        }
        if host_input is not None:
            values["demo_lifecycle_owner_email"] = host_input
        return _owner_run(values, self.tasks)

    def test_each_case_leaves_the_facts_the_way_the_rule_says(self) -> None:
        cases = (
            # name, host input, sealed file, copy's address, sealed fact
            (
                "input wins over sealed; the list still holds the sealed one",
                "owner@example.invalid",
                "sealed@example.invalid",
                "owner@example.invalid",
                "sealed@example.invalid",
            ),
            (
                "only sealed",
                None,
                "sealed@example.invalid",
                "sealed@example.invalid",
                "sealed@example.invalid",
            ),
            ("sealed bad: empty, worker off", None, "not an address", "", ""),
            ("neither: empty", None, None, "", ""),
        )
        for name, host_input, sealed, copy_expected, sealed_expected in cases:
            with self.subTest(case=name):
                self.assertEqual(self._run(host_input, sealed), (copy_expected, sealed_expected))

    def test_neither_clears_values_left_by_an_earlier_run(self) -> None:
        stale = {OWNER: "stale@example.invalid", SEALED: "stale@example.invalid"}
        self.assertEqual(self._run(None, None, **stale), ("", ""))

    def test_a_host_input_that_is_not_one_address_is_not_replaced_by_the_sealed_one(self) -> None:
        copy, _ = self._run("not an address", "sealed@example.invalid")
        self.assertEqual(
            copy,
            "not an address",
            "the input wins; its refusal is the input check's, not the seal's",
        )

    def test_sabotage_a_bad_sealed_value_is_taken_when_the_plain_check_is_undone(self) -> None:
        take = dict(self.tasks[SEAL_TAKE])
        items = take["when"]
        if not isinstance(items, list):
            self.fail("the take task must hold a list of conditions")
        when = [str(item) for item in items if "is match(" not in str(item)]
        self.assertEqual(len(when), len(items) - 1, "the sabotage must drop the check")
        self.tasks = {**self.tasks, SEAL_TAKE: {**take, "when": when}}
        # Red mechanism: undone, a malformed sealed value becomes the sealed fact.
        _, sealed = self._run(None, "not an address")
        self.assertEqual(sealed, "not an address")


if __name__ == "__main__":
    unittest.main()
