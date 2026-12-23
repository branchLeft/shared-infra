"""Unit tests for the sealed owner address of the demo lifecycle worker.

The owner's address may arrive sealed, in a root-only file made earlier in the play, instead
of from the host's inputs. These tests read tasks/main.yml and vars/main.yml and hold four rules:
the file is read only when the inputs give no address; the address is taken only when it matches
the one-address pattern; a value that does not match never stops the play and is never printed;
and the read is read-only, so check mode runs it too.

Sabotage: test_sabotage_the_pattern_check_is_missing breaks the match and names the test that fails.
"""

import unittest
from collections.abc import Mapping

from sink_support import MAIN_TASKS, VARS, _mapping, _named, _tasks, _text

SEAL_FILE = "/etc/branchleft/sealed/demo-lifecycle-owner-email"
REFUSE_OWNER = "Refuse an owner address that is set and is not one plain address"
SEAL_STAT = "Look for the sealed owner address file"
SEAL_READ = "Read the sealed owner address when the host's inputs give none"
SEAL_TAKE = "Take the sealed owner address only when it is one plain address"
SEAL_REFUSED = "Say the sealed owner address was refused, never its value"
DEBUG_TEXT = (
    "the sealed owner address is not one plain address; the demo lifecycle worker stays off"
)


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
        for name in (SEAL_STAT, SEAL_READ, SEAL_TAKE, SEAL_REFUSED):
            with self.subTest(name):
                self.assertLess(names.index(name), refusal)

    def test_the_file_path_is_the_fixed_one_in_vars(self) -> None:
        self.assertIn(
            f"control_plane_lifecycle_sealed_owner_email_file: {SEAL_FILE}\n", _text(VARS)
        )


class SealedOwnerReadTests(unittest.TestCase):
    def test_the_file_is_read_only_when_the_inputs_give_no_address(self) -> None:
        when = _when(_task(SEAL_READ))
        self.assertIn(
            "(demo_lifecycle_owner_email | default('', true) | string | length) == 0", when
        )
        self.assertIn("control_plane_sealed_owner_email_stat.stat.isreg", when)

    def test_the_read_and_the_take_never_show_a_value(self) -> None:
        for name in (SEAL_STAT, SEAL_READ, SEAL_TAKE, SEAL_REFUSED):
            with self.subTest(name):
                task = _task(name)
                self.assertIs(task.get("no_log"), True, name)
                self.assertIs(task.get("diff"), False, name)

    def test_the_stat_does_not_follow_a_link(self) -> None:
        stat_args = _mapping(_task(SEAL_STAT)["ansible.builtin.stat"])
        self.assertIs(stat_args["follow"], False)
        self.assertEqual(stat_args["path"], "{{ control_plane_lifecycle_sealed_owner_email_file }}")

    def test_the_read_is_a_slurp_of_the_fixed_file_only(self) -> None:
        self.assertEqual(
            _mapping(_task(SEAL_READ)["ansible.builtin.slurp"])["src"],
            "{{ control_plane_lifecycle_sealed_owner_email_file }}",
        )


class SealedOwnerMatchTests(unittest.TestCase):
    def test_the_address_is_set_only_when_it_matches_the_pattern(self) -> None:
        task = _task(SEAL_TAKE)
        self.assertEqual(
            _mapping(task["ansible.builtin.set_fact"]).keys(), {"demo_lifecycle_owner_email"}
        )
        when = _when(task)
        self.assertIn("control_plane_sealed_owner_email_raw.content is defined", when)
        self.assertIn("is match(control_plane_lifecycle_owner_email_pattern)", when)

    def test_the_debug_line_says_it_stays_off_and_never_names_the_value(self) -> None:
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


if __name__ == "__main__":
    unittest.main()
