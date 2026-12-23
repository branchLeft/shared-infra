"""Unit tests for the trial mail switch of the demo lifecycle worker.

The switch decides whose trial mail may go to a real prospect address. It is off by default. When it
is 'listed', the worker's environment file names the program's three settings, and a list file holds
exactly the owner's address, or nothing when that address is not one plain address. 'everyone' is
refused by name, before anything is written. A missing or malformed address never stops the play
and never widens the list. No task that handles the address shows it.

Each rule is proven by sabotage in the same run: the shipped text passes, then a copy with that one
mechanism undone fails and the test names the mechanism.
"""

import unittest
from collections.abc import Mapping

from sink_support import (
    MAIN_TASKS,
    _args,
    _environment,
    _mapping,
    _named,
    _resolved_vars,
    _tasks,
    _text,
    _truth,
)

WORKER_TASKS = MAIN_TASKS.parent / "_demo_lifecycle_worker.yml"
REFUSE_SWITCH = "Refuse a trial mail switch that is neither empty nor listed"
LIST_TASK = "Write the trial mail list the worker reads, empty unless the switch is listed"
OWNER = "owner@example.invalid"
PAGE = "https://portal.example.invalid/trial"
PROGRAM_NAMES = (
    "LIFECYCLE_ARRIVAL_ACCOUNTS",
    "LIFECYCLE_ARRIVAL_ACCOUNT_LIST_FILE",
    "LIFECYCLE_TRIAL_PAGE_URL",
)
LIST_PATH = "/run/lifecycle/arrival-accounts"


def _render(text: str, context: Mapping[str, object]) -> str:
    return _environment().from_string(text).render(**context)


def _switch_expression(text: str) -> str:
    task = _named(_tasks(text))[REFUSE_SWITCH]
    that = _mapping(task["ansible.builtin.assert"])["that"]
    one = that if isinstance(that, list) and len(that) == 1 else [""]
    return str(one[0])


class SwitchTests(unittest.TestCase):
    def test_the_switch_is_off_by_default(self) -> None:
        self.assertEqual(_resolved_vars()["control_plane_lifecycle_arrival_accounts"], "")

    def test_only_empty_and_listed_pass_and_everyone_is_refused(self) -> None:
        expression = _switch_expression(_text(MAIN_TASKS))
        env = _environment()
        for value, allowed in (("", True), ("listed", True), ("everyone", False), ("x", False)):
            with self.subTest(value=value):
                context = {"control_plane_lifecycle_arrival_accounts": value}
                self.assertIs(_truth(env, expression, context), allowed)

    def test_the_refusal_comes_before_the_first_write_and_names_the_variable_only(self) -> None:
        tasks = _tasks(_text(MAIN_TASKS))
        names = [str(task.get("name")) for task in tasks]
        self.assertLess(
            names.index(REFUSE_SWITCH),
            names.index("Create the host configuration directories of the control plane"),
        )
        message = str(_mapping(_named(tasks)[REFUSE_SWITCH]["ansible.builtin.assert"])["fail_msg"])
        self.assertIn("control_plane_lifecycle_arrival_accounts", message)
        self.assertNotIn("{{", message)
        self.assertIn("Nothing was written", message)

    def test_sabotage_everyone_passes_when_the_allowed_values_check_is_undone(self) -> None:
        text = _text(MAIN_TASKS)
        expression = _switch_expression(text)
        self.assertEqual(expression, "control_plane_lifecycle_arrival_accounts in ['', 'listed']")
        broken = text.replace(expression, "control_plane_lifecycle_arrival_accounts is string")
        self.assertNotEqual(text, broken, "the sabotage must change the text")
        # Red mechanism: with the allowed-values check undone, 'everyone' passes the refusal.
        self.assertTrue(
            _truth(
                _environment(),
                _switch_expression(broken),
                {"control_plane_lifecycle_arrival_accounts": "everyone"},
            ),
            "undone, 'everyone' would pass",
        )

    def test_no_assert_refuses_a_listed_switch_because_of_the_address(self) -> None:
        # A missing or malformed address never stops the play: the only assert on the switch is the
        # allowed-values one, and no assert reads the owner's address together with it.
        for task in _tasks(_text(MAIN_TASKS)):
            if "ansible.builtin.assert" not in task:
                continue
            that = str(_mapping(task["ansible.builtin.assert"]).get("that", ""))
            if "arrival_accounts" in that:
                self.assertNotIn("owner_email", that, str(task.get("name")))


class ListTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = str(_resolved_vars()["control_plane_lifecycle_arrival_list_text"])

    def test_off_the_list_is_empty_even_with_a_good_address(self) -> None:
        self.assertEqual(
            _render(
                self.text,
                {
                    "control_plane_lifecycle_arrival_accounts": "",
                    "control_plane_lifecycle_owner_email": OWNER,
                },
            ),
            "",
        )

    def test_listed_with_the_owner_address_it_holds_that_address_alone(self) -> None:
        rendered = _render(
            self.text,
            {
                "control_plane_lifecycle_arrival_accounts": "listed",
                "control_plane_lifecycle_owner_email": OWNER,
            },
        )
        self.assertEqual(rendered, f"{OWNER}\n")
        self.assertEqual(rendered.splitlines(), [OWNER])

    def test_listed_with_no_or_a_malformed_address_holds_nothing(self) -> None:
        for address in ("", "not an address", "owner@example.invalid; drop", "a b@example.invalid"):
            with self.subTest(address_shape=len(address)):
                rendered = _render(
                    self.text,
                    {
                        "control_plane_lifecycle_arrival_accounts": "listed",
                        "control_plane_lifecycle_owner_email": address,
                    },
                )
                self.assertEqual(rendered, "", "no address that is not one plain address is listed")
        rendered = _render(self.text, {"control_plane_lifecycle_arrival_accounts": "listed"})
        self.assertEqual(rendered, "", "an absent address holds nothing, and does not fail")

    def test_sabotage_a_malformed_address_is_listed_once_the_check_is_undone(self) -> None:
        check = (
            " and (control_plane_lifecycle_owner_email | default('', true) | string)"
            " is match(control_plane_lifecycle_owner_email_pattern)"
        )
        self.assertIn(check, self.text, "the sabotage must find the check")
        broken = self.text.replace(check, "")
        rendered = _render(
            broken,
            {
                "control_plane_lifecycle_arrival_accounts": "listed",
                "control_plane_lifecycle_owner_email": "a b@example.invalid",
            },
        )
        # Red mechanism: undone, a malformed address is written to the list.
        self.assertEqual(rendered, "a b@example.invalid\n")


class EnvTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = str(_resolved_vars()["control_plane_lifecycle_arrival_env_text"])

    def test_off_the_environment_file_names_nothing_about_arrival(self) -> None:
        rendered = _render(self.text, {"control_plane_lifecycle_arrival_accounts": ""})
        self.assertEqual(rendered.strip(), "")

    def test_listed_names_the_three_settings_with_the_program_names(self) -> None:
        rendered = _render(
            self.text,
            {
                "control_plane_lifecycle_arrival_accounts": "listed",
                "control_plane_lifecycle_arrival_list_path": LIST_PATH,
                "control_plane_lifecycle_trial_page_url": PAGE,
            },
        )
        self.assertEqual(
            rendered.splitlines(),
            [
                "LIFECYCLE_ARRIVAL_ACCOUNTS=listed",
                f"LIFECYCLE_ARRIVAL_ACCOUNT_LIST_FILE={LIST_PATH}",
                f"LIFECYCLE_TRIAL_PAGE_URL={PAGE}",
            ],
        )
        self.assertEqual(
            tuple(line.split("=", 1)[0] for line in rendered.splitlines()), PROGRAM_NAMES
        )

    def test_listed_always_carries_an_https_page_address_the_program_takes(self) -> None:
        page = str(_resolved_vars()["control_plane_lifecycle_trial_page_url"])
        # The program's rule (trialPageUrlOf): https, no user name or password, no query or
        # fragment, and no character at or below a space, nor a delete.
        self.assertTrue(page.startswith("https://"), "the page must be https")
        self.assertNotIn("@", page.split("//", 1)[1].split("/", 1)[0], "no user name or password")
        self.assertFalse(any(mark in page for mark in "?#"), "no query or fragment")
        self.assertFalse(any(ord(char) <= 0x20 or ord(char) == 0x7F for char in page))
        rendered = _render(
            self.text,
            {
                "control_plane_lifecycle_arrival_accounts": "listed",
                "control_plane_lifecycle_arrival_list_path": LIST_PATH,
                "control_plane_lifecycle_trial_page_url": page,
            },
        )
        self.assertIn(f"LIFECYCLE_TRIAL_PAGE_URL={page}\n", rendered)
        self.assertEqual(page, "https://portal.publicpress.co.uk/")

    def test_sabotage_an_empty_page_address_would_be_written(self) -> None:
        # Red mechanism: were the constant empty, 'listed' would write an empty page address,
        # which the program refuses. The shipped constant is never empty.
        rendered = _render(
            self.text,
            {
                "control_plane_lifecycle_arrival_accounts": "listed",
                "control_plane_lifecycle_arrival_list_path": LIST_PATH,
                "control_plane_lifecycle_trial_page_url": "",
            },
        )
        self.assertIn("LIFECYCLE_TRIAL_PAGE_URL=\n", rendered)
        self.assertNotEqual(
            str(_resolved_vars()["control_plane_lifecycle_trial_page_url"]),
            "",
            "the shipped page address must not be empty",
        )

    def test_the_list_path_is_the_one_the_unit_mounts(self) -> None:
        values = _resolved_vars()
        self.assertEqual(values["control_plane_lifecycle_arrival_list_path"], LIST_PATH)
        self.assertIn(
            f"target={LIST_PATH},readonly",
            _text(MAIN_TASKS.parent.parent / "files" / "branchleft-demo-lifecycle.service"),
        )


class ListTaskTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tasks = _named(_tasks(_text(WORKER_TASKS)))

    def test_the_list_is_owned_like_the_copies_and_never_shown(self) -> None:
        task = self.tasks[LIST_TASK]
        copy = _args(task, "copy")
        self.assertEqual(copy["owner"], "{{ control_plane_lifecycle_account.name }}")
        self.assertEqual(copy["group"], "{{ control_plane_lifecycle_secret_copy_group }}")
        self.assertEqual(copy["mode"], "{{ control_plane_lifecycle_secret_copy_mode }}")
        self.assertIs(task["no_log"], True)
        self.assertIs(task["diff"], False)
        self.assertNotIn("register", task)

    def test_the_list_is_written_from_the_list_text_alone(self) -> None:
        copy = _args(self.tasks[LIST_TASK], "copy")
        self.assertEqual(copy["content"], "{{ control_plane_lifecycle_arrival_list_text }}")
        self.assertEqual(copy["dest"], "{{ control_plane_lifecycle_arrival_list_file }}")

    def test_sabotage_the_list_is_shown_once_its_no_log_is_undone(self) -> None:
        text = _text(WORKER_TASKS)
        block = text.split(f"- name: {LIST_TASK}\n", 1)[1].split("\n\n", 1)[0]
        self.assertIn("no_log: true", block, "the sabotage must find the line")
        broken = text.replace(block, block.replace("no_log: true", "no_log: false"), 1)
        self.assertNotEqual(text, broken)
        self.assertIs(_named(_tasks(broken))[LIST_TASK]["no_log"], False)
        with self.assertRaises(AssertionError):
            self.assertIs(
                _named(_tasks(broken))[LIST_TASK]["no_log"], True, "the list task must not show it"
            )

    def test_every_task_that_handles_the_address_keeps_no_log_and_no_diff(self) -> None:
        for path in (MAIN_TASKS, WORKER_TASKS):
            for task in _tasks(_text(path)):
                name = str(task.get("name"))
                if "ansible.builtin.assert" in task:
                    fail = str(_mapping(task["ansible.builtin.assert"]).get("fail_msg", ""))
                    self.assertNotIn("{{", fail, name)
                    continue
                if not any(key in str(task) for key in ("owner_email", "arrival", "sealed")):
                    continue
                with self.subTest(task=name):
                    self.assertIs(task.get("no_log"), True, name)
                    self.assertIs(task.get("diff"), False, name)


if __name__ == "__main__":
    unittest.main()
