"""Unit tests for the trial mail switch of the demo lifecycle worker.

The switch decides whose trial mail may go to a real prospect address. It is off by default. When it
is 'listed', the worker's environment file names the program's three settings, and a list file holds
exactly the sealed owner address, or nothing when that address is not one plain address. The list
never holds an address given in the host's inputs. 'everyone' is refused by name, before anything is
written. A missing or malformed address never stops the play and never widens the list. No task that
handles the address shows it.

The texts are tested as written in vars/main.yml and tasks/, never as rendered with the shipped
switch: a test of a rendered text would compare nothing. Each rule is proven by sabotage in the same
run: the shipped text passes, then a copy with that one mechanism undone fails and names it.
"""

import re
import unittest
from collections.abc import Mapping

from ansible_values import ansible_value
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
    _written,
)

WORKER_TASKS = MAIN_TASKS.parent / "_demo_lifecycle_worker.yml"
REFUSE_SWITCH = "Refuse a trial mail switch that is neither empty nor listed"
OWNER_REFUSAL = "Refuse an owner address that is set and is not one plain address"
LIST_TASK = "Write the trial mail list the worker reads, empty unless the switch is listed"
ENV_WRITE = "Write the stack's interpolation file from whether the provisioning API is enabled"
ENV_TASK = "Write the demo lifecycle worker's environment file from its three inputs"
SEALED_RESET = "Set the sealed owner address to empty before the sealed file is read"
SEALED_READ = "Read the sealed owner address when the sealed file is there"
SEALED_TAKE = "Take the sealed owner address only when it is one plain address"
OWNER_INPUT = "Set the worker's owner address from the host's input, or empty when none is given"
OWNER_COPY = "Take the sealed owner address for the worker when the host's inputs give none"
OWNER = "owner@example.invalid"
SEALED = "sealed@example.invalid"
PAGE = "https://portal.example.invalid/trial"
PROGRAM_NAMES = (
    "LIFECYCLE_ARRIVAL_ACCOUNTS",
    "LIFECYCLE_ARRIVAL_ACCOUNT_LIST_FILE",
    "LIFECYCLE_TRIAL_PAGE_URL",
)
LIST_PATH = "/run/lifecycle/arrival-accounts"
# The variables and facts that hold the address or read it. A task naming one of them handles it.
ADDRESS_NAMES = (
    "demo_lifecycle_owner_email",
    "control_plane_lifecycle_owner_email",
    "control_plane_lifecycle_sealed_owner_email",
    "control_plane_sealed_owner_email_raw",
    "control_plane_lifecycle_arrival_list_text",
)
# The tasks that handle the address, by name. The sweep must find exactly these.
HANDLING = {
    OWNER_INPUT,
    SEALED_RESET,
    SEALED_READ,
    SEALED_TAKE,
    OWNER_COPY,
    LIST_TASK,
    ENV_WRITE,
}


def _render(text: str, context: Mapping[str, object]) -> str:
    return _environment().from_string(text).render(**context)


def _ansible(text: str, values: Mapping[str, object]) -> object:
    """Template one string with Ansible's own templating, as a task would, and return its value."""
    return ansible_value(text, values)


def _addresses(sealed: str | None, invitees: str = "") -> object:
    """Return the role's trial addresses; a sealed value of None leaves the fact unset."""
    values: dict[str, object] = {
        "control_plane_trial_invitees": invitees,
        "control_plane_lifecycle_owner_email_pattern": str(
            _written("control_plane_lifecycle_owner_email_pattern")
        ),
    }
    if sealed is not None:
        values["control_plane_lifecycle_sealed_owner_email"] = sealed
    return _ansible(str(_written("control_plane_trial_addresses")), values)


def _switch_expression(text: str) -> str:
    task = _named(_tasks(text))[REFUSE_SWITCH]
    that = _mapping(task["ansible.builtin.assert"])["that"]
    one = that if isinstance(that, list) and len(that) == 1 else [""]
    return str(one[0])


class SwitchTests(unittest.TestCase):
    def test_the_switch_is_listed_for_release_7b(self) -> None:
        self.assertEqual(_resolved_vars()["control_plane_lifecycle_arrival_accounts"], "listed")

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

    def test_no_assert_but_the_owner_refusal_reads_an_address(self) -> None:
        # A missing or malformed address never stops the play. The one assert that reads an address
        # is the owner input's refusal; every other assert, in either task file, reads no address.
        for path in (MAIN_TASKS, WORKER_TASKS):
            for task in _tasks(_text(path)):
                name = str(task.get("name"))
                if "ansible.builtin.assert" not in task or name == OWNER_REFUSAL:
                    continue
                that = str(_mapping(task["ansible.builtin.assert"]))
                for address in ADDRESS_NAMES:
                    self.assertIsNone(re.search(rf"\b{address}\b", that), f"{name} reads {address}")


class ListTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = str(_written("control_plane_lifecycle_arrival_list_text"))
        self.pattern = str(_written("control_plane_lifecycle_owner_email_pattern"))

    def test_listed_with_the_sealed_address_it_holds_that_address_alone(self) -> None:
        rendered = _render(
            self.text,
            {
                "control_plane_lifecycle_arrival_accounts": "listed",
                "control_plane_trial_addresses": _addresses(SEALED),
            },
        )
        self.assertEqual(rendered, f"{SEALED}\n")
        self.assertEqual(rendered.splitlines(), [SEALED])

    def test_listed_with_no_or_a_malformed_sealed_address_holds_nothing(self) -> None:
        for address in (
            "",
            "not an address",
            "sealed@example.invalid; drop",
            "a b@example.invalid",
        ):
            with self.subTest(address_shape=len(address)):
                rendered = _render(
                    self.text,
                    {
                        "control_plane_lifecycle_arrival_accounts": "listed",
                        "control_plane_trial_addresses": _addresses(address),
                    },
                )
                self.assertEqual(rendered, "", "no address that is not one plain address is listed")
        rendered = _render(
            self.text,
            {
                "control_plane_lifecycle_arrival_accounts": "listed",
                "control_plane_trial_addresses": _addresses(None),
            },
        )
        self.assertEqual(rendered, "", "an absent address holds nothing, and does not fail")

    def test_the_list_reads_the_sealed_fact_and_never_the_copy_address(self) -> None:
        # An address given in the host's inputs reaches the copy's fact, never the list's.
        rendered = _render(
            self.text,
            {
                "control_plane_lifecycle_arrival_accounts": "listed",
                "control_plane_lifecycle_owner_email": OWNER,
                "control_plane_trial_addresses": _addresses(""),
            },
        )
        self.assertEqual(rendered, "", "the input address must not be listed")

    def test_several_invitees_are_listed_and_no_other_address(self) -> None:
        rendered = _render(
            self.text,
            {
                "control_plane_lifecycle_arrival_accounts": "listed",
                "control_plane_trial_addresses": _addresses(
                    SEALED, "a@example.invalid,b@example.invalid"
                ),
            },
        )
        self.assertEqual(rendered.splitlines(), [SEALED, "a@example.invalid", "b@example.invalid"])


class ListContentTests(unittest.TestCase):
    """The list task's content, templated by Ansible: it must be a string in every case."""

    def setUp(self) -> None:
        self.list_raw = str(_written("control_plane_lifecycle_arrival_list_text"))
        self.pattern = str(_written("control_plane_lifecycle_owner_email_pattern"))
        task = _named(_tasks(_text(WORKER_TASKS)))[LIST_TASK]
        self.content = str(_args(task, "copy")["content"])

    def _content(self, accounts: str, sealed: str) -> object:
        list_text = _ansible(
            self.list_raw,
            {
                "control_plane_lifecycle_arrival_accounts": accounts,
                "control_plane_trial_addresses": _addresses(sealed),
            },
        )
        return _ansible(self.content, {"control_plane_lifecycle_arrival_list_text": list_text})

    def _assert_string(self, value: object, case: str) -> None:
        self.assertIsInstance(
            value,
            str,
            f"{case}: the list content is {value!r}, not a string; "
            "the default of control_plane_lifecycle_arrival_list_text is missing",
        )

    def test_off_the_content_is_an_empty_string(self) -> None:
        value = self._content("", SEALED)
        self._assert_string(value, "off")
        self.assertEqual(value, "")

    def test_listed_with_a_good_sealed_address_is_that_address_and_a_line_feed(self) -> None:
        value = self._content("listed", SEALED)
        self._assert_string(value, "listed with a good address")
        self.assertEqual(value, f"{SEALED}\n")

    def test_listed_with_no_sealed_address_is_an_empty_string(self) -> None:
        value = self._content("listed", "")
        self._assert_string(value, "listed with none")
        self.assertEqual(value, "")

    def test_listed_with_a_bad_sealed_address_is_an_empty_string(self) -> None:
        value = self._content("listed", "a b@example.invalid")
        self._assert_string(value, "listed with a bad address")
        self.assertEqual(value, "")


class EnvTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = str(_written("control_plane_lifecycle_arrival_env_text"))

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

    def test_off_the_environment_file_is_byte_for_byte_the_one_before_the_switch(self) -> None:
        # Before the switch the file was the base text alone. Off, the joined file must equal it,
        # as Ansible templates the copy's content: a None from the arrival text would break this.
        base = "LIFECYCLE_BROKER_URL=http://10.0.0.1:18090\n"
        arrival_off = _ansible(self.text, {"control_plane_lifecycle_arrival_accounts": ""})
        content = str(_args(_named(_tasks(_text(WORKER_TASKS)))[ENV_TASK], "copy")["content"])
        value = _ansible(
            content,
            {
                "control_plane_lifecycle_env_text": base,
                "control_plane_lifecycle_arrival_env_text": arrival_off,
            },
        )
        self.assertIsInstance(
            value,
            str,
            f"the env content is {value!r}, not a string; the arrival env text default is missing",
        )
        self.assertEqual(value, base)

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
        self.assertTrue(page, "the shipped page address must not be empty")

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

    def test_the_list_is_written_to_the_list_file(self) -> None:
        copy = _args(self.tasks[LIST_TASK], "copy")
        self.assertEqual(copy["dest"], "{{ control_plane_lifecycle_arrival_list_file }}")

    def test_the_tasks_that_handle_the_address_are_exactly_the_named_ones(self) -> None:
        # Found by what a task reads or writes: a name it uses, never a word in its title. Asserts
        # and the debug line show no value and are left out.
        found: dict[str, Mapping[str, object]] = {}
        for path in (MAIN_TASKS, WORKER_TASKS):
            for task in _tasks(_text(path)):
                if "ansible.builtin.assert" in task or "ansible.builtin.debug" in task:
                    continue
                body = str({key: value for key, value in task.items() if key != "name"})
                if any(re.search(rf"\b{name}\b", body) for name in ADDRESS_NAMES):
                    found[str(task.get("name"))] = task
        self.assertEqual(set(found), HANDLING)
        for name, task in found.items():
            with self.subTest(task=name):
                self.assertIs(task.get("no_log"), True, name)
                self.assertIs(task.get("diff"), False, name)


INVITEE_REFUSAL = "Refuse an invitee list with an entry that is not one plain address"
INVITEE_EXPRESSION = re.compile(
    r"\(control_plane_trial_invitees \| default\('', true\) \| string\)[\s\S]*?\| length == 0"
)


def _invitee_refusal_passes(text: str, invitees: str) -> bool:
    """Template the invitee refusal condition as Ansible would; say whether the play goes on.

    Raises:
        TypeError: the refusal's assert does not list its conditions.
    """
    that = _mapping(_named(_tasks(text))[INVITEE_REFUSAL]["ansible.builtin.assert"])["that"]
    if not isinstance(that, list):
        message = "the refusal's assert must list its conditions"
        raise TypeError(message)
    expression = str(that[0])
    value = ansible_value(
        "{{ " + expression + " }}",
        {
            "control_plane_trial_invitees": invitees,
            "control_plane_lifecycle_owner_email_pattern": str(
                _written("control_plane_lifecycle_owner_email_pattern")
            ),
        },
    )
    return value is True or str(value) == "True"


class InviteeRefusalTests(unittest.TestCase):
    """The refusal of an invitee list with an entry that is not one plain address."""

    def test_an_empty_one_a_single_and_several_plain_addresses_pass(self) -> None:
        text = _text(MAIN_TASKS)
        for invitees in ("", "a@example.invalid", "a@example.invalid, b@example.invalid"):
            with self.subTest(invitees=invitees):
                self.assertTrue(_invitee_refusal_passes(text, invitees))

    def test_an_entry_that_is_not_one_plain_address_is_refused(self) -> None:
        text = _text(MAIN_TASKS)
        for invitees in (
            "a@example.invalid,not an address",
            "a@example.invalid,b@example.invalid,'quoted'@example.invalid",
            "a@example.invalid,$HOME@example.invalid",
            "a@example.invalid,b@example.invalid#x",
        ):
            with self.subTest(invitees=invitees):
                self.assertFalse(_invitee_refusal_passes(text, invitees))

    def test_sabotage_a_bad_entry_passes_when_the_refusal_is_undone(self) -> None:
        text = _text(MAIN_TASKS)
        self.assertFalse(_invitee_refusal_passes(text, "a@example.invalid,not an address"))
        # Red mechanism: with the refusal's condition undone to 'true', a bad entry gets through.
        broken = INVITEE_EXPRESSION.sub("true", text, count=1)
        self.assertNotEqual(text, broken, "the sabotage must change the text")
        self.assertTrue(_invitee_refusal_passes(broken, "a@example.invalid,not an address"))


if __name__ == "__main__":
    unittest.main()
