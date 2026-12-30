"""Unit tests for the front door's account list.

The list holds the sealed owner address alone, and only while the identity switch is 'listed'. It is
always written, so the compose secret mount never meets a missing file, and it is written before the
secret-file check that looks for the files the stack mounts. A changed list restarts a running front
door, because the program reads the list only at its start. The texts are templated by
Ansible itself (ansible_value), never compared as written.
"""

import unittest
from pathlib import Path
from typing import cast

from ansible_values import ansible_value
from sink_support import (
    MAIN_TASKS,
    _args,
    _flat,
    _mapping,
    _named,
    _tasks,
    _text,
    _written,
    _yaml,
)

ROLE = Path(__file__).resolve().parents[2]
STACK = ROLE.parents[2] / "hetzner" / "control-plane" / "stack"
WRITE_TASK = "Write the front door's account list, empty unless the identity switch is listed"
RESTART_TASK = "Restart the front door on a changed account list, only where it runs"
SEALED_TAKE = "Take the sealed owner address for the worker when the host's inputs give none"
CHECK_TASK = "Look at each file the stack's compose file names as a secret"
SEALED = "sealed@example.invalid"
PATTERN_NAME = "control_plane_lifecycle_owner_email_pattern"
LIST_PATH = "/etc/branchleft/control-plane/frontdoor-accounts"


def _items(value: object) -> list[str]:
    """Return a YAML sequence's items as text.

    Raises:
        TypeError: The value is not a sequence.
    """
    if not isinstance(value, list):
        message = f"expected a sequence, got {value!r}"
        raise TypeError(message)
    return [str(item) for item in cast(list[object], value)]


def _write_content() -> object:
    """Return the write task's content argument, as written."""
    flat = _flat(_tasks(_text(MAIN_TASKS)))
    return _args(_named(flat)[WRITE_TASK], "copy")["content"]


def _content(accounts: str, sealed: str) -> object:
    """Return what the write task would write: its content template over the list text."""
    return ansible_value(
        str(_write_content()),
        {"control_plane_frontdoor_accounts_text": _render_text(accounts, sealed)},
    )


def _addresses(sealed: str, invitees: str = "", text: str | None = None) -> object:
    return ansible_value(
        text or str(_written("control_plane_trial_addresses")),
        {
            "control_plane_lifecycle_sealed_owner_email": sealed,
            "control_plane_trial_invitees": invitees,
            "control_plane_lifecycle_owner_email_pattern": str(_written(PATTERN_NAME)),
        },
    )


def _render_text(accounts: str, sealed: str, invitees: str = "") -> object:
    return ansible_value(
        str(_written("control_plane_frontdoor_accounts_text")),
        {
            "control_plane_identity_accounts": accounts,
            "control_plane_trial_addresses": _addresses(sealed, invitees),
        },
    )


class ListTextTests(unittest.TestCase):
    def test_listed_with_a_good_sealed_address_is_that_address_and_a_line_feed(self) -> None:
        self.assertEqual(_content("listed", SEALED), f"{SEALED}\n")

    def test_off_the_text_is_an_empty_string(self) -> None:
        value = _content("", SEALED)
        self.assertIsInstance(value, str)
        self.assertEqual(value, "")

    def test_listed_with_no_or_a_malformed_sealed_address_is_empty(self) -> None:
        for sealed in ("", "a b@example.invalid", "not-an-address"):
            with self.subTest(sealed=sealed):
                self.assertEqual(_content("listed", sealed), "")

    def test_several_invitees_are_listed_once_each_after_the_owner(self) -> None:
        value = _render_text(
            "listed", SEALED, f"a@example.invalid, b@example.invalid,{SEALED},a@example.invalid"
        )
        self.assertEqual(value, f"{SEALED}\na@example.invalid\nb@example.invalid\n")

    def test_an_address_in_neither_source_is_not_listed(self) -> None:
        value = str(_render_text("listed", SEALED, "a@example.invalid"))
        self.assertNotIn("unlisted@example.invalid", value.splitlines())
        self.assertEqual(value.splitlines(), [SEALED, "a@example.invalid"])

    def test_a_malformed_entry_adds_nobody(self) -> None:
        self.assertEqual(_addresses("", "not-an-address, ,a b@example.invalid"), [])

    def test_sabotage_a_malformed_address_is_listed_once_the_check_is_undone(self) -> None:
        """The address check is the rule under test: without it a bad value would be listed."""
        text = str(_written("control_plane_trial_addresses"))
        without_check = text.replace(
            "select('match', control_plane_lifecycle_owner_email_pattern)", "select"
        )
        self.assertNotEqual(text, without_check, "the sabotage did not apply")
        self.assertEqual(
            _addresses("a b@example.invalid", text=without_check), ["a b@example.invalid"]
        )


class WriteTaskTests(unittest.TestCase):
    def setUp(self) -> None:
        self.flat = _flat(_tasks(_text(MAIN_TASKS)))
        self.names = [str(task.get("name")) for task in self.flat]
        self.by_name = _named(self.flat)

    def test_the_file_is_always_written_and_never_shown(self) -> None:
        task = self.by_name[WRITE_TASK]
        self.assertNotIn("when", task)
        self.assertIs(task["no_log"], True)
        self.assertIs(task["diff"], False)

    def test_the_owner_and_mode_are_the_front_doors_group_read_mode(self) -> None:
        args = _args(self.by_name[WRITE_TASK], "copy")
        self.assertEqual(args["owner"], "root")
        self.assertEqual(
            str(args["group"]), "{{ control_plane_frontdoor_credential_gid | string }}"
        )
        self.assertEqual(args["mode"], "{{ control_plane_frontdoor_credential_mode }}")

    def test_the_write_comes_after_the_sealed_address_and_before_the_secret_check(self) -> None:
        position = self.names.index(WRITE_TASK)
        self.assertLess(self.names.index(SEALED_TAKE), position)
        self.assertLess(position, self.names.index(CHECK_TASK))

    def test_the_restart_follows_only_a_changed_list_on_a_running_front_door(self) -> None:
        restart = self.by_name[RESTART_TASK]
        self.assertGreater(self.names.index(RESTART_TASK), self.names.index(WRITE_TASK))
        conditions = _items(restart["when"])
        expected_changed = (
            "control_plane_frontdoor_accounts_write.changed | default(false) | ansible.builtin.bool"
        )
        expected_held = "not (control_plane_frontdoor_held | default(true) | ansible.builtin.bool)"
        self.assertIn(expected_changed, conditions)
        self.assertIn(expected_held, conditions)
        self.assertIn("not ansible_check_mode", conditions)
        argv = _items(_args(restart, "command")["argv"])
        self.assertEqual(argv[:2], ["docker", "restart"])
        self.assertEqual(argv[2], "{{ control_plane_frontdoor_container }}")


class ComposeWiringTests(unittest.TestCase):
    def setUp(self) -> None:
        self.compose = _mapping(_yaml((STACK / "compose.yml").read_text(encoding="utf-8")))

    def test_the_front_door_reads_the_listed_mounted_file(self) -> None:
        frontdoor = _mapping(_mapping(self.compose["services"])["frontdoor"])
        environment = _mapping(frontdoor["environment"])
        self.assertEqual(environment["FRONTDOOR_ACCOUNTS"], "listed")
        self.assertEqual(
            environment["FRONTDOOR_ACCOUNT_LIST_FILE"], "/run/secrets/frontdoor-accounts"
        )
        self.assertIn("frontdoor-accounts", _items(frontdoor["secrets"]))

    def test_the_secret_is_the_file_the_role_writes(self) -> None:
        secrets = _mapping(self.compose["secrets"])
        self.assertEqual(_mapping(secrets["frontdoor-accounts"])["file"], LIST_PATH)
        self.assertEqual(str(_written("control_plane_frontdoor_accounts_file")), LIST_PATH)
