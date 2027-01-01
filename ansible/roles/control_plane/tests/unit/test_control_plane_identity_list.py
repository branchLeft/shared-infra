"""Unit tests for the front door's account list that the identity reconciler reads.

When the host opts into the `listed` audience and names no list file of its own, the role writes the
list from the sealed owner address. These tests read tasks/_identity.yml and fail when that list
stops being root-free of the image user alone, is logged, is written from a value that is not one
plain address, or stops being the list the run and its refusal read.
"""

import re
import unittest
from collections.abc import Mapping
from pathlib import Path

from ansible_values import ansible_value
from test_control_plane_identity import (
    IDENTITY,
    _by_name,
    _flat,
    _load,
    _section,
    _tasks,
    _text,
)

ROLE = Path(__file__).resolve().parents[2]
WRITE_LIST = "Write the front-door account list from the trial addresses"
REMOVE_LIST = "Remove the front-door account list an earlier run left"
REFUSAL = "Check the front-door account setting has a list it can read"
LIST_PATH = "control_plane_identity_frontdoor_list_path"


class FrontdoorListFromSealedAddress(unittest.TestCase):
    def test_the_list_is_written_from_the_trial_addresses_into_the_scratch_directory(self) -> None:
        copy = _section(_by_name()[WRITE_LIST], "ansible.builtin.copy")
        self.assertEqual(
            copy["content"],
            "{% for address in control_plane_trial_addresses %}{{ address }}\n{% endfor %}",
        )
        self.assertEqual(
            copy["dest"], "{{ control_plane_identity_work_dir }}/frontdoor-accounts.txt"
        )

    def test_the_list_is_readable_by_the_image_user_alone_and_never_logged(self) -> None:
        task = _by_name()[WRITE_LIST]
        copy = _section(task, "ansible.builtin.copy")
        self.assertEqual(copy["mode"], "0600")
        self.assertEqual(copy["owner"], '{{ control_plane_identity_image_user.split(":")[0] }}')
        self.assertEqual(copy["group"], '{{ control_plane_identity_image_user.split(":")[1] }}')
        self.assertIs(task.get("no_log"), True)

    def test_the_list_write_reports_no_change_as_the_scratch_directory_is_per_run(self) -> None:
        # The scratch directory is removed and made again each run, so the write always creates
        # the file. Like the other scratch writes, it must not report a change on a second apply.
        self.assertIs(_by_name()[WRITE_LIST].get("changed_when"), False)

    def test_the_list_is_written_only_for_listed_with_no_list_file_and_a_plain_address(
        self,
    ) -> None:
        when = str(_by_name()[WRITE_LIST]["when"])
        for fragment in (
            "control_plane_identity_accounts == 'listed'",
            "control_plane_identity_account_list_file | length == 0",
            "control_plane_trial_addresses | length > 0",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, when)

    def test_the_pattern_admits_one_plain_address_and_refuses_the_rest(self) -> None:
        loaded = _load(ROLE / "vars" / "main.yml")
        if not isinstance(loaded, Mapping):
            self.fail("vars/main.yml is not a mapping")
        pattern = re.compile(str(loaded["control_plane_lifecycle_owner_email_pattern"]))
        for value, plain in (
            ("owner@example.org", True),
            ("", False),
            ("a b@example.org", False),
            ("owner@example.org\nextra", False),
            ("owner@example", False),
        ):
            with self.subTest(value=value):
                self.assertEqual(pattern.fullmatch(value) is not None, plain)

    def test_a_stale_list_is_removed_before_the_write(self) -> None:
        names = [str(task.get("name")) for task in _flat(_tasks(IDENTITY))]
        self.assertLess(names.index(REMOVE_LIST), names.index(WRITE_LIST))

    def test_the_refusal_and_the_run_read_the_effective_list_path(self) -> None:
        that_items = _section(_by_name()[REFUSAL], "ansible.builtin.assert")["that"]
        if not isinstance(that_items, list):
            self.fail("the refusal's that-list is not a list")
        that = " ".join(str(item) for item in that_items)
        self.assertIn(LIST_PATH, that)
        self.assertIn(LIST_PATH + " ~ ':/state/frontdoor-accounts.txt:ro'", _text())

    def test_ops1_opts_into_the_listed_audience(self) -> None:
        loaded = _load(ROLE.parents[1] / "owner_vars" / "ops1.yml")
        if not isinstance(loaded, Mapping):
            self.fail("owner_vars/ops1.yml is not a mapping")
        self.assertEqual(loaded.get("control_plane_identity_accounts"), "listed")


RUN_TASK = "Run the identity reconciler against the sign-in service on this host"
RESEND_FLAG = "FRONTDOOR_RESEND_INVITES=1"


class ResendInvitesSwitch(unittest.TestCase):
    def test_the_resend_switch_is_off_by_default(self) -> None:
        # Off means nobody is sent anything again: the reconciler only creates new logins.
        loaded = _load(ROLE / "defaults" / "main.yml")
        if not isinstance(loaded, Mapping):
            self.fail("defaults/main.yml is not a mapping")
        self.assertIs(loaded.get("control_plane_identity_resend_invites"), False)

    def test_the_run_passes_the_resend_flag_only_when_the_switch_is_on(self) -> None:
        argv = _section(_by_name()[RUN_TASK], "ansible.builtin.command")["argv"]
        if not isinstance(argv, str):
            self.fail("the run's argv is not one template string")
        base = {
            "control_plane_identity_hostnames": {"identity": "identity.example.invalid"},
            "control_plane_identity_port": 8080,
            "control_plane_identity_image_user": "1000:1000",
            "control_plane_identity_pat_file": "/etc/example/pat",
            "control_plane_identity_owner_env_file": "/var/example/identity-owner.env",
            "control_plane_identity_work_dir": "/var/example/work",
            "control_plane_identity_accounts": "",
            "control_plane_identity_frontdoor_list_path": "",
            "control_plane_identity_config_file": "/var/example/config.json",
            "control_plane_effective_image": "example.invalid/image@sha256:0",
        }
        for switch, expected in ((False, False), (True, True)):
            with self.subTest(switch=switch):
                values = {**base, "control_plane_identity_resend_invites": switch}
                rendered = ansible_value(argv, values)
                if not isinstance(rendered, list):
                    self.fail("the run's argv did not template to a list")
                self.assertIs(RESEND_FLAG in [str(item) for item in rendered], expected)
