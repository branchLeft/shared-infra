"""Unit tests for the invitation resend switch of the identity reconciler.

The front door sends a deliberate second invitation only when FRONTDOOR_RESEND_INVITES is '1'. The
role passes that variable into the reconciler run only when control_plane_identity_resend_invites
is on, and the switch is off by default, so an ordinary apply never sends an invitation again. These
tests read defaults/main.yml and tasks/_identity.yml and fail when the switch is lost, defaults on,
or passed as anything but the literal '1'.
"""

import unittest
from collections.abc import Mapping
from pathlib import Path

from test_control_plane_identity import (
    IDENTITY,
    RUN,
    _by_name,
    _load,
    _section,
)

ROLE = Path(__file__).resolve().parents[2]
DEFAULTS = ROLE / "defaults" / "main.yml"
RESEND_ENV = "'-e', 'FRONTDOOR_RESEND_INVITES=1'"
SWITCH = "control_plane_identity_resend_invites | ansible.builtin.bool"
# The run reads the once-only decision: the switch AND no marker yet.
DECIDE_VAR = "control_plane_identity_resend_now | ansible.builtin.bool"


def _argv() -> str:
    """Return the reconciler run's argv expression as written."""
    return str(_section(_by_name()[RUN], "ansible.builtin.command")["argv"])


class ResendSwitchTests(unittest.TestCase):
    def test_the_switch_is_off_by_default(self) -> None:
        loaded = _load(DEFAULTS)
        if not isinstance(loaded, Mapping):
            self.fail("defaults/main.yml is not a mapping")
        self.assertIs(loaded.get("control_plane_identity_resend_invites"), False)

    def test_the_run_passes_the_resend_variable_only_when_the_switch_is_on(self) -> None:
        argv = _argv()
        self.assertIn(RESEND_ENV, argv)
        self.assertIn(DECIDE_VAR, argv)
        # The variable sits in a conditional list, so an off decision adds nothing to the argv.
        self.assertIn("if " + DECIDE_VAR + " else []", argv)

    def test_the_resend_value_is_the_literal_the_front_door_reads(self) -> None:
        # The front door tests process.env['FRONTDOOR_RESEND_INVITES'] === '1'; any other value
        # would silently not resend, so the value is pinned to exactly '1'.
        self.assertEqual(_argv().count("FRONTDOOR_RESEND_INVITES="), 1)
        self.assertNotIn("FRONTDOOR_RESEND_INVITES=true", _argv())

    def test_the_identity_file_names_the_switch_in_two_places_only(self) -> None:
        # Once: the clear task (switch off) and the decision (switch on and no marker).
        self.assertEqual(IDENTITY.read_text(encoding="utf-8").count(SWITCH), 2)
