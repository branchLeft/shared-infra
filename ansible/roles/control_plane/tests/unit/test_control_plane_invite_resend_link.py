"""Whole-link test of the invitation resend switch: role variable to the reconciler's argv.

A deliberate re-run sends invitations again only when the reconciler's container receives
FRONTDOOR_RESEND_INVITES set to exactly '1'. This test starts where the operator starts, with
control_plane_identity_resend_invites in the role's defaults, and asks Ansible's own templating
(ansible_values) what the reconciler's docker command really is. It asserts that the switch
off adds nothing, and that the switch on adds one '-e FRONTDOOR_RESEND_INVITES=1' pair placed
before the image, so Docker reads it as an option of the run and not as a command argument.
"""

import unittest
from collections.abc import Mapping
from pathlib import Path

from ansible_values import ansible_value
from test_control_plane_identity import _by_name, _load, _section

ROLE = Path(__file__).resolve().parents[2]
DEFAULTS = ROLE / "defaults" / "main.yml"
RUN = "Run the identity reconciler against the sign-in service on this host"
PAIR = ["-e", "FRONTDOOR_RESEND_INVITES=1"]
IMAGE = "ghost-platform:test"
NOT_A_LIST = "the reconciler argv did not render to a list"


def _argv_text() -> str:
    return str(_section(_by_name()[RUN], "ansible.builtin.command")["argv"])


def _values(resend: object) -> dict[str, object]:
    return {
        "control_plane_identity_image_user": "1000:1000",
        "control_plane_identity_hostnames": {"identity": "identity.test"},
        "control_plane_identity_port": 8080,
        "control_plane_identity_pat_file": "/etc/pat",
        "control_plane_identity_work_dir": "/work",
        "control_plane_identity_accounts": "owner@example.test",
        "control_plane_identity_frontdoor_list_path": "",
        # A set_fact in tasks/_identity.yml, not a default: supplied as that task would set it.
        "control_plane_identity_owner_env_file": (
            "/var/lib/branchleft/control-plane/identity-owner.env"
        ),
        "control_plane_identity_resend_invites": resend,
        # The once-only decision: the switch, and no marker yet (the marker is absent here).
        "control_plane_identity_resend_now": resend,
        "control_plane_effective_image": IMAGE,
    }


def _rendered(resend: object) -> list[str]:
    value = ansible_value(_argv_text(), _values(resend))
    if not isinstance(value, list):
        raise TypeError(NOT_A_LIST)
    return [str(item) for item in value]


class InviteResendLinkTests(unittest.TestCase):
    def test_the_switch_defaults_to_off(self) -> None:
        loaded = _load(DEFAULTS)
        if not isinstance(loaded, Mapping):
            self.fail("defaults/main.yml is not a mapping")
        self.assertIs(loaded.get("control_plane_identity_resend_invites"), False)

    def test_switch_off_adds_no_resend_pair(self) -> None:
        argv = _rendered(False)
        self.assertNotIn("FRONTDOOR_RESEND_INVITES=1", argv)
        self.assertEqual(argv[-1], "/work/outputs.json")

    def test_switch_on_passes_exactly_one_resend_pair_before_the_image(self) -> None:
        argv = _rendered(True)
        self.assertEqual(argv.count("FRONTDOOR_RESEND_INVITES=1"), 1)
        at = argv.index("FRONTDOOR_RESEND_INVITES=1")
        self.assertEqual(argv[at - 1 : at + 1], PAIR)
        self.assertLess(at, argv.index(IMAGE))
        self.assertEqual(argv[argv.index(IMAGE) + 1], "node")


if __name__ == "__main__":
    unittest.main()
