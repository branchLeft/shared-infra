"""Run-once for the deliberate invitation resend of the identity reconciler.

The resend runs at most once per switch-on period: the marker is written only after a clean run
that sent it, and the switch off clears it. These tests read tasks/_identity.yml as text and fail
when the marker is not cleared, the run does not read the once-only decision, or the marker is
written before the run's outcome is known.
"""

import unittest
from pathlib import Path

ROLE = Path(__file__).resolve().parents[2]
IDENTITY = ROLE / "tasks" / "_identity.yml"
MARKER = "control_plane_identity_resend_marker:"
DECIDE = "control_plane_identity_resend_now: >-"
RUN_NAME = "- name: Run the identity reconciler against the sign-in service on this host"
FAILED_NAME = "- name: Refuse a reconciler run that did not end clean"
RECORD_NAME = "- name: Record that the deliberate second invitation was sent"


class ResendRunOnceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = IDENTITY.read_text(encoding="utf-8")

    def test_the_marker_path_is_defined(self) -> None:
        self.assertIn(MARKER, self.text)

    def test_the_switch_off_clears_the_marker(self) -> None:
        clear = self.text.split("- name: Clear the resend marker while the resend switch is off", 1)
        self.assertEqual(len(clear), 2, "the clear task is missing")
        body = clear[1].split("- name:", 1)[0]
        self.assertIn("state: absent", body)
        self.assertIn("not (control_plane_identity_resend_invites | ansible.builtin.bool)", body)

    def test_the_run_passes_the_resend_only_when_not_yet_sent(self) -> None:
        self.assertIn(DECIDE, self.text)
        decide = self.text.split(DECIDE, 1)[1].split("- name:", 1)[0]
        self.assertIn("control_plane_identity_resend_marker_stat.stat.exists", decide)
        argv_start = self.text.index(RUN_NAME)
        argv_end = self.text.index("register: control_plane_identity_run", argv_start)
        argv = self.text[argv_start:argv_end]
        self.assertIn("if control_plane_identity_resend_now | ansible.builtin.bool else []", argv)

    def test_the_marker_is_written_only_after_a_clean_run(self) -> None:
        failed = self.text.index(FAILED_NAME)
        record = self.text.index(RECORD_NAME)
        self.assertGreater(
            record, failed, "the marker must be written after the run's outcome check"
        )
        body = self.text[record : self.text.index("# An identifiers file without a tenant", record)]
        self.assertIn("state: touch", body)
        self.assertIn("when: control_plane_identity_resend_now | ansible.builtin.bool", body)


if __name__ == "__main__":
    unittest.main()
