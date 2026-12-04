#!/usr/bin/env python3
"""Unit tests for RUNBOOK-mx1-provision.md's scp command shapes. See test_runbook_scp_commands.comments.md, block 1.
Run with: python3 -m unittest discover -s mail/provision -p 'test_*.py' -v
"""

import os
import sys
import tempfile
import unittest
from unittest import mock

RUNBOOK = os.path.join(
    os.path.dirname(__file__), "..", "RUNBOOK-mx1-provision.md"
)


def _join_continued_lines(lines):
    """Join backslash-continued lines, so each logical command is one string."""
    logical = []
    pending = []
    for raw in lines:
        stripped = raw.strip()
        if stripped.endswith("\\"):
            pending.append(stripped[:-1].rstrip())
            continue
        pending.append(stripped)
        logical.append(" ".join(part for part in pending if part))
        pending = []
    if pending:
        logical.append(" ".join(part for part in pending if part))
    return logical


def _extract_scp_commands():
    """Pull every provisioning `scp` command out of RUNBOOK-mx1-provision.md,
    with any backslash-continued line joined onto its first."""
    with open(RUNBOOK, encoding="utf-8") as handle:
        lines = handle.readlines()
    return [line for line in _join_continued_lines(lines) if line.startswith("scp ")]


class RunbookScpCommandTests(unittest.TestCase):
    """The runbook's `scp` commands must copy mail/provision/. into a slash-free destination.
    The command shape decides refresh versus nesting, so the shape itself is asserted.
    """

    def test_every_scp_site_copies_provision_dot_to_a_slash_free_destination(self):
        commands = _extract_scp_commands()
        self.assertEqual(len(commands), 2, commands)
        for command in commands:
            tokens = command.split()
            source = next(
                (t for t in tokens if t.startswith("mail/provision")),
                None,
            )
            self.assertIsNotNone(
                source,
                f"command missing 'mail/provision' source token: {command}",
            )
            destination = tokens[-1]
            self.assertTrue(
                source.endswith("provision/."),
                f"source must copy the directory's contents, not itself: {command}",
            )
            self.assertFalse(
                destination.endswith("/"),
                "a destination trailing slash makes scp fail outright in "
                f"SFTP mode when the destination does not yet exist: {command}",
            )


class ContinuedScpCommandTests(unittest.TestCase):
    """A backslash-continued scp command is one command, not its first line."""

    def test_a_continued_scp_command_is_extracted_whole(self):
        runbook_text = (
            "```bash\n"
            "scp -r mail/provision/. \\\n"
            "  root@example.com:/root/mail-provision\n"
            "```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "RUNBOOK.md")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(runbook_text)
            with mock.patch.object(sys.modules[__name__], "RUNBOOK", path):
                commands = _extract_scp_commands()
        self.assertEqual(
            commands,
            ["scp -r mail/provision/. root@example.com:/root/mail-provision"],
        )


if __name__ == "__main__":
    unittest.main()
