"""The switch-off proof: with the master switch off and no variable set, the role changes nothing.

The test runs the role on localhost with no variables passed, through ansible-playbook (set
ANSIBLE_PLAYBOOK to choose the binary; the default is the one on the PATH). It passes when
the play reports failed=0, changed=0, and skipped equal to the number of tasks in the role
(one ok is Ansible's own argument-spec check, which runs before any role task).
A control is proven by sabotage: remove the switch from the tasks and the play goes red.
"""

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parents[2]
RECAP = re.compile(
    r"^localhost\s*:\s*ok=(\d+)\s+changed=(\d+)\s+unreachable=(\d+)\s+failed=(\d+)"
    r"\s+skipped=(\d+)",
    re.MULTILINE,
)


def _binary() -> str:
    found = os.environ.get("ANSIBLE_PLAYBOOK") or shutil.which("ansible-playbook")
    return found or "ansible-playbook"


class SwitchOffTests(unittest.TestCase):
    def test_switched_off_the_role_changes_nothing_and_needs_no_variable(self) -> None:
        tasks = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text())
        with tempfile.TemporaryDirectory() as work:
            play = Path(work) / "play.yml"
            play.write_text(
                "- hosts: localhost\n"
                "  connection: local\n"
                "  gather_facts: false\n"
                "  roles:\n"
                f"    - role: {ROLE}\n"
            )
            # A fixed argument list, no shell; every value is ours, none is untrusted.
            result = subprocess.run(  # noqa: S603
                [_binary(), "-i", "localhost,", "-c", "local", str(play)],
                capture_output=True,
                text=True,
                cwd=work,
                env={**os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_RETRY_FILES_ENABLED": "0"},
                check=False,
            )
        output = result.stdout + result.stderr
        recap = RECAP.search(output)
        self.assertIsNotNone(recap, output[-2000:])
        if recap is None:
            self.fail(output[-2000:])
        ok, changed, unreachable, failed, skipped = (int(g) for g in recap.groups())
        self.assertEqual(result.returncode, 0, output[-2000:])
        # ok=1 is Ansible's own argument-spec check of the role, which runs before any role task.
        self.assertGreaterEqual(ok, 1, output[-2000:])
        self.assertEqual((changed, unreachable, failed), (0, 0, 0), output[-2000:])
        # A meta task (flush_handlers) is not counted as skipped by Ansible. Two tasks run while the
        # switch is off, and change nothing: the look at the role's units (a stat) and the removal of
        # the timer switch file (absent on a host that never had it). Each is named here, so a task
        # added or removed changes this count only on purpose. The stop task is skipped because no unit
        # file is there.
        running_while_off = {
            "Look at the role's units while the switch is off",
            "Remove the timer switch the alert rule reads while the switch is off",
        }
        names = {t.get("name") for t in tasks}
        self.assertTrue(running_while_off <= names, sorted(running_while_off - names))
        counted = [t for t in tasks if "ansible.builtin.meta" not in t]
        self.assertEqual(skipped, len(counted) - len(running_while_off), output[-2000:])


if __name__ == "__main__":
    unittest.main()
