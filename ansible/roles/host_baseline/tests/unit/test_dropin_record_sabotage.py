"""Each control of the sshd drop-in removal, broken on a copy of the role: its test goes red.

A control proves nothing until it has been seen to fail. Every row below copies the role into a
temporary directory, breaks one thing in one file, and runs ``test_dropin_record.py`` against the
copy (``HOST_BASELINE_ROLE_DIR``). The run must fail, and the output must name the test that holds
the control. The unbroken copy is run and must pass, so a red is the break's and not the harness's.
The controls:

- ownership: only a path the role's record lists is ever removed (the root's name prefixes, the
  declared list, the record, and no removal by hand);
- sshd validation: a check that fails stops the run before the reload, and the rollback stops it;
- the pin: a host that falls outside the pin's condition keeps the pin it has, recorded and in
  place, and never adopts one the record does not list; only a release that no longer delivers the
  pin at all removes it.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import NamedTuple

ROLE = Path(__file__).resolve().parents[2]
SUITE = "test_dropin_record.py"


class Row(NamedTuple):
    control: str
    file: str
    old: str
    new: str
    red: str


HOLDS_HAND = "test_the_removal_is_the_modules_apply_and_nothing_removes_a_dropin_by_hand"
HOLDS_ORDER = "test_sshd_is_checked_then_reloaded_then_the_note_is_taken_away"
HOLDS_RESCUE = "test_a_failed_check_or_reload_puts_the_files_back_and_stops_the_run"
HOLDS_DECLARED = "test_the_declared_list_is_the_paths_the_write_tasks_use"
HOLDS_PREFIX = "test_every_declared_name_is_under_a_prefix_of_the_root"
HOLDS_REMOVAL = "test_a_release_that_stops_delivering_a_dropin_removes_it_and_nothing_else"
HOLDS_SAME_LIST = "test_the_sweep_and_the_record_take_the_same_list"
HOLDS_NO_PIN_QUIET = "test_a_skip_host_with_no_pin_changes_nothing_on_its_second_run"
HOLDS_KEPT = "test_a_host_that_falls_outside_the_pins_condition_keeps_the_recorded_pin"
HOLDS_ADOPT = "test_a_host_outside_the_condition_never_adopts_a_pin_the_record_does_not_list"
HOLDS_PIN_REMOVED = "test_a_release_that_no_longer_delivers_the_pin_at_all_removes_it"

KEPT_CLAUSE = (
    "or host_baseline_kex_dropin in "
    "(host_baseline_pin_in_record.to_remove + host_baseline_pin_in_record.to_quarantine))"
)
APPLY_DECLARED = (
    "        state: apply\n        owner: '{{ host_baseline_owner }}'\n"
    "        roots: '{{ host_baseline_roots }}'\n"
    "        declared: '{{ host_baseline_to_record }}'\n"
)

ROWS = (
    # --- Ownership: only what the record lists is removed.
    Row(
        "ownership: a file removed by hand beside the module's apply",
        "tasks/_ssh_retire.yml",
        "    - name: Check the whole sshd configuration once the drop-ins are gone\n",
        "    - name: Remove a stray by hand\n      ansible.builtin.file:\n"
        "        path: /etc/ssh/sshd_config.d/02-branchleft-stray.conf\n        state: absent\n\n"
        "    - name: Check the whole sshd configuration once the drop-ins are gone\n",
        HOLDS_HAND,
    ),
    Row(
        "ownership: the root allows a name that another role gives its files",
        "vars/main.yml",
        "name_prefixes: [01-branchleft-, 02-branchleft-]",
        "name_prefixes: [01-branchleft-, 02-branchleft-, 40-branchleft-]",
        HOLDS_PREFIX,
    ),
    Row(
        "ownership: the pin is no longer in the release's list",
        "vars/main.yml",
        "  - path: '{{ host_baseline_kex_dropin }}'\n    kind: file\n\n"
        "# The release's list without the pin",
        "\n# The release's list without the pin",
        HOLDS_DECLARED,
    ),
    Row(
        "ownership: the module's apply replaced by a record, so nothing is ever removed",
        "tasks/_ssh_retire.yml",
        "      owned_paths:\n        state: apply\n",
        "      owned_paths:\n        state: record\n",
        HOLDS_REMOVAL,
    ),
    Row(
        "ownership: the record step only reads, so nothing is listed",
        "tasks/_ssh.yml",
        "  owned_paths:\n    state: record\n",
        "  owned_paths:\n    state: plan\n",
        HOLDS_REMOVAL,
    ),
    # --- sshd validation.
    Row(
        "validation: a failed sshd -t after the removal is ignored and the run goes on",
        "tasks/_ssh_retire.yml",
        "    - name: Check the whole sshd configuration once the drop-ins are gone\n"
        "      ansible.builtin.command:\n"
        "        argv: [/usr/sbin/sshd, -t, -f, /etc/ssh/sshd_config]\n"
        "      changed_when: false\n",
        "    - name: Check the whole sshd configuration once the drop-ins are gone\n"
        "      ansible.builtin.command:\n"
        "        argv: [/usr/sbin/sshd, -t, -f, /etc/ssh/sshd_config]\n"
        "      changed_when: false\n      failed_when: false\n",
        HOLDS_ORDER,
    ),
    Row(
        "validation: the rollback goes on after it restored the files",
        "tasks/_ssh_retire.yml",
        "    - name: Fail with the step that failed, after the previous drop-ins are back\n"
        "      ansible.builtin.fail:\n",
        "    - name: Say the step that failed, after the previous drop-ins are back\n"
        "      ansible.builtin.debug:\n",
        HOLDS_RESCUE,
    ),
    # --- The pin.
    Row(
        "pin: the sweep takes the release's full list, so a host with no pin changes every run",
        "tasks/_ssh_retire.yml",
        APPLY_DECLARED,
        APPLY_DECLARED.replace("host_baseline_to_record", "host_baseline_declared"),
        HOLDS_SAME_LIST,
    ),
    Row(
        "pin: the sweep takes the release's full list, so a skip host with no pin is never quiet",
        "tasks/_ssh_retire.yml",
        APPLY_DECLARED,
        APPLY_DECLARED.replace("host_baseline_to_record", "host_baseline_declared"),
        HOLDS_NO_PIN_QUIET,
    ),
    Row(
        "pin: the record takes the release's full list, so a skip host with no pin is never quiet",
        "tasks/_ssh.yml",
        "    declared: '{{ host_baseline_to_record }}'\n",
        "    declared: '{{ host_baseline_declared }}'\n",
        HOLDS_NO_PIN_QUIET,
    ),
    Row(
        "pin: a host outside the condition no longer keeps the pin in the record",
        "vars/main.yml",
        KEPT_CLAUSE,
        "or false)",
        HOLDS_KEPT,
    ),
    Row(
        "pin: a host outside the condition adopts a pin the record does not list",
        "vars/main.yml",
        KEPT_CLAUSE,
        "or true)",
        HOLDS_ADOPT,
    ),
    Row(
        "pin: a release that no longer delivers the pin leaves it, as no sweep runs",
        "tasks/_ssh_retire.yml",
        "      owned_paths:\n        state: apply\n",
        "      owned_paths:\n        state: plan\n",
        HOLDS_PIN_REMOVED,
    ),
)


def run_suite(role: Path) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "HOST_BASELINE_ROLE_DIR": str(role),
        "PYTHONPATH": os.pathsep.join([str(role / "library"), str(role / "tests" / "unit")]),
    }
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "unittest", "discover", "-b", "-s", "tests/unit", "-p", SUITE],
        cwd=role,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


class Sabotage(unittest.TestCase):
    def copy_of_role(self) -> Path:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        target = Path(holder.name) / "role"
        # Links are followed, so the copy holds the module as a file.
        shutil.copytree(ROLE, target, symlinks=False, ignore=shutil.ignore_patterns("molecule"))
        return target

    def test_the_unbroken_copy_is_green(self) -> None:
        done = run_suite(self.copy_of_role())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_each_control_turns_the_test_that_holds_it_red(self) -> None:
        for row in ROWS:
            with self.subTest(row.control):
                role = self.copy_of_role()
                path = role / row.file
                text = path.read_text(encoding="utf-8")
                self.assertEqual(text.count(row.old), 1, f"the break does not fit: {row.control}")
                path.write_text(text.replace(row.old, row.new), encoding="utf-8")
                done = run_suite(role)
                self.assertNotEqual(done.returncode, 0, f"still green: {row.control}")
                self.assertIn(row.red, done.stdout + done.stderr, row.control)


if __name__ == "__main__":
    unittest.main()
