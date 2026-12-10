"""Each control of the removal step, broken on a copy of the role: the test that holds it goes red.

A control proves nothing until it has been seen to fail. Every row below copies the role into a
temporary directory, breaks one thing in one file, and runs the two removal test files against the
copy (``CI_JUMP_ROLE_DIR``). The run must fail, and the output must name the test that holds the
control. The unbroken copy is run and must pass, so a red is the break's and not the harness's.
Three groups, the three controls:

- ownership: a file the role cannot show it delivered is never removed (the record, the roots and
  their name prefixes, the declared list, and no hand removal);
- sshd validation: a check that fails leaves the previous files in place;
- reload: sshd is told after it has been checked, and the files come back if it cannot be.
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
SUITES = ("tests/unit/test_ci_jump_retire.py", "tests/unit/test_ci_jump_retire_order.py")


class Row(NamedTuple):
    control: str
    file: str
    old: str
    new: str
    red: str


HOLDS_REMOVAL = "test_a_release_that_stops_managing_the_keys_removes_both_files_and_nothing_else"
HOLDS_ORDER = "test_sshd_is_checked_then_reloaded_then_the_note_is_taken_away"
HOLDS_RESCUE = "test_a_failed_check_or_reload_puts_the_files_back_and_stops_the_run"
HOLDS_KEPT = "test_the_files_are_kept_and_the_reload_is_noted_before_anything_is_removed"
HOLDS_NAME = "test_a_name_the_role_does_not_give_its_files_is_refused_even_when_listed"
HOLDS_KEY_NAME = "test_a_listed_key_directory_file_of_another_name_is_refused_and_stays"
HOLDS_HAND = "test_the_removal_is_the_modules_apply_and_nothing_removes_a_delivered_path_by_hand"
HOLDS_SEQUENCE = "test_the_sweep_follows_every_guard_and_precedes_the_writes_and_the_record_is_last"

ROWS = (
    # --- Ownership.
    Row(
        "ownership: the drop-in directory's root allows any name",
        "vars/main.yml",
        "name_prefixes: [40-branchleft-jump, 41-branchleft-jump-spool]",
        "name_prefixes: []",
        HOLDS_NAME,
    ),
    Row(
        "ownership: the key directory's root allows any name",
        "vars/main.yml",
        "name_prefixes: [branchleft-jump]",
        "name_prefixes: []",
        HOLDS_KEY_NAME,
    ),
    Row(
        "ownership: a flag off still declares its files, so they are never swept",
        "vars/main.yml",
        "if (ci_jump_manage_keys | bool) else []",
        "if true else []",
        HOLDS_REMOVAL,
    ),
    Row(
        "ownership: nothing is recorded, so nothing can be shown delivered",
        "tasks/_record.yml",
        "state: record",
        "state: plan",
        HOLDS_REMOVAL,
    ),
    Row(
        "ownership: a hand removal of the drop-in beside the module's",
        "tasks/_retire.yml",
        "    - name: Note that no reload of sshd is owed any more\n",
        "    - name: Remove the drop-in whatever the record says\n"
        "      ansible.builtin.file:\n"
        "        path: '{{ ci_jump_sshd_dropin }}'\n"
        "        state: absent\n"
        "    - name: Note that no reload of sshd is owed any more\n",
        HOLDS_HAND,
    ),
    # --- sshd validation.
    Row(
        "validation: sshd is not checked after the removal",
        "tasks/_retire.yml",
        "argv: [sshd, -t]\n      changed_when: false",
        "argv: [true]\n      changed_when: false",
        HOLDS_ORDER,
    ),
    Row(
        "validation: a failed check is ignored and the run goes on",
        "tasks/_retire.yml",
        "      changed_when: false\n      when: >-",
        "      changed_when: false\n      failed_when: false\n      when: >-",
        HOLDS_ORDER,
    ),
    Row(
        "validation: the rescue puts back an empty file in place of the removed one",
        "tasks/_retire.yml",
        "content: '{{ item.content | b64decode }}'",
        "content: ''",
        HOLDS_RESCUE,
    ),
    Row(
        "validation: the files are not kept before they are removed",
        "tasks/_retire.yml",
        "ansible.builtin.slurp:",
        "ansible.builtin.stat:",
        HOLDS_KEPT,
    ),
    Row(
        "validation: the rescue does not stop the run",
        "tasks/_retire.yml",
        "      ansible.builtin.fail:",
        "      ansible.builtin.debug:",
        HOLDS_RESCUE,
    ),
    # --- Reload.
    Row(
        "reload: sshd is never told",
        "tasks/_retire.yml",
        "state: reloaded\n      when: >-",
        "state: started\n      when: >-",
        HOLDS_ORDER,
    ),
    Row(
        "reload: the owed-reload note is not made before the removal",
        "tasks/_retire.yml",
        "dest: '{{ ci_jump_reload_marker }}'\n    owner: root",
        "dest: '{{ ci_jump_reload_marker }}.never'\n    owner: root",
        HOLDS_KEPT,
    ),
    Row(
        "reload: the rescue reloads sshd though the previous files do not check",
        "tasks/_retire.yml",
        "      when: not ansible_check_mode and ci_jump_retire_rescue_check.rc | default(1) == 0\n",
        "      when: not ansible_check_mode\n",
        HOLDS_RESCUE,
    ),
    Row(
        "reload: the record is taken before the sweep and the writes",
        "tasks/main.yml",
        "import_tasks: _retire.yml",
        "import_tasks: _record.yml",
        HOLDS_SEQUENCE,
    ),
)


def run_suites(role: Path) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "CI_JUMP_ROLE_DIR": str(role),
        "PYTHONPATH": os.pathsep.join([str(role / "library"), str(role / "tests" / "unit")]),
    }
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "unittest", "-b", *SUITES],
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
        # Links are followed, so the copy holds the module and the pattern's tests as files.
        shutil.copytree(ROLE, target, symlinks=False, ignore=shutil.ignore_patterns("molecule"))
        return target

    def test_the_unbroken_copy_is_green(self) -> None:
        done = run_suites(self.copy_of_role())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_each_control_turns_the_test_that_holds_it_red(self) -> None:
        for row in ROWS:
            with self.subTest(row.control):
                role = self.copy_of_role()
                path = role / row.file
                text = path.read_text(encoding="utf-8")
                self.assertEqual(text.count(row.old), 1, f"the break does not fit: {row.control}")
                path.write_text(text.replace(row.old, row.new), encoding="utf-8")
                done = run_suites(role)
                self.assertNotEqual(done.returncode, 0, f"still green: {row.control}")
                self.assertIn(row.red, done.stdout + done.stderr, row.control)


if __name__ == "__main__":
    unittest.main()
