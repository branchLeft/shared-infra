"""Each control of the removal step, broken on a copy of the role: the test that holds it goes red.

A control proves nothing until it has been seen to fail. Every row below copies the role into a
temporary directory, breaks one thing in one file, and runs the two removal test files against the
copy (``CI_JUMP_ROLE_DIR``). The run must fail, and the output must name the test that holds the
control. The unbroken copy is run and must pass, so a red is the break's and not the harness's.
Three groups, the three controls:

- ownership: a file the role cannot show it delivered is never removed (the record, the roots and
  their name prefixes, the declared list, and no hand removal);
- sshd validation: a check that fails leaves the previous files in place;
- reload: sshd is told after it has been checked, and the files come back if it cannot be;
- directory, quarantine and message: the key directory goes only when empty (rmdir, never a
  recursive removal), a quarantined copy of a file put back goes only when it is that file, and the
  failure says files were restored only when files were to go. These rows run the tasks test, which
  runs the role's own tasks with ansible-playbook, so they run it and the order test only.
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
CORE = ("tests/unit/test_ci_jump_retire.py", "tests/unit/test_ci_jump_retire_order.py")
TASKS = ("tests/unit/test_ci_jump_retire_tasks.py", "tests/unit/test_ci_jump_retire_order.py")
SUITES = (*CORE, "tests/unit/test_ci_jump_retire_tasks.py")


class Row(NamedTuple):
    control: str
    file: str
    old: str
    new: str
    red: str
    suites: tuple[str, ...] = CORE


HOLDS_REMOVAL = "test_a_release_that_stops_managing_the_keys_removes_both_files_and_nothing_else"
HOLDS_ORDER = "test_sshd_is_checked_then_reloaded_then_the_note_is_taken_away"
HOLDS_RESCUE = "test_a_failed_check_or_reload_puts_the_files_back_and_stops_the_run"
HOLDS_KEPT = "test_the_files_are_kept_and_the_reload_is_noted_before_anything_is_removed"
HOLDS_NAME = "test_a_name_the_role_does_not_give_its_files_is_refused_even_when_listed"
HOLDS_KEY_NAME = "test_a_listed_key_directory_file_of_another_name_is_refused_and_stays"
HOLDS_HAND = "test_the_removal_is_the_modules_apply_and_nothing_removes_a_delivered_path_by_hand"
HOLDS_SEQUENCE = "test_the_sweep_follows_every_guard_and_precedes_the_writes_and_the_record_is_last"
HOLDS_LATE_FILE = "test_a_file_that_arrives_after_the_list_was_read_is_never_deleted"
HOLDS_RMDIR = "test_the_directory_is_removed_with_rmdir_and_never_recursively"
HOLDS_PLANNED = "test_a_planned_path_that_is_still_there_in_a_real_run_keeps_the_directory_and_mark"
HOLDS_COPY_GONE = (
    "test_the_quarantined_copy_of_a_file_put_back_is_taken_away_and_so_is_its_directory"
)
HOLDS_COPY_DIFFERS = "test_a_quarantined_copy_that_differs_from_the_file_put_back_is_kept"
HOLDS_COPY_BESIDE = "test_a_quarantined_file_beside_it_and_an_earlier_runs_copy_are_kept"
HOLDS_MESSAGE = "test_when_no_file_was_to_go_nothing_is_said_to_be_restored"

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
        "order: the account is made before the sweep, and again after it",
        "tasks/main.yml",
        "import_tasks: _retire.yml",
        "import_tasks: _account_spool.yml\n  when: ci_jump_spool_manage_keys | bool\n\n"
        "- name: Sweep\n"
        "  ansible.builtin.import_tasks: _retire.yml",
        HOLDS_SEQUENCE,
    ),
    Row(
        "reload: the record is taken before the sweep and the writes",
        "tasks/main.yml",
        "import_tasks: _retire.yml",
        "import_tasks: _record.yml",
        HOLDS_SEQUENCE,
    ),
    # --- The key directory, the quarantined copies and the message.
    Row(
        "directory: a recursive removal in place of rmdir",
        "tasks/_retire.yml",
        "- name: Remove the key directory, empty and made by the role\n"
        "  ansible.builtin.command:\n    argv:\n      - rmdir\n      - --\n"
        "      - '{{ ci_jump_key_dir }}'\n    removes: '{{ ci_jump_key_dir }}'\n"
        "  register: ci_jump_dir_rmdir\n  failed_when: false\n"
        "  changed_when: ci_jump_dir_rmdir.rc | default(0) == 0\n",
        "- name: Remove the key directory, empty and made by the role\n"
        "  ansible.builtin.file:\n    path: '{{ ci_jump_key_dir }}'\n    state: absent\n"
        "  register: ci_jump_dir_rmdir\n",
        HOLDS_LATE_FILE,
        TASKS,
    ),
    Row(
        "directory: the mark goes though a planned path is still in a real run",
        "tasks/_retire.yml",
        "path: '{{ ci_jump_key_dir_mark }}'\n    state: absent\n  when: >-\n"
        "    ci_jump_declared | length == 0 and ci_jump_dir_mark.stat.exists\n"
        "    and (ci_jump_dir_contents.files | map(attribute='path') | list\n"
        "    | difference([ci_jump_key_dir_mark])\n"
        "    | difference(ci_jump_going if ansible_check_mode else [])",
        "path: '{{ ci_jump_key_dir_mark }}'\n    state: absent\n  when: >-\n"
        "    ci_jump_declared | length == 0 and ci_jump_dir_mark.stat.exists\n"
        "    and (ci_jump_dir_contents.files | map(attribute='path') | list\n"
        "    | difference([ci_jump_key_dir_mark])\n"
        "    | difference(ci_jump_going)",
        HOLDS_PLANNED,
        TASKS,
    ),
    Row(
        "quarantine: the copy of a file put back is never taken away",
        "tasks/_retire.yml",
        "item.stat is defined and item.stat.exists\n        and item.stat.checksum",
        "false and item.stat.exists\n        and item.stat.checksum",
        HOLDS_COPY_GONE,
        TASKS,
    ),
    Row(
        "quarantine: a copy goes whatever bytes it holds",
        "tasks/_retire.yml",
        "and item.stat.checksum == (item.item.content | b64decode | hash('sha256'))",
        "and true",
        HOLDS_COPY_DIFFERS,
        TASKS,
    ),
    Row(
        "quarantine: the run's directory is removed with what is in it",
        "tasks/_retire.yml",
        "          - rmdir\n          - --\n          - '{{ ci_jump_owned_apply.quarantine_dir }}'",
        "          - rm\n          - -rf\n          - '{{ ci_jump_owned_apply.quarantine_dir }}'",
        HOLDS_COPY_BESIDE,
        TASKS,
    ),
    Row(
        "message: files are said to be restored when none was to go",
        "tasks/_retire.yml",
        "if ci_jump_going | length > 0 else",
        "if true else",
        HOLDS_MESSAGE,
        TASKS,
    ),
)


def run_suites(
    role: Path, suites: tuple[str, ...] = SUITES, holders: tuple[str, ...] = ()
) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "CI_JUMP_ROLE_DIR": str(role),
        "PYTHONPATH": os.pathsep.join([str(role / "library"), str(role / "tests" / "unit")]),
    }
    # A row's control is held by one named test, so its probe runs that test alone: the full
    # files would start ansible-playbook for every test in them, once per row.
    selection = [arg for holder in holders for arg in ("-k", holder)]
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "unittest", "-b", *selection, *suites],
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
        role = self.copy_of_role()
        done = run_suites(role)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        # Each holder, run alone on the unbroken copy, must be exactly one test and pass: a holder
        # that matches none, or fails for another reason, cannot hold a control.
        holders = tuple(sorted({row.red for row in ROWS}))
        held = run_suites(role, SUITES, holders)
        self.assertEqual(held.returncode, 0, held.stdout + held.stderr)
        self.assertIn(f"Ran {len(holders)} test", held.stderr, held.stdout + held.stderr)

    def test_each_control_turns_the_test_that_holds_it_red(self) -> None:
        for row in ROWS:
            with self.subTest(row.control):
                role = self.copy_of_role()
                path = role / row.file
                text = path.read_text(encoding="utf-8")
                self.assertEqual(text.count(row.old), 1, f"the break does not fit: {row.control}")
                path.write_text(text.replace(row.old, row.new), encoding="utf-8")
                done = run_suites(role, row.suites, (row.red,))
                self.assertNotEqual(done.returncode, 0, f"still green: {row.control}")
                self.assertIn(row.red, done.stdout + done.stderr, row.control)


if __name__ == "__main__":
    unittest.main()
