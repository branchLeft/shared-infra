"""Each control of the removal step, broken on a copy of the role: the test that holds it goes red.

A control proves nothing until it has been seen to fail. Every row below copies the role into a
temporary directory, breaks one thing in one file, and runs the removal test file against the copy
(the test reads the role it sits in, so it reads the copy). The run must fail, and its output must
name the test that holds the control. The unbroken copy is run first and must pass, so a red is the
break's and not the harness's. The rows are in three groups:

- ownership: only a path the role's record lists, in a root, under the one name the role gives it,
  is ever removed (the declared list, the roots and their name prefixes, the record, the account's
  home the key path rests on);
- order: the sweep follows every check and precedes the key, and the record is written last, so a
  run that fails retries from the record it had;
- the directory: the account's ``.ssh`` goes by ``rmdir`` alone, so a directory holding anything
  is never deleted.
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
SUITE = "tests/unit/test_host_look_retire.py"


class Row(NamedTuple):
    control: str
    file: str
    old: str
    new: str
    red: str


HOLDS_REMOVAL = "test_an_empty_key_removes_the_key_file_the_role_wrote_and_no_other_file"
HOLDS_DECLARED = "test_the_program_is_always_declared_and_the_key_file_only_with_a_key"
HOLDS_ROOTS = "test_the_roots_are_the_programs_directory_and_the_accounts_ssh_directory_by_one_name"
HOLDS_NAME = "test_a_name_the_role_does_not_give_its_file_is_refused_even_when_listed"
HOLDS_HOME = "test_the_key_file_is_the_path_the_account_and_the_key_task_use"
HOLDS_ORDER = "test_the_sweep_follows_every_check_and_precedes_the_key_and_the_record_is_last"
HOLDS_STATES = "test_the_sweep_plans_before_it_applies_and_the_record_is_the_last_module_step"
HOLDS_RMDIR = "test_a_directory_that_holds_anything_is_never_removed_by_the_directory_step"
HOLDS_EMPTIED = "test_the_directory_the_sweep_emptied_is_removed"

ROWS = (
    # --- Ownership.
    Row(
        "ownership: a release with no key still declares the key file, so it is never swept",
        "vars/main.yml",
        "if host_look_public_key | length > 0 else",
        "if true else",
        HOLDS_DECLARED,
    ),
    Row(
        "ownership: the key file's root is the whole home, not the account's .ssh",
        "vars/main.yml",
        "  - path: '{{ host_look_key_dir }}'\n    name_prefixes: [authorized_keys]",
        "  - path: '{{ host_look_home }}'\n    name_prefixes: [authorized_keys]",
        HOLDS_ROOTS,
    ),
    Row(
        "ownership: the key directory's root allows any name",
        "vars/main.yml",
        "name_prefixes: [authorized_keys]",
        "name_prefixes: []",
        HOLDS_NAME,
    ),
    Row(
        "ownership: the account's home is not pinned, so the recorded path may differ",
        "tasks/_account.yml",
        "    home: '{{ host_look_home }}'\n",
        "",
        HOLDS_HOME,
    ),
    Row(
        "ownership: nothing is recorded, so nothing can be shown delivered",
        "tasks/_record.yml",
        "state: record",
        "state: plan",
        HOLDS_REMOVAL,
    ),
    Row(
        "ownership: the sweep only plans and removes nothing",
        "tasks/_retire.yml",
        "state: apply",
        "state: plan",
        HOLDS_REMOVAL,
    ),
    # --- Order.
    Row(
        "order: the sweep is dropped from the role, so nothing is ever removed",
        "tasks/main.yml",
        "- name: Remove what an earlier release delivered and this one does not\n"
        "  ansible.builtin.import_tasks: _retire.yml\n",
        "",
        HOLDS_ORDER,
    ),
    Row(
        "order: the record is written before the sweep and the key",
        "tasks/main.yml",
        "ansible.builtin.import_tasks: _program.yml",
        "ansible.builtin.import_tasks: _record.yml",
        HOLDS_ORDER,
    ),
    Row(
        "order: the sweep applies before it has planned",
        "tasks/_retire.yml",
        "state: plan",
        "state: apply",
        HOLDS_STATES,
    ),
    # --- The directory.
    Row(
        "directory: a recursive removal in place of rmdir",
        "tasks/_retire.yml",
        "      - rmdir\n      - --\n      - '{{ host_look_key_dir }}'",
        "      - rm\n      - -rf\n      - '{{ host_look_key_dir }}'",
        HOLDS_RMDIR,
    ),
    Row(
        "directory: the emptied directory is never removed",
        "tasks/_retire.yml",
        "      - rmdir\n      - --\n      - '{{ host_look_key_dir }}'",
        "      - 'true'\n      - --\n      - '{{ host_look_key_dir }}'",
        HOLDS_EMPTIED,
    ),
)


def run_suite(role: Path) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONPATH": str(role / "library")}
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "unittest", "-b", SUITE],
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
