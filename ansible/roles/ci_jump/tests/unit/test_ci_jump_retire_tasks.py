"""The real tasks of the removal step that need no sshd, run on a temporary tree.

The ``retire`` Molecule scenario runs the whole removal on a real sshd, but a few behaviours of
``tasks/_retire.yml`` are about files only, so they are held here on every change by running the
role's own task text (a slice of the file, picked by task name) with ``ansible-playbook`` against
a temporary directory:

- the key directory is removed with rmdir semantics: only when it is empty, and when anything is in
  it at that moment, even a file that arrived after the list was read, it and what it holds stay and
  the run says so;
- a planned path that the module refused is still in the directory in a real run, so it keeps the
  directory and the mark, while in check mode the paths that would go are taken out of the list;
- the quarantined copy of a file the rollback wrote back is taken away when it is that very file,
  and a copy that differs, one of an earlier run or one beside it is never touched;
- the failure says "previous files restored" only when files were to go.
"""

import base64
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROLE = Path(os.environ.get("CI_JUMP_ROLE_DIR", Path(__file__).resolve().parents[2])).resolve()
MARK_NAME = ".branchleft-jump-made-this-directory"
FIRST_DIRECTORY_TASK = "Look for the mark that the role made the key directory"
LAST_DIRECTORY_TASK = "Say that the key directory was not empty and is left in place"
LISTING_TASK = "List what is in the key directory"
LOOK_AT_COPY_TASK = "Look at the quarantined copy of each file that was put back"
LAST_QUARANTINE_TASK = "Take away this run's quarantine directory when it is empty"
FAIL_TASK = "Fail with the step that failed, after the previous files are back"
NOT_EMPTY_WARNING = "WARNING ci_jump"
RESTORED = "previous files restored"
WANTED_RESCUE = "block with a rescue"
KEY_TEXT = "# the key file the role delivered\n"


class ShapeError(TypeError):
    """A value in a task file is not the shape the test expects."""

    def __init__(self, expected: str, found: object) -> None:
        super().__init__(f"expected {expected}, found {found!r}")


def retire_tasks() -> list[dict[str, object]]:
    document = yaml.safe_load((ROLE / "tasks" / "_retire.yml").read_text(encoding="utf-8"))
    if not isinstance(document, list):
        raise ShapeError("list", document)
    return [{str(key): value for key, value in task.items()} for task in document]


def rescue_tasks() -> list[dict[str, object]]:
    for task in retire_tasks():
        if "rescue" in task:
            found = task["rescue"]
            if not isinstance(found, list):
                raise ShapeError("list", found)
            return [{str(key): value for key, value in item.items()} for item in found]
    raise ShapeError(WANTED_RESCUE, retire_tasks())


def between(tasks: list[dict[str, object]], first: str, last: str) -> list[dict[str, object]]:
    """Return the tasks from the one named ``first`` to the one named ``last``, both included."""
    names = [task.get("name") for task in tasks]
    return tasks[names.index(first) : names.index(last) + 1]


def play(tasks: list[dict[str, object]], variables: dict[str, object]) -> str:
    document = [
        {
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": False,
            "vars": {"ansible_python_interpreter": sys.executable, **variables},
            "tasks": tasks,
        }
    ]
    return str(yaml.safe_dump(document, sort_keys=False))


class Case(unittest.TestCase):
    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.tmp = Path(holder.name).resolve()
        self.keys = self.tmp / "etc" / "ssh" / "authorized_keys.d"
        self.mark = self.keys / MARK_NAME
        self.key_file = self.keys / "branchleft-jump"

    def run_play(
        self, tasks: list[dict[str, object]], variables: dict[str, object], *, check: bool = False
    ) -> subprocess.CompletedProcess[str]:
        playbook = self.tmp / "play.yml"
        playbook.write_text(play(tasks, variables), encoding="utf-8")
        command = [
            str(Path(sys.executable).parent / "ansible-playbook"),
            "-i",
            "localhost,",
            str(playbook),
        ]
        if check:
            command.append("--check")
        env = {
            **os.environ,
            "ANSIBLE_HOME": str(self.tmp / "home"),
            "ANSIBLE_LOCAL_TEMP": str(self.tmp / "local"),
            "ANSIBLE_NOCOLOR": "1",
            "ANSIBLE_FORCE_COLOR": "0",
            "ANSIBLE_LOCALHOST_WARNING": "False",
            "ANSIBLE_INVENTORY_UNPARSED_WARNING": "False",
            "ANSIBLE_DEPRECATION_WARNINGS": "False",
        }
        return subprocess.run(  # noqa: S603
            command, cwd=self.tmp, env=env, capture_output=True, text=True, check=False
        )


class Directory(Case):
    def make_directory(self, *, strangers: tuple[str, ...] = ()) -> None:
        self.keys.mkdir(parents=True)
        self.mark.write_text("", encoding="utf-8")
        for name in strangers:
            (self.keys / name).write_text("another role's\n", encoding="utf-8")

    def variables(self, going: list[str]) -> dict[str, object]:
        return {
            "ci_jump_declared": [],
            "ci_jump_key_dir": str(self.keys),
            "ci_jump_key_dir_mark": str(self.mark),
            "ci_jump_going": going,
        }

    def tasks(self, arrives: str | None = None) -> list[dict[str, object]]:
        """The directory tasks of the role, with, if asked, a file that arrives after the list."""
        found = between(retire_tasks(), FIRST_DIRECTORY_TASK, LAST_DIRECTORY_TASK)
        if arrives is None:
            return found
        arrival: dict[str, object] = {
            "name": "A file arrives after the list was read",
            "ansible.builtin.copy": {"content": "arrived\n", "dest": arrives},
        }
        at = [task.get("name") for task in found].index(LISTING_TASK) + 1
        return [*found[:at], arrival, *found[at:]]

    def test_an_empty_directory_the_role_made_goes_with_its_mark_and_says_nothing(self) -> None:
        self.make_directory()
        done = self.run_play(self.tasks(), self.variables([]))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertFalse(self.keys.exists())
        self.assertNotIn(NOT_EMPTY_WARNING, done.stdout)

    def test_a_directory_with_anyone_elses_file_stays_with_its_mark(self) -> None:
        self.make_directory(strangers=("ci-login-keys",))
        done = self.run_play(self.tasks(), self.variables([]))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertTrue((self.keys / "ci-login-keys").exists())
        self.assertTrue(self.mark.exists())

    def test_a_file_that_arrives_after_the_list_was_read_is_never_deleted(self) -> None:
        self.make_directory()
        arrives = self.keys / "arrived-late"
        done = self.run_play(self.tasks(arrives=str(arrives)), self.variables([]))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(arrives.read_text(encoding="utf-8"), "arrived\n")
        self.assertTrue(self.keys.is_dir())
        self.assertIn(NOT_EMPTY_WARNING, done.stdout)
        self.assertIn("is not empty", done.stdout)

    def test_a_planned_path_that_is_still_there_in_a_real_run_keeps_the_directory_and_mark(
        self,
    ) -> None:
        # The plan said this file goes, the apply refused it (it changed in between): it is there.
        self.make_directory(strangers=("branchleft-jump",))
        done = self.run_play(self.tasks(), self.variables([str(self.key_file)]))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertTrue(self.key_file.exists(), "the refused path was deleted")
        self.assertTrue(self.mark.exists(), "the mark went with a file still in the directory")
        self.assertNotIn(NOT_EMPTY_WARNING, done.stdout)

    def test_in_check_mode_the_paths_that_would_go_are_not_counted_and_nothing_changes(
        self,
    ) -> None:
        self.make_directory(strangers=("branchleft-jump",))
        done = self.run_play(self.tasks(), self.variables([str(self.key_file)]), check=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertTrue(self.key_file.exists())
        self.assertTrue(self.mark.exists())
        self.assertIn("changed=2", done.stdout, "check mode names the mark and the directory")


class Quarantine(Case):
    def setUp(self) -> None:
        super().setUp()
        self.quarantine = self.tmp / "quarantine" / "ci_jump" / "20261210T000000"
        self.quarantine.mkdir(parents=True)
        self.path = self.keys / "branchleft-jump"
        self.name = str(self.path).lstrip("/").replace("/", "__")

    def variables(self, *, text: str = KEY_TEXT, quarantine: bool = True) -> dict[str, object]:
        encoded = base64.b64encode(text.encode()).decode()
        applied: dict[str, object] = {"quarantine_dir": str(self.quarantine)} if quarantine else {}
        return {
            "ci_jump_owned_plan": {"to_quarantine": [str(self.path)], "to_remove": []},
            "ci_jump_owned_apply": applied,
            "ci_jump_retire_prev": {
                "results": [
                    {
                        "item": {"item": str(self.path), "stat": {"mode": "0644"}},
                        "content": encoded,
                    }
                ]
            },
        }

    def tasks(self) -> list[dict[str, object]]:
        # The put-back itself makes root's files, so the slice starts after it.
        return between(rescue_tasks(), LOOK_AT_COPY_TASK, LAST_QUARANTINE_TASK)

    def quarantined(self, text: str) -> Path:
        copy = self.quarantine / self.name
        copy.write_text(text, encoding="utf-8")
        return copy

    def test_the_quarantined_copy_of_a_file_put_back_is_taken_away_and_so_is_its_directory(
        self,
    ) -> None:
        self.keys.mkdir(parents=True)
        self.quarantined(KEY_TEXT)
        done = self.run_play(self.tasks(), self.variables())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertFalse(self.quarantine.exists(), "a copy or the empty directory was left")

    def test_a_quarantined_copy_that_differs_from_the_file_put_back_is_kept(self) -> None:
        self.keys.mkdir(parents=True)
        copy = self.quarantined(KEY_TEXT + "# an edit made by hand\n")
        done = self.run_play(self.tasks(), self.variables())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(copy.read_text(encoding="utf-8"), KEY_TEXT + "# an edit made by hand\n")

    def test_a_quarantined_file_beside_it_and_an_earlier_runs_copy_are_kept(self) -> None:
        self.keys.mkdir(parents=True)
        self.quarantined(KEY_TEXT)
        beside = self.quarantine / "another-file"
        beside.write_text("kept\n", encoding="utf-8")
        earlier = self.quarantine.parent / "20250101T000000"
        earlier.mkdir()
        (earlier / self.name).write_text(KEY_TEXT, encoding="utf-8")
        done = self.run_play(self.tasks(), self.variables())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertTrue(beside.exists(), "a file that was not the one put back was removed")
        self.assertTrue((earlier / self.name).exists(), "an earlier run's copy was removed")
        self.assertTrue(self.quarantine.exists(), "a directory that holds a file was removed")

    def test_with_nothing_quarantined_this_run_nothing_is_looked_for(self) -> None:
        self.keys.mkdir(parents=True)
        copy = self.quarantined(KEY_TEXT)
        done = self.run_play(self.tasks(), self.variables(quarantine=False))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertTrue(copy.exists())


class Message(Case):
    def failure(self, going: list[str]) -> str:
        """Run the role's own fail task in a rescue, after a task named like the failing check."""
        failing: dict[str, object] = {
            "name": "Check the whole sshd configuration once the files are gone",
            "ansible.builtin.fail": {"msg": "sshd said no"},
        }
        fail = [task for task in rescue_tasks() if task.get("name") == FAIL_TASK]
        wrapper: dict[str, object] = {"block": [failing], "rescue": fail}
        done = self.run_play([wrapper], {"ci_jump_going": going})
        return done.stdout + done.stderr

    def test_files_that_were_to_go_are_said_to_be_restored(self) -> None:
        text = self.failure(["/etc/ssh/sshd_config.d/40-x.conf"])
        self.assertIn(RESTORED, text)
        self.assertIn("ci_jump removal failed at Check the whole sshd configuration", text)

    def test_when_no_file_was_to_go_nothing_is_said_to_be_restored(self) -> None:
        text = self.failure([])
        self.assertNotIn(RESTORED, text)
        self.assertIn("Nothing was removed", text)
        self.assertIn("still owed", text)
        self.assertIn("Check the whole sshd configuration", text)


if __name__ == "__main__":
    unittest.main()
