"""The order of the removal step, read from the task files, because no unit test can run sshd.

The ``retire`` Molecule scenario runs the removal on a real sshd. This test holds, on every change,
the order that makes the removal safe, so a sabotaged or edited task file turns it red by name:

- the files are kept in memory and the owed-reload note is made before anything is removed;
- the removal is the module's apply, and nothing removes a delivered path by hand;
- sshd is checked as a whole after the removal and before it is reloaded, and is reloaded;
- a check or a reload that fails puts the files back from memory, checks sshd again, reloads only
  if that check passed, and stops the run;
- the record is the last task of the role, and the sweep runs after every guard and before the
  writes.
"""

import os
import unittest
from collections.abc import Mapping
from pathlib import Path

import yaml

ROLE = Path(os.environ.get("CI_JUMP_ROLE_DIR", Path(__file__).resolve().parents[2])).resolve()
KEYWORDS = {
    "name", "register", "loop", "loop_control", "when", "notify", "tags", "vars", "check_mode",
    "no_log", "diff", "failed_when", "changed_when", "block", "rescue", "always",
}  # fmt: skip


class ShapeError(TypeError):
    """A value in a task file is not the shape the test expects."""

    def __init__(self, expected: str, found: object) -> None:
        super().__init__(f"expected {expected}, found {found!r}")


def tasks_of(relative: str) -> list[dict[str, object]]:
    document = yaml.safe_load((ROLE / "tasks" / relative).read_text(encoding="utf-8"))
    if not isinstance(document, list):
        raise ShapeError("list", document)
    return [{str(key): value for key, value in task.items()} for task in document]


def kind(task: Mapping[str, object]) -> str:
    """The module a task calls, as its short name."""
    names = [key for key in task if key not in KEYWORDS]
    return names[0].removeprefix("ansible.builtin.") if names else ""


def body(task: Mapping[str, object]) -> dict[str, object]:
    names = [key for key in task if key not in KEYWORDS]
    found = task[names[0]]
    if not isinstance(found, dict):
        raise ShapeError("mapping", found)
    return {str(key): value for key, value in found.items()}


def section(task: Mapping[str, object], name: str) -> list[dict[str, object]]:
    found = task[name]
    if not isinstance(found, list):
        raise ShapeError("list", found)
    return [{str(key): value for key, value in item.items()} for item in found]


def argv(task: Mapping[str, object]) -> list[object]:
    found = body(task)["argv"]
    if not isinstance(found, list):
        raise ShapeError("list", found)
    return list(found)


def retire() -> list[dict[str, object]]:
    return tasks_of("_retire.yml")


def removal_block() -> dict[str, object]:
    blocks = [task for task in retire() if "block" in task]
    if len(blocks) != 1:
        raise ShapeError("block", len(blocks))
    return blocks[0]


class RemovalOrder(unittest.TestCase):
    def test_the_files_are_kept_and_the_reload_is_noted_before_anything_is_removed(self) -> None:
        top = [kind(task) for task in retire()]
        self.assertEqual(top[:5], ["owned_paths", "set_fact", "stat", "slurp", "copy"], top)
        self.assertEqual(top[5], "", "the removal is the block after them")
        marker = retire()[4]
        self.assertEqual(body(marker)["dest"], "{{ ci_jump_reload_marker }}")
        self.assertEqual(body(retire()[0])["state"], "plan")

    def test_the_removal_is_the_modules_apply_and_nothing_removes_a_delivered_path_by_hand(
        self,
    ) -> None:
        first = section(removal_block(), "block")[0]
        self.assertEqual(kind(first), "owned_paths")
        self.assertEqual(body(first)["state"], "apply")
        absent: set[object] = set()
        for task in retire():
            for inner in (task, *(section(task, "block") if "block" in task else []),
                          *(section(task, "rescue") if "rescue" in task else [])):  # fmt: skip
                if kind(inner) == "file" and body(inner).get("state") == "absent":
                    absent.add(body(inner)["path"])
        self.assertEqual(
            absent,
            {
                "{{ ci_jump_reload_marker }}",
                "{{ ci_jump_key_dir_mark }}",
                "{{ item.stat.path }}",
            },
            "no task removes a delivered file but the module",
        )

    def test_sshd_is_checked_then_reloaded_then_the_note_is_taken_away(self) -> None:
        block = section(removal_block(), "block")
        self.assertEqual(
            [kind(task) for task in block], ["owned_paths", "command", "systemd_service", "file"]
        )
        self.assertEqual(body(block[1])["argv"], ["sshd", "-t"])
        self.assertNotIn("failed_when", block[1], "a failed check must stop the run")
        self.assertEqual(body(block[2])["state"], "reloaded")
        self.assertEqual(body(block[3])["state"], "absent")
        for task in block[1:3]:
            self.assertIn("not ansible_check_mode", str(task["when"]))

    def test_a_failed_check_or_reload_puts_the_files_back_and_stops_the_run(self) -> None:
        rescue = section(removal_block(), "rescue")
        self.assertEqual(
            [kind(task) for task in rescue],
            ["copy", "stat", "file", "command", "command", "systemd_service", "file", "fail"],
        )
        self.assertIn("b64decode", str(body(rescue[0])["content"]))
        self.assertEqual(body(rescue[4])["argv"], ["sshd", "-t"])
        self.assertIs(rescue[4]["failed_when"], False)
        self.assertEqual(body(rescue[5])["state"], "reloaded")
        self.assertIn("rc | default(1) == 0", str(rescue[5]["when"]))
        self.assertIn("rc | default(1) == 0", str(rescue[6]["when"]))
        self.assertIn("ansible_failed_task.name", str(body(rescue[7])["msg"]))

    def test_a_quarantined_copy_of_a_file_put_back_goes_only_when_it_is_that_file(self) -> None:
        rescue = section(removal_block(), "rescue")
        self.assertEqual(body(rescue[1])["checksum_algorithm"], "sha256")
        self.assertIn("quarantine_dir", str(body(rescue[1])["path"]))
        self.assertIn("to_quarantine", str(rescue[1]["when"]))
        self.assertEqual(body(rescue[2])["state"], "absent")
        self.assertIn("item.stat.checksum == (item.item.content", str(rescue[2]["when"]))
        self.assertEqual(argv(rescue[3])[0], "rmdir", "never a recursive removal")
        self.assertNotIn("recurse", str(body(rescue[3])))

    def test_the_failure_says_files_were_restored_only_when_files_were_to_go(self) -> None:
        message = str(body(section(removal_block(), "rescue")[7])["msg"])
        self.assertIn("ci_jump_going | length > 0", message)
        self.assertIn("previous files restored", message)
        self.assertIn("Nothing was removed", message)

    def test_the_copies_of_the_files_are_emptied_whatever_happens(self) -> None:
        always = section(removal_block(), "always")
        self.assertEqual([kind(task) for task in always], ["set_fact"])
        self.assertTrue(always[0]["no_log"])


class RoleOrder(unittest.TestCase):
    def test_the_sweep_follows_every_guard_and_precedes_the_writes_and_the_record_is_last(
        self,
    ) -> None:
        names = [
            str(task["ansible.builtin.import_tasks"])
            for task in tasks_of("main.yml")
            if "ansible.builtin.import_tasks" in task
        ]
        self.assertEqual(
            names,
            ["_report.yml", "_guards.yml", "_guards_spool.yml", "_retire.yml", "_account_spool.yml",
             "_write.yml",
             "_write_spool.yml", "_record.yml"],
        )  # fmt: skip

    def test_the_directory_is_removed_only_with_the_mark_and_only_when_no_flag_declares_a_file(
        self,
    ) -> None:
        text = (ROLE / "tasks" / "_retire.yml").read_text(encoding="utf-8")
        for needle in (
            "ci_jump_declared | length == 0 and ci_jump_dir_mark.stat.exists",
            "difference([ci_jump_key_dir_mark])",
        ):
            self.assertGreaterEqual(text.count(needle), 2, needle)

    def test_the_directory_is_removed_with_rmdir_and_never_recursively(self) -> None:
        tasks = [task for task in retire() if kind(task) == "command"]
        removing = [task for task in tasks if argv(task)[0] == "rmdir"]
        self.assertEqual(len(removing), 1)
        self.assertEqual(argv(removing[0]), ["rmdir", "--", "{{ ci_jump_key_dir }}"])
        self.assertIn("ci_jump_dir_mark.stat.exists", str(removing[0]["when"]))
        self.assertIs(removing[0]["failed_when"], False)
        warning = [task for task in retire() if "not empty" in str(task)]
        self.assertEqual(len(warning), 1, "a directory that is not empty is said loudly")

    def test_a_real_run_counts_a_planned_path_that_is_still_there(self) -> None:
        text = (ROLE / "tasks" / "_retire.yml").read_text(encoding="utf-8")
        self.assertEqual(text.count("difference(ci_jump_going if ansible_check_mode else [])"), 2)
        self.assertNotIn("| difference(ci_jump_going) | length == 0", text)


if __name__ == "__main__":
    unittest.main()
