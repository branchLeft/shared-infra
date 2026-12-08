"""Run the owned_paths pattern's unit tests, and break each guard of its module on purpose.

The one role that links the module runs the tests in its own unit suite as well. This is the step
that breaks the module on purpose, and each sabotage below must turn the named unit test red: a
guard whose test cannot go red proves nothing.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path

PATTERN = Path(__file__).resolve().parents[1] / "patterns" / "owned_paths"


@dataclass(frozen=True)
class Sabotage:
    """One guard, the exact text that makes it, what replaces the text, and the tests that fail."""

    mechanism: str
    old: str
    new: str
    red: tuple[str, ...]


SABOTAGES = (
    Sabotage(
        "roots check: a listed path outside every root is acted on",
        '    return "outside_roots"',
        "    return Root(path=str(PurePosixPath(path).parent))",
        ("test_a_listed_path_outside_every_root_is_refused",),
    ),
    Sabotage(
        "other-owner check: a path another manifest lists is removed",
        "    if entry.path in run.claims():",
        "    if False:",
        ("test_a_path_another_owner_lists_is_refused",),
    ),
    Sabotage(
        "first run: a host with no manifest is swept",
        "    if manifest is None:\n        return Sweep(first_run=True)",
        "    if False:\n        return Sweep(first_run=True)",
        ("test_the_first_run_adopts_and_removes_nothing",),
    ),
    Sabotage(
        "write after removal: the manifest is written before the removals",
        "    result = sweep(manifest, declared, roots, run)\n"
        "    wanted = intent_entries(manifest, declared, result)\n"
        "    would_write = manifest is None or wanted != manifest.entries\n"
        "    if would_write and not check_mode:\n"
        "        write_manifest(settings, owner, wanted)\n",
        "    ahead = make_run(settings, owner, act=False, stopped=stopped)\n"
        "    wanted = intent_entries(manifest, declared, sweep(manifest, declared, roots, ahead))\n"
        "    would_write = manifest is None or wanted != manifest.entries\n"
        "    if would_write and not check_mode:\n"
        "        write_manifest(settings, owner, wanted)\n"
        "    result = sweep(manifest, declared, roots, run)\n",
        ("test_a_failed_removal_leaves_the_old_manifest_whole",),
    ),
    Sabotage(
        "hash test: a changed file is deleted instead of quarantined",
        "        if digest != entry.sha256:",
        "        if False:",
        ("test_a_changed_file_is_quarantined_never_deleted",),
    ),
    Sabotage(
        "record in check mode: record writes when asked only to check",
        '    if check_mode:\n        return {"changed": False, "retained": retained}\n    entries',
        '    if False:\n        return {"changed": False, "retained": retained}\n    entries',
        ("test_record_in_check_mode_writes_nothing",),
    ),
    Sabotage(
        "apply in check mode: the sweep acts when asked only to check",
        "act=not check_mode, stopped=stopped",
        "act=True, stopped=stopped",
        ("test_apply_in_check_mode_reports_exactly_what_it_would_remove_and_removes_nothing",),
    ),
    Sabotage(
        "apply in check mode: the manifest is written when asked only to check",
        "    if would_write and not check_mode:\n"
        "        write_manifest(settings, owner, wanted)\n    answer",
        "    if would_write:\n        write_manifest(settings, owner, wanted)\n    answer",
        ("test_apply_in_check_mode_writes_no_manifest_on_a_first_run",),
    ),
    Sabotage(
        "secret and state exemption: a protected path is examined and removed",
        '    if entry.protect is not None:\n        return Verdict(entry, "exempt", entry.protect)',
        '    if False:\n        return Verdict(entry, "exempt", entry.protect)',
        ("test_secret_and_state_paths_are_never_touched",),
    ),
    Sabotage(
        "unit stopped first: a unit file is removed whether or not it was stopped",
        "run.stopped is not None and not _stopped(entry, run.stopped)",
        "run.stopped is not None and False",
        ("test_a_unit_that_was_not_stopped_is_not_removed",),
    ),
    Sabotage(
        "no links followed: a directory in a path is opened through a link",
        "OPEN_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC",
        "OPEN_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC",
        ("test_a_link_in_the_path_is_never_followed",),
    ),
    Sabotage(
        "first run against deleted manifest: the marker is not consulted",
        "        if os.path.lexists(marker_path(settings, owner)):\n"
        "            raise ManifestDeletedError",
        "        if False:\n            raise ManifestDeletedError",
        ("test_a_deleted_manifest_is_not_a_first_run",),
    ),
    Sabotage(
        "manifest owner: a manifest of another user is read",
        '    if info.st_uid != settings.uid:\n        raise ManifestOwnerError(path, f"it is owned',
        '    if False:\n        raise ManifestOwnerError(path, f"it is owned',
        ("test_a_manifest_owned_by_someone_else_is_refused",),
    ),
    Sabotage(
        "manifest directory: one that others can enter is trusted",
        "if info.st_uid != settings.uid or stat.S_IMODE(info.st_mode) & 0o077:",
        "if False:",
        ("test_a_manifest_directory_others_can_enter_is_refused",),
    ),
    Sabotage(
        "manifest format: a format other than 1 is read",
        "    if type(found) is not int or found != FORMAT:",
        "    if False:",
        ("test_a_manifest_of_another_format_is_refused",),
    ),
    Sabotage(
        "manifest format: true and 1.0 are read as format 1",
        "    if type(found) is not int or found != FORMAT:",
        "    if found != FORMAT:",
        ("test_a_manifest_whose_format_only_equals_one_is_refused",),
    ),
    Sabotage(
        "root depth: a shallow or system root is accepted",
        "if depth(root.path) < MIN_ROOT_DEPTH or root.path in FORBIDDEN_ROOTS:",
        "if False:",
        ("test_a_shallow_root_is_refused",),
    ),
    Sabotage(
        "shared root: a shared directory is owned with no name prefix",
        "        if root.path in SHARED_ROOTS and not root.name_prefixes:",
        "        if False:",
        ("test_a_shared_root_without_name_prefixes_is_refused",),
    ),
    Sabotage(
        "name prefix: any name under a shared root is owned",
        "            if root.name_prefixes and not first.startswith(root.name_prefixes):",
        "            if False:",
        ("test_a_name_without_the_prefix_under_a_shared_root_is_refused",),
    ),
    Sabotage(
        "never recursive: a directory with content is removed",
        '[n for n in os.listdir(inside) if f"{entry.path}/{n}" not in run.removed]',
        "[]",
        ("test_a_directory_with_content_is_refused_and_never_emptied",),
    ),
    Sabotage(
        "mount point: a directory on another filesystem is removed",
        "    if not same_device(os.fstat(parent), info):",
        "    if False:",
        ("test_a_directory_that_is_a_mount_point_is_refused",),
    ),
    Sabotage(
        "write then rename: the manifest is written in place",
        "        os.replace(temporary, directory / name)",
        "        (directory / name).write_bytes(content)",
        ("test_a_crash_before_the_rename_leaves_the_old_manifest_and_the_next_write_cleans_up",),
    ),
    Sabotage(
        "write ahead: the manifest forgets what a half-delivered release may have placed",
        "        for item in (old.entries if old else ())",
        "        for item in ()",
        ("test_a_listed_unit_still_asks_for_a_reload_when_the_same_run_adds_a_path",),
    ),
    Sabotage(
        "no secret content: a protected path is read and hashed into the manifest",
        "    if item.protect is not None:\n        return Entry(path=item.path, kind=item.kind, p",
        "    if False:\n        return Entry(path=item.path, kind=item.kind, p",
        ("test_the_manifest_holds_no_secret_content_and_no_hash_of_a_secret",),
    ),
    Sabotage(
        "link type: a regular file at a recorded link path is quarantined",
        '        if not stat.S_ISLNK(mode):\n            return "refused", "not_a_link"',
        '        if False:\n            return "refused", "not_a_link"',
        ("test_a_regular_file_at_a_recorded_link_path_is_refused_and_kept",),
    ),
    Sabotage(
        "directory type: a file at a recorded directory path is opened as a directory",
        '    if not stat.S_ISDIR(mode):\n        return "refused", "not_a_directory"',
        '    if False:\n        return "refused", "not_a_directory"',
        ("test_a_file_at_a_recorded_directory_path_is_refused_and_kept",),
    ),
    Sabotage(
        "file type: a directory at a recorded file path is hashed and quarantined",
        '        if not stat.S_ISREG(mode):\n            return "refused", "not_a_regular_file"',
        '        if False:\n            return "refused", "not_a_regular_file"',
        ("test_a_directory_at_a_recorded_file_path_is_refused_and_kept",),
    ),
    Sabotage(
        "hash inode check: the hash is taken of a file other than the one examined",
        "        if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):",
        "        if False:",
        ("test_the_hash_is_taken_of_the_file_that_was_examined",),
    ),
    Sabotage(
        "act inode check: a path swapped after it was examined is removed",
        "    if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):",
        "    if False:",
        (
            "test_the_act_re_checks_the_path_it_examined",
            "test_a_path_swapped_while_the_run_acts_is_retained_and_removed_next_run",
        ),
    ),
    Sabotage(
        "quarantine free name: a second quarantine of one path overwrites the first",
        "            os.stat(candidate, dir_fd=directory, follow_symlinks=False)",
        "            raise FileNotFoundError",
        (
            "test_free_name_skips_a_name_that_is_taken",
            "test_two_quarantines_of_one_path_in_one_second_keep_both",
        ),
    ),
    Sabotage(
        "quarantine name length: a very long path is not shortened",
        "    if len(raw) <= QUARANTINE_NAME_MAX:",
        "    if True:",
        ("test_a_very_long_path_is_quarantined_under_a_short_name_that_is_always_the_same",),
    ),
    Sabotage(
        "pending is never swept: a path never recorded as delivered is quarantined",
        '    if entry.status == "pending":\n        return Verdict(entry, "undelivered")',
        '    if False:\n        return Verdict(entry, "undelivered")',
        (
            "test_a_pending_path_is_never_swept_and_is_named",
            "test_a_crash_while_the_release_delivers_leaves_the_older_release_able_to_return",
        ),
    ),
    Sabotage(
        "pending is written: a declared path is recorded as delivered before it is",
        '            status="pending" if item.protect is None and not delivered else None,',
        "            status=None,",
        ("test_a_declared_path_not_yet_delivered_is_pending_in_the_first_manifest",),
    ),
    Sabotage(
        "retained mark: a refused path that still exists is not marked in the manifest",
        '        return dataclasses.replace(entry, status="retained", reason=verdict.reason)',
        "        return entry",
        ("test_a_directory_that_is_not_empty_is_retained_until_it_empties",),
    ),
    Sabotage(
        "retained kept at record: the last write forgets a retained path",
        '        if entry.status == "retained" and entry.path not in named',
        "        if False",
        (
            "test_a_directory_that_is_not_empty_is_retained_until_it_empties",
            "test_plan_and_record_name_what_is_retained",
        ),
    ),
    Sabotage(
        "retained cleared: a path later removed stays marked retained",
        '    if entry.status == "retained":\n        return dataclasses.replace(',
        "    if False:\n        return dataclasses.replace(",
        ("test_a_directory_that_is_not_empty_is_retained_until_it_empties",),
    ),
    Sabotage(
        "retained needs a path: a refused path that is not there is kept forever",
        "        and not is_absent(item.entry.path)\n",
        "",
        ("test_a_refused_path_that_is_not_there_is_not_retained",),
    ),
    Sabotage(
        "not retained: a root and another owner's path are kept in the manifest",
        "        and item.reason not in NOT_RETAINED\n",
        "",
        ("test_a_root_and_a_path_another_owner_lists_are_not_retained",),
    ),
    Sabotage(
        "marks fit: a retained entry with no valid reason is read",
        "        if reason not in RETAINED_REASONS:",
        "        if False:",
        ("test_marks_that_do_not_fit_each_other_are_refused",),
    ),
    Sabotage(
        "children first: a directory is tried before the files in it",
        "    stale.sort(key=lambda entry: (-depth(entry.path), entry.path))",
        "    stale.sort(key=lambda entry: entry.path)",
        ("test_an_older_release_removes_what_the_newer_one_added",),
    ),
)


def run_unit_tests(pattern: Path) -> subprocess.CompletedProcess[str]:
    """Run the pattern's unit tests with its library on the path."""
    return subprocess.run(  # noqa: S603 - fixed argument list, no shell
        [sys.executable, "-m", "unittest", "discover", "-b", "-s", "tests/unit", "-p", "test_*.py"],
        cwd=pattern,
        env={**os.environ, "PYTHONPATH": "library"},
        capture_output=True,
        text=True,
        check=False,
    )


def red_tests(output: str) -> set[str]:
    """Return the names of the tests the unittest output reports as failed or errored."""
    return set(re.findall(r"^(?:FAIL|ERROR): (\w+) ", output, re.MULTILINE))


class OwnedPathsPatternTest(unittest.TestCase):
    def test_the_unit_tests_pass_on_the_shipped_module(self) -> None:
        result = run_unit_tests(PATTERN)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertRegex(result.stderr, r"Ran [1-9][0-9]* tests")

    def test_the_pattern_is_formatted_and_lints_clean(self) -> None:
        for arguments in (("check",), ("format", "--check")):
            result = subprocess.run(  # noqa: S603 - fixed argument list, no shell
                [sys.executable, "-m", "ruff", *arguments, "library", "tests"],
                cwd=PATTERN,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_every_sabotage_turns_its_named_test_red(self) -> None:
        for sabotage in SABOTAGES:
            with self.subTest(mechanism=sabotage.mechanism), tempfile.TemporaryDirectory() as tmp:
                copy = Path(tmp)
                for part in ("library", "tests"):
                    shutil.copytree(PATTERN / part, copy / part)
                module = copy / "library" / "owned_paths.py"
                source = module.read_text(encoding="utf-8")
                self.assertEqual(source.count(sabotage.old), 1, "the text to break is not unique")
                module.write_text(source.replace(sabotage.old, sabotage.new), encoding="utf-8")
                result = run_unit_tests(copy)
                self.assertNotEqual(result.returncode, 0, f"still green: {sabotage.mechanism}")
                missing = set(sabotage.red) - red_tests(result.stderr)
                self.assertEqual(missing, set(), f"not red for: {sabotage.mechanism}")

    def test_the_sabotages_name_tests_that_exist(self) -> None:
        source = (PATTERN / "tests" / "unit" / "test_owned_paths.py").read_text(encoding="utf-8")
        for sabotage in SABOTAGES:
            for name in sabotage.red:
                self.assertIn(f"def {name}(", source)


if __name__ == "__main__":
    unittest.main()
