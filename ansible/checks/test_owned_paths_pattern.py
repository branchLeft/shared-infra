"""Run the owned_paths pattern's unit tests, and break each guard of its module on purpose.

No role links the module yet, so no role's unit suite runs its tests. This is the step that runs
them, and each sabotage below must turn the named unit test red: a guard whose test cannot go
red proves nothing.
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
        "    wanted = intent_entries(manifest, declared)\n"
        "    would_write = manifest is None or wanted != manifest.entries\n"
        "    if would_write and not check_mode:\n"
        "        write_manifest(settings, owner, wanted)\n",
        "    wanted = intent_entries(manifest, declared)\n"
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
        '    if check_mode:\n        return {"changed": False}\n    entries',
        '    if False:\n        return {"changed": False}\n    entries',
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
        '    if document.get("format") != FORMAT:',
        "    if False:",
        ("test_a_manifest_of_another_format_is_refused",),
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
        "    by_path = {item.path: item for item in (old.entries if old else ())}",
        "    by_path: dict[str, Entry] = {}",
        ("test_a_listed_unit_still_asks_for_a_reload_when_the_same_run_adds_a_path",),
    ),
    Sabotage(
        "no secret content: a protected path is read and hashed into the manifest",
        "    if item.protect is not None:\n        return Entry(path=item.path, kind=item.kind, p",
        "    if False:\n        return Entry(path=item.path, kind=item.kind, p",
        ("test_the_manifest_holds_no_secret_content_and_no_hash_of_a_secret",),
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
