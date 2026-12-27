"""Tests of the path_key module: the pair of a mail path is made once, kept, and refused by code.

The module's functions run on the real ssh-keygen in a temporary folder, owned by the test's own
uid, so no root is needed. Nothing is a secret: each test makes its own pair. A test that names
a stop simulates it by leaving the files that stop leaves. Each refusal is checked by its code.
"""

import os
import shutil
import stat
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

import path_key as module

COMMENT = "test-comment"


class Scratch(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="path-key-test-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.directory = self.root / "keys"
        self.directory.mkdir(mode=0o700)
        self.path = str(self.directory / "appt1.key")
        self.public = self.path + ".pub"

    def make(self, check_mode: bool = False) -> module.KeyResult:
        return module.ensure_key(self.path, COMMENT, os.getuid(), os.getgid(), check_mode)

    def refusal(self, call: Callable[[], object]) -> str:
        with self.assertRaises(module.KeyRefusedError) as raised:
            call()
        return raised.exception.code


class MakeAndKeepTest(Scratch):
    def test_a_key_is_made_once_and_kept_byte_for_byte_with_the_same_inode(self) -> None:
        # Mechanism: the first run makes the pair; the second run keeps the same bytes and inode.
        self.assertEqual("made", self.make().state)
        before = os.lstat(self.path)
        content = Path(self.path).read_bytes()
        second = self.make()
        after = os.lstat(self.path)
        self.assertEqual("kept", second.state)
        self.assertFalse(second.changed)
        self.assertEqual(content, Path(self.path).read_bytes())
        self.assertEqual((before.st_dev, before.st_ino), (after.st_dev, after.st_ino))

    def test_the_private_half_is_0600_and_the_public_half_0644_and_ed25519(self) -> None:
        self.make()
        self.assertEqual(0o600, stat.S_IMODE(os.stat(self.path).st_mode))
        self.assertEqual(0o644, stat.S_IMODE(os.stat(self.public).st_mode))
        self.assertTrue(Path(self.public).read_text().startswith("ssh-ed25519 "))

    def test_the_result_holds_only_a_state_and_a_flag_never_key_text(self) -> None:
        # Mechanism: KeyResult has no field for the key; nothing of the pair reaches the result.
        result = self.make()
        self.assertEqual({"state", "changed"}, set(vars(result)))
        self.assertNotIn("ssh-ed25519", repr(result))

    def test_no_working_name_is_left_after_a_made_key(self) -> None:
        self.make()
        self.assertEqual({"appt1.key", "appt1.key.pub"}, {p.name for p in self.directory.iterdir()})

    def test_a_wrong_mode_is_corrected_and_the_key_is_kept_not_made(self) -> None:
        # Mechanism: a corrected mode is state kept with changed true, so a path is not held back.
        self.make()
        content = Path(self.path).read_bytes()
        inode = os.lstat(self.path).st_ino
        os.chmod(self.path, 0o644)
        result = self.make()
        self.assertEqual("kept", result.state)
        self.assertTrue(result.changed)
        self.assertEqual(0o600, stat.S_IMODE(os.stat(self.path).st_mode))
        self.assertEqual(content, Path(self.path).read_bytes())
        self.assertEqual(inode, os.lstat(self.path).st_ino)

    def test_a_wrong_mode_in_check_mode_stays_and_reports_would_repair(self) -> None:
        # Mechanism: check mode does not read the key while its mode is wrong, so it stays 0644.
        self.make()
        content = Path(self.path).read_bytes()
        os.chmod(self.path, 0o644)
        result = self.make(check_mode=True)
        self.assertEqual("would-repair", result.state)
        self.assertEqual(0o644, stat.S_IMODE(os.stat(self.path).st_mode))
        self.assertEqual(content, Path(self.path).read_bytes())

    def test_an_orphan_public_half_is_replaced_by_the_pair_made_now(self) -> None:
        # Mechanism: a regular public file with no private half is replaced by the new pair's public
        # half in the same run, so the delivery does not fail once.
        Path(self.public).write_text("ssh-ed25519 AAAAorphan old\n")
        self.assertEqual("made", self.make().state)
        self.assertNotIn("AAAAorphan", Path(self.public).read_text())
        self.assertEqual(0o644, stat.S_IMODE(os.stat(self.public).st_mode))
        self.assertEqual({"appt1.key", "appt1.key.pub"}, {p.name for p in self.directory.iterdir()})

    def test_a_link_at_the_public_name_is_refused_before_anything_is_made(self) -> None:
        # Mechanism: the public name is checked before the working directory is made, so a refusal
        # leaves no private half behind.
        target = self.directory / "target"
        target.write_text("ssh-ed25519 AAAAlinked x\n")
        os.symlink(target, self.public)
        self.assertEqual("link", self.refusal(self.make))
        self.assertFalse(os.path.lexists(self.path))
        self.assertFalse(os.path.lexists(self.path + ".making"))


class DirectoryTest(Scratch):
    def test_a_missing_directory_is_refused_outside_check_mode(self) -> None:
        shutil.rmtree(self.directory)
        self.assertEqual("directory-missing", self.refusal(self.make))

    def test_a_missing_directory_is_reported_in_check_mode_and_nothing_is_made(self) -> None:
        shutil.rmtree(self.directory)
        result = self.make(check_mode=True)
        self.assertEqual("would-make", result.state)
        self.assertFalse(self.directory.exists())

    def test_a_link_at_the_directory_is_refused(self) -> None:
        shutil.rmtree(self.directory)
        target = self.root / "elsewhere"
        target.mkdir()
        os.symlink(target, self.directory)
        self.assertEqual("directory-not-real", self.refusal(self.make))
        self.assertEqual([], list(target.iterdir()))

    def test_a_file_at_the_directory_is_refused(self) -> None:
        shutil.rmtree(self.directory)
        self.directory.write_text("not a directory")
        self.assertEqual("directory-not-real", self.refusal(self.make))


class RefusalTest(Scratch):
    def test_a_link_at_the_key_is_refused_by_its_code(self) -> None:
        target = self.directory / "target"
        target.write_bytes(b"x")
        os.symlink(target, self.path)
        self.assertEqual("link", self.refusal(self.make))

    def test_a_directory_at_the_key_is_refused_as_not_regular(self) -> None:
        os.mkdir(self.path)
        self.assertEqual("not-regular", self.refusal(self.make))

    def test_a_file_that_is_not_a_key_is_refused(self) -> None:
        # Mode 0600 first, so that ssh-keygen refuses the file for its content, not its mode.
        Path(self.path).write_text("this is not a key\n")
        os.chmod(self.path, 0o600)
        self.assertEqual("not-a-key", self.refusal(self.make))
        self.assertEqual("this is not a key\n", Path(self.path).read_text())

    def test_a_second_name_outside_the_working_directory_is_refused(self) -> None:
        self.make()
        os.link(self.path, self.directory / "other-name")
        self.assertEqual("link", self.refusal(self.make))

    def test_an_unknown_leftover_in_the_working_directory_is_refused(self) -> None:
        working = Path(self.path + ".making")
        working.mkdir()
        (working / "unknown").write_text("x")
        self.assertEqual("leftover-unknown", self.refusal(self.make))
        self.assertTrue((working / "unknown").exists())

    def test_a_key_that_appears_meanwhile_is_refused_not_replaced(self) -> None:
        # Mechanism: the link into place never replaces. The fake link creates the name and fails as
        # a racing run would; the file it created must stay exactly as it was.
        def racing_link(source: str, destination: str) -> None:
            Path(destination).write_bytes(b"other")
            raise FileExistsError(destination)

        with mock.patch.object(os, "link", side_effect=racing_link):
            self.assertEqual("already-there", self.refusal(self.make))
        self.assertEqual(b"other", Path(self.path).read_bytes())

    def test_a_missing_ssh_keygen_is_refused_and_nothing_is_made(self) -> None:
        with mock.patch.object(shutil, "which", return_value=None):
            self.assertEqual("ssh-keygen-missing", self.refusal(self.make))
        self.assertEqual([], list(self.directory.iterdir()))


class StopTest(Scratch):
    def test_a_working_directory_from_a_stopped_run_is_removed_and_the_key_made(self) -> None:
        # Stop: after ssh-keygen, before the link. The leftover pair is removed; a new pair is made.
        working = Path(self.path + ".making")
        working.mkdir()
        (working / "appt1.key").write_bytes(b"partial")
        (working / "appt1.key.pub").write_bytes(b"partial")
        self.assertEqual("made", self.make().state)
        self.assertFalse(working.exists())

    def test_a_private_half_with_no_public_half_gets_its_public_half_again(self) -> None:
        # Stop: after the private half is linked, before the public half. The public half is written
        # again from the private half, and the key keeps its bytes.
        self.make()
        content = Path(self.path).read_bytes()
        os.unlink(self.public)
        result = self.make()
        self.assertEqual("repaired", result.state)
        self.assertTrue(Path(self.public).read_text().startswith("ssh-ed25519 "))
        self.assertEqual(content, Path(self.path).read_bytes())

    def test_a_second_name_left_in_the_working_directory_is_cleaned_and_kept(self) -> None:
        # Stop: the private half has its second name in the working directory and no public half.
        self.make()
        working = Path(self.path + ".making")
        working.mkdir()
        os.link(self.path, working / "appt1.key")
        os.unlink(self.public)
        result = self.make()
        self.assertEqual("repaired", result.state)
        self.assertFalse(working.exists())
        self.assertEqual(1, os.stat(self.path).st_nlink)

    def test_a_public_half_holding_another_key_is_written_again(self) -> None:
        self.make()
        Path(self.public).write_text("ssh-ed25519 AAAAother other\n")
        self.assertEqual("repaired", self.make().state)
        self.assertNotIn("AAAAother", Path(self.public).read_text())


class CheckModeTest(Scratch):
    def test_check_mode_with_the_directory_writes_nothing(self) -> None:
        result = self.make(check_mode=True)
        self.assertEqual("would-make", result.state)
        self.assertEqual([], list(self.directory.iterdir()))

    def test_check_mode_reports_a_repair_and_writes_nothing(self) -> None:
        self.make()
        os.unlink(self.public)
        result = self.make(check_mode=True)
        self.assertEqual("would-repair", result.state)
        self.assertFalse(os.path.lexists(self.public))

    def test_check_mode_leaves_a_leftover_working_directory_in_place(self) -> None:
        self.make()
        working = Path(self.path + ".making")
        working.mkdir()
        (working / "appt1.key").write_bytes(b"x")
        result = self.make(check_mode=True)
        self.assertEqual("kept", result.state)
        self.assertTrue(working.exists())


if __name__ == "__main__":
    unittest.main()
