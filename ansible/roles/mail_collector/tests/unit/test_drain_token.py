"""Tests that hold the drain token file to its shape, its owner and mode, and its one-time making.

The module (library/drain_token.py) is run on this machine against a scratch folder, with the
owner set to the test's own user, so no host and no account is touched. The shape the token must
have is read from the approved look's source (LOOK_DIGEST_SHAPES in ansible/roles/pull_trigger),
by parsing it, and not copied here, so a change there is a change the token must meet.

Judged: an existing good token is not rewritten; a token with a line end, an upper-case letter, a
wrong length, a link, a directory, a wrong owner or mode is refused by its reason and not replaced;
a missing token is made whole or not at all in the shape the look prints, with the owner and mode
asked for; a stop before the link leaves nothing at the name; a file that appears at the name while
the token is made is kept; check mode writes nothing; the value is in no message. Every file a test
makes, and every link's target, is first given mode 0400, so a refusal comes from the thing under
test. The task that calls the module is read from tasks/main.yml: its loop is the fixed list, and it
neither shows a value nor a diff.
"""

import ast
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from typing import cast
from unittest import mock

from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
TASKS = ROLE / "tasks" / "main.yml"
VARS = ROLE / "vars" / "main.yml"
LOOK = ROLE.parent / "pull_trigger" / "files" / "pull_trigger.py"
SPOOL_PATHS_VARS = ROLE.parent / "spool_paths" / "vars" / "main.yml"
UNIT = ROLE / "files" / "mail-collector.service"
sys.path.insert(0, str(ROLE / "library"))

import drain_token as dt  # noqa: E402

LOOK_KEY = "/etc/branchleft/mail-collector/drain-tokens/appt1"
GOOD_VALUE = b"0123456789abcdef" * 4
READ_ONLY: int = 0o400


def _look_pattern() -> str:
    """The regular expression the look applies to the token's bytes, read from its source."""
    tree = ast.parse(LOOK.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.target.id != "LOOK_DIGEST_SHAPES" or not isinstance(node.value, ast.Dict):
                continue
            for key, value in zip(node.value.keys, node.value.values, strict=True):
                if (
                    isinstance(key, ast.Constant)
                    and key.value == LOOK_KEY
                    and isinstance(value, ast.Call)
                ):
                    arg = value.args[0]
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        return arg.value
    return ""


def _load(path: Path) -> object:
    return YAML(typ="safe").load(path.read_text(encoding="utf-8"))


class TokenShapeTest(unittest.TestCase):
    def test_the_module_writes_the_shape_the_look_prints(self) -> None:
        # Mechanism: the made file matches the look's own pattern, read from its source.
        pattern = _look_pattern()
        self.assertNotEqual("", pattern)
        self.assertEqual(dt.TOKEN_HEX.pattern, pattern)


class TokenModuleTest(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="drain-token-test-"))
        self.uid = os.getuid()
        self.gid = os.getgid()
        self.path = str(self.dir / "appt1")

    def tearDown(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)

    def _file(self, name: str, data: bytes, mode: int = READ_ONLY) -> str:
        """Make a file in the scratch folder with the given bytes, owner, group and mode.

        The group is set by hand: some systems give a new file its folder's group, and the module
        would then refuse the file for its group and not for what the test is about.
        """
        target = str(self.dir / name)
        Path(target).write_bytes(data)
        os.chown(target, self.uid, self.gid)
        os.chmod(target, mode)
        return target

    def _run(self, check: bool = False) -> tuple[bool, str]:
        """Run the module on the token path. An OS error is a failure of the test, not a refusal."""
        try:
            return dt.run(self.path, self.uid, self.gid, READ_ONLY, check)
        except OSError as failure:
            self.fail(f"unexpected OS error, errno {failure.errno}")

    def _refusal(self, uid: int | None = None, mode: int = READ_ONLY) -> str:
        """Run the module expecting a refusal; return its reason text. No refusal is a failure."""
        try:
            dt.run(self.path, self.uid if uid is None else uid, self.gid, mode, False)
        except dt.TokenRefusedError as refused:
            return str(refused)
        except OSError as failure:
            self.fail(f"unexpected OS error, errno {failure.errno}")
        self.fail("no refusal: the file was accepted or replaced")

    def test_a_missing_token_is_made_in_the_shape_with_no_line_end(self) -> None:
        changed, _ = self._run()
        self.assertTrue(changed)
        raw = Path(self.path).read_bytes()
        self.assertEqual(64, len(raw))
        self.assertIsNotNone(dt.TOKEN_HEX.fullmatch(raw.decode("ascii")))
        self.assertEqual(0o400, stat.S_IMODE(os.stat(self.path).st_mode))

    def test_an_existing_good_token_is_not_rewritten(self) -> None:
        # Mechanism: a good file is kept by the same bytes and the same inode. Red when the module
        # writes over it.
        self._run()
        before = os.stat(self.path)
        content = Path(self.path).read_bytes()
        changed, _ = self._run()
        self.assertFalse(changed)
        self.assertEqual(content, Path(self.path).read_bytes())
        self.assertEqual(before.st_ino, os.stat(self.path).st_ino)

    def test_a_token_with_a_line_end_is_refused_by_its_reason_and_not_replaced(self) -> None:
        bad = b"a" * 63 + b"\n"
        self._file("appt1", bad)
        reason = self._refusal()
        self.assertIn("not 64 lower-case hex characters with no line end", reason)
        self.assertEqual(bad, Path(self.path).read_bytes())

    def test_a_token_with_an_upper_case_letter_is_refused_by_its_reason(self) -> None:
        bad = b"A" + b"a" * 63
        self._file("appt1", bad)
        reason = self._refusal()
        self.assertIn("not 64 lower-case hex characters with no line end", reason)
        self.assertEqual(bad, Path(self.path).read_bytes())

    def test_a_token_of_the_wrong_length_is_refused_by_its_reason(self) -> None:
        self._file("appt1", b"a" * 40)
        self.assertIn("wrong length", self._refusal())

    def test_a_link_to_a_good_file_is_refused_by_its_reason_and_not_followed(self) -> None:
        target = self._file("target", GOOD_VALUE)
        os.symlink(target, self.path)
        self.assertIn("not a regular file", self._refusal())
        self.assertTrue(os.path.islink(self.path))

    def test_a_directory_at_the_name_is_refused_by_its_reason(self) -> None:
        os.mkdir(self.path)
        self.assertIn("not a regular file", self._refusal())
        self.assertTrue(os.path.isdir(self.path))

    def test_a_wrong_mode_is_refused_by_its_reason(self) -> None:
        self._file("appt1", GOOD_VALUE, mode=0o644)
        self.assertIn("owner or mode differs", self._refusal())
        self.assertEqual(0o644, stat.S_IMODE(os.stat(self.path).st_mode))

    def test_a_wrong_owner_is_refused_by_its_reason(self) -> None:
        # The expected owner is one user id more than the test's own; the file is the test's own.
        self._file("appt1", GOOD_VALUE)
        self.assertIn("owner or mode differs", self._refusal(uid=self.uid + 1))
        self.assertEqual(GOOD_VALUE, Path(self.path).read_bytes())

    def test_check_mode_writes_nothing(self) -> None:
        changed, _ = self._run(check=True)
        self.assertTrue(changed)
        self.assertFalse(os.path.exists(self.path))

    def test_the_value_is_in_no_message(self) -> None:
        # Mechanism: the made value appears in no result text; a refusal names the path only.
        _, message = self._run()
        value = Path(self.path).read_text(encoding="ascii")
        self.assertNotIn(value, message)
        os.unlink(self.path)
        self._file("appt1", b"x" * 40)
        self.assertNotIn("x" * 40, self._refusal())

    def test_a_crash_leaves_no_partial_token_at_the_name(self) -> None:
        # Mechanism: the value is written under the temporary name and linked only once whole.
        self._file("appt1" + dt.TEMP_SUFFIX, b"partial")
        self._run()
        self.assertFalse(os.path.exists(self.path + dt.TEMP_SUFFIX))
        self.assertEqual(64, len(Path(self.path).read_bytes()))

    def test_a_stop_just_before_the_link_leaves_nothing_at_the_name(self) -> None:
        # Mechanism: the stop is raised at the module's own link step. Nothing is at the name, and
        # the next run makes a whole token there.
        with mock.patch.object(os, "link", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                dt.run(self.path, self.uid, self.gid, READ_ONLY, False)
        self.assertFalse(os.path.lexists(self.path))
        changed, _ = self._run()
        self.assertTrue(changed)
        self.assertEqual(64, len(Path(self.path).read_bytes()))

    def test_a_file_that_appears_while_the_token_is_made_is_kept_and_refused(self) -> None:
        # Mechanism: the other file appears at the module's own sync step, after the value is
        # written under the temporary name and before the link. The link must refuse, and the
        # other file must stay as it is.
        real_fsync = os.fsync
        other = b"f" * 40
        calls: list[int] = []

        def appear_then_sync(descriptor: int) -> None:
            if not calls:
                calls.append(1)
                Path(self.path).write_bytes(other)
            real_fsync(descriptor)

        with mock.patch.object(os, "fsync", new=appear_then_sync):
            reason = self._refusal()
        self.assertIn("appeared while it was made", reason)
        self.assertEqual(other, Path(self.path).read_bytes())
        self.assertFalse(os.path.exists(self.path + dt.TEMP_SUFFIX))


def _named(tasks: list[object], prefix: str) -> dict[str, object]:
    for task in tasks:
        if isinstance(task, dict) and str(task.get("name", "")).startswith(prefix):
            return dict(task)
    return {}


class TaskAndUnitTest(unittest.TestCase):
    def setUp(self) -> None:
        self.task = _named(cast(list[object], _load(TASKS)), "Make the drain token of each")

    def test_the_token_task_shows_no_value(self) -> None:
        self.assertIs(True, self.task.get("no_log"))
        self.assertIs(False, self.task.get("diff"))

    def test_the_task_covers_the_fixed_list_only(self) -> None:
        self.assertEqual("{{ mail_collector_drain_token_hosts }}", self.task.get("loop"))
        self.assertEqual(
            ["appt1", "demo1"],
            cast(dict[str, object], _load(VARS))["mail_collector_drain_token_hosts"],
        )

    def test_the_fixed_list_is_the_one_the_spool_paths_role_keys(self) -> None:
        spool = cast(dict[str, object], _load(SPOOL_PATHS_VARS))
        mine = cast(dict[str, object], _load(VARS))
        self.assertEqual(spool["spool_paths_keyed_hosts"], mine["mail_collector_drain_token_hosts"])

    def test_the_container_reads_the_folder_read_only(self) -> None:
        text = UNIT.read_text(encoding="utf-8")
        self.assertIn(
            "--mount type=bind,source=/etc/branchleft/mail-collector/drain-tokens,"
            "target=/dt,readonly ",
            text,
        )

    def test_the_token_is_made_before_the_collector_can_start(self) -> None:
        names = [
            str(t.get("name", "")) for t in cast(list[object], _load(TASKS)) if isinstance(t, dict)
        ]
        token = [i for i, n in enumerate(names) if n.startswith("Make the drain token of each")]
        start = [i for i, n in enumerate(names) if n.startswith("Hold the collector running")]
        self.assertEqual(1, len(token))
        self.assertEqual(1, len(start))
        self.assertLess(token[0], start[0])


if __name__ == "__main__":
    unittest.main()
