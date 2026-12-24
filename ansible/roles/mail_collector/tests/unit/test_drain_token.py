"""Tests that hold the drain token file to its shape, its owner and mode, and its one-time making.

The module (library/drain_token.py) is run on this machine against a scratch folder, with the
owner set to the test's own user, so no host and no account is touched. The shape the token must
have is read from the approved look's source (LOOK_DIGEST_SHAPES in ansible/roles/pull_trigger),
by parsing it, and not copied here, so a change there is a change the token must meet.

Judged: an existing good token is not rewritten; a token with a line end, a wrong length, a link or
a wrong owner or mode is refused by name and not replaced; a missing token is made in the shape the
look prints, with the owner and mode asked for; check mode writes nothing; the value is in no
message. The task that calls the module is read from tasks/main.yml: its loop is the fixed list,
and it neither shows a value nor a diff.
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

    def _run(self, check: bool = False) -> tuple[bool, str]:
        return dt.run(self.path, self.uid, self.gid, 0o400, check)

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

    def test_a_token_with_a_line_end_is_refused_and_not_replaced(self) -> None:
        bad = b"a" * 63 + b"\n"
        Path(self.path).write_bytes(bad)
        with self.assertRaises(dt.TokenRefusedError):
            self._run()
        self.assertEqual(bad, Path(self.path).read_bytes())

    def test_a_token_of_the_wrong_length_is_refused(self) -> None:
        Path(self.path).write_bytes(b"a" * 40)
        with self.assertRaisesRegex(dt.TokenRefusedError, "wrong length"):
            self._run()

    def test_a_link_is_refused_and_its_target_is_not_read(self) -> None:
        target = self.dir / "target"
        target.write_bytes(b"0" * 64)
        os.symlink(target, self.path)
        with self.assertRaises(dt.TokenRefusedError):
            self._run()
        self.assertTrue(os.path.islink(self.path))

    def test_a_wrong_owner_or_mode_is_refused(self) -> None:
        Path(self.path).write_bytes(b"0" * 64)
        os.chmod(self.path, 0o644)
        with self.assertRaisesRegex(dt.TokenRefusedError, "owner or mode"):
            self._run()

    def test_check_mode_writes_nothing(self) -> None:
        changed, _ = self._run(check=True)
        self.assertTrue(changed)
        self.assertFalse(os.path.exists(self.path))

    def test_the_value_is_in_no_message(self) -> None:
        # Mechanism: the made value appears in no result text; a refusal names the path only.
        _, message = self._run()
        value = Path(self.path).read_text(encoding="ascii")
        self.assertNotIn(value, message)
        os.chmod(self.path, 0o600)
        Path(self.path).write_bytes(b"x" * 40)
        try:
            self._run()
        except dt.TokenRefusedError as refused:
            self.assertNotIn("x" * 40, str(refused))

    def test_a_crash_leaves_no_partial_token_at_the_name(self) -> None:
        # Mechanism: the value is written under the temporary name and linked only once whole.
        Path(self.path + dt.TEMP_SUFFIX).write_bytes(b"partial")
        self._run()
        self.assertFalse(os.path.exists(self.path + dt.TEMP_SUFFIX))
        self.assertEqual(64, len(Path(self.path).read_bytes()))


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
            ["appt1"], cast(dict[str, object], _load(VARS))["mail_collector_drain_token_hosts"]
        )

    def test_the_fixed_list_is_the_one_the_spool_paths_role_keys(self) -> None:
        spool = cast(dict[str, object], _load(SPOOL_PATHS_VARS))
        mine = cast(dict[str, object], _load(VARS))
        self.assertEqual(spool["spool_paths_keyed_hosts"], mine["mail_collector_drain_token_hosts"])

    def test_the_container_reads_the_folder_read_only(self) -> None:
        text = UNIT.read_text(encoding="utf-8")
        self.assertIn("--volume /etc/branchleft/mail-collector/drain-tokens:/drain-tokens:ro", text)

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
