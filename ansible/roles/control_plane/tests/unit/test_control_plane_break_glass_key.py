"""Unit tests for the break-glass key the control_plane role makes on ops1.

The key is an Ed25519 key of its own, made once by openssl and kept. These tests read
tasks/_break_glass_key.yml, its include in tasks/main.yml and the defaults, and fail when a rule
is lost: the key is made once with a creates guard and root-only; nothing from the key is shown
(no_log on every task that touches it); the public half is written as base64 SPKI DER only; the
switch is off by default; and a switch on without a key refuses before anything is published.
"""

import unittest
from pathlib import Path
from typing import cast

from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
TASKS = ROLE / "tasks" / "_break_glass_key.yml"
MAIN = ROLE / "tasks" / "main.yml"
DEFAULTS = ROLE / "defaults" / "main.yml"

Task = dict[str, object]


def _load(path: Path) -> list[Task]:
    document: object = YAML(typ="safe").load(path.read_text(encoding="utf-8"))
    if not isinstance(document, list):
        msg = f"{path} is not a list of tasks"
        raise TypeError(msg)
    return cast("list[Task]", document)


def _module_name(task: Task) -> str:
    for name in task:
        if name not in {"name", "when", "no_log", "diff", "register", "changed_when", "args"}:
            return name.removeprefix("ansible.builtin.")
    msg = f"task has no module: {task}"
    raise AssertionError(msg)


class BreakGlassKeyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tasks = _load(TASKS)

    def test_the_key_is_made_once_by_openssl_with_a_creates_guard(self) -> None:
        makers = [t for t in self.tasks if _module_name(t) == "command"]
        self.assertEqual(len(makers), 1)
        command = cast("Task", makers[0].get("command") or makers[0]["ansible.builtin.command"])
        argv = [str(item) for item in cast("list[object]", command["argv"])]
        self.assertEqual(argv[:3], ["/usr/bin/openssl", "genpkey", "-algorithm"])
        self.assertEqual(argv[3], "ed25519")
        self.assertIn("creates", command)

    def test_the_private_half_is_root_only_and_never_shown(self) -> None:
        for task in self.tasks:
            text = repr(task)
            if "key.pem" in text:
                self.assertIs(task.get("no_log"), True, f"not no_log: {task.get('name')}")
                self.assertIs(task.get("diff"), False, f"diff shown: {task.get('name')}")
        chmod = [t for t in self.tasks if _module_name(t) == "file" and "key.pem" in repr(t)]
        self.assertTrue(chmod)
        self.assertIn("'0400'", repr(chmod[0]))

    def test_the_public_half_is_base64_der_written_only_once_and_never_shown(self) -> None:
        publish = [t for t in self.tasks if "control_plane_break_glass_public_file" in repr(t)]
        self.assertEqual(len(publish), 1)
        task = publish[0]
        self.assertIs(task.get("no_log"), True)
        self.assertIn("-outform DER", repr(task))
        self.assertIn("base64", repr(task))
        self.assertIn("creates", cast("Task", task["args"]))

    def test_a_switch_on_without_a_key_refuses_before_publishing(self) -> None:
        names = [_module_name(t) for t in self.tasks]
        self.assertIn("assert", names)
        self.assertLess(
            names.index("assert"),
            [
                i
                for i, t in enumerate(self.tasks)
                if "control_plane_break_glass_public_file" in repr(t)
            ][0],
        )

    def test_the_include_is_in_main_and_the_switch_is_off_by_default(self) -> None:
        self.assertIn("_break_glass_key.yml", MAIN.read_text(encoding="utf-8"))
        defaults = DEFAULTS.read_text(encoding="utf-8")
        self.assertIn("control_plane_break_glass_enabled: false", defaults)
        self.assertNotIn("approval-signing/key", defaults.split("control_plane_break_glass")[1])


if __name__ == "__main__":
    unittest.main()
