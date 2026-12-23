"""The tunnel keys: each pair is made once on ops1, and no task reads or moves the private half."""

import re
import unittest
from collections.abc import Mapping
from pathlib import Path

import yaml  # type: ignore[import-untyped]

ROLES = Path(__file__).resolve().parents[3]
ROLE = ROLES / "tunnel_keys"


def tasks_of(path: Path) -> list[dict[str, object]]:
    """Return the tasks of one task file, in order."""
    loaded: list[dict[str, object]] = yaml.safe_load(path.read_text(encoding="utf-8"))
    return loaded


def module_args(task: Mapping[str, object], module: str) -> Mapping[str, object]:
    """Return the arguments of one module in a task.

    Raises:
        TypeError: when the module has no argument mapping.
    """
    args = task[module]
    if not isinstance(args, dict):
        raise TypeError
    return args


class KeyTests(unittest.TestCase):
    """The keypair task: once, root only, never logged, never regenerated."""

    def setUp(self) -> None:
        """Read the role's tasks and vars."""
        self.tasks = tasks_of(ROLE / "tasks" / "main.yml")
        loaded: dict[str, object] = yaml.safe_load(
            (ROLE / "vars" / "main.yml").read_text(encoding="utf-8")
        )
        self.vars = loaded

    def test_the_key_is_made_once_root_only_and_never_logged(self) -> None:
        made = [t for t in self.tasks if "community.crypto.openssh_keypair" in t]
        self.assertEqual(1, len(made))
        args = module_args(made[0], "community.crypto.openssh_keypair")
        self.assertEqual(("root", "root", "0600"), (args["owner"], args["group"], args["mode"]))
        self.assertIs(True, made[0]["no_log"])
        self.assertIs(False, made[0]["diff"])

    def test_an_existing_key_is_never_regenerated(self) -> None:
        made = [t for t in self.tasks if "community.crypto.openssh_keypair" in t]
        args = module_args(made[0], "community.crypto.openssh_keypair")
        self.assertEqual("never", args["regenerate"])

    def test_the_key_is_commented_with_its_name(self) -> None:
        made = [t for t in self.tasks if "community.crypto.openssh_keypair" in t]
        args = module_args(made[0], "community.crypto.openssh_keypair")
        self.assertEqual("ops1-tunnel-{{ item.item }}", args["comment"])

    def test_no_task_reads_or_moves_a_private_half(self) -> None:
        for task in self.tasks:
            text = yaml.safe_dump(task, width=10_000)
            if "id_ed25519" not in text or "community.crypto.openssh_keypair" in task:
                continue
            with self.subTest(task=task["name"]):
                self.assertIn("ansible.builtin.stat", task)
                stat_args = module_args(task, "ansible.builtin.stat")
                self.assertIs(False, stat_args["get_checksum"])

    def test_the_names_are_one_short_lower_case_word_and_unique(self) -> None:
        pattern = str(self.vars["tunnel_keys_name_pattern"])
        self.assertEqual(r"^[a-z][a-z0-9-]{0,30}\Z", pattern)
        self.assertEqual(["tenants-db"], self.vars["tunnel_keys_names"])
        for bad in ("Tenants", "1db", "a" * 32, "db\n", "a_b"):
            with self.subTest(bad=bad):
                self.assertIsNone(re.match(pattern, bad))
        self.assertIsNotNone(re.match(pattern, "tenants-db"))

    def test_the_name_check_comes_before_any_file_is_made(self) -> None:
        names = [t["name"] for t in self.tasks]
        check = names.index(
            "Refuse a key name that is not one short lower-case word, or that is repeated"
        )
        for index, task in enumerate(self.tasks):
            if "ansible.builtin.file" in task or "community.crypto.openssh_keypair" in task:
                with self.subTest(task=task["name"]):
                    self.assertLess(check, index)


if __name__ == "__main__":
    unittest.main()
