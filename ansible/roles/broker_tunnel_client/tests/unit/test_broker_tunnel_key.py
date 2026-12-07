"""The broker tunnel's keys: ops1's private half stays put, and demo1 checks before it writes."""

import unittest
from pathlib import Path
from typing import Any

import yaml

ROLES = Path(__file__).resolve().parents[3]
KEY_VAR = "broker_tunnel_client_key_file"
KEY_REF = "{{ " + KEY_VAR + " }}"


def tasks_of(path: Path) -> list[dict[str, Any]]:
    """Return the tasks of one task file, in order."""
    loaded: list[dict[str, Any]] = yaml.safe_load(path.read_text(encoding="utf-8"))
    return loaded


class ClientKeyTests(unittest.TestCase):
    """ops1: the keypair is made once, and nothing else touches the private half."""

    def setUp(self) -> None:
        """Read the client role's tasks."""
        self.tasks = tasks_of(ROLES / "broker_tunnel_client" / "tasks" / "main.yml")

    def test_the_key_is_made_once_root_only_and_never_logged(self) -> None:
        made = [t for t in self.tasks if "community.crypto.openssh_keypair" in t]
        self.assertEqual(1, len(made))
        args = made[0]["community.crypto.openssh_keypair"]
        self.assertEqual(KEY_REF, args["path"].replace("'", ""))
        self.assertEqual("never", args["regenerate"])
        self.assertEqual(("root", "root", "0600"), (args["owner"], args["group"], args["mode"]))
        self.assertIs(True, made[0]["no_log"])
        self.assertIs(False, made[0]["diff"])

    def test_no_other_task_reads_or_moves_the_private_key(self) -> None:
        for task in self.tasks:
            text = yaml.safe_dump(task, width=10_000)
            names_it = KEY_VAR in text or "id_ed25519" in text
            if not names_it or "community.crypto.openssh_keypair" in task:
                continue
            with self.subTest(task=task["name"]):
                self.assertIn("ansible.builtin.stat", task)
                self.assertIs(False, task["ansible.builtin.stat"]["get_checksum"])


class AccountKeyTests(unittest.TestCase):
    """demo1: the delivered public key is checked, and so is its directory, before the write."""

    def setUp(self) -> None:
        """Read demo1's tunnel step."""
        self.tasks = tasks_of(ROLES / "demo1_build" / "tasks" / "_broker_tunnel.yml")
        self.names = [t["name"] for t in self.tasks]

    def test_the_format_and_directory_are_refused_before_the_key_is_written(self) -> None:
        write = self.names.index("Write ops1's delivered public key")
        for name in (
            "Refuse a delivered ops1 key that is not one ed25519 line with no options",
            "Refuse an inputs directory that is not root's own",
        ):
            with self.subTest(check=name):
                self.assertLess(self.names.index(name), write)

    def test_the_key_file_is_root_only(self) -> None:
        args = self.tasks[self.names.index("Write ops1's delivered public key")]
        copy = args["ansible.builtin.copy"]
        self.assertEqual(("root", "root", "0600"), (copy["owner"], copy["group"], copy["mode"]))


if __name__ == "__main__":
    unittest.main()
