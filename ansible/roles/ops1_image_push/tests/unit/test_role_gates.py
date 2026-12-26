"""The role's gates: the key is made on every run; the push program is held to its pinned sha256."""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml  # type: ignore[import-untyped]

TASKS = Path(__file__).resolve().parents[2] / "tasks" / "main.yml"
KEY_TASK = "Make ops1's request-signing key, once, on the host"
PROGRAM_BLOCK = "Install the push program by checksum"
PIN_CHECK = "Refuse a program source whose bytes are not the pinned sha256"


def _dict(value: object) -> dict[str, object]:
    """Narrow a parsed value to a mapping, failing the test if it is not one."""
    assert isinstance(value, dict), f"expected a mapping, got {type(value).__name__}"
    return {str(key): item for key, item in value.items()}


def _list(value: object) -> list[object]:
    """Narrow a parsed value to a list, failing the test if it is not one."""
    assert isinstance(value, list), f"expected a list, got {type(value).__name__}"
    return list(value)


def _tasks() -> list[dict[str, object]]:
    return [_dict(task) for task in _list(yaml.safe_load(TASKS.read_text(encoding="utf-8")))]


def _named(tasks: list[dict[str, object]], name: str) -> dict[str, object]:
    matches = [task for task in tasks if task.get("name") == name]
    assert len(matches) == 1, f"expected one task named {name!r}"
    return matches[0]


class KeyIsNotGated(unittest.TestCase):
    def test_the_key_task_has_no_when_of_its_own(self) -> None:
        self.assertNotIn("when", _named(_tasks(), KEY_TASK))

    def test_no_top_level_gate_sits_before_the_key(self) -> None:
        for task in _tasks():
            if task.get("name") == KEY_TASK:
                break
            self.assertNotIn("when", task, f"{task.get('name')!r} gates the key")


class ProgramIsHeldToItsPin(unittest.TestCase):
    def setUp(self) -> None:
        self.block: list[dict[str, object]] = [
            _dict(task) for task in _list(_named(_tasks(), PROGRAM_BLOCK)["block"])
        ]

    def test_the_program_is_installed_only_when_a_source_is_set(self) -> None:
        when = _named(_tasks(), PROGRAM_BLOCK)["when"]
        self.assertIn("ops1_image_push_program_src", str(when))

    def test_the_installed_bytes_are_compared_with_the_pin(self) -> None:
        checks = [task for task in self.block if task.get("name") == PIN_CHECK]
        self.assertEqual(len(checks), 1, "the source pin check is missing")
        that = _list(_dict(_dict(checks[0]["ansible.builtin.assert"]))["that"])
        self.assertIn(
            "ops1_image_push_program_source_stat.stat.checksum == ops1_image_push_program_sha256",
            that,
        )

    def test_the_read_back_hashes_the_installed_file_with_sha256(self) -> None:
        stat = [task for task in self.block if "ansible.builtin.stat" in task][0]
        stat_args = _dict(stat["ansible.builtin.stat"])
        self.assertEqual(stat_args["checksum_algorithm"], "sha256")
        self.assertTrue(stat_args["get_checksum"])

    def test_a_pin_that_is_not_64_lower_hex_digits_is_refused_before_any_copy(self) -> None:
        names = [task.get("name") for task in self.block]
        self.assertEqual(names[0], "Refuse a program with no sha256 pin")
        self.assertIn("ops1_image_push_program_sha256 is match", str(self.block[0]))

    def test_no_copy_to_the_destination_precedes_the_pin_check(self) -> None:
        names = [task.get("name") for task in self.block]
        pin_at = names.index(PIN_CHECK)
        for task in self.block[:pin_at]:
            self.assertNotIn(
                "ansible.builtin.copy", task, f"{task.get('name')!r} writes before the pin check"
            )


class KeyScriptIsRunNotLeftOnHost(unittest.TestCase):
    def test_the_key_is_made_by_the_script_module_with_a_creates_guard(self) -> None:
        key = _named(_tasks(), KEY_TASK)
        self.assertIn("ansible.builtin.script", key)
        self.assertIn("creates", _dict(key["ansible.builtin.script"]))

    def test_the_key_task_names_the_script_it_runs(self) -> None:
        key = _dict(_named(_tasks(), KEY_TASK)["ansible.builtin.script"])
        self.assertTrue(
            str(key["cmd"]).startswith("make_push_key.py "),
            f"cmd must start with the script name: {key['cmd']!r}",
        )

    def test_no_task_copies_the_key_script_to_the_host(self) -> None:
        for task in _tasks():
            copy = task.get("ansible.builtin.copy")
            if copy is not None:
                self.assertNotIn("make_push_key", str(copy))


if __name__ == "__main__":
    unittest.main()
