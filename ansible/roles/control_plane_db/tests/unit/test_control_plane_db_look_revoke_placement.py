"""Where the look revoke task sits: present, gated on the flag being off, before the migrations.

These read tasks/main.yml. They fail when the revoke task is removed, when its flag condition
is removed, or when it is moved after "Deliver the migrations". The sabotage record is in the PR.
"""

import unittest
from pathlib import Path
from typing import cast

from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
MAIN = ROLE / "tasks" / "main.yml"
REVOKE_NAME = "Revoke the look login's leftover grants while its flag is off"
DELIVER_NAME = "Deliver the migrations of the image this apply deploys"
FLAG_OFF = "not (control_plane_db_look_enabled | ansible.builtin.bool)"
PLAIN_APPLY = "control_plane_db_plain_apply | ansible.builtin.bool"


def _top_level_tasks() -> list[dict[str, object]]:
    """The tasks of tasks/main.yml, in file order, as parsed."""
    parsed = cast(list[dict[str, object]], YAML(typ="safe").load(MAIN.read_text(encoding="utf-8")))
    return [task for task in parsed if isinstance(task, dict)]


def _index(name: str) -> int:
    """The position of the one task called ``name`` in file order.

    Raises:
        AssertionError: no task, or more than one, has that name.
    """
    found = [i for i, task in enumerate(_top_level_tasks()) if task.get("name") == name]
    if len(found) != 1:
        message = f"expected one task named {name!r}, found {len(found)}"
        raise AssertionError(message)
    return found[0]


class LookRevokePlacementTests(unittest.TestCase):
    def test_the_revoke_task_is_present_and_names_the_look_revoke_module(self) -> None:
        task = _top_level_tasks()[_index(REVOKE_NAME)]
        self.assertIn("control_plane_db_look_revoke", task)
        self.assertEqual(
            task["control_plane_db_look_revoke"],
            {"container": "{{ control_plane_db_hba_container }}"},
        )

    def test_the_revoke_task_runs_only_on_a_plain_apply_while_the_flag_is_off(self) -> None:
        task = _top_level_tasks()[_index(REVOKE_NAME)]
        when = task.get("when")
        self.assertIsInstance(when, list)
        self.assertIn(FLAG_OFF, cast(list[str], when))
        self.assertIn(PLAIN_APPLY, cast(list[str], when))

    def test_the_revoke_task_comes_before_the_migrations_are_delivered(self) -> None:
        self.assertLess(_index(REVOKE_NAME), _index(DELIVER_NAME))


if __name__ == "__main__":
    unittest.main()
