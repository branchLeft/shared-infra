"""Every host_inputs key has one class, and no generated key is one the owner escrows.

The map is read from the role's own vars/main.yml, so the test checks the file the loader uses.
"""

from __future__ import annotations

import unittest
from pathlib import Path
from typing import Any, cast

import yaml  # type: ignore[import-untyped]

ROLE = Path(__file__).resolve().parents[2]
CLASSES = frozenset({"generated", "supplied", "shared"})


def _vars() -> dict[str, Any]:
    return cast(dict[str, Any], yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8")))


def class_problems(
    rows: dict[str, list[str]],
    classes: dict[str, dict[str, str]],
    escrow: dict[str, dict[str, str]],
) -> list[str]:
    problems: list[str] = []
    for host, keys in rows.items():
        mapped = classes.get(host, {})
        for key in keys:
            if key not in mapped:
                problems.append(f"{host}: {key} has no class")
            elif mapped[key] not in CLASSES:
                problems.append(f"{host}: {key} has class {mapped[key]!r}, not one of {sorted(CLASSES)}")
            elif mapped[key] == "generated" and escrow.get(host, {}).get(key) == "all":
                problems.append(f"{host}: {key} is generated but escrowed")
        for key in mapped:
            if key not in keys:
                problems.append(f"{host}: {key} has a class but is in no row")
    for host in classes:
        if host not in rows:
            problems.append(f"{host}: a class map with no row")
    return problems


class HostInputClassTests(unittest.TestCase):
    def setUp(self) -> None:
        loader = _vars()
        self.rows = {h: [str(k) for k in keys] for h, keys in loader["host_inputs_required_by_host"].items()}
        self.classes = {h: {str(k): str(v) for k, v in m.items()} for h, m in loader["host_inputs_class_by_host"].items()}
        self.escrow = {h: {str(k): str(v) for k, v in m.items()} for h, m in loader["host_inputs_escrow_by_host"].items()}

    def test_every_key_of_every_row_has_one_known_class(self) -> None:
        self.assertEqual([], class_problems(self.rows, self.classes, self.escrow))

    def test_a_key_with_no_class_is_reported(self) -> None:
        # The control: the same check, given a row key with its class removed, must report it.
        classes = {h: dict(m) for h, m in self.classes.items()}
        del classes["edge1"]["ci_jump_user"]
        self.assertEqual(["edge1: ci_jump_user has no class"], class_problems(self.rows, classes, self.escrow))

    def test_a_generated_key_that_is_escrowed_is_reported(self) -> None:
        classes = {h: dict(m) for h, m in self.classes.items()}
        classes["db1"]["db1_stack_exporter_password"] = "generated"
        self.assertEqual(
            ["db1: db1_stack_exporter_password is generated but escrowed"],
            class_problems(self.rows, classes, self.escrow),
        )

    def test_no_key_is_generated_while_every_key_is_escrowed(self) -> None:
        generated = [f"{h}:{k}" for h, m in self.classes.items() for k, v in m.items() if v == "generated"]
        self.assertEqual([], generated)



if __name__ == "__main__":
    unittest.main()
