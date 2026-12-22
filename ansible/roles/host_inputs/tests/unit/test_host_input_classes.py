"""Every host_inputs key has one known class: shared or supplied.

The map is read from the role's own vars/main.yml, so the test checks the file the loader uses.
"""

from __future__ import annotations

import unittest
from pathlib import Path
from typing import Any, cast

import yaml  # type: ignore[import-untyped]

ROLE = Path(__file__).resolve().parents[2]
CLASSES = frozenset({"supplied", "shared"})
# Each pair is one value that two hosts hold: the same source typed once per host. Proven in the
# code: the controller's public key is an entry of ci_jump_keys on edge1 and edget, and ci_jump
# writes those keys to ci_jump_user, so each ops1 value equals that host's ci_jump_user.
SHARED_PAIRS: tuple[tuple[tuple[str, str], tuple[str, str]], ...] = (
    (("ops1", "provisioning_controller_host_edge1_jump_user"), ("edge1", "ci_jump_user")),
    (("ops1", "provisioning_controller_host_edget_jump_user"), ("edget", "ci_jump_user")),
    (("edge1", "ntfy_pager_mx1_token"), ("mx1", "mx1_abuse_page_token")),
    (("appt1", "tenant_entry_key"), ("dbt1", "db_t1_tenant_entry_controller_key")),
)


def _vars() -> dict[str, Any]:
    return cast(
        dict[str, Any], yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
    )


def class_problems(rows: dict[str, list[str]], classes: dict[str, dict[str, str]]) -> list[str]:
    problems: list[str] = []
    for host, keys in rows.items():
        mapped = classes.get(host, {})
        for key in keys:
            if key not in mapped:
                problems.append(f"{host}: {key} has no class")
            elif mapped[key] not in CLASSES:
                problems.append(
                    f"{host}: {key} has class {mapped[key]!r}, not one of {sorted(CLASSES)}"
                )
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
        self.rows = {
            h: [str(k) for k in keys] for h, keys in loader["host_inputs_required_by_host"].items()
        }
        self.classes = {
            h: {str(k): str(v) for k, v in m.items()}
            for h, m in loader["host_inputs_class_by_host"].items()
        }

    def test_every_key_of_every_row_has_one_known_class(self) -> None:
        self.assertEqual([], class_problems(self.rows, self.classes))

    def test_a_key_with_no_class_is_reported(self) -> None:
        # The control: the same check, given a row key with its class removed, must report it.
        classes = {h: dict(m) for h, m in self.classes.items()}
        del classes["edge1"]["ci_jump_user"]
        self.assertEqual(["edge1: ci_jump_user has no class"], class_problems(self.rows, classes))

    def test_the_shared_keys_are_exactly_the_ends_of_the_shared_pairs(self) -> None:
        ends = {end for pair in SHARED_PAIRS for end in pair}
        shared = {(h, k) for h, m in self.classes.items() for k, v in m.items() if v == "shared"}
        self.assertEqual(ends, shared)
        for (host_a, key_a), (host_b, key_b) in SHARED_PAIRS:
            self.assertIn(key_a, self.rows[host_a])
            self.assertIn(key_b, self.rows[host_b])

    def test_a_class_outside_the_two_is_reported(self) -> None:
        classes = {h: dict(m) for h, m in self.classes.items()}
        classes["db1"]["db1_grants_tenants"] = "generated"
        problems = class_problems(self.rows, classes)
        self.assertEqual(1, len(problems))
        self.assertIn("has class 'generated'", problems[0])


if __name__ == "__main__":
    unittest.main()
