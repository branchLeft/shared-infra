"""The host scan refuses a holder row that reaches another host, and every row says whether it does.

demo1 holds only the secrets its holder list names (vars/main.yml, demo1_build_secret_holders). Each
row now declares `reaches_other_host` as a boolean. Before the scan collects anything, a task
(tasks/_holder_scan.yml) refuses the host if any row declares true, and names the rows by name only,
never a value or a path.

These tests hold that to three things: every row declares the boolean, the DNS-01 token row is the
demo zone only and does not reach another host (the lead's ruling on branchLeft/workspace#4048, made on
the repository config that the demo DNS project holds the demo zone and no other), and the refusal
task exists, names the boolean, and runs before the first scan task. The refusal is Ansible text, so
the check reads the role's own task file; the Molecule refusal case in molecule/refusals is the run.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parent.parent.parent
ROLES = ROLE.parent
SCAN = ROLE / "tasks" / "_holder_scan.yml"
NOT_A_MAPPING = "a role variables file is not a mapping"
NOT_A_LIST = "the holder list is not a list"
NO_SUCH_TASK = "no task of the scan has that name"
REFUSAL = "Refuse a holder row that reaches another host"
FLAG_SET = "Name the holder rows that reach another host"
FIRST_SCAN = "Find which scanned roots exist on this host"
DNS_ROW = "DNS-01 token for the demo wildcard"


def _vars() -> dict[str, object]:
    """The demo1_build variables file.

    Raises:
        TypeError: the file is not a mapping.
    """
    raw = yaml.safe_load((ROLES / "demo1_build" / "vars" / "main.yml").read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError(NOT_A_MAPPING)
    return raw


def _rows() -> list[dict[str, object]]:
    """The holder rows.

    Raises:
        TypeError: the holder list is not a list of mappings.
    """
    rows = _vars()["demo1_build_secret_holders"]
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise TypeError(NOT_A_LIST)
    return rows


def _tasks() -> list[dict[str, object]]:
    """The scan's tasks, in order.

    Raises:
        TypeError: the task file is not a list of mappings.
    """
    raw = yaml.safe_load(SCAN.read_text(encoding="utf-8"))
    if not isinstance(raw, list) or not all(isinstance(task, dict) for task in raw):
        raise TypeError(NOT_A_LIST)
    return raw


def _task(name: str) -> tuple[int, dict[str, object]]:
    """The index and the task of one name.

    Raises:
        LookupError: no task has that name.
    """
    for index, task in enumerate(_tasks()):
        if task.get("name") == name:
            return index, task
    raise LookupError(NO_SUCH_TASK)


class RowDeclarationTests(unittest.TestCase):
    def test_every_holder_row_declares_a_boolean_reaches_other_host(self) -> None:
        for row in _rows():
            with self.subTest(row=row.get("name")):
                self.assertIs(type(row.get("reaches_other_host")), bool)

    def test_the_dns_row_is_the_demo_zone_only_and_reaches_no_other_host(self) -> None:
        dns = [row for row in _rows() if row.get("name") == DNS_ROW]
        self.assertEqual(1, len(dns))
        self.assertIs(dns[0]["reaches_other_host"], False)
        self.assertIn("demo zone only", str(dns[0]["reaches"]))
        self.assertIn("worthless", str(dns[0]["reaches"]))


class RefusalTests(unittest.TestCase):
    def test_a_flag_names_the_rows_that_reach_another_host(self) -> None:
        _, task = _task(FLAG_SET)
        self.assertIn("reaches_other_host", str(task["ansible.builtin.set_fact"]))

    def test_the_host_is_refused_when_any_row_reaches_another_host(self) -> None:
        _, task = _task(REFUSAL)
        self.assertIn("ansible.builtin.fail", task)
        self.assertEqual("demo1_build_secret_reaching_other | length > 0", task["when"])

    def test_the_refusal_runs_before_the_first_scan_task(self) -> None:
        refusal_index, _ = _task(REFUSAL)
        scan_index, _ = _task(FIRST_SCAN)
        self.assertLess(refusal_index, scan_index)


if __name__ == "__main__":
    unittest.main()
