"""The host scan refuses a holder row that reaches another host, and every row says whether it does.

demo1 holds only the secrets its holder list names (vars/main.yml, demo1_build_secret_holders). Each
row declares `reaches_other_host` as a boolean. Before the scan collects anything, the host scan
(tasks/_holder_scan.yml) refuses the host if any row declares true, and names the rows by name only,
never a value or a path.

The refusal is run for real: the role's own tasks that stand before the first scan task, with this
interpreter's ansible-playbook, over the role's own rows and over rows with one flag turned on.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parent.parent.parent
SCAN = ROLE / "tasks" / "_holder_scan.yml"
NOT_A_MAPPING = "a role variables file is not a mapping"
NOT_A_LIST = "not a list of mappings"
FIRST_SCAN = "Find which scanned roots exist on this host"
DNS_ROW = "DNS-01 token for the demo wildcard"
REFUSED = "demo1 holds a secret that reaches another host"


def _mappings(value: object) -> list[dict[str, object]]:
    """The value as a list of mappings.

    Raises:
        TypeError: it is not one.
    """
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise TypeError(NOT_A_LIST)
    return value


def _rows() -> list[dict[str, object]]:
    """The holder rows.

    Raises:
        TypeError: the variables file is not a mapping.
    """
    raw = yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError(NOT_A_MAPPING)
    return _mappings(raw["demo1_build_secret_holders"])


def _tasks_before_the_scan() -> list[dict[str, object]]:
    """The scan file's tasks that run before it first looks at the host.

    Raises:
        AssertionError: the first scan task is missing or renamed.
    """
    tasks = _mappings(yaml.safe_load(SCAN.read_text(encoding="utf-8")))
    names = [task.get("name") for task in tasks]
    if FIRST_SCAN not in names:
        message = f"the scan has no task named {FIRST_SCAN!r}"
        raise AssertionError(message)
    return tasks[: names.index(FIRST_SCAN)]


def _run(rows: list[dict[str, object]] | None) -> tuple[bool, str]:
    """Run the tasks before the scan, and return (the scan was reached, the output).

    Raises:
        AssertionError: this interpreter's environment has no ansible-playbook.
    """
    playbook = Path(sys.executable).parent / "ansible-playbook"
    if not playbook.exists():
        message = f"{playbook} is missing: run these tests with the pinned tool environment"
        raise AssertionError(message)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        reached = root / "reached"
        play = root / "play.yml"
        marker = {"ansible.builtin.copy": {"content": "", "dest": str(reached), "mode": "0600"}}
        play.write_text(
            yaml.safe_dump(
                [
                    {
                        "hosts": "localhost",
                        "connection": "local",
                        "gather_facts": False,
                        "vars_files": [
                            str(ROLE / "defaults" / "main.yml"),
                            str(ROLE / "vars" / "main.yml"),
                        ],
                        "tasks": [*_tasks_before_the_scan(), marker],
                    }
                ]
            ),
            encoding="utf-8",
        )
        given: dict[str, object] = {"ansible_python_interpreter": sys.executable}
        if rows is not None:
            given["demo1_build_secret_holders"] = rows
        extra = root / "extra.json"
        extra.write_text(json.dumps(given), encoding="utf-8")
        config = root / "ansible.cfg"
        config.write_text("", encoding="utf-8")
        environment = {
            **os.environ,
            "ANSIBLE_CONFIG": str(config),
            "ANSIBLE_LOCALHOST_WARNING": "False",
            "ANSIBLE_INVENTORY_UNPARSED_WARNING": "False",
            "ANSIBLE_NOCOLOR": "1",
            "ANSIBLE_HOME": str(root / "ansible-home"),
        }
        command = [str(playbook), "-i", "localhost,", "-e", f"@{extra}", str(play)]
        # The command is built here from fixed paths and the scratch tree.
        done = subprocess.run(  # noqa: S603
            command, capture_output=True, text=True, check=False, env=environment, timeout=180
        )
        return reached.exists() and done.returncode == 0, done.stdout + done.stderr


def _flagged(*names: str) -> list[dict[str, object]]:
    """The role's rows with the flag of the named rows turned on."""
    return [{**row, "reaches_other_host": True} if row["name"] in names else row for row in _rows()]


class RowDeclarationTests(unittest.TestCase):
    def test_every_holder_row_declares_a_boolean_reaches_other_host(self) -> None:
        for row in _rows():
            with self.subTest(row=row.get("name")):
                self.assertIs(type(row.get("reaches_other_host")), bool)

    def test_the_dns_row_states_its_condition_and_what_the_token_can_spend(self) -> None:
        dns = [row for row in _rows() if row.get("name") == DNS_ROW]
        self.assertEqual(1, len(dns))
        self.assertIs(dns[0]["reaches_other_host"], False)
        reaches = " ".join(str(dns[0]["reaches"]).split())
        for stated in ("demo zone only", "Condition:", "not verified", "billable resources"):
            self.assertIn(stated, reaches)


class RefusalTests(unittest.TestCase):
    """The role's own tasks, run: a flagged row stops the scan, the role's rows do not."""

    def test_the_roles_own_rows_reach_the_scan(self) -> None:
        reached, output = _run(None)
        self.assertTrue(reached, output)

    def test_one_flagged_row_is_refused_by_name_before_the_scan(self) -> None:
        reached, output = _run(_flagged(DNS_ROW))
        self.assertFalse(reached, output)
        self.assertIn(REFUSED, output)
        self.assertIn(DNS_ROW, output)
        other = str(_rows()[-1]["name"])
        self.assertNotIn(other, output)

    def test_every_flagged_row_is_counted_and_named(self) -> None:
        first, last = str(_rows()[0]["name"]), str(_rows()[-1]["name"])
        reached, output = _run(_flagged(first, last))
        self.assertFalse(reached, output)
        self.assertIn("2 row(s)", output)
        self.assertIn(f"{first}, {last}", output)


if __name__ == "__main__":
    unittest.main()
