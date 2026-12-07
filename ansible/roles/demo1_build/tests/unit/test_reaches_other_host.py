"""The host scan refuses a file whose holder row reaches another host, and every row says
whether it does.

demo1 holds only the secrets its holder list names (vars/main.yml, demo1_build_secret_holders). Each
row declares `reaches_other_host` as a boolean. A row declaring true names a file this host may not
hold: the host scan (tasks/_holder_scan.yml) refuses the host while it finds that file, and names
the rows by name only, never a value. An absent file refuses nothing.

The DNS-01 token's earlier path is such a row: the demo DNS project holds no zone, so a working
token there can only come from the company DNS project. The token the role gives Caddy has a new
path, on an allowed row, so the scan tells the two apart by name.

The refusal is run for real: the role's own tasks from the first that names the refused rows to
the refusal, with this interpreter's ansible-playbook, over the role's own rows and a given list of
found paths (an extra variable, which outranks the scan's own set_fact).
"""

from __future__ import annotations

import json
import os
import re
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
FIRST = "Name the holder rows whose file the scan found and this host may not hold"
LAST = "Refuse a host that holds a file whose holder row reaches another host"
EARLIER_ROW = "DNS-01 token at the earlier path, from the company DNS project"
EARLIER_PATH = "/etc/branchleft/secrets/demo-dns-caddy-demo1-wildcard"
DNS_ROW = "DNS-01 token for the demo wildcard"
SPOOL_PATH = "/etc/branchleft/mail-spool.env"
REFUSED = "demo1 holds a secret that reaches another host"


def _mappings(value: object) -> list[dict[str, object]]:
    """The value as a list of mappings.

    Raises:
        TypeError: it is not one.
    """
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise TypeError(NOT_A_LIST)
    return value


def _yaml_mapping(path: Path) -> dict[str, object]:
    """A YAML file that holds a mapping.

    Raises:
        TypeError: it does not.
    """
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError(NOT_A_MAPPING)
    return raw


def _rows() -> list[dict[str, object]]:
    """The holder rows."""
    return _mappings(_yaml_mapping(ROLE / "vars" / "main.yml")["demo1_build_secret_holders"])


def _row(name: str) -> dict[str, object]:
    """The one row with this name.

    Raises:
        AssertionError: there is not exactly one.
    """
    found = [row for row in _rows() if row.get("name") == name]
    if len(found) != 1:
        message = f"{len(found)} rows are named {name!r}"
        raise AssertionError(message)
    return found[0]


def _matches(row: dict[str, object], path: str) -> bool:
    """Whether a path is the row's file, anchored as the scan anchors it."""
    return re.fullmatch(str(row["path_regex"]), path) is not None


def _refusal_tasks() -> list[dict[str, object]]:
    """The scan file's tasks from the first that names the refused rows to the refusal.

    Raises:
        AssertionError: either task is missing or renamed.
    """
    tasks = _mappings(yaml.safe_load(SCAN.read_text(encoding="utf-8")))
    names = [task.get("name") for task in tasks]
    for name in (FIRST, LAST):
        if name not in names:
            message = f"the scan has no task named {name!r}"
            raise AssertionError(message)
    return tasks[names.index(FIRST) : names.index(LAST) + 1]


def _run(found: list[str], rows: list[dict[str, object]] | None = None) -> tuple[bool, str]:
    """Run the refusal over these found paths, and return (the run went past it, the output).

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
                        "tasks": [*_refusal_tasks(), marker],
                    }
                ]
            ),
            encoding="utf-8",
        )
        given: dict[str, object] = {
            "ansible_python_interpreter": sys.executable,
            "demo1_build_secret_found": found,
        }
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


class RowDeclarationTests(unittest.TestCase):
    def test_every_holder_row_declares_a_boolean_reaches_other_host(self) -> None:
        for row in _rows():
            with self.subTest(row=row.get("name")):
                self.assertIs(type(row.get("reaches_other_host")), bool)

    def test_the_earlier_dns_path_is_not_allowed(self) -> None:
        earlier = _row(EARLIER_ROW)
        self.assertIs(earlier["reaches_other_host"], True)
        self.assertTrue(_matches(earlier, EARLIER_PATH))

    def test_the_token_caddy_reads_is_on_the_allowed_row_and_not_the_refused_one(self) -> None:
        path = str(_yaml_mapping(ROLE / "defaults" / "main.yml")["demo1_build_dns_token_file"])
        self.assertNotEqual(EARLIER_PATH, path)
        self.assertTrue(_matches(_row(DNS_ROW), path))
        self.assertFalse(_matches(_row(EARLIER_ROW), path))
        self.assertIs(_row(DNS_ROW)["reaches_other_host"], False)

    def test_the_dns_row_states_its_condition_and_what_the_token_can_spend(self) -> None:
        reaches = " ".join(str(_row(DNS_ROW)["reaches"]).split())
        for stated in ("demo zone only", "Condition:", "not verified", "billable resources"):
            self.assertIn(stated, reaches)


class RefusalTests(unittest.TestCase):
    """The role's own tasks, run: a found file of a refused row stops the run, nothing else does."""

    def test_the_token_at_the_earlier_path_is_refused_by_name(self) -> None:
        reached, output = _run([EARLIER_PATH, SPOOL_PATH])
        self.assertFalse(reached, output)
        self.assertIn(REFUSED, output)
        self.assertIn(EARLIER_ROW, output)
        self.assertIn("1 row(s)", output)
        self.assertNotIn(DNS_ROW + ",", output)

    def test_the_token_at_its_own_path_passes(self) -> None:
        path = str(_yaml_mapping(ROLE / "defaults" / "main.yml")["demo1_build_dns_token_file"])
        reached, output = _run([path, SPOOL_PATH])
        self.assertTrue(reached, output)

    def test_a_refused_row_whose_file_is_absent_refuses_nothing(self) -> None:
        reached, output = _run([])
        self.assertTrue(reached, output)

    def test_every_found_refused_row_is_counted_and_named(self) -> None:
        spool = next(row for row in _rows() if _matches(row, SPOOL_PATH))
        rows = [
            {**row, "reaches_other_host": True} if row["name"] == spool["name"] else row
            for row in _rows()
        ]
        reached, output = _run([EARLIER_PATH, SPOOL_PATH], rows)
        self.assertFalse(reached, output)
        self.assertIn("2 row(s)", output)
        self.assertIn(f"{EARLIER_ROW}, {spool['name']}", output)


if __name__ == "__main__":
    unittest.main()
