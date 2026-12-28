"""The container test stand-in answers the program's real statements, sessions included.

The Molecule scenario cannot run here, so this file feeds the stand-in the statements the program
itself builds, both ways: with no session open, the drop goes ahead; with one open, the program
refuses with exit 4 and sends no drop. The stand-in is loaded from its file and pointed at a
scratch record directory, so no path of the container is touched.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import subprocess
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest import mock

import tenant_db_depart_entry as entry

ROLE = Path(__file__).resolve().parents[2]
STAND_IN_PATH = ROLE / "molecule" / "default" / "files" / "fake_docker.py"
CONTAINER = "b2" * 32
TENANT = "ghost_blog"


def _load_stand_in() -> ModuleType:
    spec = importlib.util.spec_from_file_location("fake_docker", STAND_IN_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


STAND_IN = _load_stand_in()


class Record:
    """A scratch record directory the stand-in writes into, with its state file."""

    def __init__(self, scratch: Path, sessions: int) -> None:
        self.path = scratch
        (scratch / "container-id").write_text(CONTAINER + "\n", encoding="utf-8")
        state: dict[str, Any] = {
            "users": [f"{TENANT}@{entry.TENANT_USER_HOST}"],
            "databases": [TENANT],
            "sessions": sessions,
        }
        (scratch / "db.json").write_text(json.dumps(state), encoding="utf-8")

    def state(self) -> dict[str, Any]:
        loaded: dict[str, Any] = json.loads((self.path / "db.json").read_text(encoding="utf-8"))
        return loaded

    def statements(self) -> list[str]:
        log = self.path / "sql.log"
        if not log.exists():
            return []
        return [block for block in log.read_text(encoding="utf-8").split("\n--\n") if block]


def _stand_in_runner(record: Record) -> entry.Runner:
    """Runs the stand-in's main() in place of docker, with the program's own argument lists."""

    def run(argv: Sequence[str], stdin: str) -> subprocess.CompletedProcess[str]:
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(STAND_IN, "RECORD", record.path),
            mock.patch.object(STAND_IN, "STATE", record.path / "db.json"),
            mock.patch("sys.stdin", io.StringIO(stdin)),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = STAND_IN.main(list(argv[1:]))
        return subprocess.CompletedProcess(list(argv), code, out.getvalue(), err.getvalue())

    return run


def _call_stand_in(record: Record, statements: str) -> subprocess.CompletedProcess[str]:
    runner = _stand_in_runner(record)
    return runner(
        [entry.DOCKER, "exec", "--interactive", CONTAINER, "sh", "-c", "client"], statements
    )


class ProgramStatementsTests(unittest.TestCase):
    def test_the_open_session_count_answers_zero_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            record = Record(Path(scratch), sessions=0)
            result = _call_stand_in(record, entry.connections_query(TENANT))
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "0\n")

    def test_the_open_session_count_answers_what_the_state_file_says(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            record = Record(Path(scratch), sessions=1)
            result = _call_stand_in(record, entry.connections_query(TENANT))
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "1\n")

    def test_the_count_query_and_the_drop_still_answer_as_before(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            record = Record(Path(scratch), sessions=0)
            counted = _call_stand_in(record, entry.counts_query(TENANT))
            dropped = _call_stand_in(record, entry.drop_statements(TENANT))
            after = record.state()
        self.assertEqual(counted.stdout, "1\t0\t1\n")
        self.assertEqual(dropped.returncode, 0)
        self.assertEqual(after["users"], [])
        self.assertEqual(after["databases"], [])


class DepartureWithASessionTests(unittest.TestCase):
    def test_one_open_session_is_exit_4_with_reason_connected_and_no_drop_sent(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            record = Record(Path(scratch), sessions=1)
            out, err = io.StringIO(), io.StringIO()
            status = entry.main(
                [],
                {"SSH_ORIGINAL_COMMAND": "drop-tenant-db blog"},
                out,
                err,
                run=_stand_in_runner(record),
                lock_path=str(Path(scratch) / "lock"),
                log=lambda _message: None,
            )
            after = record.state()
            sent = record.statements()
        self.assertEqual(status, 4)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(
            err.getvalue(), "branchleft-tenant-db-depart-entry: refused reason=connected\n"
        )
        self.assertFalse(any("DROP" in block for block in sent))
        self.assertEqual(after["users"], [f"{TENANT}@{entry.TENANT_USER_HOST}"])
        self.assertEqual(after["databases"], [TENANT])

    def test_no_open_session_drops_the_tenant_and_exits_0(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            record = Record(Path(scratch), sessions=0)
            out, err = io.StringIO(), io.StringIO()
            status = entry.main(
                [],
                {"SSH_ORIGINAL_COMMAND": "drop-tenant-db blog"},
                out,
                err,
                run=_stand_in_runner(record),
                lock_path=str(Path(scratch) / "lock"),
                log=lambda _message: None,
            )
            after = record.state()
        self.assertEqual(status, 0)
        self.assertEqual(out.getvalue().splitlines(), ["database=ghost_blog", "result=dropped"])
        self.assertEqual(after["users"], [])
        self.assertEqual(after["databases"], [])


if __name__ == "__main__":
    unittest.main()
