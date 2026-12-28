#!/usr/bin/python3
"""A stand-in for docker and the database client, for the role's container test.

It answers the two calls the forced command makes, and nothing else:

  docker ps --quiet --no-trunc --filter ... --filter ... --filter status=running
  docker exec --interactive ID sh -c SCRIPT        (statements on standard input)

It keeps the accounts (as user@host) and databases that exist in a JSON file, answers the count
query the way the real server would, applies the drop statements (a missing account or database is
not an error, as with IF EXISTS), and records every argument list and every statement it was sent,
so the scenario can say what reached the container and what did not. Any other call is an error,
which is how a program that runs something it should not is caught.

The open sessions of the tenant accounts are the one count of information_schema.PROCESSLIST. The
state file's "sessions" holds that count and is 0 when it is absent, so a scenario that wants one
session open sets it there, as it sets the accounts.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

RECORD = Path("/var/lib/entry-test")
STATE = RECORD / "db.json"
LOCAL_HOST = "10.20.1.201"


def container_id() -> str:
    return (RECORD / "container-id").read_text(encoding="utf-8").strip()


def load() -> dict[str, Any]:
    state: dict[str, Any] = json.loads(STATE.read_text(encoding="utf-8"))
    return state


def record(name: str, text: str) -> None:
    with (RECORD / name).open("a", encoding="utf-8") as handle:
        handle.write(text)


def main(argv: list[str]) -> int:
    record("argv.log", " ".join(argv) + "\n")
    if argv[:2] == ["ps", "--quiet"]:
        if (RECORD / "no-container").exists():
            return 0
        sys.stdout.write(container_id() + "\n")
        return 0
    if argv[:3] == ["exec", "--interactive", container_id()] and argv[3:5] == ["sh", "-c"]:
        statements = sys.stdin.read()
        record("sql.log", statements + "\n--\n")
        state = load()
        sessions = re.search(
            r"information_schema\.PROCESSLIST WHERE USER = '([a-z0-9_]+)';", statements
        )
        if sessions is not None:
            sys.stdout.write(f"{int(state.get('sessions', 0))}\n")
            return 0
        query = re.search(
            r"WHERE User = '([a-z0-9_]+)' AND Host = '([0-9.]+)'\).*"
            r"SCHEMA_NAME = '([a-z0-9_]+)'",
            statements,
            re.DOTALL,
        )
        if query is not None:
            name, local = query.group(1), query.group(2)
            here = sum(1 for account in state["users"] if account == f"{name}@{local}")
            elsewhere = sum(
                1
                for account in state["users"]
                if account.startswith(f"{name}@") and account != f"{name}@{local}"
            )
            databases = int(query.group(3) in state["databases"])
            sys.stdout.write(f"{here}\t{elsewhere}\t{databases}\n")
            return 0
        account = re.search(r"DROP USER IF EXISTS '([a-z0-9_]+)'@'([0-9.]+)';", statements)
        database = re.search(r"DROP DATABASE IF EXISTS `([a-z0-9_]+)`;", statements)
        if account is None or database is None:
            sys.stderr.write("ERROR 1064: statements this stand-in does not know\n")
            return 1
        if account.group(2) != LOCAL_HOST:
            sys.stderr.write("ERROR 1396: this stand-in drops only the application host's account\n")
            return 1
        state["users"] = [
            item for item in state["users"] if item != f"{account.group(1)}@{account.group(2)}"
        ]
        state["databases"] = [item for item in state["databases"] if item != database.group(1)]
        STATE.write_text(json.dumps(state), encoding="utf-8")
        record("drops.log", f"{database.group(1)} {account.group(2)}\n")
        return 0
    sys.stderr.write("the stand-in was called in a way the forced command never does\n")
    return 99


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
