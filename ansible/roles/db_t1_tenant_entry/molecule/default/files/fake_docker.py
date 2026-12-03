#!/usr/bin/python3
"""A stand-in for docker and the database client, for the role's container test.

It answers the two calls the forced command makes, and nothing else:

  docker ps --quiet --no-trunc --filter ... --filter ... --filter status=running
  docker exec --interactive ID sh -c SCRIPT        (statements on standard input)

It keeps the accounts and databases that exist in a JSON file, applies the create statements
the way the real server does (a second account or database of the same name is an error), and
records every argument list and every statement it was sent, so the scenario can say what reached
the container and what did not. Any other call is an error, which is how a program that runs
something it should not is caught.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

RECORD = Path("/var/lib/entry-test")
STATE = RECORD / "db.json"
CONTAINER = (RECORD / "container-id").read_text(encoding="utf-8").strip()


def load() -> dict[str, list[str]]:
    state: dict[str, list[str]] = json.loads(STATE.read_text(encoding="utf-8"))
    return state


def record(name: str, text: str) -> None:
    with (RECORD / name).open("a", encoding="utf-8") as handle:
        handle.write(text)


def main(argv: list[str]) -> int:
    record("argv.log", " ".join(argv) + "\n")
    if argv[:2] == ["ps", "--quiet"]:
        if (RECORD / "no-container").exists():
            return 0
        sys.stdout.write(CONTAINER + "\n")
        return 0
    if argv[:3] == ["exec", "--interactive", CONTAINER] and argv[3:5] == ["sh", "-c"]:
        statements = sys.stdin.read()
        record("sql.log", statements + "\n--\n")
        state = load()
        if re.fullmatch(
            r"SELECT ID FROM information_schema.PROCESSLIST WHERE USER = '[a-z0-9_]+';\n",
            statements,
        ):
            return 0  # the stand-in holds no open sessions
        query = re.search(
            r"WHERE User = '([a-z0-9_]+)'.*HOST = '([0-9.]+)'.*SCHEMA_NAME = '([a-z0-9_]+)'",
            statements,
            re.DOTALL,
        )
        if query is not None:
            name = query.group(1)
            users = int(name in state["users"])
            marked = int(f"{name}@{query.group(2)}" in state.get("marked", []))
            databases = int(query.group(3) in state["databases"])
            objects = state.get("objects", {}).get(query.group(3), 0)
            sys.stdout.write(f"{users}\t{marked}\t{databases}\t{objects}\n")
            return 0
        database = re.search(r"CREATE DATABASE `([a-z0-9_]+)`", statements)
        account = re.search(r"CREATE USER '([a-z0-9_]+)'@'([0-9.]+)'", statements)
        finish = re.search(r"ALTER USER '([a-z0-9_]+)'@'([0-9.]+)'", statements)
        if (
            finish is not None
            and statements.strip().endswith(" ACCOUNT LOCK;")
            and "IDENTIFIED" not in statements
        ):
            # The lock before a re-key: the account must be there; it changes nothing recorded.
            if finish.group(1) not in state["users"]:
                sys.stderr.write("ERROR 1396: no such account\n")
                return 1
            return 0
        if finish is not None and database is None and "GRANT" not in statements:
            # A re-key: the marked account is there, and the new password is all that changes.
            if finish.group(1) not in state["users"]:
                sys.stderr.write("ERROR 1396: no such account\n")
                return 1
            record("creates.log", f"rekeyed {finish.group(1)} {finish.group(2)}\n")
            return 0
        if finish is None and account is None and "GRANT" in statements:
            # The grant again, and the database when there is none.
            if database is not None and database.group(1) not in state["databases"]:
                state["databases"].append(database.group(1))
                STATE.write_text(json.dumps(state), encoding="utf-8")
                record("creates.log", f"finished {database.group(1)}\n")
            return 0
        if database is None or account is None:
            sys.stderr.write("ERROR 1064: statements this stand-in does not know\n")
            return 1
        if database.group(1) in state["databases"] or account.group(1) in state["users"]:
            sys.stderr.write("ERROR 1007: exists\n")
            return 1
        state["databases"].append(database.group(1))
        state["users"].append(account.group(1))
        if "ATTRIBUTE" in statements:
            state.setdefault("marked", []).append(f"{account.group(1)}@{account.group(2)}")
        STATE.write_text(json.dumps(state), encoding="utf-8")
        record("creates.log", f"{database.group(1)} {account.group(2)}\n")
        return 0
    sys.stderr.write("the stand-in was called in a way the forced command never does\n")
    return 99


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
