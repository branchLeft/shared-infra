"""The SQL that makes the ActivityPub database on db-t1 and its two accounts.

This module only builds text. It does not run it: activitypub_db_executor.py sends these statements
to the database container, one at a time. Every value here comes from the ActivityPub contract
(ghost-platform scripts/activitypub-contract/CONTRACT.md, rows migrate.privilege_necessity,
db.service_dml_only and db.pool_max_3), so the privilege sets are pinned by the contract, not chosen
here.

Two accounts, both connect only from app-t1's private address:
- the migration account holds the ten privileges the migrate image needs, on the one database;
- the service account holds rows only (SELECT, INSERT, UPDATE, DELETE), on the one database.

No statement grants on any other database, grants GRANT OPTION, or grants a global privilege. The
plan only adds: it never revokes a grant, so a grant someone adds by hand stays. A password is only
ever a quoted literal inside CREATE USER or ALTER USER; the character set of a password is
restricted so that no quoting is needed.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Final

DATABASE: Final = "activitypub"
CHARACTER_SET: Final = "utf8mb4"
COLLATION: Final = "utf8mb4_0900_ai_ci"

MIGRATE_ACCOUNT: Final = "activitypub_migrate"
SERVICE_ACCOUNT: Final = "activitypub_service"

# Contract: the migrate image fails if any one of these is taken away.
MIGRATE_PRIVILEGES: Final = (
    "ALTER",
    "CREATE",
    "CREATE TEMPORARY TABLES",
    "DELETE",
    "DROP",
    "INDEX",
    "INSERT",
    "REFERENCES",
    "SELECT",
    "UPDATE",
)
# Contract: a service account with exactly these four registers a site and runs.
SERVICE_PRIVILEGES: Final = ("SELECT", "INSERT", "UPDATE", "DELETE")

# Contract: with MYSQL_CONN_POOL_MAX at 3 the service peaked at 3 connections under load. The
# migrate account is not measured by the contract; two connections leave room for one run.
SERVICE_MAX_CONNECTIONS: Final = 3
MIGRATE_MAX_CONNECTIONS: Final = 2

_PASSWORD_RE: Final = re.compile(r"^[A-Za-z0-9._-]{24,128}$")
_ACCOUNT_RE: Final = re.compile(r"^[a-z][a-z0-9_]{0,31}$")


class PlanError(ValueError):
    """An input the plan refuses. The message names the input, never its value."""

    def __init__(self, *, field: str, reason: str) -> None:
        super().__init__(f"{field}: {reason}")


@dataclass(frozen=True)
class AccountSpec:
    """One account: its name, its only source address, its password and its privileges."""

    name: str
    host: str
    password: str = field(repr=False)
    privileges: tuple[str, ...]
    max_connections: int


def _quote_identifier(name: str) -> str:
    return f"`{name}`"


def _quote_literal(value: str) -> str:
    return f"'{value}'"


def _check_host(host: str) -> str:
    try:
        address = ipaddress.IPv4Address(host)
    except ValueError as error:
        raise PlanError(field="host", reason="not one IPv4 address") from error
    if not address.is_private:
        raise PlanError(field="host", reason="not a private address")
    return str(address)


def _check_password(password: str) -> str:
    if _PASSWORD_RE.fullmatch(password) is None:
        raise PlanError(field="password", reason="outside the allowed characters or length")
    return password


def account_spec(
    name: str, host: str, password: str, privileges: tuple[str, ...], max_connections: int
) -> AccountSpec:
    """Validate one account's inputs. Raises PlanError without echoing any value.

    Raises:
        PlanError: an input is outside its allowed form.
    """
    if _ACCOUNT_RE.fullmatch(name) is None:
        raise PlanError(field="account", reason="name outside the allowed form")
    if max_connections < 1:
        raise PlanError(field="max_connections", reason="must be at least one")
    return AccountSpec(
        name=name,
        host=_check_host(host),
        password=_check_password(password),
        privileges=privileges,
        max_connections=max_connections,
    )


def database_statement() -> str:
    """Create the database with the contract's character set and collation, if absent."""
    return (
        f"CREATE DATABASE IF NOT EXISTS {_quote_identifier(DATABASE)} "
        f"CHARACTER SET {CHARACTER_SET} COLLATE {COLLATION};"
    )


def create_user_statement(spec: AccountSpec) -> str:
    """Create one account if absent. The first of its statements; a test may compare against it."""
    who = f"{_quote_literal(spec.name)}@{_quote_literal(spec.host)}"
    return f"CREATE USER IF NOT EXISTS {who} IDENTIFIED BY {_quote_literal(spec.password)};"


def account_statements(spec: AccountSpec) -> list[str]:
    """Create or re-set one account, then grant it its privileges on the one database.

    CREATE USER IF NOT EXISTS, then ALTER USER, so a re-run converges the password and the
    connection cap instead of failing. The GRANT names the database and no other object.
    """
    who = f"{_quote_literal(spec.name)}@{_quote_literal(spec.host)}"
    target = f"{_quote_identifier(DATABASE)}.*"
    privileges = ", ".join(spec.privileges)
    return [
        create_user_statement(spec),
        f"ALTER USER {who} IDENTIFIED BY {_quote_literal(spec.password)} "
        f"WITH MAX_USER_CONNECTIONS {spec.max_connections};",
        f"GRANT {privileges} ON {target} TO {who};",
    ]


def account_specs(
    migrate_password: str, service_password: str, app_host: str
) -> tuple[AccountSpec, AccountSpec]:
    """The migration and service accounts, validated. Raises PlanError on a refused input."""
    migrate = account_spec(
        MIGRATE_ACCOUNT,
        app_host,
        migrate_password,
        MIGRATE_PRIVILEGES,
        MIGRATE_MAX_CONNECTIONS,
    )
    service = account_spec(
        SERVICE_ACCOUNT,
        app_host,
        service_password,
        SERVICE_PRIVILEGES,
        SERVICE_MAX_CONNECTIONS,
    )
    return migrate, service


def build_plan(migrate_password: str, service_password: str, app_host: str) -> list[str]:
    """The full ordered statements: the database, then the migration and service accounts.

    Raises:
        PlanError: an input is refused; no statement is returned.
    """
    migrate, service = account_specs(migrate_password, service_password, app_host)
    return [database_statement(), *account_statements(migrate), *account_statements(service)]
