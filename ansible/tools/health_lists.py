# ruff: noqa: TRY003, DOC501
"""Keep each host's health list in step with the roles that deliver the host's units.

A list is ``ansible/tools/health/HOST.json``, in the schema ``health_gate.py`` reads (the reader
is imported, not copied). ``ansible/tools/health/explained.json`` says why each delivered unit or
compose stack is NOT in its list. This module reads the roles a host is given
(``ansible/checks/host_roles``) and the unit and compose names those roles ship, then reports
every disagreement.

Run ``health_lists.py check`` to judge the repository; ``--units FILE`` also judges a container
listing (a whole-host container's ``units.json``). Exit 0 is consistent; 1 names each problem.
What is read and what is not is in ansible/tools/README.md, section "health_lists.py".
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import health_gate

ROOT: Final = Path(__file__).resolve().parents[2]
HOSTS: Final = ("edge1", "db1", "ops1", "app1", "demo1", "edget", "dbt1", "appt1")
HOST_ROLES_DIR: Final = Path("ansible/checks/host_roles")
ROLES_DIR: Final = Path("ansible/roles")
HEALTH_DIR: Final = Path("ansible/tools/health")
EXPLAINED_NAME: Final = "explained.json"
SCHEMA: Final = 1
KIND_UNIT: Final = "unit"
KIND_COMPOSE: Final = "compose"
KINDS: Final = (KIND_UNIT, KIND_COMPOSE)
ROLE_SOURCE_SUFFIXES: Final = (".service", ".timer")
TEMPLATE_SUFFIX: Final = ".j2"
TASK_FOLDERS: Final = ("tasks", "vars", "defaults", "handlers")
TEMPLATE_HOLE: Final = re.compile(r"\{\{.*?\}\}")
UNIT_TOKEN: Final = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@-]*\.(?:service|timer)(?![A-Za-z0-9_])")
COMPOSE_TOKEN: Final = re.compile(r"branchleft-compose@([a-z0-9][a-z0-9-]{0,62})\.service")
# Names a role mentions but does not own: the system's own units, and the stack template that
# every compose stack's instance is started from (it is explained once, in the README).
SYSTEM_UNITS: Final = frozenset(
    {"docker.service", "nftables.service", "ssh.service", "sshd.service"}
)
SHARED_TEMPLATES: Final = frozenset({"branchleft-compose@.service"})
# Names that end in .service but are not units: a Docker label key a task filters containers by.
NOT_UNITS: Final = frozenset({"com.docker.compose.service"})
EXPLAINED_KEYS: Final = frozenset({"host", "kind", "name", "reason", "file"})
ONESHOT_TYPE: Final = re.compile(r"^Type\s*=\s*oneshot\s*$", re.MULTILINE)
REMAIN_AFTER_EXIT: Final = re.compile(
    r"^RemainAfterExit\s*=\s*(?:yes|true|1)\s*$", re.MULTILINE | re.IGNORECASE
)
README_PATH: Final = Path("ansible/tools/README.md")
LAST_RUN_HEADING: Final = "### Timers whose last run is not read"
TABLE_HEADER_CELL: Final = "Timer"
TASK_NAME_UNIT: Final = re.compile(
    r"""^\s*name:\s*['"]?([A-Za-z0-9_][A-Za-z0-9_.@-]*\.(?:service|timer))['"]?\s*$"""
)
START_STATE: Final = re.compile(r"""^\s*state:\s*['"]?(?:started|restarted)['"]?\s*$""")
ENABLED_TRUE: Final = re.compile(r"^\s*enabled:\s*(?:true|yes)\s*$")
WHEN_KEY: Final = re.compile(r"^\s*when:")
INSTANCE_PREFIX: Final = re.compile(r"([A-Za-z0-9_.-]+)@\{\{")
OFF_REASON_PREFIX: Final = "off on {host}:"
MAX_REASON_CHARS: Final = 400


class CheckError(Exception):
    """A file this module reads is not what it must be."""


@dataclass(frozen=True)
class Entry:
    """One explained name: why a delivered unit or compose stack is not in its host's list."""

    host: str
    kind: str
    name: str
    reason: str
    file: str


@dataclass(frozen=True)
class Delivery:
    """What one host's roles ship: each unit or compose name, with the roles that ship it."""

    units: dict[str, frozenset[str]]
    compose: dict[str, frozenset[str]]


def template_key(name: str) -> str:
    """``X@N.service`` is the template ``X@.service``; a name with no instance is its own key."""
    head, separator, rest = name.partition("@")
    if not separator or "." not in rest:
        return name
    return f"{head}@.{rest.split('.', 1)[1]}"


def _task_lines(role_dir: Path) -> Iterator[str]:
    """Each line of a role's task, variable and handler files, comments and holes resolved."""
    for folder in TASK_FOLDERS:
        for path in sorted((role_dir / folder).rglob("*.y*ml")):
            if not path.is_file():
                continue
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.lstrip().startswith("#"):
                    continue
                yield TEMPLATE_HOLE.sub("", line)


def _task_blocks(role_dir: Path) -> Iterator[list[str]]:
    """Each task of a role as its lines, holes kept; a task starts at a line beginning ``- ``."""
    for folder in TASK_FOLDERS:
        for path in sorted((role_dir / folder).rglob("*.y*ml")):
            if not path.is_file():
                continue
            block: list[str] = []
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.lstrip().startswith("#"):
                    continue
                if line.startswith("- ") and block:
                    yield block
                    block = []
                block.append(line)
            if block:
                yield block


def unconditional_starts(role_dir: Path) -> frozenset[str]:
    """Units a role starts or enables with no ``when``: a literal name and a literal state."""
    started: set[str] = set()
    for block in _task_blocks(role_dir):
        if any(WHEN_KEY.match(line) for line in block):
            continue
        names = {match.group(1) for line in block if (match := TASK_NAME_UNIT.match(line))}
        if names and any(START_STATE.match(line) or ENABLED_TRUE.match(line) for line in block):
            started |= names
    return frozenset(started)


def instances_made(role_dir: Path) -> tuple[frozenset[str], frozenset[str]]:
    """The unit names a role's tasks spell out, and the templates named with a hole."""
    literal: set[str] = set()
    prefixes: set[str] = set()
    for block in _task_blocks(role_dir):
        for line in block:
            literal.update(UNIT_TOKEN.findall(line))
            prefixes.update(f"{match.group(1)}@" for match in INSTANCE_PREFIX.finditer(line))
    return frozenset(literal), frozenset(prefixes)


def _shipped_text(role_dir: Path, name: str) -> str | None:
    """The text of the unit file a role ships under ``name``, or None when it ships none."""
    for folder in ("files", "templates"):
        for path in sorted((role_dir / folder).rglob("*")):
            if path.is_file() and path.name in (name, name + TEMPLATE_SUFFIX):
                return path.read_text(encoding="utf-8")
    return None


def _shipped_files(role_dir: Path) -> Iterator[str]:
    """The names of unit files a role ships in its files and templates folders."""
    for folder in ("files", "templates"):
        for path in sorted((role_dir / folder).rglob("*")):
            if not path.is_file():
                continue
            name = path.name
            if name.endswith(TEMPLATE_SUFFIX):
                name = name[: -len(TEMPLATE_SUFFIX)]
            if name.endswith(ROLE_SOURCE_SUFFIXES):
                yield name


def role_names(role_dir: Path) -> tuple[frozenset[str], frozenset[str]]:
    """The unit names and the compose instances one role delivers, as the role itself names them."""
    units: set[str] = set(_shipped_files(role_dir))
    compose: set[str] = set()
    for line in _task_lines(role_dir):
        for match in COMPOSE_TOKEN.finditer(line):
            compose.add(match.group(1))
        for token in UNIT_TOKEN.findall(line):
            if (
                COMPOSE_TOKEN.fullmatch(token)
                or token in SYSTEM_UNITS | SHARED_TEMPLATES | NOT_UNITS
            ):
                continue
            units.add(token)
    units -= SYSTEM_UNITS | SHARED_TEMPLATES
    compose_units = {f"branchleft-compose@{name}.service" for name in compose}
    units -= compose_units
    return frozenset(units), frozenset(compose)


def delivery_of(root: Path, host: str) -> Delivery:
    """Every unit and compose instance the roles of ``host`` deliver, with the roles that do."""
    roles_file = root / HOST_ROLES_DIR / f"{host}.yml"
    if not roles_file.is_file():
        raise CheckError(f"host={host} has no role list")
    units: dict[str, set[str]] = {}
    compose: dict[str, set[str]] = {}
    for role in host_roles(roles_file):
        role_dir = root / ROLES_DIR / role
        if not role_dir.is_dir():
            raise CheckError(f"host={host} role={role} has no role directory")
        role_units, role_compose = role_names(role_dir)
        for name in role_units:
            units.setdefault(name, set()).add(role)
        for name in role_compose:
            compose.setdefault(name, set()).add(role)
    return Delivery(
        {name: frozenset(roles) for name, roles in units.items()},
        {name: frozenset(roles) for name, roles in compose.items()},
    )


def host_roles(path: Path) -> list[str]:
    """The role names in a host's role list: one ``- role`` line each, in the order written."""
    roles: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("- "):
            roles.append(stripped[2:].strip())
    return roles


def load_list(root: Path, host: str) -> health_gate.Manifest:
    """The host's list, read by the gate's own reader, or a CheckError naming why not."""
    path = root / HEALTH_DIR / f"{host}.json"
    if not path.is_file():
        raise CheckError(f"host={host} has no health list")
    try:
        manifest = health_gate.parse_manifest(path.read_text(encoding="utf-8"))
    except health_gate.GateError as error:
        raise CheckError(f"host={host} health list is refused: {error}") from None
    if manifest.host != host:
        raise CheckError(f"host={host} health list names host {manifest.host}")
    return manifest


def _text(value: object, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CheckError(f"{what} is not a name or sentence")
    return value


def load_explained(root: Path) -> list[Entry]:
    """The explained file, strictly read: every entry names a host, a kind, a reason and a file."""
    path = root / HEALTH_DIR / EXPLAINED_NAME
    if not path.is_file():
        raise CheckError("the explained file is missing")
    try:
        body = health_gate.load_json(path.read_text(encoding="utf-8"))
    except ValueError as error:
        raise CheckError(f"the explained file is not strict JSON: {error}") from None
    if not isinstance(body, dict) or set(body) != {"schema", "entries"}:
        raise CheckError("the explained file's keys are not the schema's")
    if body["schema"] != SCHEMA or not isinstance(body["entries"], list):
        raise CheckError("the explained file is not schema 1 with a list of entries")
    entries: list[Entry] = []
    seen: set[tuple[str, str, str]] = set()
    for item in body["entries"]:
        if not isinstance(item, dict) or set(item) != EXPLAINED_KEYS:
            raise CheckError("an explained entry does not have exactly the schema's keys")
        host = _text(item["host"], "host")
        kind = _text(item["kind"], "kind")
        name = _text(item["name"], "name")
        reason = _text(item["reason"], "reason")
        file = _text(item["file"], "file")
        if host not in HOSTS or kind not in KINDS or len(reason) > MAX_REASON_CHARS:
            raise CheckError(f"host={host} explained {name}: bad host, kind or reason length")
        if (host, kind, name) in seen:
            raise CheckError(f"host={host} explained {name} twice")
        seen.add((host, kind, name))
        entries.append(Entry(host, kind, name, reason, file))
    return entries


def last_run_timers(root: Path) -> dict[str, str]:
    """The timers the README's table names as read without their last run, each with its reason."""
    try:
        lines = (root / README_PATH).read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise CheckError(f"the README is unreadable: {error}") from None
    if LAST_RUN_HEADING not in lines:
        raise CheckError(f"the README has no table under {LAST_RUN_HEADING!r}")
    named: dict[str, str] = {}
    in_table = False
    for line in lines[lines.index(LAST_RUN_HEADING) + 1 :]:
        if not line.startswith("|"):
            if in_table:
                break
            continue
        in_table = True
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) != 2 or cells[0] == TABLE_HEADER_CELL or set(cells[0]) <= set("-: "):
            continue
        name = cells[0].strip("`")
        if not name.endswith(".timer") or not cells[1]:
            raise CheckError(f"the README row {name!r} is not a timer with a reason")
        named[name] = cells[1]
    return named


def _listed_units(manifest: health_gate.Manifest) -> set[str]:
    """Units a list names: its units, and each timer with the service it starts."""
    names = set(manifest.units)
    for spec in manifest.timers:
        names.add(spec.timer)
        names.add(spec.service)
    return names


def _covered(names: Iterable[str]) -> set[str]:
    """Each name, and the template a name is an instance of."""
    out: set[str] = set()
    for name in names:
        out.add(name)
        out.add(template_key(name))
    return out


def _problem(host: str, role: str, kind: str, name: str, text: str) -> str:
    return f"host={host} role={role} kind={kind} name={name}: {text}"


def _roles_of(roles: frozenset[str]) -> str:
    return ",".join(sorted(roles))


def check_host(
    root: Path, host: str, manifest: health_gate.Manifest, entries: Sequence[Entry]
) -> list[str]:
    """Every disagreement between one host's list, its explained entries and its roles."""
    delivery = delivery_of(root, host)
    problems: list[str] = []
    mine = [entry for entry in entries if entry.host == host]
    for entry in mine:
        if not (root / entry.file).is_file():
            problems.append(_problem(host, "-", entry.kind, entry.name, "explained file missing"))
    outside = sorted(spec.timer for spec in manifest.timers if spec.last_run is not None)
    if outside:
        named = last_run_timers(root)
        for name in outside:
            if name not in named:
                problems.append(
                    _problem(
                        host,
                        "-",
                        KIND_UNIT,
                        name,
                        "last_run is set, but the README has no row for this timer and its reason",
                    )
                )
    listed = _listed_units(manifest)
    explained_units = {entry.name for entry in mine if entry.kind == KIND_UNIT}
    listed_compose = {spec.instance for spec in manifest.compose}
    explained_compose = {entry.name for entry in mine if entry.kind == KIND_COMPOSE}
    for name in sorted(listed & explained_units):
        problems.append(_problem(host, "-", KIND_UNIT, name, "both listed and explained"))
    for name in sorted(listed_compose & explained_compose):
        problems.append(_problem(host, "-", KIND_COMPOSE, name, "both listed and explained"))
    covered_units = _covered(listed | explained_units)
    for name, roles in sorted(delivery.units.items()):
        if name not in covered_units:
            problems.append(
                _problem(
                    host,
                    _roles_of(roles),
                    KIND_UNIT,
                    name,
                    "delivered, neither listed nor explained",
                )
            )
    delivered_units = _covered(delivery.units)
    for name in sorted(listed | explained_units):
        if name not in delivered_units and template_key(name) not in delivered_units:
            problems.append(
                _problem(host, "-", KIND_UNIT, name, "listed or explained, no role delivers it")
            )
    for name, roles in sorted(delivery.compose.items()):
        if name not in listed_compose and name not in explained_compose:
            problems.append(
                _problem(
                    host,
                    _roles_of(roles),
                    KIND_COMPOSE,
                    name,
                    "delivered, neither listed nor explained",
                )
            )
    for name in sorted(listed_compose | explained_compose):
        if name not in delivery.compose:
            problems.append(
                _problem(host, "-", KIND_COMPOSE, name, "listed or explained, no role delivers it")
            )
    problems.extend(_unit_judgements(root, host, manifest, delivery, mine))
    return problems


def _unit_judgements(
    root: Path,
    host: str,
    manifest: health_gate.Manifest,
    delivery: Delivery,
    mine: Sequence[Entry],
) -> list[str]:
    """Judge a listed unit against its role: a oneshot kept, an instance made, no false off."""
    problems: list[str] = []
    for name in sorted(set(manifest.units)):
        for role in sorted(delivery.units.get(name, frozenset())):
            text = _shipped_text(root / ROLES_DIR / role, name)
            if text is None or not ONESHOT_TYPE.search(text) or REMAIN_AFTER_EXIT.search(text):
                continue
            problems.append(
                _problem(
                    host,
                    role,
                    KIND_UNIT,
                    name,
                    "a oneshot listed under units without RemainAfterExit=yes reads inactive",
                )
            )
    roles_of_host = host_roles(root / HOST_ROLES_DIR / f"{host}.yml")
    for name in sorted(_listed_units(manifest)):
        template = template_key(name)
        roles = delivery.units.get(template)
        if template == name or roles is None:
            continue
        made = False
        for role in sorted(roles):
            literal, prefixes = instances_made(root / ROLES_DIR / role)
            made = made or name in literal or f"{name.split('@', 1)[0]}@" in prefixes
        if not made:
            problems.append(
                _problem(
                    host,
                    _roles_of(roles),
                    KIND_UNIT,
                    name,
                    "listed instance not created: no role names it or its template with a hole",
                )
            )
    off_units = {
        entry.name
        for entry in mine
        if entry.kind == KIND_UNIT and entry.reason.startswith(OFF_REASON_PREFIX.format(host=host))
    }
    for role in roles_of_host:
        for name in sorted(unconditional_starts(root / ROLES_DIR / role) & off_units):
            problems.append(
                _problem(
                    host,
                    role,
                    KIND_UNIT,
                    name,
                    "explained as off, but this role starts it with no condition",
                )
            )
    return problems


def check_container(manifest: health_gate.Manifest, units_file: Path) -> list[str]:
    """Each unit or timer a container shows active that the host's list does not name."""
    try:
        body = health_gate.load_json(units_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise CheckError(f"the units file is unreadable: {error}") from None
    if not isinstance(body, dict) or body.get("host") != manifest.host:
        raise CheckError(f"the units file is not for host={manifest.host}")
    listed = _listed_units(manifest)
    listed_compose = {spec.instance for spec in manifest.compose}
    problems: list[str] = []
    for item in body.get("units", []):
        if not isinstance(item, dict) or item.get("active") != "active":
            continue
        name = item.get("unit")
        if not isinstance(name, str) or not name.endswith((".service", ".timer")):
            continue
        compose = COMPOSE_TOKEN.fullmatch(name)
        if compose is not None:
            if compose.group(1) not in listed_compose:
                problems.append(
                    _problem(
                        manifest.host, "-", KIND_COMPOSE, compose.group(1), "active, not listed"
                    )
                )
            continue
        if name not in listed and template_key(name) not in _covered(listed):
            problems.append(
                _problem(manifest.host, "-", KIND_UNIT, name, "active in the container, not listed")
            )
    return problems


def check(
    root: Path = ROOT,
    *,
    hosts: Sequence[str] = HOSTS,
    units_file: Path | None = None,
) -> list[str]:
    """All problems in the tree at ``root``, one line each, host by host."""
    problems: list[str] = []
    try:
        entries = load_explained(root)
        for host in hosts:
            manifest = load_list(root, host)
            problems.extend(check_host(root, host, manifest, entries))
            if units_file is not None and units_file_host(units_file) == host:
                problems.extend(check_container(manifest, units_file))
    except CheckError as error:
        problems.append(f"health lists: {error}")
    return problems


def units_file_host(path: Path) -> str | None:
    """The host a container listing is for, or None when the file cannot be read."""
    try:
        body = health_gate.load_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if isinstance(body, dict) and isinstance(body.get("host"), str):
        return str(body["host"])
    return None


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="health_lists.py", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("check", help="judge the lists against the roles")
    run.add_argument("--units", type=Path, default=None, help="a container's units.json")
    return parser


def main(argv: Sequence[str]) -> int:
    args = _parser().parse_args(argv)
    problems = check(ROOT, units_file=args.units)
    for line in problems:
        sys.stdout.write(line + "\n")
    if problems:
        return 1
    sys.stdout.write(f"health lists: {len(HOSTS)} hosts consistent\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
