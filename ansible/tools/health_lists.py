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
# A prefix held in the role's vars: ``{{ var }}{{ item }}`` where ``var`` is a literal ending
# in ``@``.
VAR_PREFIX_USE: Final = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}\{\{")
VAR_PREFIX_LITERAL: Final = re.compile(
    r"""^([A-Za-z_][A-Za-z0-9_]*):\s*['"]?([A-Za-z0-9_.-]+@)['"]?\s*$"""
)
OFF_REASON_PREFIX: Final = "off on {host}:"
MAX_REASON_CHARS: Final = 400
HEADING: Final = "### Health list of {host}, judged apart from the round trip\n\n"
FIX_LINE: Final = (
    "To fix: add each named unit to ansible/tools/health/HOST.json, or to "
    "ansible/tools/health/explained.json with its reason. A name marked withheld is one the "
    "repository does not name: name it in a role, or read the host's own journal.\n\n"
)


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


def _task_lines(role_dir: Path, *, holes: bool = True) -> Iterator[str]:
    """Each line of a role's task, variable and handler files, comments and holes resolved."""
    for folder in TASK_FOLDERS:
        for path in sorted((role_dir / folder).rglob("*.y*ml")):
            if not path.is_file():
                continue
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.lstrip().startswith("#"):
                    continue
                yield TEMPLATE_HOLE.sub("", line) if holes else line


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
    held = _literal_prefix_vars(role_dir)
    for block in _task_blocks(role_dir):
        for line in block:
            literal.update(UNIT_TOKEN.findall(line))
            prefixes.update(f"{match.group(1)}@" for match in INSTANCE_PREFIX.finditer(line))
            for use in VAR_PREFIX_USE.finditer(line):
                if use.group(1) in held:
                    prefixes.add(held[use.group(1)])
    return frozenset(literal), frozenset(prefixes)


def _literal_prefix_vars(role_dir: Path) -> dict[str, str]:
    """The role's vars that hold a unit-name prefix ending in ``@``, by name (``vars/main.yml``)."""
    path = role_dir / "vars" / "main.yml"
    if not path.is_file():
        return {}
    found: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = VAR_PREFIX_LITERAL.match(line)
        if match:
            found[match.group(1)] = match.group(2)
    return found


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
    held = _literal_prefix_vars(role_dir)
    for raw in _task_lines(role_dir, holes=False):
        for match in VAR_PREFIX_USE.finditer(raw):
            if match.group(1) in held:
                units.add(f"{held[match.group(1)]}.service")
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


def check_container(root: Path, manifest: health_gate.Manifest, units_file: Path) -> list[str]:
    """Each unit or timer a container shows active that the host's list does not name.

    A name the repository does not name (no role delivers it, the list does not name it) is
    never printed: the log is public, and such a name can be a tenant's. It is counted instead.
    """
    try:
        body = health_gate.load_json(units_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise CheckError(f"the units file is unreadable: {error}") from None
    if not isinstance(body, dict) or body.get("host") != manifest.host:
        raise CheckError(f"the units file is not for host={manifest.host}")
    units = body.get("units")
    if not isinstance(units, list):
        raise CheckError(f"the units file for host={manifest.host} has no units list")
    delivery = delivery_of(root, manifest.host)
    listed = _listed_units(manifest)
    listed_compose = {spec.instance for spec in manifest.compose}
    delivered = _covered(delivery.units)
    problems: list[str] = []
    withheld: dict[str, int] = {}
    unnamed = 0
    shown = 0
    for item in units:
        if not isinstance(item, dict) or item.get("active") != "active":
            continue
        name = item.get("unit")
        if not isinstance(name, str) or not name.endswith((".service", ".timer")):
            continue
        shown += 1
        compose = COMPOSE_TOKEN.fullmatch(name)
        if compose is not None:
            instance = compose.group(1)
            if instance in listed_compose:
                continue
            if instance in delivery.compose:
                roles = _roles_of(delivery.compose[instance])
                problems.append(
                    _problem(manifest.host, roles, KIND_COMPOSE, instance, "active, not listed")
                )
            else:
                unnamed += 1
            continue
        if name in listed or template_key(name) in _covered(listed):
            continue
        if name in delivery.units:
            roles = _roles_of(delivery.units[name])
            problems.append(_problem(manifest.host, roles, KIND_UNIT, name, "active, not listed"))
        elif template_key(name) in delivered:
            # An instance the repository names only as a template: its own name is withheld.
            template = template_key(name)
            withheld[template] = withheld.get(template, 0) + 1
        else:
            unnamed += 1
    for template, count in sorted(withheld.items()):
        head, _, rest = template.partition("@")
        roles = _roles_of(delivery.units.get(template, frozenset())) or "-"
        problems.append(
            _problem(
                manifest.host,
                roles,
                KIND_UNIT,
                f"{head}@(withheld){rest}",
                f"active, not listed: {count} instance(s) of this template, names withheld",
            )
        )
    if shown == 0:
        problems.append(
            f"host={manifest.host}: the container shows no active unit or timer: compared nothing"
        )
    if unnamed:
        problems.append(
            f"host={manifest.host} kind=unit: {unnamed} active unit(s) the repository does not "
            "name, not listed; names withheld from this log (add the unit to a role, or to the "
            "list or explained file with its reason)"
        )
    return problems


def not_running_count(manifest: health_gate.Manifest, units_file: Path) -> int:
    """How many listed names the container does not show active (a note, never a problem)."""
    body = health_gate.load_json(units_file.read_text(encoding="utf-8"))
    if not isinstance(body, dict) or not isinstance(body.get("units"), list):
        raise CheckError("the units file has no units list")
    active = {
        item.get("unit")
        for item in body["units"]
        if isinstance(item, dict) and item.get("active") == "active"
    }
    listed = _listed_units(manifest)
    compose_names = {f"branchleft-compose@{spec.instance}.service" for spec in manifest.compose}
    return len(listed - active) + len(compose_names - active)


def _active_units(units_file: Path) -> list[str]:
    """The active unit and timer names a container's units.json shows, in the order written."""
    body = health_gate.load_json(units_file.read_text(encoding="utf-8"))
    if not isinstance(body, dict) or not isinstance(body.get("units"), list):
        raise CheckError("the units file has no units list")
    names: list[str] = []
    for item in body["units"]:
        if not isinstance(item, dict) or item.get("active") != "active":
            continue
        name = item.get("unit")
        if isinstance(name, str) and name.endswith((".service", ".timer")):
            names.append(name)
    return names


def judged_line(root: Path, units_file: Path) -> str:
    """One line for the log and the summary: what the comparison judged, by counts only.

    Names are never printed here (the log is public). A container with no active unit or timer
    is said to have compared nothing.
    """
    host = units_file_host(units_file)
    if host is None:
        return "judged: nothing; the units file is empty, unreadable or names no host"
    try:
        manifest = load_list(root, host)
        mine = [entry.name for entry in load_explained(root) if entry.host == host]
        active = _active_units(units_file)
    except CheckError as error:
        return f"judged: nothing for host={host}: {error}"
    except (OSError, ValueError) as error:
        return f"judged: nothing for host={host}: the units file is unreadable: {error}"
    if not active:
        return (
            f"judged: host={host}: the container shows 0 active units or timers: compared nothing"
        )
    covered_units = _covered(_listed_units(manifest))
    listed_compose = {spec.instance for spec in manifest.compose}
    explained = set(mine)
    covered = 0
    for name in active:
        compose = COMPOSE_TOKEN.fullmatch(name)
        if compose is not None:
            found = compose.group(1) in listed_compose or compose.group(1) in explained
        else:
            found = (
                name in covered_units or template_key(name) in covered_units or name in explained
            )
        covered += found
    return (
        f"judged: host={host}: the container shows {len(active)} active unit(s) and timer(s); "
        f"the list or the explained file covers {covered}, and {len(active) - covered} are new"
    )


def judge(
    root: Path = ROOT,
    *,
    hosts: Sequence[str] = HOSTS,
    units_file: Path | None = None,
) -> tuple[list[str], list[str]]:
    """The problems in the tree at ``root`` (red), and the notes that are not red."""
    problems: list[str] = []
    notes: list[str] = []
    file_host = units_file_host(units_file) if units_file is not None else None
    try:
        entries = load_explained(root)
        for host in hosts:
            manifest = load_list(root, host)
            problems.extend(check_host(root, host, manifest, entries))
            if units_file is not None and file_host == host:
                problems.extend(check_container(root, manifest, units_file))
                count = not_running_count(manifest, units_file)
                notes.append(
                    f"host={host}: {count} listed name(s) the container does not run: not red "
                    "(the container starts no compose stack and skips some role and host pairs)"
                )
    except CheckError as error:
        problems.append(f"health lists: {error}")
    if units_file is not None:
        if file_host is None:
            problems.append("health lists: the units file is empty, unreadable or names no host")
        elif file_host not in hosts:
            problems.append(
                f"health lists: the units file is for host={file_host}, which this check does not "
                f"judge (judged: {', '.join(hosts)})"
            )
    return problems, notes


def check(
    root: Path = ROOT,
    *,
    hosts: Sequence[str] = HOSTS,
    units_file: Path | None = None,
) -> list[str]:
    """All problems in the tree at ``root``, one line each, host by host."""
    return judge(root, hosts=hosts, units_file=units_file)[0]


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
    run.add_argument("--host", default=None, help="judge only this host (default: every host)")
    run.add_argument(
        "--if-present",
        action="store_true",
        help="with --units: a missing units file is 'not compared' (green) unless the round "
        "trip succeeded, which makes it red",
    )
    run.add_argument(
        "--round-trip",
        default=None,
        help="with --units: the round trip step's outcome (success, failure, cancelled, skipped)",
    )
    return parser


def main(argv: Sequence[str]) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    hosts: Sequence[str] = HOSTS if args.host is None else (args.host,)
    if args.units is not None and args.round_trip is None:
        parser.error("--units needs --round-trip, the round trip step's outcome")
    if args.units is None:
        problems, notes = judge(ROOT, hosts=hosts)
    elif args.if_present and args.host not in HOSTS:
        # A host with no list is judged first: whatever its units file holds, it is not compared.
        sys.stdout.write(HEADING.format(host=args.host or "all hosts"))
        sys.stdout.write(
            f"Not compared: host={args.host} has no health list (not a delivered host).\n"
        )
        return 0
    elif args.if_present and not args.units.is_file():
        sys.stdout.write(HEADING.format(host=args.host or "all hosts"))
        if args.round_trip == "success":
            sys.stdout.write(
                "Red: the round trip succeeded but wrote no units.json, so nothing was compared.\n"
            )
            return 1
        sys.stdout.write(
            "Not compared: the round trip wrote no units.json, so no list was judged.\n"
        )
        return 0
    else:
        problems, notes = judge(ROOT, hosts=hosts, units_file=args.units)
        sys.stdout.write(HEADING.format(host=args.host or "all hosts"))
    if args.units is not None:
        sys.stdout.write("```text\n")
        sys.stdout.write(judged_line(ROOT, args.units) + "\n")
    for line in problems:
        sys.stdout.write(line + "\n")
    for line in notes:
        sys.stdout.write("note: " + line + "\n")
    if args.units is not None:
        sys.stdout.write("```\n\n")
    if problems:
        if args.units is not None:
            sys.stdout.write(FIX_LINE)
        return 1
    sys.stdout.write(f"health lists: {len(hosts)} host(s) consistent\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
