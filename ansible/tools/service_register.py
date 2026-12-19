# ruff: noqa: TRY003
"""Check the service register and derive each host's protection from it.

The register is ansible/service_register.yml: one entry for each service the estate runs, with
its hosts, the kinds of data it holds and whether the owner has declared it live. A host's
protection is computed here and never stored. The fields, the rules and the way a service goes
live are in docs/service-register.md."""

from __future__ import annotations

import argparse
import ipaddress
import re
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Final

import yaml  # type: ignore[import-untyped]

ROOT: Final = Path(__file__).resolve().parents[2]
REGISTER: Final = ROOT / "ansible" / "service_register.yml"
INVENTORY: Final = ROOT / "ansible" / "inventories" / "production" / "hosts.yml"
PLAYBOOKS: Final = ROOT / "ansible" / "playbooks"
WORKFLOWS: Final = ROOT / ".github" / "workflows"

PERSONAL_CONTENT: Final = "personal-content"
DATA_KINDS: Final = (
    PERSONAL_CONTENT,
    "personal-identifiers",
    "credentials",
    "operational",
    "public",
)
REQUIRED_FIELDS: Final = frozenset({"id", "purpose", "hosts", "data", "live", "route"})
LIVE_FIELDS: Final = frozenset({"live_since", "declared_by"})
PATH_FIELDS: Final = frozenset({"content_paths", "content_paths_verified"})
OPTIONAL_FIELDS: Final = PATH_FIELDS | LIVE_FIELDS
FIELDS: Final = REQUIRED_FIELDS | OPTIONAL_FIELDS
DECLARERS: Final = ("owner",)

ID_PATTERN: Final = re.compile(r"[a-z][a-z0-9-]{0,39}\Z")
ROUTE_PATTERN: Final = re.compile(r"([A-Za-z0-9_.-]+\.ya?ml):([a-z][a-z0-9-]*)\Z")
PATH_PATTERN: Final = re.compile(r"/[A-Za-z0-9_.@+=,:-]+(/[A-Za-z0-9_.@+=,:-]+)*\Z")
ADDRESS_CANDIDATE: Final = re.compile(r"[0-9A-Fa-f:.]{3,}")
MAX_PURPOSE: Final = 160
MAX_REGISTER_BYTES: Final = 1_000_000


class RegisterError(Exception):
    """A file the register cannot be checked from."""


@dataclass(frozen=True)
class Service:
    id: str
    purpose: str
    hosts: tuple[str, ...]
    data: tuple[str, ...]
    live: bool
    live_since: date | None
    declared_by: str | None
    route: str
    content_paths: tuple[str, ...]
    paths_verified: bool = True

    @property
    def holds_content(self) -> bool:
        return PERSONAL_CONTENT in self.data


@dataclass(frozen=True)
class HostProtection:
    host: str
    live: bool
    content_sensitive: bool
    services: tuple[str, ...]
    content_paths: tuple[str, ...]


@dataclass(frozen=True)
class Environment:
    """What the register is checked against: the hosts the repository enrols, the workflows it
    holds with their text, and the day a live date may not pass."""

    hosts: frozenset[str]
    workflows: Mapping[str, str]
    today: date


def _mapping(value: object) -> dict[str, object] | None:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        return None
    return {str(key): item for key, item in value.items()}


def _strings(value: object) -> list[str] | None:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        return None
    return [str(item) for item in value]


def _walk_strings(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _walk_strings(key)
            yield from _walk_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_strings(item)


def holds_address(text: str) -> bool:
    """Whether any run of the text is an IPv4 or IPv6 address: the repository is public."""
    for candidate in ADDRESS_CANDIDATE.findall(text):
        for form in {candidate.strip("."), candidate.strip(".:")}:
            try:
                ipaddress.ip_address(form)
            except ValueError:
                continue
            return True
    return False


def _inventory_hosts(node: object) -> set[str]:
    found: set[str] = set()
    group = _mapping(node)
    if group is None:
        return found
    hosts = _mapping(group.get("hosts"))
    if hosts:
        found |= set(hosts)
    children = _mapping(group.get("children"))
    if children:
        for child in children.values():
            found |= _inventory_hosts(child)
    return found


def _load_yaml(path: Path) -> object:
    try:
        if path.stat().st_size > MAX_REGISTER_BYTES:
            raise RegisterError(f"{path.name} is too large")
        loaded: object = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, yaml.YAMLError) as error:
        raise RegisterError(f"{path.name} cannot be read as YAML") from error
    return loaded


def enrolled_hosts(root: Path = ROOT) -> frozenset[str]:
    """The hosts the repository knows: the inventory's, and one for each playbook. A playbook and
    its trust file enrol a host with no inventory entry, so both sources count."""
    inventory = _mapping(_load_yaml(root / "ansible" / "inventories" / "production" / "hosts.yml"))
    hosts = _inventory_hosts(inventory.get("all")) if inventory else set()
    hosts |= {path.stem for path in (root / "ansible" / "playbooks").glob("*.yml")}
    return frozenset(hosts)


def load_environment(root: Path, today: date) -> Environment:
    workflows = {
        path.name: path.read_text(encoding="utf-8")
        for path in sorted((root / ".github" / "workflows").glob("*.y*ml"))
    }
    return Environment(hosts=enrolled_hosts(root), workflows=workflows, today=today)


Problem = Callable[[str], None]


def _text(row: Mapping[str, object], name: str, problem: Problem) -> str | None:
    value = row.get(name)
    if not isinstance(value, str) or not value.strip():
        problem(f"{name} must be a non-empty string")
        return None
    return value


def _identifier(row: Mapping[str, object], problem: Problem) -> str | None:
    value = _text(row, "id", problem)
    if value is not None and not ID_PATTERN.match(value):
        problem("id must be lower case words joined by hyphens, at most 40 characters")
        return None
    return value


def _purpose(row: Mapping[str, object], problem: Problem) -> str | None:
    value = _text(row, "purpose", problem)
    if value is None:
        return None
    if "\n" in value or len(value) > MAX_PURPOSE:
        problem(f"purpose must be one line of at most {MAX_PURPOSE} characters")
        return None
    return value


def _hosts(row: Mapping[str, object], env: Environment, problem: Problem) -> tuple[str, ...] | None:
    hosts = _strings(row.get("hosts"))
    if hosts is None:
        problem("hosts must be a list of host names")
        return None
    unknown = sorted(set(hosts) - env.hosts)
    if unknown:
        problem(f"hosts not in the inventory or the playbooks: {', '.join(unknown)}")
        return None
    if len(set(hosts)) != len(hosts):
        problem("hosts names a host twice")
        return None
    return tuple(hosts)


def _data(row: Mapping[str, object], problem: Problem) -> tuple[str, ...] | None:
    kinds = _strings(row.get("data"))
    if not kinds:
        problem(f"data must be a non-empty list drawn from {', '.join(DATA_KINDS)}")
        return None
    unknown = sorted(set(kinds) - set(DATA_KINDS))
    if unknown or len(set(kinds)) != len(kinds):
        problem(f"data holds an unknown or repeated kind: {', '.join(unknown) or 'a repeat'}")
        return None
    return tuple(kinds)


def _route(row: Mapping[str, object], env: Environment, problem: Problem) -> str | None:
    value = _text(row, "route", problem)
    if value is None:
        return None
    match = ROUTE_PATTERN.match(value)
    if match is None:
        problem("route must be WORKFLOW-FILE:ENVIRONMENT")
        return None
    workflow, environment = match.groups()
    text = env.workflows.get(workflow)
    if text is None:
        problem(f"route names a workflow the repository does not hold: {workflow}")
        return None
    if re.search(rf"(?<![A-Za-z0-9-]){re.escape(environment)}(?![A-Za-z0-9-])", text) is None:
        problem(f"route names an environment {workflow} never mentions: {environment}")
        return None
    return value


def _live(
    row: Mapping[str, object], env: Environment, problem: Problem
) -> tuple[bool, date | None, str | None] | None:
    live = row.get("live")
    if not isinstance(live, bool):
        problem("live must be true or false")
        return None
    present = LIVE_FIELDS & set(row)
    if not live:
        if present:
            problem(f"a service that is not live carries {', '.join(sorted(present))}")
            return None
        return False, None, None
    if present != LIVE_FIELDS:
        problem("a live service needs live_since and declared_by")
        return None
    since, declarer = row["live_since"], row["declared_by"]
    if not isinstance(since, date) or isinstance(since, datetime):
        problem("live_since must be a date, as YYYY-MM-DD")
        return None
    if since > env.today:
        problem("live_since is in the future")
        return None
    if declarer not in DECLARERS:
        problem(f"declared_by must be one of: {', '.join(DECLARERS)}")
        return None
    return True, since, str(declarer)


def _content_paths(
    row: Mapping[str, object],
    data: tuple[str, ...] | None,
    hosts: tuple[str, ...] | None,
    problem: Problem,
) -> tuple[tuple[str, ...], bool] | None:
    paths = _strings(row.get("content_paths", []))
    if paths is None:
        problem("content_paths must be a list of paths")
        return None
    bad = [p for p in paths if not PATH_PATTERN.match(p) or {".", ".."} & set(p.split("/"))]
    if bad or len(set(paths)) != len(paths):
        problem("content_paths must be distinct absolute paths with no .., glob or trailing slash")
        return None
    if paths and data is not None and PERSONAL_CONTENT not in data:
        problem(f"content_paths is set on a service that does not hold {PERSONAL_CONTENT}")
        return None
    if paths and hosts == ():
        problem("content_paths is set on a service with no host")
        return None
    if "content_paths_verified" not in row:
        return tuple(paths), True
    if row["content_paths_verified"] is not False or not paths:
        problem("content_paths_verified may only be false, beside a non-empty content_paths")
        return None
    return tuple(paths), False


def _service(raw: object, position: int, env: Environment, findings: list[str]) -> Service | None:
    row = _mapping(raw)
    if row is None:
        findings.append(f"entry {position} is not a mapping")
        return None
    name = row.get("id")
    label = f"service '{name}'" if isinstance(name, str) else f"entry {position}"
    before = len(findings)

    def problem(text: str) -> None:
        findings.append(f"{label}: {text}")

    if unknown := sorted(set(row) - FIELDS):
        problem(f"unknown fields: {', '.join(unknown)}")
    if missing := sorted(REQUIRED_FIELDS - set(row)):
        problem(f"missing fields: {', '.join(missing)}")
    if any(holds_address(text) for text in _walk_strings(row)):
        problem("a value holds an IP address")
    if len(findings) > before:
        return None
    identifier, purpose = _identifier(row, problem), _purpose(row, problem)
    hosts, data = _hosts(row, env, problem), _data(row, problem)
    live, route = _live(row, env, problem), _route(row, env, problem)
    paths = _content_paths(row, data, hosts, problem)
    if (
        identifier is None
        or purpose is None
        or hosts is None
        or data is None
        or live is None
        or route is None
        or paths is None
    ):
        return None
    return Service(identifier, purpose, hosts, data, *live, route, *paths)


def parse_register(document: object, env: Environment) -> tuple[tuple[Service, ...], list[str]]:
    """The services in a loaded register, and every finding. The services are those with none."""
    top = _mapping(document)
    if top is None or set(top) != {"services"}:
        return (), ["the register must be a mapping with the one key 'services'"]
    rows = top["services"]
    if not isinstance(rows, list) or not rows:
        return (), ["services must be a non-empty list"]
    findings: list[str] = []
    services: list[Service] = []
    seen: set[str] = set()
    for position, raw in enumerate(rows, start=1):
        service = _service(raw, position, env, findings)
        if service is None:
            continue
        if service.id in seen:
            findings.append(f"service '{service.id}' appears twice")
        seen.add(service.id)
        services.append(service)
    if len(services) == len(rows):
        named = {host for service in services for host in service.hosts}
        findings += [
            f"host {h} is enrolled and no service names it" for h in sorted(env.hosts - named)
        ]
    return tuple(services), findings


def host_protections(services: Sequence[Service]) -> dict[str, HostProtection]:
    """Each host's protection: live when any service on it is live, content-sensitive when any
    service on it holds personal content. Computed, never stored."""
    protections: dict[str, HostProtection] = {}
    for host in sorted({host for service in services for host in service.hosts}):
        here = [service for service in services if host in service.hosts]
        paths = sorted({path for s in here if s.holds_content for path in s.content_paths})
        protections[host] = HostProtection(
            host=host,
            live=any(service.live for service in here),
            content_sensitive=any(service.holds_content for service in here),
            services=tuple(service.id for service in here),
            content_paths=tuple(paths),
        )
    return protections


def check_register(path: Path, root: Path, today: date) -> tuple[tuple[Service, ...], list[str]]:
    """Load the register at `path` and check it against the repository at `root`."""
    return parse_register(_load_yaml(path), load_environment(root, today))


def content_path_gaps(services: Sequence[Service]) -> list[str]:
    """One line for each service with hosts that holds personal content and has no path a look
    must refuse, or has a list not yet seen on a host. A service with no host has no path."""
    gaps: list[str] = []
    for service in services:
        if not service.holds_content or not service.hosts:
            continue
        if not service.content_paths:
            gaps.append(f"{service.id} holds personal content and lists no content path")
        elif not service.paths_verified:
            gaps.append(f"{service.id} holds personal content and its content paths are unverified")
    return gaps


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check the service register.")
    parser.add_argument("action", choices=("check", "hosts"))
    parser.add_argument("--register", type=Path, default=REGISTER)
    parser.add_argument("--root", type=Path, default=ROOT)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        services, findings = check_register(args.register, args.root, date.today())
    except RegisterError as error:
        print(f"service_register: {error}", file=sys.stderr)
        return 2
    for finding in findings:
        print(f"service_register: {finding}", file=sys.stderr)
    if findings:
        return 1
    if args.action == "hosts":
        for protection in host_protections(services).values():
            flags = ("live" if protection.live else "not live") + (
                ", content-sensitive" if protection.content_sensitive else ""
            )
            print(f"{protection.host}: {flags}: {', '.join(protection.services)}")
        return 0
    live = sum(service.live for service in services)
    print(f"ok: {len(services)} services, {live} live")
    for gap in content_path_gaps(services):
        print(f"note: {gap}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
