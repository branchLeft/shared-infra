"""The never-list: the files of a release that an automatic return may never cross.

The list is ansible/checks/return_never.json, read by risk_class.py. This module holds the list's
shape and the rules that go with it: the class of one file of a role, the kernel, database and
stateful-service rules for a file that a role lists as provable, and the commit trailer that
marks a release never. See risk_class.md, "The never-list".
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

NEVER_PATH = "ansible/checks/return_never.json"
SCHEMA_NAME = "return_never"
SCHEMA_VERSION = 1

# The three classes a role has. `never`: every file of the role. `guarded`: every file but the
# ones listed provable, so a new file is never until it is listed. `ordinary`: every file but the
# ones listed never.
NEVER = "never"
GUARDED = "guarded"
ORDINARY = "ordinary"
CLASSES = (NEVER, GUARDED, ORDINARY)
KINDS = frozenset({"store", "key", "kernel", "mechanism", "edge", "external", "inert"})
# The kind of a file listed provable: it says the file does nothing a return could not put back.
# A role, a never glob or a path prefix names what is refused, so it can never be inert.
INERT = "inert"
ROLE_NAME = re.compile(r"[a-z][a-z0-9_]*")
STATEFUL = "stateful"
STATELESS = "stateless"

# The same scan the container check makes of a role's tasks: a module a container cannot
# exercise, or a command that is one.
MODULE_KEY = re.compile(
    r"^\s*-?\s*(?:ansible\.(?:builtin|posix)\.|community\.general\.)?"
    r"(?P<name>sysctl|mount|modprobe|nftables|iptables|ufw|filesystem|lvol|lvg|parted|swapon)"
    r"\s*:"
)
COMMAND_KEY = re.compile(
    r"^\s*-?\s*(?:ansible\.builtin\.)?(?:command|shell|cmd|argv)\s*:\s*(?P<rest>.*)$"
)
TEMPLATE_NAME = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)")
COMMANDS = frozenset(
    (
        "sysctl", "mount", "umount", "modprobe", "nft", "iptables", "ip6tables", "ufw",
        "swapon", "swapoff", "parted", "mkfs", "mkswap", "lvcreate", "lvextend", "lvremove",
        "vgcreate", "pvcreate",
    )
)  # fmt: skip
# A database module: the community collections' modules for MySQL, PostgreSQL and the like.
DATABASE_MODULE_KEY = re.compile(
    r"^\s*-?\s*(?:community\.(?:mysql|postgresql|mongodb)\.)?"
    r"(?P<name>(?:mysql|postgresql|proxysql|mongodb)_[a-z_]+)\s*:"
)
DATABASE_COMMANDS = frozenset(
    ("mysql", "mariadb", "mysqldump", "mysqlsh", "psql", "pg_dump", "pg_restore", "mongosh")
)
COMPOSE_NAME = re.compile(r"compose[^/]*\.(?:ya?ml)(?:\.j2)?\Z")
TASK_DIRS = ("tasks", "handlers")
TRAILER_KEY = "Return"
TEMPLATE_CONTROL = re.compile(r"\{%|\{#")


class NeverListError(ValueError):
    """The never-list cannot be read or does not hold the shape this check needs."""


@dataclass(frozen=True)
class FileEntry:
    """A glob below a role's directory, with the kind and the reason it is listed."""

    glob: str
    kind: str
    why: str


@dataclass(frozen=True)
class RoleEntry:
    """One role of the never-list: its class, the kind of thing it holds, and its file globs."""

    role: str
    cls: str
    kind: str
    why: str
    never: tuple[FileEntry, ...] = ()
    provable: tuple[FileEntry, ...] = ()
    services: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class PathEntry:
    """A path prefix that is never, with its kind and reason."""

    prefix: str
    kind: str
    why: str


@dataclass(frozen=True)
class NeverList:
    """The reviewed never-list, read into typed values."""

    roles: Mapping[str, RoleEntry]
    paths: tuple[PathEntry, ...]
    trailer: str

    @property
    def never_roles(self) -> frozenset[str]:
        """The roles whose files are not provable unless a glob says so: never and guarded."""
        return frozenset(name for name, entry in self.roles.items() if entry.cls != ORDINARY)


def _object(value: object, name: str) -> dict[str, object]:
    """Return ``value`` as a string-keyed object.

    Raises:
        NeverListError: ``value`` is not an object.
    """
    if not isinstance(value, dict):
        message = f"{name} must be an object"
        raise NeverListError(message)
    return {str(key): item for key, item in value.items()}


def _text(entry: Mapping[str, object], key: str, name: str) -> str:
    """Return a non-empty string field of an entry.

    Raises:
        NeverListError: the field is missing, not a string, or empty.
    """
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip():
        message = f"{name} has no {key}"
        raise NeverListError(message)
    return value


def _kind(entry: Mapping[str, object], name: str, *, provable: bool = False) -> str:
    """Return the kind of an entry.

    Raises:
        NeverListError: the kind is not one of KINDS, or is ``inert`` on an entry that refuses.
    """
    kind = _text(entry, "kind", name)
    if kind not in KINDS:
        message = f"{name} has the kind {kind!r}, which is not one of {sorted(KINDS)}"
        raise NeverListError(message)
    if kind == INERT and not provable:
        message = f"{name} has the kind {INERT!r}, which only a provable glob may have"
        raise NeverListError(message)
    return kind


def _globs(value: object, name: str, *, provable: bool = False) -> tuple[FileEntry, ...]:
    """Return a list of glob entries, each with a glob, a kind and a reason.

    A provable entry may not be of the kind ``key``: a file that carries or selects a key can
    never be listed provable.

    Raises:
        NeverListError: the list or one of its entries is malformed.
    """
    if value is None:
        return ()
    if not isinstance(value, list):
        message = f"{name} must be a list"
        raise NeverListError(message)
    found: list[FileEntry] = []
    for index, raw in enumerate(value):
        label = f"{name}[{index}]"
        entry = _object(raw, label)
        glob = _text(entry, "glob", label)
        parts = glob.split("/")
        if glob.startswith("/") or ".." in parts or "" in parts or "\\" in glob:
            message = f"{label} holds the glob {glob!r}, which is not a path below the role"
            raise NeverListError(message)
        kind = _kind(entry, label, provable=provable)
        if provable and kind == "key":
            message = f"{label} lists the glob {glob!r} as provable with the kind key"
            raise NeverListError(message)
        found.append(FileEntry(glob, kind, _text(entry, "why", label)))
    return tuple(found)


def _services(value: object, name: str) -> dict[str, str]:
    """Return the declared services of a role: a name, and stateful or stateless.

    Raises:
        NeverListError: the declaration is malformed.
    """
    if value is None:
        return {}
    declared = _object(value, name)
    for service, state in declared.items():
        if state not in (STATEFUL, STATELESS) or not service:
            message = f"{name}.{service} must be {STATEFUL!r} or {STATELESS!r}"
            raise NeverListError(message)
    return {service: str(state) for service, state in declared.items()}


def _role_entry(role: str, raw: object) -> RoleEntry:
    """Return one role entry.

    Raises:
        NeverListError: the entry is malformed.
    """
    label = f"roles.{role}"
    if not ROLE_NAME.fullmatch(role):
        message = f"roles holds {role!r}, which is not a role name"
        raise NeverListError(message)
    entry = _object(raw, label)
    cls = _text(entry, "class", label)
    if cls not in CLASSES:
        message = f"{label} has the class {cls!r}, which is not one of {list(CLASSES)}"
        raise NeverListError(message)
    never = _globs(entry.get("never"), f"{label}.never")
    provable = _globs(entry.get("provable"), f"{label}.provable", provable=True)
    if provable and cls != GUARDED:
        message = f"{label} lists provable files and is not guarded"
        raise NeverListError(message)
    if cls == ORDINARY and not never:
        message = f"{label} is ordinary and lists no never file, so it needs no entry"
        raise NeverListError(message)
    return RoleEntry(
        role,
        cls,
        _kind(entry, label),
        _text(entry, "why", label),
        never,
        provable,
        _services(entry.get("services"), f"{label}.services"),
    )


def _paths(value: object) -> tuple[PathEntry, ...]:
    """Return the never prefixes.

    Raises:
        NeverListError: the list is missing, empty or malformed.
    """
    if not isinstance(value, list) or not value:
        message = "paths must be a non-empty list"
        raise NeverListError(message)
    found: list[PathEntry] = []
    for index, raw in enumerate(value):
        label = f"paths[{index}]"
        entry = _object(raw, label)
        if entry.get("class") != NEVER:
            message = f"{label} must have the class {NEVER!r}"
            raise NeverListError(message)
        found.append(
            PathEntry(
                _text(entry, "prefix", label), _kind(entry, label), _text(entry, "why", label)
            )
        )
    return tuple(found)


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Return the pairs of one JSON object, refusing a name that appears twice.

    A role listed twice is a role classed twice: the later entry would quietly replace the first.

    Raises:
        NeverListError: a name appears twice in one object.
    """
    found: dict[str, object] = {}
    for name, value in pairs:
        if name in found:
            message = f"the never-list names {name!r} twice in one object"
            raise NeverListError(message)
        found[name] = value
    return found


def load_never(text: str) -> NeverList:
    """Read the never-list from its JSON text.

    Raises:
        NeverListError: the text is empty, not JSON, or malformed in any part.
    """
    if not text.strip():
        message = "the never-list file is empty"
        raise NeverListError(message)
    try:
        document: object = json.loads(text, object_pairs_hook=_no_duplicates)
    except (json.JSONDecodeError, NeverListError) as error:
        message = f"the never-list cannot be read: {error}"
        raise NeverListError(message) from error
    top = _object(document, "the never-list")
    if top.get("schema") != SCHEMA_NAME or top.get("version") != SCHEMA_VERSION:
        message = f"the never-list is not schema {SCHEMA_NAME} version {SCHEMA_VERSION}"
        raise NeverListError(message)
    roles_raw = _object(top.get("roles"), "roles")
    if not roles_raw:
        message = "roles is empty"
        raise NeverListError(message)
    roles = {role: _role_entry(role, raw) for role, raw in roles_raw.items()}
    trailer = top.get("trailer")
    if not isinstance(trailer, str) or ":" not in trailer:
        message = "the never-list has no trailer line"
        raise NeverListError(message)
    return NeverList(roles, _paths(top.get("paths")), trailer)


def glob_pattern(glob: str) -> re.Pattern[str]:
    """Return the regular expression of a role file glob.

    ``**`` stands for any run of characters, `*` for any run inside one path segment, ``?`` for one
    character inside one segment.
    """
    out: list[str] = []
    index = 0
    while index < len(glob):
        if glob.startswith("**", index):
            out.append(".*")
            index += 2
        elif glob[index] == "*":
            out.append("[^/]*")
            index += 1
        elif glob[index] == "?":
            out.append("[^/]")
            index += 1
        else:
            out.append(re.escape(glob[index]))
            index += 1
    return re.compile("".join(out) + r"\Z")


def _matches(entries: Iterable[FileEntry], relative: str) -> FileEntry | None:
    """Return the first entry whose glob matches ``relative``, or None."""
    for entry in entries:
        if glob_pattern(entry.glob).match(relative):
            return entry
    return None


def file_is_never(entry: RoleEntry, relative: str) -> str | None:
    """Return why ``relative``, a path below the role's directory, is never; None when it may be.

    A never role refuses every file. A never glob refuses a file in any class. A guarded role
    refuses every file no provable glob names, so a new file is never until it is listed. An
    ordinary role refuses only what a never glob names.
    """
    kept = _matches(entry.never, relative)
    if kept is not None:
        return f"never file {kept.glob} of role {entry.role} ({kept.kind}): {kept.why}"
    if entry.cls == NEVER:
        return f"never-list role {entry.role} ({entry.kind})"
    if entry.cls == GUARDED and _matches(entry.provable, relative) is None:
        return f"file of guarded role {entry.role} that is not listed provable"
    return None


def scan_task_text(text: str) -> tuple[set[str], set[str]]:
    """Return the kernel names and the database names the tasks in ``text`` use.

    Comment lines are skipped. A module is read from its key. A command is read by its first word
    when the module is command, shell, cmd or argv.
    """
    kernel: set[str] = set()
    database: set[str] = set()
    lines = text.splitlines()
    for number, line in enumerate(lines):
        if line.lstrip().startswith("#"):
            continue
        module = MODULE_KEY.match(line)
        if module is not None:
            kernel.add(module["name"])
        data_module = DATABASE_MODULE_KEY.match(line)
        if data_module is not None:
            database.add(data_module["name"])
        command = COMMAND_KEY.match(line)
        if command is not None:
            word = command_word(command["rest"], lines[number + 1 :])
            if word in COMMANDS:
                kernel.add(word)
            if word in DATABASE_COMMANDS:
                database.add(word)
    return kernel, database


def command_word(rest: str, following: Iterable[str]) -> str:
    """Return the first word of a command, from its own line or the first line after it."""
    text = rest.strip().lstrip("[").strip("\"'>|-").strip()
    if not text:
        for line in following:
            if line.strip():
                text = line.strip().lstrip("-").strip().strip("\"'[]")
                break
    templated = TEMPLATE_NAME.match(text)
    if templated is not None:
        # A command held in a variable: its name says which program it is.
        for command in (*COMMANDS, *DATABASE_COMMANDS):
            if command in templated[1]:
                return command
        return templated[1]
    words = text.split()
    return words[0].strip("\"',[]") if words else ""


def task_reason(older: str | None, newer: str | None) -> str | None:
    """Return why a changed task file is never, from its text at both commits; None when it may be.

    A file that uses a kernel module or command, or a database module or command, at either
    commit is never: a return cannot be proved on a firewall, a mount, a sysctl or a database.
    """
    for label, text in (("newer", newer), ("older", older)):
        if text is None:
            continue
        kernel, database = scan_task_text(text)
        if kernel:
            names = ", ".join(sorted(kernel))
            return f"a task file that uses {names} ({label} version): a kernel rule"
        if database:
            return (
                f"a task file that uses {', '.join(sorted(database))} ({label} version): "
                "a database rule"
            )
    return None


@dataclass
class ComposeFacts:
    """What a Compose file says about images and volumes, read line by line."""

    images: dict[str, str] = field(default_factory=dict)
    volumes: dict[str, tuple[str, ...]] = field(default_factory=dict)
    opaque: bool = False


def _indent(line: str) -> int:
    """Return the number of leading spaces of ``line``."""
    return len(line) - len(line.lstrip(" "))


def compose_facts(text: str) -> ComposeFacts:
    """Read a Compose file's images and volumes by indentation, without parsing it as YAML.

    The file may be a template, so it is read as text. A template that holds a control tag
    (``{%``) cannot be read, and the facts say so: ``opaque``. Volumes are collected per service,
    under the name ``""`` for the top-level ``volumes`` block, and the key lines `volumes_from`
    count as volumes.
    """
    facts = ComposeFacts()
    top = ""
    service = ""
    service_indent = -1
    block_key_indent = -1
    block_owner = ""
    collected: dict[str, list[str]] = {}
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if TEMPLATE_CONTROL.search(raw):
            facts.opaque = True
        indent = _indent(raw)
        key = stripped.split(":", 1)[0].strip("- ").strip() if ":" in stripped else ""
        if block_key_indent >= 0 and (
            indent > block_key_indent or (indent == block_key_indent and stripped.startswith("- "))
        ):
            collected.setdefault(block_owner, []).append(stripped)
            continue
        block_key_indent = -1
        if indent == 0:
            top = key
            service = ""
            service_indent = -1
            if key == "volumes":
                block_key_indent, block_owner = 0, ""
                collected.setdefault("", []).append(stripped)
            continue
        if top == "services":
            if service_indent < 0:
                service_indent = indent
            if indent == service_indent:
                service = key
                continue
            if key == "image":
                facts.images[service] = stripped.split(":", 1)[1].strip()
            elif key.startswith("volumes"):
                block_key_indent, block_owner = indent, service
                collected.setdefault(service, []).append(stripped)
    facts.volumes = {owner: tuple(lines) for owner, lines in collected.items()}
    return facts


def compose_reason(older: str | None, newer: str | None, services: Mapping[str, str]) -> str | None:
    """Return why a change to a Compose file is never; None when it may be.

    A change to any ``volumes`` block is never. A change to the image of a service is never when
    the role declares the service stateful, or does not declare it: an undeclared service counts
    as stateful. A file that cannot be read as text lines (a template with a control tag) is never
    when it changed at all.
    """
    before = compose_facts(older or "")
    after = compose_facts(newer or "")
    if older == newer:
        return None
    if before.opaque or after.opaque:
        return "a Compose template with a control tag changed, and cannot be read for volumes"
    if before.volumes != after.volumes:
        return "a Compose volumes block changed"
    for service in sorted(set(before.images) | set(after.images)):
        if before.images.get(service) != after.images.get(service) and (
            services.get(service, STATEFUL) == STATEFUL
        ):
            return f"the image of the stateful service {service} changed"
    return None


def is_compose_file(relative: str) -> bool:
    """Return whether ``relative`` is a Compose file or template in a role's payload."""
    return COMPOSE_NAME.search(relative) is not None


def is_task_file(relative: str) -> bool:
    """Return whether ``relative`` is a task or handler YAML file of a role."""
    parts = relative.split("/")
    return parts[0] in TASK_DIRS and relative.endswith((".yml", ".yaml"))


def file_reason(
    entry: RoleEntry | None, relative: str, older: str | None, newer: str | None
) -> str | None:
    """Return why a changed file of a role is never by a rule on its content; None when it may be.

    ``entry`` is the role's entry, or None for a role the list does not name. The kernel and
    database rule reads every task file. The Compose rule reads the Compose files of a role
    that has an entry.
    """
    if is_task_file(relative):
        found = task_reason(older, newer)
        if found is not None:
            return found
    if entry is not None and is_compose_file(relative):
        return compose_reason(older, newer, entry.services)
    if is_meta_file(relative):
        return meta_reason(older, newer)
    return None


DEPENDENCIES = re.compile(r"^[ \t]*[\"']?dependencies[\"']?[ \t]*:", re.MULTILINE)


def is_meta_file(relative: str) -> bool:
    """Return whether ``relative`` (inside a role) is the role's ``meta/main.yml``."""
    return relative == "meta/main.yml"


def meta_reason(older: str | None, newer: str | None) -> str | None:
    """Return why a changed ``meta/main.yml`` is never: it declares ``dependencies:``.

    A dependency runs another role first, so the file can bring in files this list refuses. It
    counts at either commit, so adding, changing or removing the key is read the same.
    """
    for text in (older, newer):
        if text is not None and DEPENDENCIES.search(text) is not None:
            return "meta/main.yml declares dependencies: it can run another role first"
    return None


def trailer_never(log: str, trailer: str) -> bool:
    """Return whether a commit message log holds the never trailer on a line of its own.

    ``trailer`` is the line the list names (``Return: never``). The key is matched exactly and
    the value without regard to case. A log with no such line is not never: absence never
    widens, only presence narrows.
    """
    key, _, value = trailer.partition(":")
    pattern = re.compile(
        rf"^{re.escape(key.strip())}[ \t]*:[ \t]*{re.escape(value.strip())}[ \t\r]*$",
        re.MULTILINE | re.IGNORECASE,
    )
    return pattern.search(log) is not None


def trailer_malformed(log: str, trailer: str) -> bool:
    """Return whether a log holds a line that looks like the never trailer and is not exact.

    A line that starts with the trailer's key and a colon and whose value starts with the
    trailer's value as a word (``Return: never because ...``, ``Return: never.``) is meant as the
    trailer and is not one: the range carrying it is read as never and a finding says so. An exact
    trailer (see ``trailer_never``) is not malformed.
    """
    key, _, value = trailer.partition(":")
    pattern = re.compile(
        rf"^[ \t]*{re.escape(key.strip())}[ \t]*:[ \t]*{re.escape(value.strip())}\b",
        re.MULTILINE | re.IGNORECASE,
    )
    return pattern.search(log) is not None and not trailer_never(log, trailer)


def range_trailer(
    repo: Path, older: str, newer: str, trailer: str, *, malformed: bool = False
) -> str | None:
    """Return the first commit of ``older..newer`` whose message holds the trailer, or None.

    With ``malformed``, return the first commit whose message holds a malformed trailer instead
    (see ``trailer_malformed``).

    Raises:
        subprocess.CalledProcessError: git could not read the range.
    """
    out = subprocess.run(  # noqa: S603 - fixed git arguments; the revisions are full commit ids
        ["git", "-C", str(repo), "log", "--format=%H%x1f%B%x1e", f"{older}..{newer}"],  # noqa: S607
        capture_output=True,
        check=True,
    ).stdout.decode("utf-8", "replace")
    for record in out.split("\x1e"):
        sha, _, body = record.strip().partition("\x1f")
        if not sha:
            continue
        found = trailer_malformed(body, trailer) if malformed else trailer_never(body, trailer)
        if found:
            return sha
    return None


def never_prefix(path: str, paths: Sequence[PathEntry]) -> PathEntry | None:
    """Return the never prefix ``path`` starts with, or None."""
    for entry in paths:
        if path.startswith(entry.prefix):
            return entry
    return None
