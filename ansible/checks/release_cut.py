"""Decide whether a host release tag may be cut on a commit. It never cuts one.

Every refusal is a CutRefused naming the rule, and nothing here writes a tag, calls a write
endpoint of any API, or is wired into a workflow. The rules, and what each one protects, are in
ansible/checks/release_cut.md. The caller fetches main and the tags just before it asks.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path

import delivery_select
import release_select

REPO_ROOT = Path(__file__).resolve().parents[2]
DELIVERED_PATH = REPO_ROOT / "ansible" / "checks" / "delivered_hosts.json"
PLAYBOOKS = "ansible/playbooks"
# The only ref a cut may run on, and the one ref the ancestry of a commit is judged against. The
# caller does not choose it: actions/checkout leaves the remote-tracking ref of the branch it was
# started on, and a fetch of main moves it; a local branch of the same name is what a job or a
# person can move, so it is never read. See release_cut.md, rule 8.
MAIN_REF = "refs/heads/main"
MAIN_TIP_REF = "refs/remotes/origin/main"
RULESET_NAME = "host release tags"
SCHEMA = 1
ROUTES = ("pull", "push")
SECTIONS = ("delivered", "excluded", "not_enrolled")
HOST_NAME = re.compile(r"[a-z0-9]+", re.ASCII)
# The switch that turns the automatic return of a host on. It belongs to the return route; until
# the hold marker is real, no file may set it to anything but false. See release_cut.md.
RETURN_VARIABLE = "pull_trigger_return_enabled"
# Text that gives the variable a value (``name=value``, ``name: value``, ``"name": value``), as
# an ``-e`` argument does. A use (``name | bool``) and a comparison (``name == x``) are not one.
RETURN_SETTING = re.compile(RETURN_VARIABLE + r"[\"']?\s*(?::|=(?!=))\s*[\"']?([^\s\"'#,}\]]*)")
RETURN_OFF = frozenset({"false", "no", "off", "0"})
# Ansible loads every file in these directories, whatever its name (host_vars/edge1).
VARS_DIRECTORIES = ("host_vars", "group_vars")
YAML_SUFFIXES = (".yml", ".yaml", ".json")
# Never walked: version control, installed packages and caches.
PRUNED_DIRECTORIES = frozenset({".git", "node_modules", "__pycache__"})
# Directories inside a role or pattern that no host applies (the rule release_select.md gives).
UNREAD_INNER = frozenset({"tests", "molecule"})
SPEC_NAMES = ("argument_specs.yml", "argument_specs.yaml")
# The keys that load a file as variables, and the keys of their options that name it.
INCLUDE_KEYS = frozenset(
    {
        "include_vars",
        "ansible.builtin.include_vars",
        "ansible.legacy.include_vars",
        "vars_files",
    }
)
INCLUDE_OPTIONS = frozenset({"file", "dir", "_raw_params"})
# A file is parsed when it could hold the name in a form the text does not show (an escape), or
# loads another file. Anything else cannot spell the name, so it is not parsed.
PARSE_WORDS = ("include_vars", "vars_files")
# Escapes a quoted YAML or JSON string decodes, and a line continuation.
ESCAPE = re.compile(r"\\x([0-9A-Fa-f]{2})|\\u([0-9A-Fa-f]{4})|\\U([0-9A-Fa-f]{8})|\\\r?\n[ \t]*")
# Where a file is named in text: lookup('file', ...) and -e @file.
LOOKUP_FILE = re.compile(
    r"""lookup\(\s*['"](?:ansible\.builtin\.)?(?:file|template)['"]\s*,([^)]*)\)"""
)
EXTRA_FILE = re.compile(r"""(?:-e|--extra-vars)[\s=]+['"]?@([^\s'"]+)""")
# Text a template or the shell fills in: the part of a path it names is not known.
TEMPLATE_PART = re.compile(
    r"\$\{\{.*?\}\}|\{\{.*?\}\}|\{%.*?%\}|\$\{[^}]*\}|\$\([^)]*\)|\$[A-Za-z_]\w*"
)
# What an argument spec says about an option in words. It sets nothing.
PROSE_KEYS = frozenset({"description", "short_description"})

# The hosts held after a return: the next release must not carry them forward.
HoldReader = Callable[[], frozenset[str]]


class CutRefused(Exception):  # noqa: N818 - a refusal, named for what the caller reads
    """A tag may not be cut, and why."""


class DeliveredError(ValueError):
    """The list of delivered hosts is missing, malformed or contradicts itself."""


@dataclass(frozen=True)
class TagName:
    """A host release tag read whole: the host, the day it was named and its number that day."""

    host: str
    day: date
    number: int

    @property
    def version(self) -> tuple[date, int]:
        return (self.day, self.number)

    def __str__(self) -> str:
        return f"{self.host}/{self.day:%Y.%m.%d}.{self.number}"


@dataclass(frozen=True)
class CutRequest:
    """One cut asked for: the host, the tag, the commit it names, and the ref the run is on."""

    host: str
    tag: str
    commit: str
    ref: str


@dataclass(frozen=True)
class Delivered:
    """The hosts a release reaches (with the route to each), and those it never does, and why."""

    routes: Mapping[str, str]
    excluded: Mapping[str, str]
    not_enrolled: Mapping[str, str]


def parse_tag(name: str) -> TagName | None:
    """Return the tag read whole, or None for any name that is not exactly ``host/YYYY.MM.DD.N``.

    The reading is release_select.host_tag_parts, the one the readers of host tags use: the whole
    form, a day that exists, and N from 1 with no leading zero, so one release has one name.
    """
    parts = release_select.host_tag_parts(name)
    return None if parts is None else TagName(*parts)


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    found: dict[str, object] = {}
    for key, value in pairs:
        if key in found:
            message = f"the key {key!r} is given twice"
            raise DeliveredError(message)
        found[key] = value
    return found


def _section(document: dict[str, object], name: str) -> dict[str, str]:
    value = document.get(name)
    if not isinstance(value, dict):
        message = f"section {name!r} is missing or is not an object"
        raise DeliveredError(message)
    found: dict[str, str] = {}
    for host, entry in value.items():
        if HOST_NAME.fullmatch(host) is None or not isinstance(entry, str) or not entry:
            message = f"section {name!r}: {host!r} is not a host name with a text value"
            raise DeliveredError(message)
        found[host] = entry
    return found


def load_delivered(text: str) -> Delivered:
    """Read the list of delivered hosts.

    Raises:
        DeliveredError: the text is not the list, or a host is in two sections, or a route is
            neither pull nor push, or no host is delivered.
    """
    try:
        document = json.loads(text, object_pairs_hook=_no_duplicates)
    except ValueError as error:
        message = f"not JSON: {error}"
        raise DeliveredError(message) from error
    if not isinstance(document, dict) or document.get("schema") != SCHEMA:
        message = f"not an object of schema {SCHEMA}"
        raise DeliveredError(message)
    routes, excluded, waiting = (_section(document, name) for name in SECTIONS)
    if not routes:
        message = "no host is delivered"
        raise DeliveredError(message)
    for host, route in routes.items():
        if route not in ROUTES:
            message = f"host {host!r} has the route {route!r}, not one of {ROUTES}"
            raise DeliveredError(message)
    names = [*routes, *excluded, *waiting]
    twice = sorted({name for name in names if names.count(name) > 1})
    if twice:
        message = f"hosts in more than one section: {twice}"
        raise DeliveredError(message)
    return Delivered(routes, excluded, waiting)


def read_delivered(path: Path = DELIVERED_PATH) -> Delivered:
    """Read the list of delivered hosts from ``path``.

    Raises:
        DeliveredError: the file cannot be read, or load_delivered refuses it.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        message = f"{path.name} cannot be read"
        raise DeliveredError(message) from error
    return load_delivered(text)


def playbook_problems(root: Path, delivered: Delivered) -> list[str]:
    """Name each top-level playbook that is in no section, and each host listed with none."""
    played = {path.stem for path in (root / PLAYBOOKS).glob("*.yml")}
    listed = {*delivered.routes, *delivered.excluded, *delivered.not_enrolled}
    problems = [f"playbook {host} is in no section of the list" for host in sorted(played - listed)]
    problems += [f"host {host} is listed but has no playbook" for host in sorted(listed - played)]
    return problems


def ruleset_refusal(document: object) -> str | None:
    """Return why the tag ruleset cannot be relied on, or None when it exists and is active.

    ``document`` is the repository's list of rulesets. Only the one named RULESET_NAME is read:
    it must be the only one so named, of target ``tag``, and its enforcement must be ``active``.
    Who may bypass it is not read here (standards' ruleset checks own that). A ``bypass_actors``
    that is null, or is not a list, is what a token without admin rights is shown, so it is
    refused as unreadable and never taken to mean that nobody may bypass.
    """
    if not isinstance(document, list):
        return "the list of rulesets was not read"
    named = [
        entry for entry in document if isinstance(entry, dict) and entry.get("name") == RULESET_NAME
    ]
    if len(named) != 1:
        return f"{len(named)} rulesets are named {RULESET_NAME!r}, not one"
    ruleset = named[0]
    if ruleset.get("target") != "tag" or ruleset.get("enforcement") != "active":
        return f"the ruleset {RULESET_NAME!r} is not an active ruleset on tags"
    if "bypass_actors" in ruleset and not isinstance(ruleset["bypass_actors"], list):
        return f"the bypass list of {RULESET_NAME!r} is unreadable"
    return None


def empty_hold() -> frozenset[str]:
    """Stand-in for the hold marker: it names no host. See release_cut.md, "The return switch"."""
    return frozenset()


# The reader of the hold marker. Whoever builds the return route replaces this one name with a
# reader of the real marker; return_switch_problems refuses a switched-on return while it is
# still empty_hold.
hold_reader: HoldReader = empty_hold


def _is_on(value: object) -> bool:
    """Whether a value given to the variable switches returns on; a value not understood is on."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int | float):
        return value != 0
    if isinstance(value, str):
        return value.strip().strip("'\"").strip().lower() not in RETURN_OFF
    return True


def _text_settings(text: str, line: int) -> list[tuple[int, str]]:
    """Return (line, why) for each place the text gives the variable an on value."""
    found: list[tuple[int, str]] = []
    for offset, row in enumerate(text.splitlines()):
        if row.lstrip().startswith("#"):
            continue
        for match in RETURN_SETTING.finditer(row):
            if _is_on(match.group(1)):
                found.append((line + offset, f"given {match.group(1)!r} in text"))
    return found


def _declared_options(document: object) -> set[int]:
    """Return the identity of each ``argument_specs.<entry point>.options.<variable>`` mapping."""
    found: set[int] = set()
    specs = document.get("argument_specs") if isinstance(document, dict) else None
    for entry in specs.values() if isinstance(specs, dict) else ():
        options = entry.get("options") if isinstance(entry, dict) else None
        option = options.get(RETURN_VARIABLE) if isinstance(options, dict) else None
        if isinstance(option, dict):
            found.add(id(option))
    return found


def _spec_option_problem(option: dict[object, object]) -> str | None:
    """Return why an argument spec's entry for the variable switches it on, else None.

    The entry declares the option. Only its default can set a value, so only that is read.
    """
    if "default" in option and _is_on(option["default"]):
        return f"the argument spec's default is {option['default']!r}"
    return None


def _position(node: object, key: object, default: int, *, of_key: bool = False) -> int:
    """Return the line of a key or an item of a parsed mapping or list, else ``default``."""
    from ruamel.yaml.comments import CommentedMap, CommentedSeq  # noqa: PLC0415 - scan only

    try:
        if isinstance(node, CommentedMap):
            return int((node.lc.key(key) if of_key else node.lc.value(key))[0]) + 1
        if isinstance(node, CommentedSeq) and isinstance(key, int):
            return int(node.lc.item(key)[0]) + 1
    except (KeyError, IndexError, TypeError):
        pass
    return default


def _unescaped(text: str) -> str:
    """Return the text with the escapes of a quoted YAML or JSON string decoded."""

    def decode(match: re.Match[str]) -> str:
        digits = match.group(1) or match.group(2) or match.group(3)
        if digits is None:
            return ""
        try:
            return chr(int(digits, 16))
        except ValueError:
            return match.group(0)

    return ESCAPE.sub(decode, text)


def _mentions(text: str) -> bool:
    """Whether the name is in the text, as written or once its escapes are decoded."""
    return RETURN_VARIABLE in _unescaped(text)


def _mention_line(text: str) -> int:
    for number, row in enumerate(_unescaped(text).splitlines(), start=1):
        if RETURN_VARIABLE in row and not row.lstrip().startswith("#"):
            return number
    return 1


def _needs_parse(text: str) -> bool:
    """Whether a YAML or JSON text might hold the name or load a file, so it must be parsed.

    The name can be spelled only with the characters it is made of, or with an escape that a
    quoted string decodes, so a text that does not show it even once decoded is not parsed.
    """
    return _mentions(text) or any(word in text for word in PARSE_WORDS)


def _decode(data: bytes) -> str:
    """Return the text of a file, reading a byte order mark as YAML does."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return data.decode("utf-16")
        except UnicodeError:
            pass
    return data.decode("utf-8", errors="replace")


def _included(value: object) -> Iterator[str]:
    """Return the file names an include key gives: a string, a list of them, or file/dir options."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _included(item)
    elif isinstance(value, dict):
        for option, item in value.items():
            if option in INCLUDE_OPTIONS:
                yield from _included(item)


def _lookup_references(arguments: str) -> str:
    """Return the file a lookup names, or a templated stand-in when it is built from pieces."""
    literal = re.fullmatch(r"""\s*['"]([^'"]+)['"]\s*(?:,.*)?""", arguments, re.DOTALL)
    if literal is not None:
        return literal.group(1)
    pieces = re.findall(r"""['"]([^'"]*)['"]""", arguments)
    return "{{}}" + "{{}}".join(pieces) + "{{}}"


def _text_references(text: str) -> list[tuple[int, str]]:
    """Return (line, reference) for each file a text loads by lookup('file', ...) or -e @."""
    found: list[tuple[int, str]] = []
    for number, row in enumerate(text.splitlines(), start=1):
        if row.lstrip().startswith("#"):
            continue
        found.extend((number, _lookup_references(m.group(1))) for m in LOOKUP_FILE.finditer(row))
        found.extend((number, m.group(1)) for m in EXTRA_FILE.finditer(row))
    return found


@dataclass
class _Reading:
    """What one parsed document has shown: the declared options, settings and loaded files."""

    declared: set[int]
    spec_file: bool
    found: list[tuple[int, str]] = field(default_factory=list)
    loads: list[tuple[int, str]] = field(default_factory=list)


def _walk(node: object, line: int, reading: _Reading) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key == RETURN_VARIABLE:
                at = _position(node, key, line, of_key=True)
                if id(value) in reading.declared and isinstance(value, dict):
                    why = _spec_option_problem(value)
                    if why is not None:
                        reading.found.append((at, why))
                elif _is_on(value):
                    reading.found.append((at, f"the key is given {value!r}"))
                continue
            at = _position(node, key, line)
            if isinstance(key, str):
                reading.found.extend(_text_settings(key, at))
            if key in INCLUDE_KEYS:
                reading.loads.extend((at, name) for name in _included(value))
            if not (reading.spec_file and key in PROSE_KEYS):
                _walk(value, at, reading)
    elif isinstance(node, list):
        for index, item in enumerate(node):
            _walk(item, _position(node, index, line), reading)
    elif isinstance(node, str):
        reading.found.extend(_text_settings(node, line))


def _yaml_reading(text: str, *, spec_file: bool) -> _Reading:
    """Read a YAML or JSON text as a tree: its on-settings and the files it loads.

    A text that cannot be parsed and mentions the name, in any spelling, is one setting on its
    first mention: it is not known to be off.
    """
    from ruamel.yaml import YAML  # noqa: PLC0415 - only the scan needs it

    reading = _Reading(set(), spec_file)
    try:
        documents = list(YAML().load_all(text))
    except Exception as error:  # noqa: BLE001 - whatever stops the parse, the file is not known off
        if _mentions(text):
            why = f"the file cannot be parsed as YAML ({type(error).__name__})"
            reading.found.append((_mention_line(text), why))
        return reading
    for document in documents:
        reading.declared = _declared_options(document) if spec_file else set()
        _walk(document, 1, reading)
    return reading


def _is_read(relative: Path) -> bool:
    """Whether a file takes part in the scan. The few exclusions are listed in release_cut.md."""
    parts = relative.parts
    if relative.suffix == ".md":
        return False
    if parts[0] != "ansible" or len(parts) < 2:
        return True
    if relative.suffix == ".py" and relative.name.startswith("test_"):
        return False
    if parts[1] == "tests":
        return False
    return not (parts[1] in ("roles", "patterns") and len(parts) >= 5 and parts[3] in UNREAD_INNER)


def _scanned_files(root: Path) -> Iterator[tuple[Path, Path]]:
    """Return (path in the repository, file to read) for every file, following symbolic links.

    A link is judged by its own path, as the host would load it there; a link to a directory is
    walked at the link's path, and a directory already on the way down is not entered again.
    """
    yield from _files_below(root, root, frozenset())


def _files_below(
    root: Path, directory: Path, above: frozenset[Path]
) -> Iterator[tuple[Path, Path]]:
    try:
        here = directory.resolve()
        entries = sorted(directory.iterdir())
    except (OSError, RuntimeError):
        return
    if here in above:
        return
    for entry in entries:
        if entry.name in PRUNED_DIRECTORIES:
            continue
        if entry.is_dir():
            yield from _files_below(root, entry, above | {here})
        elif entry.is_file():
            yield entry.relative_to(root), entry


def _is_templated(reference: str) -> bool:
    return TEMPLATE_PART.search(reference) is not None


def _names_excluded_place(reference: str) -> bool:
    """Whether the written parts of a templated reference name an excluded place."""
    for piece in TEMPLATE_PART.split(reference):
        for component in piece.split("/"):
            if component in UNREAD_INNER or component.endswith(".md"):
                return True
    return False


def _unit_of(relative: Path) -> str:
    """Return the role or pattern a file belongs to, else ansible, else the whole repository."""
    parts = relative.parts
    if len(parts) >= 3 and parts[0] == "ansible" and parts[1] in ("roles", "patterns"):
        return "/".join(parts[:3])
    return "ansible" if parts[0] == "ansible" else ""


def _loaded_files(referrer: Path, reference: str, excluded: Iterable[str]) -> list[str]:
    """Return the excluded files a reference may load.

    A written reference loads each excluded file whose path ends with it (or has it as a
    directory). A templated one that names an excluded directory or a document loads every
    excluded file of the role or pattern the referrer is in, since what it fills in is not known.
    """
    if _is_templated(reference):
        if not _names_excluded_place(reference):
            return []
        unit = _unit_of(referrer)
        return [path for path in excluded if unit == "" or path.startswith(unit + "/")]
    tail = "/".join(part for part in reference.strip().split("/") if part not in ("", ".", ".."))
    if tail == "":
        return []
    return [
        path
        for path in excluded
        if ("/" + path).endswith("/" + tail) or ("/" + tail + "/") in ("/" + path)
    ]


@dataclass
class _Inspection:
    """What one file shows: the on-settings it holds and the files it loads."""

    found: list[tuple[int, str]]
    loads: list[tuple[int, str]]


def _inspect(relative: Path, text: str) -> _Inspection:
    in_vars = any(part in VARS_DIRECTORIES for part in relative.parts[:-1])
    loads = _text_references(text)
    if relative.suffix in YAML_SUFFIXES or in_vars:
        if not _needs_parse(text):
            return _Inspection([], loads)
        spec = relative.name in SPEC_NAMES and relative.parent.name == "meta"
        reading = _yaml_reading(text, spec_file=spec)
        return _Inspection(reading.found, loads + reading.loads)
    found = _text_settings(text, 1) if RETURN_VARIABLE in text else []
    return _Inspection(found, loads)


def _problem(relative: Path, line: int, why: str, loaded_by: str | None) -> str:
    by = f"; loaded by {loaded_by}" if loaded_by is not None else ""
    return (
        f"{relative}:{line} switches {RETURN_VARIABLE} on ({why}{by}) while the host-hold "
        "reader is still the empty stand-in"
    )


def return_switch_problems(root: Path, reader: HoldReader | None = None) -> list[str]:
    """Name every file that switches returns on while the hold reader is still the stand-in.

    Every file of the repository is read for the variable unless release_cut.md excludes it. A
    YAML file (and any file under host_vars or group_vars) is read as a tree: a key of that name
    is on unless its value is false, no, off or 0, and a value not understood is on. Any text
    that gives the name a value is read the same way, and a file that mentions the name and cannot
    be parsed counts as on. An argument spec's entry for the option sets nothing but its default.
    A symbolic link is read as a file at the link's own path. An excluded file that a read file
    loads (include_vars, vars_files, lookup('file', ...), -e @) is read too.
    """
    held = reader if reader is not None else hold_reader
    if held is not empty_hold:
        return []
    problems: list[str] = []
    excluded: dict[str, Path] = {}
    pending: list[tuple[Path, int, str]] = []
    for relative, real in _scanned_files(root):
        if not _is_read(relative):
            excluded[relative.as_posix()] = real
            continue
        shown = _read_file(relative, real, None, problems)
        pending.extend((relative, line, name) for line, name in shown)
    loaded: set[str] = set()
    while pending:
        referrer, at, reference = pending.pop()
        for name in sorted(_loaded_files(referrer, reference, excluded)):
            if name in loaded:
                continue
            loaded.add(name)
            by = f"{referrer}:{at}"
            shown = _read_file(Path(name), excluded[name], by, problems)
            pending.extend((Path(name), line, ref) for line, ref in shown)
    return problems


def _read_file(
    relative: Path, real: Path, loaded_by: str | None, problems: list[str]
) -> list[tuple[int, str]]:
    """Read one file: add its on-settings to the problems and return the files it loads."""
    try:
        data = real.read_bytes()
    except OSError:
        problems.append(
            f"{relative}:1 cannot be read, so it is not known to leave {RETURN_VARIABLE} off"
        )
        return []
    seen = _inspect(relative, _decode(data))
    problems.extend(_problem(relative, line, why, loaded_by) for line, why in seen.found)
    return seen.loads


def _check_name(request: CutRequest) -> TagName:
    named = parse_tag(request.tag)
    if named is None:
        message = f"{request.tag!r} is not exactly <host>/YYYY.MM.DD.N"
        raise CutRefused(message)
    if named.host != request.host:
        message = f"the tag {request.tag} names {named.host}, not {request.host}"
        raise CutRefused(message)
    return named


def _check_host(delivered: Delivered, host: str) -> None:
    if host in delivered.excluded:
        message = f"{host} is excluded from release: {delivered.excluded[host]}"
        raise CutRefused(message)
    if host in delivered.not_enrolled:
        message = f"{host} is not enrolled for release: {delivered.not_enrolled[host]}"
        raise CutRefused(message)
    if host not in delivered.routes:
        message = f"{host} is not a delivered host"
        raise CutRefused(message)


def _check_ref(ref: str) -> None:
    if ref != MAIN_REF:
        message = f"the run is on {ref!r}, not {MAIN_REF}"
        raise CutRefused(message)


def _check_ruleset(rulesets: object) -> None:
    reason = ruleset_refusal(rulesets)
    if reason is not None:
        raise CutRefused(reason)


def _check_not_future(named: TagName, today: date) -> None:
    if named.day > today:
        message = f"the tag {named} is dated after {today}"
        raise CutRefused(message)


def _check_not_held(host: str, hold: HoldReader) -> None:
    try:
        held = hold()
    except Exception as error:  # noqa: BLE001 - a hold that cannot be read is a refusal
        message = f"the hold marker cannot be read ({type(error).__name__})"
        raise CutRefused(message) from error
    if host in held:
        message = f"{host} is held after a return"
        raise CutRefused(message)


def _rev_parse(root: Path, revision: str) -> str:
    try:
        return (
            delivery_select.git(root, "rev-parse", "--verify", "--quiet", revision)
            .decode("ascii")
            .strip()
        )
    except (delivery_select.SelectionError, UnicodeDecodeError) as error:
        message = f"{revision} is not a commit this checkout holds"
        raise CutRefused(message) from error


def _check_commit(root: Path, commit: str) -> None:
    if not delivery_select.is_commit(commit):
        message = f"{commit!r} is not a full commit id"
        raise CutRefused(message)
    if _rev_parse(root, f"{commit}^{{commit}}") != commit:
        message = f"{commit} is not a commit"
        raise CutRefused(message)


def _history(root: Path, tip: str) -> set[str]:
    try:
        return set(release_select.history_of(root, tip))
    except release_select.SelectionError as error:
        message = f"the history below {tip[:12]} cannot be read"
        raise CutRefused(message) from error


def _check_on_main(root: Path, commit: str) -> None:
    tip = _rev_parse(root, f"{MAIN_TIP_REF}^{{commit}}")
    if commit not in _history(root, tip):
        message = f"{commit[:12]} is not an ancestor of main ({tip[:12]})"
        raise CutRefused(message)


def host_tag_names(root: Path, host: str) -> list[str]:
    """Return every tag name of the host that is of the whole form, read from the repository.

    Raises:
        CutRefused: the tags cannot be listed.
    """
    try:
        raw = delivery_select.git(
            root, "for-each-ref", "--format=%(refname)", f"{release_select.TAG_REF}{host}/"
        ).decode("utf-8")
    except (delivery_select.SelectionError, UnicodeDecodeError) as error:
        message = f"the tags {host}/* cannot be listed"
        raise CutRefused(message) from error
    names = (ref.removeprefix(release_select.TAG_REF) for ref in raw.splitlines())
    return [name for name in names if release_select.HOST_TAG.fullmatch(name) is not None]


def _name_after(name: str, earlier: TagName, named: TagName) -> None:
    if earlier.version >= named.version:
        message = f"the tag {named} is not newer than the host's tag {name}"
        raise CutRefused(message)


def _commit_after(name: str, earlier_commit: str, commit: str, behind: set[str]) -> None:
    if earlier_commit not in behind:
        message = f"{commit[:12]} is not after the commit of the host's tag {name}"
        raise CutRefused(message)


def _check_after_tags(root: Path, named: TagName, commit: str) -> None:
    """Refuse unless the name and the commit are both after every tag the host has.

    Raises:
        CutRefused: a tag of the host is not canonical, names no commit, is not older than the
            name, or is not behind the commit.
    """
    commits = release_select.tag_commits(root, named.host)
    behind = _history(root, commit) - {commit}
    for name in host_tag_names(root, named.host):
        earlier = parse_tag(name)
        if earlier is None:
            message = f"the tag {name} is of the form but is not a canonical name"
            raise CutRefused(message)
        if name not in commits:
            message = f"the tag {name} names no commit"
            raise CutRefused(message)
        _name_after(name, earlier, named)
        _commit_after(name, commits[name], commit, behind)


def check_cut(
    root: Path,
    request: CutRequest,
    delivered: Delivered,
    rulesets: object,
    today: date,
    hold: HoldReader | None = None,
) -> TagName:
    """Return the tag when it may be cut on the commit, else raise the first rule it breaks.

    Raises:
        CutRefused: the name, the host, the ref, the ruleset, the date, the hold, the commit, its
            place on main or its place after the host's tags is not as the rules need.
    """
    named = _check_name(request)
    _check_host(delivered, request.host)
    _check_ref(request.ref)
    _check_ruleset(rulesets)
    _check_not_future(named, today)
    _check_not_held(request.host, hold if hold is not None else hold_reader)
    _check_commit(root, request.commit)
    _check_on_main(root, request.commit)
    _check_after_tags(root, named, request.commit)
    return named


def next_tag(root: Path, host: str, today: date) -> str:
    """Return the first name of ``host`` after all its tags, dated ``today``.

    Raises:
        CutRefused: the host's tags cannot be read, one is not canonical, or one is dated later.
    """
    if HOST_NAME.fullmatch(host) is None:
        message = f"{host!r} is not a host name"
        raise CutRefused(message)
    latest = 0
    for name in host_tag_names(root, host):
        earlier = parse_tag(name)
        if earlier is None or earlier.day > today:
            message = f"the tag {name} is not canonical or is dated after {today}"
            raise CutRefused(message)
        if earlier.day == today:
            latest = max(latest, earlier.number)
    return str(TagName(host, today, latest + 1))


def _read_json(path: Path) -> object:
    try:
        loaded: object = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        message = f"{path.name} cannot be read as JSON"
        raise CutRefused(message) from error
    return loaded


def main(argv: Sequence[str] | None = None) -> int:
    """Check a cut, or name the next tag. Exit 0 only when the answer is yes; it cuts nothing."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", maxsplit=1)[0])
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    parser.add_argument("--today", type=date.fromisoformat, default=None)
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="may this tag be cut on this commit")
    for name in ("host", "tag", "commit", "ref", "rulesets"):
        check.add_argument(f"--{name}", required=True)
    check.add_argument("--delivered", type=Path, default=DELIVERED_PATH)
    following = commands.add_parser("next-tag", help="the next name for a host")
    following.add_argument("--host", required=True)
    args = parser.parse_args(argv)
    today = args.today or datetime.now(UTC).date()
    try:
        if args.command == "next-tag":
            sys.stdout.write(next_tag(args.root, args.host, today) + "\n")
            return 0
        request = CutRequest(args.host, args.tag, args.commit, args.ref)
        named = check_cut(
            args.root,
            request,
            read_delivered(args.delivered),
            _read_json(Path(args.rulesets)),
            today,
        )
    except (CutRefused, DeliveredError) as error:
        print(f"release_cut: refused: {error}", file=sys.stderr)
        return 1
    print(f"release_cut: {named} may be cut on {args.commit}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
