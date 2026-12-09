"""Decide whether a host release tag may be cut on a commit. It never cuts one.

Every refusal is a CutRefused naming the rule, and nothing here writes a tag, calls a write
endpoint of any API, or is wired into a workflow. The rules, and what each one protects, are in
ansible/checks/release_cut.md. The caller fetches main and the tags just before it asks.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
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


@dataclass
class _Reading:
    """What one parsed document has shown: the declared options, and each on-setting found."""

    declared: set[int]
    spec_file: bool
    found: list[tuple[int, str]] = field(default_factory=list)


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
            if not (reading.spec_file and key in PROSE_KEYS):
                _walk(value, at, reading)
    elif isinstance(node, list):
        for index, item in enumerate(node):
            _walk(item, _position(node, index, line), reading)
    elif isinstance(node, str):
        reading.found.extend(_text_settings(node, line))


def _mention_line(text: str) -> int:
    for number, row in enumerate(text.splitlines(), start=1):
        if RETURN_VARIABLE in row and not row.lstrip().startswith("#"):
            return number
    return 1


def _yaml_settings(text: str, *, spec_file: bool) -> list[tuple[int, str]]:
    """Return (line, why) for each on-setting of the variable in a YAML text, read as a tree.

    A text that cannot be parsed is one setting on its first mention: it is not known to be off.
    """
    from ruamel.yaml import YAML  # noqa: PLC0415 - only the scan needs it

    try:
        documents = list(YAML().load_all(text))
    except Exception as error:  # noqa: BLE001 - whatever stops the parse, the file is not known off
        return [
            (_mention_line(text), f"the file cannot be parsed as YAML ({type(error).__name__})")
        ]
    found: list[tuple[int, str]] = []
    for document in documents:
        reading = _Reading(_declared_options(document) if spec_file else set(), spec_file)
        _walk(document, 1, reading)
        found.extend(reading.found)
    return found


def _is_read(relative: Path) -> bool:
    """Whether a file takes part in the scan. The few exclusions are listed in release_cut.md."""
    parts = relative.parts
    if relative.suffix == ".md":
        return False
    if parts[0] != "ansible":
        return True
    if relative.suffix == ".py" and relative.name.startswith("test_"):
        return False
    if parts[1] == "tests":
        return False
    return not (parts[1] in ("roles", "patterns") and len(parts) >= 5 and parts[3] in UNREAD_INNER)


def _scanned_files(root: Path) -> Iterator[Path]:
    for directory, names, files in os.walk(root):
        names[:] = sorted(name for name in names if name not in PRUNED_DIRECTORIES)
        for name in sorted(files):
            path = Path(directory) / name
            if not path.is_symlink() and _is_read(path.relative_to(root)):
                yield path


def _file_settings(relative: Path, text: str) -> list[tuple[int, str]]:
    in_vars = any(part in VARS_DIRECTORIES for part in relative.parts[:-1])
    if relative.suffix in YAML_SUFFIXES or in_vars:
        spec = relative.name in SPEC_NAMES and relative.parent.name == "meta"
        return _yaml_settings(text, spec_file=spec)
    return _text_settings(text, 1)


def return_switch_problems(root: Path, reader: HoldReader | None = None) -> list[str]:
    """Name every file that switches returns on while the hold reader is still the stand-in.

    Every file of the repository is read for the variable unless release_cut.md excludes it. A
    YAML file (and any file under host_vars or group_vars) is read as a tree: a key of that name
    is on unless its value is false, no, off or 0, and a value not understood is on. Any text
    that gives the name a value is read the same way, and a file that mentions the name and cannot
    be parsed counts as on. An argument spec's entry for the option sets nothing but its default.
    """
    held = reader if reader is not None else hold_reader
    if held is not empty_hold:
        return []
    problems: list[str] = []
    for path in _scanned_files(root):
        relative = path.relative_to(root)
        try:
            data = path.read_bytes()
        except OSError:
            problems.append(
                f"{relative}:1 cannot be read, so it is not known to leave {RETURN_VARIABLE} off"
            )
            continue
        if RETURN_VARIABLE.encode() not in data:
            continue
        text = data.decode("utf-8", errors="replace")
        for line, why in _file_settings(relative, text):
            problems.append(
                f"{relative}:{line} switches {RETURN_VARIABLE} on ({why}) while the host-hold "
                "reader is still the empty stand-in"
            )
    return problems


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
