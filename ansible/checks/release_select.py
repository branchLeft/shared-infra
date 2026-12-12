"""Name the hosts a range of commits affects, from the Ansible role graph.

The rules, and why each errs towards naming more hosts, are in ansible/checks/release_select.md.
The role graph is ci_select.RoleScan read over the working tree (which must be the newer commit,
clean), with every top-level playbook (and each bootstrap playbook) added as a caller, and the
text edges ci_select.references holds added to it. The classification itself is a pure function
over the changed paths and a RoleGraph, so it is tested without git.
"""

from __future__ import annotations

import argparse
import posixpath
import re
import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

import ci_select
import delivery_select

REPO_ROOT = Path(__file__).resolve().parents[2]
PLAYBOOKS = "ansible/playbooks"
BOOTSTRAP = "ansible/playbooks/bootstrap"
HOST_FILES = ("ansible/owner_vars", "ansible/trust")
ROLES = "ansible/roles"
PATTERNS = "ansible/patterns"
# Paths no host applies, whatever they hold: CI configuration, the checks and the tests.
NO_HOST_PREFIXES = (".github/", "ansible/checks/", "ansible/tests/")
# Directories inside a role or pattern that no host applies.
NO_HOST_INNER = ("molecule", "tests")
# A key of RoleGraph.unsure meaning that a reference could not be attributed to any file.
UNSURE_ALL = "*"
# A key of RoleGraph.reads meaning that a unit reads a path outside ansible/ it cannot name.
WHOLE_REPOSITORY = ""
# How many paths are printed for each host.
SHOWN = 3
TOOLS = "ansible/tools"
# A path under ansible/tools/ named in a file: a literal, or one built from a role's path
# (such as '{{ role_path }}/../../tools/host_look.py'). The name is the part after "tools/".
TOOL_NAME = re.compile(r"(?<![\w.-])(?:ansible/)?tools/([\w@.+-]+(?:/[\w@.+-]+)*)")
# A name below tools/ that is templated or partial ("tools/{{ item }}", "tools/prog_{{ x }}.py",
# "tools/$f", "tools/*.py"): the part left out could be any file, so the directory is whole.
TOOL_PARTIAL = re.compile(r"(?<![\w.-])(?:ansible/)?tools/(?:[\w@.+-]+/)*[\w@.+-]*[{$*?%\[]")
# The directory named as a whole: "tools" or "tools/" after a slash or a quote, not followed by a
# name (so a closing quote, a space, "&&", ";", "|", a brace or the end of the line all name it),
# or reached by "cd tools".
TOOL_WHOLE = re.compile(r"(?<=[/'\"])tools(?:/(?![\w@.+-])|(?![\w@.+/-]))|\bcd\s+(?:\./)?tools\b")
# A variable in braces whose name has "tools" as a word, such as {{ tools_dir }}.
TOOL_VARIABLE = re.compile(r"\{\{([^}]*)\}\}")
TOOL_WORD = re.compile(r"(?<![A-Za-z0-9])tools(?![A-Za-z0-9])")
IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
# The module a Python line imports from (``import x``, ``from x import y``, ``from x.y import z``).
IMPORT = re.compile(r"^\s*(?:from|import)\s+(\w+)", re.MULTILINE)
# A role or pattern named by a path whose unit name is templated or partial ("../{{ x }}/tasks",
# "roles/pre_{{ x }}"): any role could be the one reached.
TEMPLATED_UNIT = re.compile(r"(?:\.\./|\broles/|\bpatterns/|branchleft\.)[\w.-]*(?:\{\{|\{%)")
# A path built from the role's or the play's directory: the climb out of it, then what follows.
CLIMB = re.compile(r"\{\{\s*(role_path|playbook_dir)\s*\}\}((?:/\.\.)+)(?:/([\w@.+-][\w@.+/-]*))?")
CLIMB_TEMPLATED = re.compile(r"\{\{\s*(?:role_path|playbook_dir)\s*\}\}(?:/\.\.)+/[\w.-]*\{\{")
# What git for-each-ref prints for a tag: the object and, for an annotated tag, what it peels to.
GIT_FORMAT = "%(objectname) %(objecttype) %(*objectname) %(*objecttype) %(refname)"
TAG_REF = "refs/tags/"
# The one form of a host release tag, matched whole (``fullmatch``), never by a ``<host>/`` prefix:
# a ruleset pattern ``*/*`` does not cover a deeper name such as ``edge1/x/y``, so a reader that
# listed every ref under ``<host>/`` would read a forged one. ASCII, so ``\d`` is 0 to 9 only.
HOST_TAG = re.compile(r"[a-z0-9]+/\d{4}\.\d{2}\.\d{2}\.\d+", re.ASCII)


@dataclass(frozen=True)
class RoleGraph:
    """What the rules need to know about the repository, and nothing else.

    ``runs_of`` maps a unit (a role, a pattern, or a playbook) to the units that call it
    directly, or whose files name it. ``host_of`` maps a playbook that belongs to one host to
    that host. A unit in ``shared`` is a playbook or task file no host owns: a role it calls runs
    on every host. ``reads`` maps a path outside ``ansible/`` to the units that read it. ``unsure``
    lists the units holding a reference the scan cannot resolve.
    """

    hosts: frozenset[str]
    units: frozenset[str]
    host_of: dict[str, str]
    shared: frozenset[str]
    runs_of: dict[str, frozenset[str]]
    reads: dict[str, frozenset[str]]
    unsure: frozenset[str]
    # ``tool_refs`` maps a unit to the paths under ansible/tools/ it names (relative to that
    # directory; a name that is a directory covers every file under it). ``tool_whole`` lists the
    # units that name the directory as a whole, or by a variable, so every file under it counts.
    tool_refs: dict[str, frozenset[str]] = field(default_factory=dict)
    tool_whole: frozenset[str] = frozenset()
    # ``tool_uses`` maps a file under ansible/tools/ to the other files there that its text names
    # (an import, or a file name), so a file one applied tool runs from another counts too.
    tool_uses: dict[str, frozenset[str]] = field(default_factory=dict)


@dataclass(frozen=True)
class Row:
    """One line of the answer: whether a host is affected, and the paths that decided it."""

    host: str
    affected: bool
    paths: tuple[str, ...]
    note: str = ""


class SelectionError(Exception):
    """A range or a graph cannot be read, so no answer is given."""


class ReleaseScan(ci_select.RoleScan):
    """The role scan, with a role name given by a variable counted as unresolved.

    ci_select.RoleScan follows ``name: '{{ chosen }}'`` to the value ``chosen`` has in the unit
    that makes the call. That is right for choosing which shards to test, but a delivery answer
    cannot rest on it: a role default, a vars file, an owner_vars file, an inventory or a play can
    each give the variable another value on the host, and the role that value names would then run
    there with nothing in the graph to say so. So a name that is a variable alone is unresolved.
    """

    def resolve(self, file: str, unit: str, value: str, depth: int = 0) -> set[str] | None:
        """Return the units ``value`` names, or None for a variable or any template."""
        if ci_select.WHOLE_VARIABLE.fullmatch(ci_select.unquote(value)) is not None:
            return None
        return super().resolve(file, unit, value, depth)


def hosts_running(graph: RoleGraph, unit: str) -> frozenset[str]:
    """Return every host whose playbook reaches ``unit`` through its callers.

    A unit that a shared file reaches runs on every host.
    """
    seen = {unit}
    pending = [unit]
    found: set[str] = set()
    while pending:
        node = pending.pop()
        if node in graph.shared:
            return graph.hosts
        if node in graph.host_of:
            found.add(graph.host_of[node])
        for caller in graph.runs_of.get(node, frozenset()):
            if caller not in seen:
                seen.add(caller)
                pending.append(caller)
    return frozenset(found)


def unsure_hosts(graph: RoleGraph) -> frozenset[str]:
    """Return the hosts that run a unit with an unresolved reference."""
    found: set[str] = set()
    for unit in graph.unsure:
        found |= graph.hosts if unit == UNSURE_ALL else hosts_running(graph, unit)
    return frozenset(found)


def applies(path: str, graph: RoleGraph) -> bool:
    """Return whether some unit a host runs could use this path.

    False for the paths no host applies (documents, CI, checks, tests, molecule) and for a path
    outside ``ansible/`` that no role reads. True for every other path, whether or not the graph
    can say which host reaches it: an unresolved reference could be reaching it.
    """
    if path.endswith(".md") or path.startswith(NO_HOST_PREFIXES):
        return False
    parts = path.split("/")
    if parts[0] != "ansible":
        return bool(readers_of(path, graph))
    return not (len(parts) >= 4 and parts[1] in ("roles", "patterns") and parts[3] in NO_HOST_INNER)


def hosts_for(path: str, graph: RoleGraph) -> frozenset[str]:
    """Return the hosts one changed path affects; an empty set means none.

    See release_select.md for each rule, in the order they are tried. The unsure hosts are not
    in the answer: ``decide`` adds them for every path that ``applies``.
    """
    if path.endswith(".md") or path.startswith(NO_HOST_PREFIXES):
        return frozenset()
    parts = path.split("/")
    if len(parts) >= 3 and parts[0] == "ansible" and parts[1] in ("roles", "patterns"):
        unit = "/".join(parts[:3])
        if parts[3:4] and parts[3] in NO_HOST_INNER:
            return frozenset()
        if unit.startswith(ROLES + "/") and unit in graph.units:
            return hosts_running(graph, unit)
        return graph.hosts
    if parts[0] != "ansible":
        return _readers_hosts(path, graph)
    if path.startswith(TOOLS + "/"):
        return _tool_hosts(path, graph)
    if len(parts) == 3 and parts[1] == "playbooks" and parts[2].endswith(".yml"):
        return _owned_by(parts[2][: -len(".yml")], graph)
    if len(parts) == 4 and "/".join(parts[1:3]) == "playbooks/bootstrap":
        if parts[3].endswith(".yml"):
            return _owned_by(parts[3][: -len(".yml")], graph)
    if len(parts) == 3 and parts[2].endswith(".yml") and "/".join(parts[:2]) in HOST_FILES:
        return _owned_by(parts[2][: -len(".yml")], graph)
    return graph.hosts


def _tool_hosts(path: str, graph: RoleGraph) -> frozenset[str]:
    """Return the hosts that run a unit naming this file under ansible/tools/, or none.

    A unit names it when one of its paths is the file or a directory holding it, or when it
    names the directory as a whole (``tool_whole``), or names a tools file that uses this one
    (``tool_uses``, followed transitively). A file nothing names affects no host.
    """
    name = path[len(TOOLS) + 1 :]
    files = {name}
    pending = [name]
    while pending:
        used = pending.pop()
        for user, names in graph.tool_uses.items():
            if used in names and user not in files:
                files.add(user)
                pending.append(user)
    users = set(graph.tool_whole)
    for unit, refs in graph.tool_refs.items():
        if any(file == ref or file.startswith(ref + "/") for file in files for ref in refs):
            users.add(unit)
    found: set[str] = set()
    for unit in users:
        found |= hosts_running(graph, unit)
    return frozenset(found)


def _owned_by(host: str, graph: RoleGraph) -> frozenset[str]:
    """Return the one host a host-owned file names, or every host when the name is no host."""
    return frozenset({host}) if host in graph.hosts else graph.hosts


def readers_of(path: str, graph: RoleGraph) -> set[str]:
    """Return the units that read a path outside ansible/ (the key "" is the whole repository)."""
    found: set[str] = set()
    for read, readers in graph.reads.items():
        if read == WHOLE_REPOSITORY or path == read or path.startswith(read + "/"):
            found |= readers
    return found


def _readers_hosts(path: str, graph: RoleGraph) -> frozenset[str]:
    """Return the hosts that run a unit reading a path outside ansible/, or none."""
    found: set[str] = set()
    for unit in readers_of(path, graph):
        found |= hosts_running(graph, unit)
    return frozenset(found)


def decide(changed: Iterable[str], graph: RoleGraph) -> dict[str, list[str]]:
    """Return, for every host, the changed paths that affect it, in the order given.

    A host with an empty list is not affected. A path that some unit could use also affects the
    hosts that run an unresolved reference, whether or not the graph says any host reaches it:
    the scan cannot say what that reference runs.
    """
    deciding: dict[str, list[str]] = {host: [] for host in sorted(graph.hosts)}
    unsure = unsure_hosts(graph)
    for path in dict.fromkeys(changed):
        if not applies(path, graph):
            continue
        for host in hosts_for(path, graph) | unsure:
            deciding[host].append(path)
    return deciding


def text_edges(root: Path) -> dict[str, set[str]]:
    """Return ci_select's text edges: each unit, with the other units whose files name it.

    This is the part of ci_select.references the structured scan lacks (``../other``,
    ``roles/other``, ``branchleft.other`` in any file). The function behind the cache is called,
    so a tree that changes between two calls is read again.
    """
    return ci_select.text_references.__wrapped__(root)


def _climbs(unit: str, text: str) -> tuple[set[str], bool]:
    """Return the paths outside ansible/ that role_path or playbook_dir climbs to, and doubt.

    The second value is true when a climb leaves ``ansible/`` and names nothing the scan can
    read (a variable below it, or no name at all).
    """
    found: set[str] = set()
    doubt = False
    base_roles = unit.split("/")
    for match in CLIMB.finditer(text):
        ups = match.group(2).count("..")
        tail = match.group(3) or ""
        if match.group(1) == "role_path":
            bases = [base_roles]
        elif unit.endswith(".yml"):
            bases = [posixpath.dirname(unit).split("/")]
        else:
            bases = [PLAYBOOKS.split("/"), BOOTSTRAP.split("/")]
        for base in bases:
            reached = posixpath.normpath("/".join([*base[: max(len(base) - ups, 0)], tail]))
            if ups > len(base) or reached.startswith(("ansible/", "..")) or reached == "ansible":
                continue
            if not tail or reached == ".":
                doubt = True
            else:
                found.add(reached.rstrip("/."))
    if CLIMB_TEMPLATED.search(text) is not None:
        doubt = True
    return found, doubt


def runtime_reads(
    units: dict[str, list[tuple[str, str]]],
) -> tuple[dict[str, set[str]], set[str]]:
    """Return the paths outside ansible/ that the files a host applies read, and the doubtful units.

    A path is read when a unit's runtime file (not its docs, molecule or tests) names it as a
    literal (``hetzner/x``, ``mail/y``), joins it, or builds it from ``role_path`` or
    ``playbook_dir``. A unit whose runtime text climbs out of ``ansible/`` to something it does
    not name is doubtful, and build_graph treats it as reading everything outside ``ansible/``.
    """
    reads: dict[str, set[str]] = {}
    doubtful: set[str] = set()
    for unit, files in units.items():
        for _inner, text in files:
            code = ci_select.without_comments(text)
            tokens = ci_select.outside_reads(code)
            climbed, doubt = _climbs(unit, code)
            for token in tokens | climbed:
                reads.setdefault(token, set()).add(unit)
            if doubt:
                doubtful.add(unit)
    return reads, doubtful


def build_graph(root: Path) -> RoleGraph:
    """Read the role graph of the working tree at ``root``.

    The scan is a fresh ReleaseScan, so the shared cache ci_select keeps is not changed. Each
    playbook is a caller: its roles and includes of roles make edges like a role's own. The text
    edges of ci_select.references are added to every unit, and the same text form to every
    playbook.
    """
    scan = ReleaseScan(root)
    files = sorted((root / PLAYBOOKS).glob("*.yml"))
    files += sorted((root / PLAYBOOKS).rglob("*.yml"))
    files += sorted((root / "ansible").glob("*.yml"))
    scanned: dict[str, str] = {}
    for file in dict.fromkeys(files):
        relative = file.relative_to(root).as_posix()
        if not file.is_file() or relative in scanned:
            continue
        text = file.read_text(encoding="utf-8", errors="ignore")
        lines = ci_select.without_comments(text).splitlines()
        scan.texts[relative] = [(relative, lines)]
        scan.handlers[relative] = set()
        for number, line in enumerate(lines):
            scan.scan_line(relative, relative, lines, number, line)
        scanned[relative] = text
    hosts = frozenset(Path(relative).stem for relative in scanned if _top_level_playbook(relative))
    host_of: dict[str, str] = {}
    for relative in scanned:
        host = _playbook_host(relative, hosts)
        if host is not None:
            host_of[relative] = host
    shared = frozenset(relative for relative in scanned if relative not in host_of)
    runtime: dict[str, list[tuple[str, str]]] = {
        unit: unit_texts(root, unit) for unit in scan.paths
    }
    for relative, text in scanned.items():
        runtime[relative] = [("", text)]
    unsure = unresolved_units(scan, scanned)
    for unit, texts in runtime.items():
        if any(TEMPLATED_UNIT.search(ci_select.without_comments(text)) for _, text in texts):
            unsure.add(unit)
    outside, doubtful = runtime_reads(runtime)
    unsure |= doubtful
    for unit in doubtful:
        outside.setdefault(WHOLE_REPOSITORY, set()).add(unit)
    tested_reads = ci_select.reads_by_path.__wrapped__(root)
    reads: dict[str, set[str]] = {read: set(units) for read, units in tested_reads.items()}
    for read, units in outside.items():
        reads.setdefault(read, set()).update(units)
    tool_refs: dict[str, frozenset[str]] = {}
    tool_whole: set[str] = set()
    for unit, texts in runtime.items():
        names, whole = unit_tool_refs(texts)
        if names:
            tool_refs[unit] = names
        if whole:
            tool_whole.add(unit)
    return RoleGraph(
        hosts=hosts,
        units=frozenset(scan.paths),
        host_of=host_of,
        shared=shared,
        runs_of=call_edges(scan, root, scanned),
        reads={read: frozenset(units) for read, units in reads.items()},
        unsure=frozenset(unsure),
        tool_refs=tool_refs,
        tool_whole=frozenset(tool_whole),
        tool_uses=tool_uses(root),
    )


def call_edges(scan: ReleaseScan, root: Path, scanned: dict[str, str]) -> dict[str, frozenset[str]]:
    """Return each unit with the units and playbooks that call it or name it in a file.

    These are the scan's edges, the text edges ci_select.references adds (the same rule the shard
    picker uses, so the two selections agree), and the same text form read in each playbook.
    """
    joined: dict[str, set[str]] = {callee: set(callers) for callee, callers in scan.edges.items()}
    for callee, callers in text_edges(root).items():
        joined.setdefault(callee, set()).update(callers)
    for relative, text in scanned.items():
        code = ci_select.without_comments(text)
        for name, targets in scan.by_name.items():
            if named_in_text(name, code):
                for target in targets:
                    joined.setdefault(target, set()).add(relative)
    return {callee: frozenset(callers) for callee, callers in joined.items() if callers}


def named_in_text(name: str, text: str) -> bool:
    """Return whether ``text`` names the unit ``name`` in the form ci_select.text_references reads.

    ``branchleft.name``, ``../name``, ``roles/name`` and ``patterns/name``, not followed by more
    of a name. The form is ci_select's; a test holds the two to the same answer.
    """
    pattern = r"(?:branchleft\.|\.\./|roles/|patterns/)" + re.escape(name) + r"(?![A-Za-z0-9_])"
    return re.search(pattern, text) is not None


def unresolved_units(scan: ReleaseScan, scanned: dict[str, str]) -> set[str]:
    """Return the units (or playbook files) that hold a reference the scan cannot resolve.

    A reference in a unit's molecule or tests is left out: no host applies those files. A
    reference that no unit or playbook holds makes every host unsure.
    """
    unsure: set[str] = set()
    for where, _text in scan.unresolved:
        source = where.rsplit(":", 1)[0]
        parts = source.split("/")
        if len(parts) >= 4 and parts[1] in ("roles", "patterns") and parts[3] in NO_HOST_INNER:
            continue
        owner = scan.owner(source)
        if owner is not None:
            unsure.add(owner)
        elif source in scanned:
            unsure.add(source)
        else:
            unsure.add(UNSURE_ALL)
    return unsure


def unit_texts(root: Path, unit: str) -> list[tuple[str, str]]:
    """Return each file of a role or pattern a host can apply, as its path in the unit and text.

    Not its docs, molecule or tests, and not a symlink (the scan reads those).
    """
    base = root / unit
    found: list[tuple[str, str]] = []
    for file in sorted(base.rglob("*")):
        if not file.is_file() or file.is_symlink() or file.suffix == ".md":
            continue
        inner = file.relative_to(base).as_posix()
        if inner.split("/")[0] in NO_HOST_INNER:
            continue
        found.append((inner, file.read_text(encoding="utf-8", errors="ignore")))
    return found


def code_of(text: str) -> str:
    """Return a file's text without its full-line comments (a line that starts with ``#``).

    A path named only in such a comment is prose, not a reference a host applies. A ``#!`` line
    is kept, as it names a program. An inline comment is kept: a path in one is treated as a
    reference, which errs towards naming more.
    """
    return "\n".join(
        line
        for line in text.splitlines()
        if not line.lstrip().startswith("#") or line.lstrip().startswith("#!")
    )


def tool_uses(root: Path) -> dict[str, frozenset[str]]:
    """Map each file under ansible/tools/ to the other files there that its text names.

    A file is named by a ``tools/`` path to it or to a directory holding it, or, for a Python
    file, by an ``import`` or ``from`` of its module. A program run by its bare name is not
    followed (a documented limit). Documents and ``test_*`` files are left out: no unit
    applies them. A program one applied tool runs from another is then reached from that other.
    """
    base = root / TOOLS
    found: dict[str, str] = {}
    for file in sorted(base.rglob("*")):
        relative = file.relative_to(base).as_posix()
        if not file.is_file() or file.is_symlink() or file.suffix == ".md":
            continue
        if file.name.startswith("test_") or "fixtures" in relative.split("/"):
            continue
        found[relative] = code_of(file.read_text(encoding="utf-8", errors="ignore"))
    uses: dict[str, frozenset[str]] = {}
    for user, text in found.items():
        imported = set(IMPORT.findall(text))
        pathed = {match.group(1).rstrip(".") for match in TOOL_NAME.finditer(text)}
        named = {
            other
            for other in found
            if other != user
            and (
                (other.endswith(".py") and other[: -len(".py")] in imported)
                or any(other == ref or other.startswith(ref + "/") for ref in pathed)
            )
        }
        if named:
            uses[user] = frozenset(named)
    return uses


def unit_tool_refs(files: Sequence[tuple[str, str]]) -> tuple[frozenset[str], bool]:
    """Return the paths under ansible/tools/ a unit names, and whether it names the whole directory.

    ``files`` holds each file's path in the unit and its text. The directory counts as named as a
    whole by a bare ``tools`` (a closing quote, a space, ``&&``, ``;``, ``cd tools``), by a name
    below ``tools/`` that is templated or partial, or by a variable with ``tools`` as a word in
    its name, unless that variable is defined in the unit's ``vars/`` with a value that names no
    tools path (a default or any other place can be overridden, so does not count).
    """
    names: set[str] = set()
    whole = False
    texts = [(inner, code_of(text)) for inner, text in files]
    for _inner, text in texts:
        names |= {match.group(1).rstrip(".") for match in TOOL_NAME.finditer(text)}
        whole = whole or TOOL_WHOLE.search(text) is not None
        whole = whole or TOOL_PARTIAL.search(text) is not None
    fixed = "\n".join(text for inner, text in texts if inner.startswith("vars/"))
    joined = "\n".join(text for _inner, text in texts)
    for braces in TOOL_VARIABLE.finditer(joined):
        for ident in IDENTIFIER.findall(braces.group(1)):
            if TOOL_WORD.search(ident) and not _static_value(ident, fixed):
                whole = True
    return frozenset(names), whole


def _static_value(name: str, text: str) -> bool:
    """Return whether ``name`` is defined in ``text`` with a value that names no tools path.

    The value is the rest of the defining line and the more indented lines under it.
    """
    found = re.search(rf"^( *){re.escape(name)}\s*:(.*)$", text, re.MULTILINE)
    if found is None:
        return False
    indent = len(found.group(1))
    value = [found.group(2)]
    for line in text[found.end() :].splitlines()[1:]:
        if line.strip() and len(line) - len(line.lstrip(" ")) <= indent:
            break
        value.append(line)
    body = "\n".join(value)
    return not (
        TOOL_NAME.search(body)
        or TOOL_WHOLE.search(body)
        or TOOL_PARTIAL.search(body)
        or TOOL_WORD.search(body)
    )


def _top_level_playbook(relative: str) -> bool:
    """Return whether a file is one host's top-level playbook, ansible/playbooks/HOST.yml."""
    return relative.startswith(PLAYBOOKS + "/") and "/" not in relative[len(PLAYBOOKS) + 1 :]


def _playbook_host(relative: str, hosts: frozenset[str]) -> str | None:
    """Return the host a scanned file belongs to, or None when it is shared."""
    if _top_level_playbook(relative) or relative.startswith(BOOTSTRAP + "/"):
        stem = Path(relative).stem
        if stem in hosts and relative.count("/") <= BOOTSTRAP.count("/") + 1:
            return stem
    return None


def host_tag_parts(name: str) -> tuple[str, date, int] | None:
    """Return the host, the day and the number of a host release tag, or None for any other name.

    The form is HOST_TAG, held whole. On top of it the day must exist and the number must be
    written from 1 with no leading zero, so one release has one name. This is the one reading of
    a host tag: the readers here and the program that cuts tags both use it.
    """
    if HOST_TAG.fullmatch(name) is None:
        return None
    host, _, version = name.partition("/")
    year, month, day, number = version.split(".")
    try:
        parts = (host, date(int(year), int(month), int(day)), int(number))
    except ValueError:
        return None
    return parts if number == str(parts[2]) and parts[2] >= 1 else None


def warn(message: str) -> None:
    """Print a warning to standard error; it does not change the answer."""
    print(f"release_select: warning: {message}", file=sys.stderr)


def require_tree_at(root: Path, newer: str) -> None:
    """Refuse unless the working tree the graph is read from is ``newer`` and has no changes.

    Raises:
        SelectionError: HEAD is another commit, or the tree differs from it.
    """
    try:
        head = delivery_select.git(root, "rev-parse", "HEAD").decode("ascii").strip()
        status = delivery_select.git(root, "status", "--porcelain", "--untracked-files=all")
    except delivery_select.SelectionError as error:
        raise SelectionError(str(error)) from error
    if head != newer:
        message = (
            f"the working tree is at {head[:12]}, not at {newer[:12]}: the role graph is read "
            "from the tree, so check out the newer commit first"
        )
        raise SelectionError(message)
    if status.strip():
        message = (
            f"the working tree at {newer[:12]} has changes or untracked files: the role graph "
            "is read from the tree, so use a clean checkout of the newer commit"
        )
        raise SelectionError(message)


def git_answer(root: Path, older: str, newer: str) -> list[str]:
    """Return the files that differ between two commits of ``root``.

    Raises:
        SelectionError: either id is not a commit, a file name is not UTF-8, or git cannot diff.
    """
    for sha in (older, newer):
        if not delivery_select.is_commit(sha):
            message = f"{sha} is not a commit id"
            raise SelectionError(message)
    try:
        return delivery_select.changed_since(root, older, newer)
    except UnicodeDecodeError as error:
        message = f"a file name changed between {older[:12]} and {newer[:12]} is not UTF-8"
        raise SelectionError(message) from error
    except delivery_select.SelectionError as error:
        raise SelectionError(str(error)) from error


def history_of(root: Path, tip: str) -> list[str]:
    """Return ``tip`` and every commit it contains, each before the commits it contains.

    Raises:
        SelectionError: git cannot list the history.
    """
    try:
        listed = delivery_select.git(root, "rev-list", "--topo-order", tip)
    except delivery_select.SelectionError as error:
        raise SelectionError(str(error)) from error
    return listed.decode("ascii").split()


def tag_commits(root: Path, host: str) -> dict[str, str]:
    """Return each tag ``<host>/YYYY.MM.DD.N`` with its commit; any other name is left out.

    A tag of no commit is left out too. Both are warned about.

    Raises:
        SelectionError: git cannot list the tags, or a tag name is not UTF-8.
    """
    try:
        raw = delivery_select.git(
            root, "for-each-ref", f"--format={GIT_FORMAT}", f"{TAG_REF}{host}/"
        )
        lines = raw.decode("utf-8").splitlines()
    except UnicodeDecodeError as error:
        message = f"a tag name under {host}/ is not UTF-8"
        raise SelectionError(message) from error
    except delivery_select.SelectionError as error:
        raise SelectionError(str(error)) from error
    found: dict[str, str] = {}
    for line in lines:
        direct, direct_type, peeled, peeled_type, ref = line.split(" ", 4)
        name = ref.removeprefix(TAG_REF)
        if not name.startswith(f"{host}/") or host_tag_parts(name) is None:
            warn(f"ignoring tag {name}: it is not of the form {host}/YYYY.MM.DD.N")
        elif direct_type == "commit":
            found[name] = direct
        elif peeled_type == "commit":
            found[name] = peeled
        else:
            warn(f"ignoring tag {name}: it does not name a commit")
    return found


def newest_tag(root: Path, host: str, history: Sequence[str]) -> tuple[str | None, str]:
    """Return the commit of the host's newest usable tag, or None with the reason there is none.

    ``history`` is the commits the newer commit contains, each before the ones it contains. A
    tag whose commit is not among them is ignored, with a warning. The newest tag is the one
    whose commit contains all the others; tags on two commits neither of which contains the other
    give no answer. So does a newest-by-name tag (``--sort=version:refname``) that does not name
    that commit, as a rollback tag cut later on an older commit would not.

    Raises:
        SelectionError: git cannot list the tags or the history.
    """
    tags = tag_commits(root, host)
    if not tags:
        return None, f"no tag {host}/*"
    order = {commit: position for position, commit in enumerate(history)}
    usable: dict[str, str] = {}
    for name, commit in tags.items():
        if commit in order:
            usable[name] = commit
        else:
            warn(f"ignoring tag {name}: its commit {commit[:12]} is not an ancestor of the newer")
    if not usable:
        return None, f"no usable tag {host}/*"
    newest = min(usable.values(), key=lambda commit: order[commit])
    try:
        below = set(history_of(root, newest))
    except SelectionError:
        return None, f"cannot read the history below the newest tag of {host}/*"
    if any(commit not in below for commit in usable.values()):
        return None, f"tags {host}/* name commits that do not follow one another"
    try:
        by_name = (
            delivery_select.git(root, "tag", "--list", f"{host}/*", "--sort=version:refname")
            .decode("utf-8")
            .split()
        )
    except (UnicodeDecodeError, delivery_select.SelectionError) as error:
        message = f"cannot sort the tags {host}/*"
        raise SelectionError(message) from error
    last = [name for name in by_name if name in usable][-1]
    if usable[last] != newest:
        message = (
            f"tag {last} is the newest by name but names an older commit than another tag "
            f"of {host}/* (a rollback or a re-cut)"
        )
        return None, message
    return newest, ""


def affected_rows(root: Path, older: str, newer: str) -> list[Row]:
    """Return one row per host for the range ``older..newer``.

    Raises:
        SelectionError: an id is not a commit, the working tree is not the newer commit, or git
            or a file cannot be read.
    """
    paths = git_answer(root, older, newer)
    require_tree_at(root, newer)
    graph = build_graph(root)
    deciding = decide(paths, graph)
    return [_row(host, deciding[host]) for host in sorted(graph.hosts)]


def since_tag_rows(root: Path, newer: str) -> list[Row]:
    """Return one row per host, each from that host's newest tag to ``newer``.

    A host with no usable tag is affected, with the reason as its note.

    Raises:
        SelectionError: ``newer`` is not a commit id or the working tree is not that commit, or
            git cannot read the range.
    """
    if not delivery_select.is_commit(newer):
        message = f"{newer} is not a commit id"
        raise SelectionError(message)
    require_tree_at(root, newer)
    graph = build_graph(root)
    history = history_of(root, newer)
    rows: list[Row] = []
    for host in sorted(graph.hosts):
        base, reason = newest_tag(root, host, history)
        if base is None:
            rows.append(Row(host, affected=True, paths=(), note=reason))
            continue
        deciding = decide(git_answer(root, base, newer), graph)
        rows.append(_row(host, deciding[host]))
    return rows


def _row(host: str, paths: list[str]) -> Row:
    return Row(host, affected=bool(paths), paths=tuple(paths))


def render(rows: Sequence[Row]) -> str:
    """Return one line per host: the host, its verdict, and the paths that decided it."""
    lines: list[str] = []
    for row in rows:
        verdict = "affected" if row.affected else "unaffected"
        detail = ", ".join(row.paths[:SHOWN])
        if len(row.paths) > SHOWN:
            detail += f" (+{len(row.paths) - SHOWN} more)"
        if row.note:
            detail = row.note if not detail else f"{row.note}; {detail}"
        lines.append(f"{row.host} {verdict} {detail}".rstrip())
    return "\n".join(lines)


def main(argv: Sequence[str]) -> int:
    """Print the affected hosts for a range, or for each host's last release tag."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", maxsplit=1)[0])
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    commands = parser.add_subparsers(dest="command", required=True)
    span = commands.add_parser("affected", help="hosts affected between two commits")
    span.add_argument("older")
    span.add_argument("newer")
    tags = commands.add_parser("since-tags", help="hosts affected since each one's last tag")
    tags.add_argument("newer")
    args = parser.parse_args(argv)
    try:
        if args.command == "affected":
            rows = affected_rows(args.root, args.older, args.newer)
        else:
            rows = since_tag_rows(args.root, args.newer)
    except SelectionError as error:
        print(f"release_select: {error}", file=sys.stderr)
        return 2
    print(render(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
