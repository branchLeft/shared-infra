"""Name the hosts a range of commits affects, from the Ansible role graph.

The rules, and why each errs towards naming more hosts, are in ansible/checks/release_select.md.
The role graph is ci_select.RoleScan read over the working tree, with every top-level playbook
(and each bootstrap playbook) added as a caller. The classification itself is a pure function
over the changed paths and a RoleGraph, so it is tested without git.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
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
# How many paths are printed for each host.
SHOWN = 3
TOOLS = "ansible/tools"
# A path under ansible/tools/ named in a file: a literal, or one built from a role's path
# (such as '{{ role_path }}/../../tools/host_look.py'). The name is the part after "tools/".
TOOL_NAME = re.compile(r"(?<![\w.-])(?:ansible/)?tools/([\w@.+-]+(?:/[\w@.+-]+)*)")
# The directory named as a whole: "tools" or "tools/" closing a quoted string, or ending a line
# (prose such as "ansible/tools/ of the checkout" does not close one, so it is not a reference).
TOOL_WHOLE = re.compile(r"(?<=[/'\"])tools/?(?=['\"]|$)", re.MULTILINE)
# A variable in braces whose name has "tools" as a word, such as {{ tools_dir }}.
TOOL_VARIABLE = re.compile(r"\{\{([^}]*)\}\}")
TOOL_WORD = re.compile(r"(?<![A-Za-z0-9])tools(?![A-Za-z0-9])")
IDENTIFIER = re.compile(r"[A-Za-z_]\w*")


@dataclass(frozen=True)
class RoleGraph:
    """What the rules need to know about the repository, and nothing else.

    ``runs_of`` maps a unit (a role, a pattern, or a playbook) to the units that call it
    directly. ``host_of`` maps a playbook that belongs to one host to that host. A unit in
    ``shared`` is a playbook or task file no host owns: a role it calls runs on every host.
    ``reads`` maps a path outside ``ansible/`` to the units that read it. ``unsure`` lists the
    units holding a reference the scan cannot resolve.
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


@dataclass(frozen=True)
class Row:
    """One line of the answer: whether a host is affected, and the paths that decided it."""

    host: str
    affected: bool
    paths: tuple[str, ...]
    note: str = ""


class SelectionError(Exception):
    """A range or a graph cannot be read, so no answer is given."""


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


def hosts_for(path: str, graph: RoleGraph) -> frozenset[str]:
    """Return the hosts one changed path affects; an empty set means none.

    See release_select.md for each rule, in the order they are tried.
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
    names the directory as a whole (``tool_whole``). A file nothing names affects no host.
    """
    name = path[len(TOOLS) + 1 :]
    users = set(graph.tool_whole)
    for unit, names in graph.tool_refs.items():
        if any(name == ref or name.startswith(ref + "/") for ref in names):
            users.add(unit)
    found: set[str] = set()
    for unit in users:
        found |= hosts_running(graph, unit)
    return frozenset(found)


def _owned_by(host: str, graph: RoleGraph) -> frozenset[str]:
    """Return the one host a host-owned file names, or every host when the name is no host."""
    return frozenset({host}) if host in graph.hosts else graph.hosts


def _readers_hosts(path: str, graph: RoleGraph) -> frozenset[str]:
    """Return the hosts that run a unit reading a path outside ansible/, or none."""
    found: set[str] = set()
    for read, readers in graph.reads.items():
        if path == read or path.startswith(read + "/"):
            for unit in readers:
                found |= hosts_running(graph, unit)
    return frozenset(found)


def decide(changed: Iterable[str], graph: RoleGraph) -> dict[str, list[str]]:
    """Return, for every host, the changed paths that affect it, in the order given.

    A host with an empty list is not affected. A path that affects any host also affects the
    hosts that run an unresolved reference: the scan cannot say what that reference reads.
    """
    deciding: dict[str, list[str]] = {host: [] for host in sorted(graph.hosts)}
    unsure = unsure_hosts(graph)
    for path in dict.fromkeys(changed):
        hosts = hosts_for(path, graph)
        if not hosts:
            continue
        for host in hosts | unsure:
            deciding[host].append(path)
    return deciding


def build_graph(root: Path) -> RoleGraph:
    """Read the role graph of the working tree at ``root``.

    The scan is a fresh ci_select.RoleScan, so the shared cache ci_select keeps is not changed.
    Each playbook is a caller: its roles and includes of roles make edges like a role's own.
    """
    scan = ci_select.RoleScan(root)
    files = sorted((root / PLAYBOOKS).glob("*.yml"))
    files += sorted((root / PLAYBOOKS).rglob("*.yml"))
    files += sorted((root / "ansible").glob("*.yml"))
    scanned: dict[str, None] = {}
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
        scanned[relative] = None
    hosts = frozenset(Path(relative).stem for relative in scanned if _top_level_playbook(relative))
    host_of: dict[str, str] = {}
    for relative in scanned:
        host = _playbook_host(relative, hosts)
        if host is not None:
            host_of[relative] = host
    shared = frozenset(relative for relative in scanned if relative not in host_of)
    unsure: set[str] = set()
    for where, _text in scan.unresolved:
        source = where.rsplit(":", 1)[0]
        owner = scan.owner(source)
        if owner is not None:
            unsure.add(owner)
        elif source in scanned:
            unsure.add(source)
        else:
            unsure.add(UNSURE_ALL)
    runs_of = {callee: frozenset(callers) for callee, callers in scan.edges.items() if callers}
    tool_refs: dict[str, frozenset[str]] = {}
    tool_whole: set[str] = set()
    sources: dict[str, list[Path]] = {unit: unit_files(root, unit) for unit in scan.paths}
    for relative in scanned:
        sources[relative] = [root / relative]
    for unit, files in sources.items():
        texts = [code_of(file.read_text(encoding="utf-8", errors="ignore")) for file in files]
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
        runs_of=runs_of,
        reads={read: frozenset(units) for read, units in ci_select.reads_by_path(root).items()},
        unsure=frozenset(unsure),
        tool_refs=tool_refs,
        tool_whole=frozenset(tool_whole),
    )


def unit_files(root: Path, unit: str) -> list[Path]:
    """Return the files of a role or pattern a host can apply: not its docs, molecule or tests."""
    base = root / unit
    found: list[Path] = []
    for file in sorted(base.rglob("*")):
        if not file.is_file() or file.is_symlink() or file.suffix == ".md":
            continue
        inner = file.relative_to(base).parts
        if inner and inner[0] in NO_HOST_INNER:
            continue
        found.append(file)
    return found


def code_of(text: str) -> str:
    """Return a file's text without its full-line comments (a line that starts with ``#``).

    A path named only in such a comment is prose, not a reference a host applies. An inline
    comment is kept: a path in one is treated as a reference, which errs towards naming more.
    """
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def unit_tool_refs(texts: Sequence[str]) -> tuple[frozenset[str], bool]:
    """Return the paths under ansible/tools/ a unit names, and whether it names the whole directory.

    The directory counts as named as a whole by a bare ``tools`` string, or by a variable with
    ``tools`` as a word in its name, unless that variable is defined in the unit with a value that
    names no tools path (static, so it reaches none). A variable defined nowhere in the unit counts.
    """
    names: set[str] = set()
    whole = False
    for text in texts:
        names |= {match.group(1).rstrip(".") for match in TOOL_NAME.finditer(text)}
        whole = whole or TOOL_WHOLE.search(text) is not None
    joined = "\n".join(texts)
    for braces in TOOL_VARIABLE.finditer(joined):
        for ident in IDENTIFIER.findall(braces.group(1)):
            if TOOL_WORD.search(ident) and not _static_value(ident, joined):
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
    return not (TOOL_NAME.search(body) or TOOL_WHOLE.search(body) or TOOL_WORD.search(body))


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


def git_answer(root: Path, older: str, newer: str) -> list[str]:
    """Return the files that differ between two commits of ``root``.

    Raises:
        SelectionError: either id is not a commit, or git cannot diff them.
    """
    for sha in (older, newer):
        if not delivery_select.is_commit(sha):
            message = f"{sha} is not a commit id"
            raise SelectionError(message)
    try:
        return delivery_select.changed_since(root, older, newer)
    except delivery_select.SelectionError as error:
        raise SelectionError(str(error)) from error


def newest_tag(root: Path, host: str) -> str | None:
    """Return the commit of the newest tag ``<host>/*``, or None when the host has none.

    Raises:
        SelectionError: git cannot list the tags or resolve the newest one.
    """
    try:
        listed = delivery_select.git(root, "tag", "--list", f"{host}/*", "--sort=-creatordate")
        names = listed.decode("utf-8").split()
        if not names:
            return None
        return delivery_select.git(root, "rev-list", "-n", "1", names[0]).decode("ascii").strip()
    except delivery_select.SelectionError as error:
        raise SelectionError(str(error)) from error


def affected_rows(root: Path, older: str, newer: str) -> list[Row]:
    """Return one row per host for the range ``older..newer``."""
    graph = build_graph(root)
    deciding = decide(git_answer(root, older, newer), graph)
    return [_row(host, deciding[host]) for host in sorted(graph.hosts)]


def since_tag_rows(root: Path, newer: str) -> list[Row]:
    """Return one row per host, each from that host's newest tag to ``newer``.

    Raises:
        SelectionError: ``newer`` is not a commit id, or git cannot read the range.
    """
    graph = build_graph(root)
    if not delivery_select.is_commit(newer):
        message = f"{newer} is not a commit id"
        raise SelectionError(message)
    rows: list[Row] = []
    for host in sorted(graph.hosts):
        base = newest_tag(root, host)
        if base is None:
            rows.append(Row(host, affected=True, paths=(), note=f"no tag {host}/*"))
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
