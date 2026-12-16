"""Sort the change between two commits into empty, proof or unprovable, by one list.

See risk_class.md.
"""

from __future__ import annotations

import io
import json
import posixpath
import re
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType

import return_never
from return_never import NeverList, NeverListError

REPO_ROOT = Path(__file__).resolve().parents[2]
LIST_PATH = "ansible/checks/risk_class.json"
NEVER_PATH = return_never.NEVER_PATH
LIST_SCHEMA = 6
EMPTY = "empty"
PROOF = "proof"
UNPROVABLE = "unprovable"
SEVERITY = {EMPTY: 0, PROOF: 1, UNPROVABLE: 2}
ROLES_PREFIX = "ansible/roles/"
TOOLS_PREFIX = "ansible/tools/"
ROLE_NAME = re.compile(r"[a-z][a-z0-9_]*")
REVISION_ARGUMENT = re.compile(r"[^-\s\x00][^\s\x00]*")
# A reference into ansible/tools/: `tools` after a slash, then the path it names.
TOOLS_REFERENCE = re.compile(r"(?<=/)tools(?P<tail>/[^\s'\":`,)\]}]*)?(?=[\s'\":`,)\]}]|$)")
# A path-like token: at least one slash, not part of a longer word or a relative prefix.
RELATIVE_PREFIX = re.compile(r"^(?:\.\./|\./)+")
PATH_TOKEN = re.compile(r"(?<![A-Za-z0-9_.@-])([A-Za-z0-9_.@-]+(?:/[A-Za-z0-9_.@-]+)+)")
SCANNED_ROOTS = ("ansible/roles", "ansible/playbooks", "ansible/patterns")
SYMLINK_MODE = "120000"
MAX_LINK_HOPS = 16
PLAYBOOKS_PREFIX = "ansible/playbooks/"
INCLUDES_PREFIX = "ansible/playbooks/includes/"
HOST_NAME = re.compile(r"[a-z][a-z0-9]*\Z")
# Tooling files a role keeps at its top, which no host receives unless a file the host applies
# names them.
TOOLING_FILES = frozenset({"pyproject.toml"})
INCLUDE_KEYS = frozenset({"include_tasks", "import_tasks", "include_vars", "import_playbook"})
# Files at the top of a role that a host does not receive and that no task reads by name.
DOCUMENT_FILES = frozenset({"README.md"})
_OWN_SUBDIRS = "files|templates|vars|defaults|tasks|handlers|meta|library"
# A path inside one of the role's own subdirectories, written as `role_path`, `~` and a quoted
# literal with no `..`: it can only name the role's own files.
OWN_PATH = re.compile(
    r"\brole_path\s*~\s*(['\"])/(?:" + _OWN_SUBDIRS + r")/(?![^'\"]*\.\.)[^'\"{}]*\1"
)
# A path whose text names a file or directory below the role's path, or below a parent of it: the
# role's directory is not taken whole by it.
_BELOW_ROLE_PATH = r"(?:\.\./)*[\w{]"
# Any use of `role_path` that is not the start of a path the reach reader follows: `role_path`,
# then `}}/` or `~ '/`, then a literal path, which may start below a parent of the role (the
# reader reads path-like text, and `{{ role_path }}/../../tools/x` is a path to it). A bare
# `role_path`, or one put through a filter, an operator or an index, is not.
ROLE_PATH_UNFOLLOWED = re.compile(
    r"\brole_path\b(?!\s*\}\}/" + _BELOW_ROLE_PATH + r")(?!\s*~\s*['\"]/" + _BELOW_ROLE_PATH + ")"
)
# The start of a lookup of a file, a template, a glob or a first-found list, up to its second
# argument. What the second argument names is what the lookup reads.
# A quote may be written escaped (a lookup inside a double-quoted YAML or JSON string), and the
# plugin may be named in full, the community collection's file tree included.
LOOKUP_CALL = re.compile(
    r"\b(?:lookup|query|q)\s*\(\s*\\*(['\"])(?:ansible\.builtin\.|community\.general\.)?"
    r"(?:file|template|fileglob|first_found|filetree)\\*\1\s*,"
)
LITERAL_START = re.compile(r"\s*\\*(['\"])[^'\"{}\\]*\\*\1")
IDENTIFIER_START = re.compile(r"\s*([A-Za-z_]\w*)\s*(?:~.*)?\Z", re.DOTALL)
# A line that sets a name to a literal: a plain word or path, or a base variable and a literal path.
SETS_LITERAL = re.compile(
    r"^\s*[\"']?(?P<name>[A-Za-z_]\w*)[\"']?\s*:\s*[\"']?"
    r"(?:\{\{\s*(?:role_path|playbook_dir|inventory_dir)\s*\}\})?(?P<rest>[^\"'{}\n]+)[\"']?,?\s*$",
    re.MULTILINE,
)
# Text whose path the reach reader, which reads path-like text, cannot follow: another base
# variable put through a filter or an operator, a `..` or a `roles/` segment followed by a
# template, and an include or import whose file name is a template. A variable that holds a path
# is not flagged here: the text that sets it is read for the same forms. `role_path` and the
# lookups are a closed rule of their own (unresolved_paths).
UNRESOLVED_PATHS = (
    re.compile(r"\b(?:playbook_dir|inventory_dir)\b\s*[|~\[(+]"),
    re.compile(r"\.\./[^\s'\"]*\{\{"),
    re.compile(r"roles/[^\s'\"/]*\{\{"),
    re.compile(
        r"\b(?:include_tasks|import_tasks|include_vars|include_role|import_role|vars_files"
        r"|with_file|with_fileglob|with_filetree|with_first_found|first_found)\b[^#\n]*\{\{"
    ),
    re.compile(
        r"\b(?:include_tasks|import_tasks|include_vars)\s*:\s*\n\s*(?:file|_raw_params)\s*:"
        r"[^\n]*\{\{"
    ),
)
# Text by which a task could take a role's directory whole: the role's own path used any way but
# to name something below it, a directory sync, a pip install, a copy of `.` or `..`.
WHOLE_ROLE_READS = (
    re.compile(
        r"\brole_path\b(?!\s*\}\}/"
        + _BELOW_ROLE_PATH
        + r")(?!\s*~\s*['\"]/"
        + _BELOW_ROLE_PATH
        + ")"
    ),
    re.compile(r"\b(?:synchronize|pip)\s*:"),
    re.compile(r"\bsrc\s*:\s*['\"]?(?:\.{1,2}/?)+['\"]?\s*$", re.MULTILINE),
)


class ListError(ValueError):
    """The path list cannot be read or does not hold the shape this check needs."""


class GitError(RuntimeError):
    """Git refused a command, or a revision is not a commit."""


@dataclass(frozen=True)
class Prefix:
    """A path prefix, and the rule it stands for."""

    text: str
    rule: str


@dataclass(frozen=True)
class Rules:
    """The reviewed path list and the never-list, read into typed values."""

    never: NeverList
    proof_role_dirs: frozenset[str]
    installed_tools: frozenset[str]
    proof_prefixes: tuple[Prefix, ...]
    drop_prefixes: tuple[str, ...]
    drop_suffixes: tuple[str, ...]
    drop_directory_names: frozenset[str]
    drop_name_prefixes: tuple[str, ...]
    keep: frozenset[str]

    @property
    def never_roles(self) -> frozenset[str]:
        """The roles whose files are not provable unless the never-list says so."""
        return self.never.never_roles

    @property
    def never_prefixes(self) -> tuple[str, ...]:
        """The path prefixes that are never, in the order the never-list gives them."""
        return tuple(entry.prefix for entry in self.never.paths)


@dataclass(frozen=True)
class Finding:
    """One path that decides a class, with its class and the rule that matched it."""

    path: str
    rule: str
    cls: str


@dataclass(frozen=True)
class Verdict:
    """The class of a range (the most severe present), and the findings for its paths."""

    cls: str
    findings: tuple[Finding, ...]


@dataclass(frozen=True)
class ToolReference:
    """One place a role, playbook or pattern names a path in ansible/tools/."""

    file: str
    line: int
    target: str
    status: str


@dataclass(frozen=True)
class Link:
    """One tracked symlink, and the repository path it leads to (None when it leads nowhere)."""

    path: str
    target: str | None


@dataclass
class Outside:
    """What the tree says besides the changed paths: reads, symlinks and unexercisable modules."""

    targets: dict[str, tuple[str, str]] = field(default_factory=dict)
    scanned: dict[str, frozenset[str]] = field(default_factory=dict)
    links: tuple[Link, ...] = ()
    # Changed paths that a rule on their content refuses (kernel, database, stateful service).
    refusals: dict[str, str] = field(default_factory=dict)

    def lookup(self, path: str) -> tuple[str, str] | None:
        """Return the class and the reference that give ``path`` one, or None."""
        return _best(self.targets, path)


def _best(table: dict[str, tuple[str, str]], path: str) -> tuple[str, str] | None:
    """Return the most severe entry of ``table`` keyed by ``path`` or a directory above it."""
    found: tuple[str, str] | None = None
    pieces = path.split("/")
    for depth in range(len(pieces), 0, -1):
        hit = table.get("/".join(pieces[:depth]))
        if hit is not None and (found is None or SEVERITY[hit[0]] > SEVERITY[found[0]]):
            found = hit
    return found


NO_OUTSIDE = Outside()


def _strings(value: object, name: str) -> tuple[str, ...]:
    """Return ``value`` as a tuple of strings.

    Raises:
        ListError: ``value`` is not a list of strings.
    """
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        message = f"{name} must be a list of strings"
        raise ListError(message)
    return tuple(value)


def _tools(value: object, name: str) -> frozenset[str]:
    """Return the installed ansible/tools paths: non-empty, each one file under the tools dir.

    Raises:
        ListError: the list is empty or holds a path outside ansible/tools/.
    """
    paths = _strings(value, name)
    if not paths:
        message = f"{name} is empty"
        raise ListError(message)
    for path in paths:
        if not path.startswith(TOOLS_PREFIX) or ".." in path.split("/") or path.endswith("/"):
            message = f"{name} holds {path!r}, which is not a file under ansible/tools/"
            raise ListError(message)
    return frozenset(paths)


def _prefixes(value: object, name: str) -> tuple[Prefix, ...]:
    """Return a list of prefixes, each a path with a rule.

    Raises:
        ListError: an entry lacks a prefix or a rule, or the list is empty.
    """
    if not isinstance(value, list):
        message = f"{name} must be a list"
        raise ListError(message)
    found: list[Prefix] = []
    for entry in value:
        if not isinstance(entry, dict):
            message = f"{name} holds an entry that is not an object"
            raise ListError(message)
        text, rule = entry.get("prefix"), entry.get("rule")
        if not isinstance(text, str) or not isinstance(rule, str) or not text:
            message = f"{name} holds an entry without a prefix and a rule"
            raise ListError(message)
        found.append(Prefix(text, rule))
    if not found:
        message = f"{name} is empty"
        raise ListError(message)
    return tuple(found)


def _section(document: dict[str, object], name: str) -> dict[str, object]:
    """Return a named object of the list.

    Raises:
        ListError: the section is missing or not an object.
    """
    value = document.get(name)
    if not isinstance(value, dict):
        message = f"{name} must be an object"
        raise ListError(message)
    return {str(key): item for key, item in value.items()}


def load_rules(text: str, never_text: str) -> Rules:
    """Read the path list from its JSON text, and the never-list from its own.

    Raises:
        ListError: a text is empty, not JSON, or malformed in any part.
    """
    if not text.strip():
        message = "the list file is empty"
        raise ListError(message)
    try:
        document: object = json.loads(text)
    except json.JSONDecodeError as error:
        message = f"the list is not JSON: {error}"
        raise ListError(message) from error
    if not isinstance(document, dict):
        message = "the list is not a JSON object"
        raise ListError(message)
    if document.get("schema") != LIST_SCHEMA:
        message = f"the list has no schema {LIST_SCHEMA}"
        raise ListError(message)
    if document.get("never_list") != NEVER_PATH:
        message = f"the list does not point at {NEVER_PATH}"
        raise ListError(message)
    drop = _section(document, "not_host_reaching")
    try:
        never = return_never.load_never(never_text)
    except NeverListError as error:
        raise ListError(str(error)) from error
    return Rules(
        never=never,
        proof_role_dirs=frozenset(_strings(document.get("proof_role_dirs"), "proof_role_dirs")),
        installed_tools=_tools(document.get("installed_tools"), "installed_tools"),
        proof_prefixes=_prefixes(document.get("proof_prefixes"), "proof_prefixes"),
        drop_prefixes=_strings(drop.get("prefixes"), "not_host_reaching.prefixes"),
        drop_suffixes=_strings(drop.get("suffixes"), "not_host_reaching.suffixes"),
        drop_directory_names=frozenset(
            _strings(drop.get("directory_names"), "not_host_reaching.directory_names")
        ),
        drop_name_prefixes=_strings(drop.get("name_prefixes"), "not_host_reaching.name_prefixes"),
        keep=frozenset(_strings(drop.get("keep"), "not_host_reaching.keep")),
    )


def _well_formed(path: str) -> bool:
    """Return whether ``path`` is a relative, normalised repository path."""
    if not path or path.startswith("/") or "\\" in path or path.endswith("/"):
        return False
    return all(part not in ("", ".", "..") for part in path.split("/"))


def host_reaching(path: str, rules: Rules) -> bool:
    """Return whether ``path`` can reach a host; the not-host-reaching kinds say when not.

    A malformed path, every kind the list keeps, and anything inside a role's payload (its
    files, templates, defaults, vars, tasks, handlers, meta or library) always counts: a
    directory copied to a host carries its notes and test-named files with it.
    """
    if not _well_formed(path) or path in rules.keep or path in rules.installed_tools:
        return True
    if path.startswith(rules.drop_prefixes):
        return False
    if _in_payload(path, rules):
        return True
    if path.endswith(rules.drop_suffixes):
        return False
    if rules.drop_directory_names & set(path.split("/")[:-1]):
        return False
    return not path.split("/")[-1].startswith(rules.drop_name_prefixes)


def _in_payload(path: str, rules: Rules) -> bool:
    """Return whether ``path`` is a file under a payload directory of a role."""
    parts = path.split("/")
    return path.startswith(ROLES_PREFIX) and len(parts) >= 5 and parts[3] in rules.proof_role_dirs


def _role_of(path: str) -> tuple[str, str]:
    """Return the role and the kind of a path under ansible/roles/ (``kind`` may be empty)."""
    parts = path[len(ROLES_PREFIX) :].split("/")
    return parts[0], parts[1] if len(parts) > 2 else ""


def _finding(path: str, rules: Rules, older_roles: frozenset[str], outside: Outside) -> Finding:
    """Return the class of one host-reaching path, and the rule that gave it."""
    if not _well_formed(path):
        return Finding(path, "malformed path", UNPROVABLE)
    never_path = return_never.never_prefix(path, rules.never.paths)
    if never_path is not None:
        return Finding(path, never_path.why, UNPROVABLE)
    if path in rules.installed_tools:
        return Finding(path, "installed on a host, from ansible/tools", PROOF)
    for prefix in rules.proof_prefixes:
        if path.startswith(prefix.text):
            return Finding(path, prefix.rule, PROOF)
    if path.startswith(ROLES_PREFIX):
        if path.count("/") < 4:
            return Finding(path, "a file at the top of a role directory", UNPROVABLE)
        role, kind = _role_of(path)
        entry = rules.never.roles.get(role)
        if entry is not None:
            why = return_never.file_is_never(entry, "/".join(path.split("/")[3:]))
            if why is not None:
                return Finding(path, why, UNPROVABLE)
        if role in outside.scanned:
            used = ", ".join(sorted(outside.scanned[role]))
            return Finding(
                path, f"role {role} uses {used}, which a container cannot exercise", UNPROVABLE
            )
        if path in outside.refusals:
            return Finding(path, outside.refusals[path], UNPROVABLE)
        if role not in older_roles:
            return Finding(path, f"new role {role}", PROOF)
        if kind in rules.proof_role_dirs:
            return Finding(path, f"{kind} changed in role {role}, not on the list", PROOF)
        return Finding(path, f"role {role} changes {kind}, of no known kind", UNPROVABLE)
    if path.startswith("ansible/"):
        return Finding(path, "path inside ansible/ of no known kind", UNPROVABLE)
    hit = outside.lookup(path)
    if hit is None:
        return Finding(path, "not read by any role or playbook under ansible/", EMPTY)
    return Finding(path, f"read by {hit[1]}", hit[0])


def verdict(
    paths: Sequence[str],
    rules: Rules,
    older_roles: frozenset[str],
    outside: Outside = NO_OUTSIDE,
) -> Verdict:
    """Return the class of ``paths``: the most severe class any host-reaching path has.

    A range whose every path is dropped, or is outside ansible/ and read by nothing under
    it, is empty. A rename arrives as its old and new path, and a deletion as its path. A path
    a role delivers through a symlink takes the class of the role that holds the link, and a
    symlink that resolves to nothing is unprovable.
    """
    held = _held_targets(rules, older_roles, outside)
    found: list[Finding] = []
    for path in paths:
        linked = _best(held, path)
        if linked is None and not host_reaching(path, rules):
            continue
        if host_reaching(path, rules):
            finding = _finding(path, rules, older_roles, outside)
        else:
            finding = Finding(path, "not host-reaching by name", EMPTY)
        if linked is not None and SEVERITY[linked[0]] > SEVERITY[finding.cls]:
            finding = Finding(path, linked[1], linked[0])
        found.append(finding)
    found.extend(
        Finding(link.path, "a symlink whose target cannot be resolved", UNPROVABLE)
        for link in outside.links
        if link.target is None and host_reaching(link.path, rules)
    )
    if not found:
        return Verdict(EMPTY, ())
    worst = max((finding.cls for finding in found), key=SEVERITY.__getitem__)
    return Verdict(worst, tuple(found))


def _held_targets(
    rules: Rules, older_roles: frozenset[str], outside: Outside
) -> dict[str, tuple[str, str]]:
    """Return, per resolved link target, the most severe class of the links that deliver it.

    The class is the one a change to the link's own path has: the role that holds the link.
    A link that is itself not host-reaching delivers nothing. A link into a directory makes
    every path under that directory a target.
    """
    held: dict[str, tuple[str, str]] = {}
    for link in outside.links:
        if link.target is None or not host_reaching(link.path, rules):
            continue
        holder = _finding(link.path, rules, older_roles, outside)
        known = held.get(link.target)
        if holder.cls != EMPTY and (known is None or SEVERITY[holder.cls] > SEVERITY[known[0]]):
            held[link.target] = (
                holder.cls,
                f"delivered through the link {link.path} ({holder.rule})",
            )
    return held


def classify(paths: Sequence[str], rules: Rules, older_roles: frozenset[str]) -> list[Finding]:
    """Return the findings of the paths that are not empty, for callers that want them."""
    return [f for f in verdict(paths, rules, older_roles).findings if f.cls != EMPTY]


def container_users(root: Path) -> dict[str, frozenset[str]]:
    """Return, per role, the modules and commands its tasks use that a container cannot run.

    The scan reads the tasks and handlers of each role, skipping comment lines. A command is
    flagged by its first word when the module is command or shell.
    """
    found: dict[str, set[str]] = {}
    for base in sorted((root / "ansible" / "roles").glob("*")):
        for path in sorted((base / "tasks").rglob("*.y*ml")) + sorted(
            (base / "handlers").rglob("*.y*ml")
        ):
            kernel, _database = return_never.scan_task_text(
                path.read_text(encoding="utf-8", errors="replace")
            )
            if kernel:
                found.setdefault(base.name, set()).update(kernel)
    return {role: frozenset(names) for role, names in found.items()}


def unlisted_container_users(root: Path, rules: Rules) -> list[str]:
    """Return one line per role that uses a container-unexercisable module and is not listed."""
    problems: list[str] = []
    for role, names in sorted(container_users(root).items()):
        if role not in rules.never_roles:
            problems.append(f"{role} uses {', '.join(sorted(names))} and is not on the list")
    return problems


def _site_class(relative: str, rules: Rules, scanned: Iterable[str]) -> str:
    """Return the class a reference made by ``relative`` gives its path.

    A file the never-list refuses, or one under a role that uses a module a container cannot
    exercise, is unprovable; any other read is proof.
    """
    if relative.startswith(ROLES_PREFIX):
        role = _role_of(relative)[0]
        if role in set(scanned):
            return UNPROVABLE
        entry = rules.never.roles.get(role)
        if (
            entry is not None
            and return_never.file_is_never(entry, "/".join(relative.split("/")[3:])) is not None
        ):
            return UNPROVABLE
    return PROOF


def build_outside(
    root: Path,
    rules: Rules,
    repo_files: frozenset[str],
    older_roles: frozenset[str],
    scan_roots: Sequence[Path] = (),
    applied_roles: frozenset[str] | None = None,
) -> Outside:
    """Read ``root`` for what the changed paths are judged against.

    Every role, playbook and pattern is read for references outside ansible/: a token that
    names a file or directory of the repository is a reference, classed by the file that makes
    it. Every role's tasks are scanned for modules a container cannot exercise, in ``root`` and
    in each of ``scan_roots``, so a role the list does not name is still found. With
    ``applied_roles``, the files of a role outside that set are not read for references: a host
    that does not apply the role does not read what it names.
    """
    outside = Outside()
    for scan_root in (root, *scan_roots):
        for role, names in container_users(scan_root).items():
            outside.scanned[role] = outside.scanned.get(role, frozenset()) | names
    dirs = {"/".join(p.split("/")[:d]) for p in repo_files for d in range(1, p.count("/") + 1)}
    for top in SCANNED_ROOTS:
        base = root / top
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            relative = path.relative_to(root).as_posix()
            if not path.is_file() or not host_reaching(relative, rules):
                continue
            if (
                applied_roles is not None
                and relative.startswith(ROLES_PREFIX)
                and relative.split("/")[2] not in applied_roles
            ):
                continue
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            for number, line in enumerate(lines):
                if line.lstrip().startswith("#"):
                    continue
                for match in PATH_TOKEN.finditer(line):
                    token = RELATIVE_PREFIX.sub("", match[1])
                    if token.startswith("ansible/"):
                        continue
                    if token in repo_files or token in dirs:
                        if not host_reaching(token, rules) and token not in dirs:
                            continue
                        site = f"{relative}:{number + 1}"
                        cls = _site_class(relative, rules, outside.scanned)
                        known = outside.targets.get(token)
                        if known is None or SEVERITY[cls] > SEVERITY[known[0]]:
                            outside.targets[token] = (cls, site)
    return outside


def tool_references(root: Path, rules: Rules) -> list[ToolReference]:
    """Return every reference into ansible/tools/ that a host-reaching file makes.

    A file is read as a role or playbook reads it: comments, docs, molecule scenarios, tests
    and the other not-host-reaching kinds are skipped by the same rules as the classifier.
    """
    found: list[ToolReference] = []
    for top in SCANNED_ROOTS:
        base = root / top
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            relative = path.relative_to(root).as_posix()
            if not path.is_file() or not host_reaching(relative, rules):
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for number, line in enumerate(text.splitlines(), 1):
                if line.lstrip().startswith("#"):
                    continue
                for match in TOOLS_REFERENCE.finditer(line):
                    found.append(_resolve_tool(root, relative, number, match["tail"] or ""))
    return found


def _resolve_tool(root: Path, file: str, line: int, tail: str) -> ToolReference:
    """Say what a reference's tail names: a file, a directory, or nothing resolvable."""
    rel = tail[1:] if tail.startswith("/") else tail
    target = f"{TOOLS_PREFIX}{rel}"
    if not rel or rel.endswith("/"):
        return ToolReference(file, line, TOOLS_PREFIX, "directory")
    if "{{" in rel or "{%" in rel or "$" in rel or ".." in rel.split("/"):
        return ToolReference(file, line, target, "unresolvable")
    path = root / TOOLS_PREFIX / rel
    if path.is_file():
        return ToolReference(file, line, target, "file")
    if path.is_dir():
        return ToolReference(file, line, target, "directory")
    return ToolReference(file, line, target, "unresolvable")


def tool_reference_problems(root: Path, rules: Rules) -> list[str]:
    """Return one line per reference into ansible/tools/ that the list does not cover.

    A reference to a directory is covered only when the directory is below ansible/tools/ itself,
    holds at least one file, and every entry in it, at any depth, is a regular file on the list.
    Ansible/tools/ itself, and a link anywhere in the directory, are never covered.
    """
    problems: list[str] = []
    for ref in tool_references(root, rules):
        if ref.status == "directory":
            problems.extend(_directory_problems(root, ref, rules))
        elif ref.status != "file":
            problems.append(f"{ref.file}:{ref.line}: {ref.status} reference to {ref.target}")
        elif ref.target not in rules.installed_tools:
            problems.append(
                f"{ref.file}:{ref.line}: {ref.target} is read on a host, not on the list"
            )
    return problems


def _directory_problems(root: Path, ref: ToolReference, rules: Rules) -> list[str]:
    """Return what keeps a reference to a directory from being covered by the list, one line each.

    An empty result means every file in the directory is on the list. A file on a host that is
    not listed is named, so the problem names the file to add.
    """
    name = ref.target.rstrip("/")
    whole = f"{ref.file}:{ref.line}: directory reference to {ref.target}"
    if name == TOOLS_PREFIX.rstrip("/") or not name.startswith(TOOLS_PREFIX):
        return [f"{whole}, which is not a directory of ansible/tools/ that the list can take whole"]
    base = root / name
    if not base.is_dir() or base.is_symlink():
        return [f"{whole}, which is not a directory"]
    entries = sorted(base.rglob("*"))
    if not any(not path.is_dir() or path.is_symlink() for path in entries):
        return [f"{whole}, which holds no file"]
    problems: list[str] = []
    for path in entries:
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            problems.append(f"{ref.file}:{ref.line}: {relative} is a link in the directory")
        elif not path.is_dir() and relative not in rules.installed_tools:
            problems.append(f"{ref.file}:{ref.line}: {relative} is read on a host, not on the list")
    return problems


def _git(repo: Path, *args: str) -> bytes:
    """Run git in ``repo`` and return its stdout.

    Raises:
        GitError: git could not run or refused the command.
    """
    try:
        done = subprocess.run(  # noqa: S603 - fixed git subcommands, revisions checked first
            ["git", "-C", str(repo), *args],  # noqa: S607 - git from PATH, as every check here
            capture_output=True,
            check=False,
        )
    except OSError as error:
        raise GitError(str(error)) from error
    if done.returncode != 0:
        raise GitError(done.stderr.decode("utf-8", "replace").strip() or "git failed")
    return done.stdout


def _commit(repo: Path, revision: str) -> str:
    """Return the full id of the commit ``revision`` names."""
    out = _git(repo, "rev-parse", "--verify", "--quiet", f"{revision}^{{commit}}")
    return out.decode("ascii").strip()


def _changed(repo: Path, older: str, newer: str) -> list[str]:
    """Return every path the range changes; renames are split into delete and add."""
    out = _git(repo, "diff", "--no-renames", "--no-ext-diff", "--name-only", "-z", older, newer)
    return [part.decode("utf-8") for part in out.split(b"\0") if part]


def _older_roles(repo: Path, older: str) -> frozenset[str]:
    """Return the role directories that exist at ``older``."""
    out = _git(repo, "ls-tree", "-r", "--name-only", "-z", older, "--", "ansible/roles")
    names = {part.decode("utf-8").split("/")[2] for part in out.split(b"\0") if part}
    return frozenset(name for name in names if ROLE_NAME.fullmatch(name))


def _tree(repo: Path, commit: str) -> list[tuple[str, str, str]]:
    """Return the mode, object id and path of every entry the commit tracks."""
    out = _git(repo, "ls-tree", "-r", "-z", "--full-tree", commit)
    entries: list[tuple[str, str, str]] = []
    for part in out.split(b"\0"):
        if part:
            meta, _, name = part.decode("utf-8").partition("\t")
            mode, _kind, sha = meta.split(" ")
            entries.append((mode, sha, name))
    return entries


def _repo_files(repo: Path, commit: str) -> frozenset[str]:
    """Return every file path the commit tracks."""
    return frozenset(name for _mode, _sha, name in _tree(repo, commit))


def _resolve_link(
    path: str, texts: dict[str, str], known: frozenset[str], dirs: frozenset[str]
) -> str | None:
    """Return the repository path the symlink ``path`` leads to, or None.

    Links are followed whether the link is the path itself or a directory above it. A target
    that is absolute, leaves the repository, loops, or names nothing the commit tracks is None.
    """
    current = path
    for _ in range(MAX_LINK_HOPS):
        pieces = current.split("/")
        hop = next(
            (
                "/".join(pieces[:depth])
                for depth in range(len(pieces), 0, -1)
                if "/".join(pieces[:depth]) in texts
            ),
            None,
        )
        if hop is None:
            return current if current in known or current in dirs else None
        text = texts[hop]
        if not text or text.startswith("/") or "\\" in text or "\0" in text:
            return None
        joined = posixpath.normpath(
            posixpath.join(posixpath.dirname(hop), text) + current[len(hop) :]
        )
        if joined == "." or joined == ".." or joined.startswith("../"):
            return None
        current = joined
    return None


def read_links(repo: Path, commit: str) -> tuple[Link, ...]:
    """Return every symlink the commit tracks, read from git's tree and resolved.

    A link is a tree entry of mode 120000 whose blob is the target text; the working tree is
    never read, so a link is found even where a snapshot would show it dangling.

    Raises:
        GitError: git could not list the tree or read a link.
    """
    entries = _tree(repo, commit)
    known = frozenset(name for _mode, _sha, name in entries)
    dirs = frozenset("/".join(p.split("/")[:d]) for p in known for d in range(1, p.count("/") + 1))
    texts: dict[str, str] = {}
    for mode, sha, name in entries:
        if mode == SYMLINK_MODE:
            texts[name] = _git(repo, "cat-file", "blob", sha).decode("utf-8", "replace")
    return tuple(Link(name, _resolve_link(name, texts, known, dirs)) for name in sorted(texts))


def _extract_ansible(repo: Path, commit: str, into: Path) -> None:
    """Unpack the commit's ansible/ tree into ``into``.

    Raises:
        GitError: git could not archive the tree.
    """
    archive = _git(repo, "archive", "--format=tar", commit, "--", "ansible")
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(into, filter="data")


def _list_text(repo: Path) -> tuple[str, str]:
    """Return the reviewed path list and the never-list from the checkout that runs the check.

    Raises:
        OSError: a list cannot be read.
    """
    return (
        (repo / LIST_PATH).read_text(encoding="utf-8"),
        (repo / NEVER_PATH).read_text(encoding="utf-8"),
    )


def _blob(repo: Path, commit: str, path: str) -> str | None:
    """Return the text of ``path`` at ``commit``, or None when the commit does not track it."""
    try:
        return _git(repo, "show", f"{commit}:{path}").decode("utf-8", "replace")
    except GitError:
        return None


def content_refusals(
    repo: Path, older: str, newer: str, paths: Sequence[str], rules: Rules
) -> dict[str, str]:
    """Return, per changed file of a role, why a rule on its content refuses it.

    The kernel and database rule reads every changed task file of a role, listed or not; the
    stateful-service rule reads the Compose files of a role the never-list has an entry for. A
    file is read at both commits, so a deleted or a new file is judged by the one it has.
    """
    found: dict[str, str] = {}
    for path in paths:
        if not path.startswith(ROLES_PREFIX) or path.count("/") < 4:
            continue
        role = _role_of(path)[0]
        relative = "/".join(path.split("/")[3:])
        entry = rules.never.roles.get(role)
        if not (
            return_never.is_task_file(relative)
            or return_never.is_meta_file(relative)
            or (entry is not None and return_never.is_compose_file(relative))
        ):
            continue
        why = return_never.file_reason(
            entry, relative, _blob(repo, older, path), _blob(repo, newer, path)
        )
        if why is not None:
            found[path] = why
    return found


def trailer_findings(repo: Path, older: str, newer: str, rules: Rules) -> list[Finding]:
    """Return a finding when a commit of the range carries the never trailer.

    The trailer can only make the range stricter: a range with none is judged as before.
    """
    found: list[Finding] = []
    name = f"{older[:12]}..{newer[:12]}"
    sha = return_never.range_trailer(repo, older, newer, rules.never.trailer)
    if sha is not None:
        found.append(
            Finding(
                name, f"commit {sha[:12]} carries the trailer {rules.never.trailer}", UNPROVABLE
            )
        )
    odd = return_never.range_trailer(repo, older, newer, rules.never.trailer, malformed=True)
    if odd is not None:
        found.append(
            Finding(
                name,
                f"commit {odd[:12]} has a line that is not exactly the trailer "
                f"{rules.never.trailer}, and is read as it",
                UNPROVABLE,
            )
        )
    return found


def _with(found: Verdict, extra: Sequence[Finding]) -> Verdict:
    """Return ``found`` with ``extra`` findings added, and the class the worst of all."""
    if not extra:
        return found
    findings = (*found.findings, *extra)
    return Verdict(max((f.cls for f in findings), key=SEVERITY.__getitem__), findings)


def decide(repo: Path, older_rev: str, newer_rev: str) -> Verdict:
    """Return the verdict for the range, with the newer commit's tree as the reference source.

    Raises:
        GitError: a revision is not a commit, or git failed.
    """
    older = _commit(repo, older_rev)
    newer = _commit(repo, newer_rev)
    try:
        rules = load_rules(*_list_text(repo))
    except (ListError, OSError, UnicodeDecodeError) as error:
        return Verdict(UNPROVABLE, (Finding(LIST_PATH, f"unreadable list: {error}", UNPROVABLE),))
    paths = _changed(repo, older, newer)
    roles = _older_roles(repo, older)
    refusals = content_refusals(repo, older, newer, paths, rules)
    with tempfile.TemporaryDirectory() as now, tempfile.TemporaryDirectory() as before:
        _extract_ansible(repo, newer, Path(now))
        _extract_ansible(repo, older, Path(before))
        outside = build_outside(
            Path(now), rules, _repo_files(repo, newer), roles, scan_roots=(Path(before),)
        )
    outside.links = tuple(dict.fromkeys(read_links(repo, older) + read_links(repo, newer)))
    outside.refusals = refusals
    return _with(verdict(paths, rules, roles, outside), trailer_findings(repo, older, newer, rules))


class HostUndecidableError(ValueError):
    """What a host applies could not be read, so no path may be called unapplied by it."""


@dataclass(frozen=True)
class HostApplies:
    """What one host applies, read from the repository at both commits of a range.

    ``roles`` are the roles of the host playbook and every role they pull in. ``prefixes`` maps
    each repository path a change to which can reach the host to the reason, by the same reading
    the round trip uses for a skipped role (ansible/tools/skipped_reach.py). ``text`` is what the
    host's roles, playbook and includes say, for the one question of whether a file is named.
    ``applied_older`` and ``applied_newer`` are the roles the host applies at each commit alone,
    ``unresolved`` names each file of an applied role with a path the reader cannot follow, and
    ``whole_role_reads`` says whether an applied role's tasks could use a role directory whole.
    The last two default to the unsafe reading. ``entry_changed`` names each role applied at both
    commits whose entry in the host playbook (its ``vars:``, ``when:``, tags) differs.
    ``value_reads`` holds a (role, name, where) for each changed value, in the play's own
    ``vars:``, in a vars file it loads or in any other key of it, that an applied role reads.
    """

    host: str
    roles: frozenset[str]
    prefixes: Mapping[str, str]
    text: str
    applied_older: frozenset[str] = frozenset()
    applied_newer: frozenset[str] = frozenset()
    unresolved: tuple[str, ...] = ()
    whole_role_reads: bool = True
    entry_changed: frozenset[str] = frozenset()
    value_reads: tuple[tuple[str, str, str], ...] = ()


def _reach_module() -> None:
    """Make ansible/tools importable: the reach reader lives there, and imports this module."""
    tools = str(REPO_ROOT / "ansible" / "tools")
    if tools not in sys.path:
        sys.path.append(tools)


def _play_role_names(play: Mapping[str, object]) -> set[str]:
    """Return the roles a play names, or ``*`` for one that cannot be read as a name.

    Raises:
        HostUndecidableError: the play has no roles list.
    """
    _reach_module()
    import skipped_reach as reach  # noqa: PLC0415 - it imports this module, so it is read late

    roles = play.get("roles")
    if not isinstance(roles, list):
        message = "the playbook has no roles list"
        raise HostUndecidableError(message)
    names: set[str] = set()
    for entry in roles:
        value = entry.get("role", entry.get("name")) if isinstance(entry, Mapping) else entry
        name = value.rsplit("/", maxsplit=1)[-1] if isinstance(value, str) else ""
        names.add(name if ROLE_NAME.fullmatch(name) else reach.DYNAMIC)
    found: set[str] = reach.included_roles(play)
    return names | found


def _check_play_includes(play: object, base: str) -> None:
    """Require every task or vars file a play or include includes to be one of the shared includes.

    ``base`` is the directory a relative include is read from.

    Raises:
        HostUndecidableError: an include is templated or is not one of the shared includes.
    """
    _reach_module()
    import skipped_reach as reach  # noqa: PLC0415 - it imports this module, so it is read late

    pending: list[object] = [play]
    while pending:
        item = pending.pop()
        if isinstance(item, Mapping):
            for key, value in item.items():
                if isinstance(key, str) and key.rsplit(".", maxsplit=1)[-1] in INCLUDE_KEYS:
                    named = (
                        value.get("file", value.get("_raw_params"))
                        if isinstance(value, Mapping)
                        else value
                    )
                    text = (
                        reach.PLAYBOOK_DIR_VAR.sub(reach.PLAYBOOKS_DIR, named)
                        if isinstance(named, str)
                        else ""
                    )
                    joined = posixpath.normpath(posixpath.join(base, text))
                    if (
                        not text
                        or "{{" in text
                        or "{%" in text
                        or not joined.startswith(INCLUDES_PREFIX)
                    ):
                        message = f"the play includes {named!r}, not one of the shared includes"
                        raise HostUndecidableError(message)
                pending.append(value)
        elif isinstance(item, list):
            pending.extend(item)


def _without_comments(text: str) -> str:
    """Return ``text`` without the lines that are wholly a comment."""
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def literal_names(texts: Iterable[str]) -> frozenset[str]:
    """Return the names that some text sets to a literal word or path.

    A lookup of such a name is followed: the literal is read as path-like text by the reach
    reader, where it is set.
    """
    return frozenset(
        match["name"]
        for text in texts
        for match in SETS_LITERAL.finditer(_without_comments(text))
        if match["rest"].strip()
    )


def _second_arguments(text: str) -> list[str]:
    """Return the second argument of each lookup of a file, template or glob in ``text``."""
    found: list[str] = []
    for call in LOOKUP_CALL.finditer(text):
        depth = 0
        quote = ""
        end = call.end()
        while end < len(text):
            char = text[end]
            if quote:
                quote = "" if char == quote else quote
            elif char in "'\"":
                quote = char
            elif char in "([{":
                depth += 1
            elif char in ")]}" and depth > 0:
                depth -= 1
            elif char in ",)" and depth == 0:
                break
            end += 1
        found.append(text[call.end() : end])
    return found


def lookup_unfollowed(text: str, followed: frozenset[str]) -> bool:
    """Return whether a lookup of a file, template or glob in ``text`` names an unfollowed path.

    The second argument must be a quoted string, or start with one (a path below the role's
    ``files`` or ``templates``), or start with a name in ``followed``, which some text sets to a
    literal. Anything else (a filter, a call, a name nothing sets to a literal) is not followed.
    """
    for argument in _second_arguments(text):
        if LITERAL_START.match(argument):
            continue
        name = IDENTIFIER_START.match(argument)
        if name is None or name[1] not in followed:
            return True
    return False


def unresolved_paths(text: str, followed: frozenset[str] = frozenset()) -> bool:
    """Return whether ``text`` holds a path the reach reader cannot follow.

    The closed rule: any use of ``role_path`` that is not the start of a literal path
    (``{{ role_path }}/...`` or ``role_path ~ '/...'``), and a lookup of a file, template or glob
    whose second argument is not followed (``lookup_unfollowed``). Other base variables and the
    include forms are read by UNRESOLVED_PATHS. ``followed`` is ``literal_names`` of the
    text the host applies.
    """
    # An own path leaves a quoted word behind, so a lookup of one is a lookup of a literal.
    cleaned = OWN_PATH.sub("'own'", _without_comments(text))
    return (
        ROLE_PATH_UNFOLLOWED.search(cleaned) is not None
        or lookup_unfollowed(cleaned, followed)
        or any(pattern.search(cleaned) for pattern in UNRESOLVED_PATHS)
    )


def whole_role_read(text: str) -> bool:
    """Return whether ``text`` could take a role's directory whole (see WHOLE_ROLE_READS)."""
    cleaned = _without_comments(text)
    return any(pattern.search(cleaned) for pattern in WHOLE_ROLE_READS)


def _applied_closure(
    named: set[str], every: frozenset[str], graph: Mapping[str, set[str]]
) -> frozenset[str]:
    """Return the roles ``named`` stands for and every role they pull in."""
    _reach_module()
    import skipped_reach as reach  # noqa: PLC0415 - it imports this module, so it is read late

    roles = reach.expand_dynamic(named, every)
    for role in tuple(roles):
        roles |= reach.pulled_in(graph, role)
    return frozenset(roles)


def _read_host_applies(repo: Path, host: str, older: str, newer: str) -> HostApplies:
    """Read what the host applies; any failure to read is raised, never read as empty.

    Raises:
        HostUndecidableError: an include is not one of the shared files, or a role is unreadable.
    """
    _reach_module()
    import skipped_reach as reach  # noqa: PLC0415 - it imports this module, so it is read late

    reach.check_names(host, (), older, newer)
    snaps = (reach.snapshot(repo, older, None), reach.snapshot(repo, newer, None))
    plays = (
        reach.load_play(repo, snaps[0], host, None),
        reach.load_play(repo, snaps[1], host, None),
    )
    every = reach.role_names(snaps)
    named: set[str] = set()
    for play in plays:
        _check_play_includes(play, reach.PLAYBOOKS_DIR)
        named |= _play_role_names(play)
    include_shas: set[str] = set()
    snap_includes: tuple[set[str], set[str]] = (set(), set())
    for index, snap in enumerate(snaps):
        for path, (mode, sha) in snap.entries.items():
            if path.startswith(INCLUDES_PREFIX):
                if mode not in reach.REGULAR_MODES:
                    message = f"{path} is not a regular file"
                    raise HostUndecidableError(message)
                if path.endswith((".yml", ".yaml")):
                    include_shas.add(sha)
                    snap_includes[index].add(sha)
    shas = include_shas | {
        sha for snap in snaps for _role, _path, sha in reach.reference_files(snap)
    }
    texts = reach.read_blobs(repo, shas, None)
    for sha in sorted(include_shas):
        _check_play_includes(
            reach.load_yaml(texts[sha], f"an include ({sha[:8]})"), INCLUDES_PREFIX
        )
        named |= reach.role_references(texts[sha])
    graph = reach.reference_graph(snaps, texts)
    roles = set(_applied_closure(named, every, graph))
    applied_at: list[frozenset[str]] = []
    for index, snap in enumerate(snaps):
        here = _play_role_names(plays[index])
        for sha in snap_includes[index]:
            here |= reach.role_references(texts[sha])
        applied_at.append(_applied_closure(here, every, reach.reference_graph((snap,), texts)))
    texts.update(
        reach.read_blobs(
            repo,
            {sha for snap in snaps for role in roles for _p, sha in reach.role_payload(snap, role)},
            None,
        )
    )
    prefixes: dict[str, str] = {}
    for role in sorted(roles):
        prefixes.update(reach.role_prefixes(snaps, texts, role, graph))
    prefixes.update(reach.shared_prefixes())
    prefixes[f"{reach.PLAYBOOKS_DIR}/{host}.yml"] = "the host playbook"
    for play in plays:
        prefixes.update(dict.fromkeys(reach.vars_file_paths(play), "a file the play loads"))
    prefixes[INCLUDES_PREFIX.rstrip("/")] = "the shared includes"
    payload = [
        (path, texts[sha])
        for snap in snaps
        for role in sorted(roles)
        for path, sha in reach.role_payload(snap, role)
    ]
    body = [text for _path, text in payload]
    body += [texts[sha] for sha in include_shas]
    body += [json.dumps(play, sort_keys=True, default=str) for play in plays]
    overriding = _loaded_names(repo, snaps, plays, reach)
    followed = literal_names(
        [
            *(_value_text(path, text) for path, text in payload),
            *(_value_text("", texts[sha]) for sha in include_shas),
            *(json.dumps(play, indent=1, sort_keys=True, default=str) for play in plays),
        ]
    )
    if "*" in overriding:
        followed = frozenset()
    followed -= overriding
    unresolved = tuple(sorted({path for path, text in payload if unresolved_paths(text, followed)}))
    return HostApplies(
        host,
        frozenset(roles),
        prefixes,
        "\n".join(body),
        applied_older=applied_at[0],
        applied_newer=applied_at[1],
        unresolved=unresolved,
        whole_role_reads=any(whole_role_read(text) for _path, text in payload),
        entry_changed=frozenset(
            role
            for role in applied_at[0] & applied_at[1]
            if reach.entries_of(plays[0], role) != reach.entries_of(plays[1], role)
        ),
        value_reads=_value_reads(repo, snaps, plays, roles, payload, reach),
    )


SETTER_KEY = re.compile(
    r"^(?P<indent>\s*)(?:-\s+)?(?:ansible\.builtin\.)?(?:set_fact|vars)\s*:\s*$"
)


def _value_text(path: str, text: str) -> str:
    """Return the part of ``text`` where a name is set: a defaults or vars file whole, and in any
    other file only the blocks that set names (``set_fact:`` and ``vars:``).

    A parameter of a module (``src: files/a``) sets no name, so a lookup of a bare ``src`` is
    not followed because some task copies a literal.
    """
    parts = path.split("/")
    if path.startswith(ROLES_PREFIX) and len(parts) >= 5 and parts[3] in ("defaults", "vars"):
        return text
    kept: list[str] = []
    inside = -1
    for line in text.splitlines():
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        if inside >= 0 and indent > inside:
            kept.append(line)
            continue
        inside = -1
        opened = SETTER_KEY.match(line)
        if opened is not None:
            inside = len(opened["indent"]) + (2 if line.lstrip().startswith("- ") else 0)
    return "\n".join(kept)


def _vars_files(plays: Sequence[Mapping[str, object]], reach: ModuleType) -> list[str]:
    """Return the vars files either play loads, once each."""
    return list(dict.fromkeys(p for play in plays for p in reach.vars_file_paths(play)))


def _loaded_names(
    repo: Path, snaps: Sequence[object], plays: Sequence[Mapping[str, object]], reach: ModuleType
) -> set[str]:
    """Return the top-level names the vars files of the play set, at either commit.

    A name the owner's values set can override a literal that a role's defaults give, so a lookup
    of it is not followed. A file that does not read as a mapping names everything: the caller
    gets ``*`` and no name is followed.
    """
    names: set[str] = set()
    for path in _vars_files(plays, reach):
        for snap in snaps:
            text = reach.blob_text(repo, snap, path, None)
            document = None if text is None else reach.load_yaml(text, path)
            if document is None:
                continue
            if not isinstance(document, Mapping):
                names.add("*")
                continue
            names.update(str(key) for key in document)
    return names


def _value_reads(
    repo: Path,
    snaps: Sequence[object],
    plays: Sequence[Mapping[str, object]],
    roles: Iterable[str],
    payload: Sequence[tuple[str, str]],
    reach: ModuleType,
) -> tuple[tuple[str, str, str], ...]:
    """Return (role, name, where) for each changed value that an applied role reads.

    A value is a top-level name that differs between the two commits in the play's own ``vars:``
    or in a vars file the play loads (the owner's values), or any other key of the play but its
    roles and its name (``*``: it reaches every role). A role reads a name when its files or its
    playbook entry name it as a word, or when the name starts with the role's own prefix (the reach
    reader's reading, ``names_key``). A value that cannot be compared name by name is read by
    every role.
    """
    changed: list[tuple[str, str]] = []
    first, second = plays
    keys = reach.changed_keys(first.get("vars"), second.get("vars"))
    changed.extend([("*", "play vars")] if keys is None else [(k, "play vars") for k in keys])
    other = {k for k in {*first, *second} if k not in ("roles", "vars", "name")}
    changed.extend(("*", f"play key {k}") for k in sorted(other) if first.get(k) != second.get(k))
    for path in _vars_files(plays, reach):
        sides: list[object] = []
        for snap in snaps:
            text = reach.blob_text(repo, snap, path, None)
            sides.append(None if text is None else reach.load_yaml(text, path))
        found = reach.changed_keys(sides[0], sides[1])
        changed.extend([("*", path)] if found is None else [(k, path) for k in found])
    if not changed:
        return ()
    reads: list[tuple[str, str, str]] = []
    for role in sorted(roles):
        text = "\n".join(
            [t for p, t in payload if p.startswith(f"{ROLES_PREFIX}{role}/")]
            + [reach.entries_of(play, role) for play in plays]
        )
        for name, where in changed:
            if name == "*" or reach.names_key(text, role, [name]) is not None:
                reads.append((role, name, where))
    return tuple(reads)


def host_applies(repo: Path, host: str, older: str, newer: str) -> HostApplies:
    """Return what ``host`` applies across the range, by the reach reader the round trip uses.

    The host playbook is read at both commits, so a host that is missing at either is undecidable.

    Raises:
        HostUndecidableError: anything could not be read: the host or a commit is unknown, a file
            does not parse, a link or an include cannot be followed.
    """
    try:
        return _read_host_applies(repo, host, older, newer)
    except Exception as error:  # noqa: BLE001 - whatever stops the reading, the host is undecided
        message = f"cannot tell what {host} applies: {type(error).__name__}: {error}"
        raise HostUndecidableError(message) from error


def _explicit_prefixes(applies: HostApplies) -> dict[str, str]:
    """Return the prefixes that name a path, not a role's whole directory."""
    return {
        path: why
        for path, why in applies.prefixes.items()
        if why != "its directory" and " pulls in " not in why
    }


def unapplied_reason(path: str, rules: Rules, applies: HostApplies) -> str | None:
    """Return why a host does not apply ``path``, or None when it may, or cannot be told not to.

    Only two shapes can be judged unapplied, each by a path the reading did not reach: anything
    below the top of a role the host does not apply, plus the one document file (README.md) at
    its top, and a tooling file (pyproject.toml) at the top of any role that no file the host
    applies names, when no task of an applied role could take a role directory whole. A path
    under a prefix the list keeps global, a malformed path, every other file at the top of a
    role, and every other shape stay as the host-less class gives them.
    """
    if not _well_formed(path) or path.startswith(rules.never_prefixes):
        return None
    parts = path.split("/")
    if not path.startswith(ROLES_PREFIX) or len(parts) < 4:
        return None
    if len(parts) == 4:
        if parts[3] in TOOLING_FILES:
            if (
                applies.whole_role_reads
                or reaching_in(path, _explicit_prefixes(applies))
                or parts[3] in applies.text
            ):
                return None
            return f"{parts[3]} at the top of role {parts[2]} is not delivered to a host"
        if parts[3] not in DOCUMENT_FILES:
            return None
    if reaching_in(path, applies.prefixes):
        return None
    return f"role {parts[2]} is not applied by it"


def reaching_in(path: str, prefixes: Mapping[str, str]) -> bool:
    """Return whether ``path`` is one of the prefixes or lies under one."""
    pieces = path.split("/")
    return any("/".join(pieces[:depth]) in prefixes for depth in range(len(pieces), 0, -1))


def host_verdict(
    paths: Sequence[str],
    rules: Rules,
    older_roles: frozenset[str],
    outside: Outside,
    applies: HostApplies,
) -> Verdict:
    """Return the class of ``paths`` for one host: only what the host applies counts.

    A path the host does not apply is empty for it, with a finding that says why, except when an
    applied role holds a path the reader cannot follow: then it is unprovable, as nothing says the
    role does not read it. The rest is judged by ``verdict`` against ``outside`` as the host reads
    it (see ``build_outside``). A listed role the host applies at one of the two commits and not
    at the other makes the range unprovable for it. Otherwise the class is never above the
    host-less class of the same paths.
    """
    kept: list[str] = []
    unapplied: list[Finding] = []
    for path in paths:
        reason = unapplied_reason(path, rules, applies)
        if reason is None:
            kept.append(path)
        elif applies.unresolved:
            unapplied.append(
                Finding(
                    path,
                    f"cannot tell that {applies.host} does not apply it: {reason}; "
                    f"{applies.unresolved[0]} holds a path that cannot be followed",
                    UNPROVABLE,
                )
            )
        else:
            unapplied.append(Finding(path, f"not applied by {applies.host}: {reason}", EMPTY))
    judged = verdict(kept, rules, older_roles, outside)
    changed = role_set_findings(rules, outside, applies)
    findings = (*judged.findings, *unapplied, *changed)
    classes = (judged.cls, *(f.cls for f in unapplied), *(f.cls for f in changed))
    return Verdict(max(classes, key=lambda cls: SEVERITY[cls]), findings)


def role_set_findings(rules: Rules, outside: Outside, applies: HostApplies) -> list[Finding]:
    """Return a finding for each listed role the host applies at one commit and not at the other.

    A role on the never-list (never or guarded) or found by the container scan, switched on or
    off in the host's playbook, or pulled in or dropped, is not exercised by what the range
    changes in files: its first or last application is the range's change. A change to how the
    playbook calls such a role (its ``vars:``, ``when:``, tags) is the same: nothing in the role's
    files shows it.
    """
    listed = rules.never_roles | set(outside.scanned)
    path = f"{PLAYBOOKS_PREFIX}{applies.host}.yml"
    found: list[Finding] = []
    for role in sorted((applies.applied_older ^ applies.applied_newer) & listed):
        change = "added to" if role in applies.applied_newer else "removed from"
        found.append(
            Finding(path, f"role {role} is {change} what {applies.host} applies", UNPROVABLE)
        )
    found.extend(
        Finding(path, f"the playbook entry of role {role} changed for {applies.host}", UNPROVABLE)
        for role in sorted(applies.entry_changed & listed)
    )
    found.extend(
        Finding(
            path,
            f"{where} changes {name}, which the never-list role {role} reads, for {applies.host}",
            UNPROVABLE,
        )
        for role, name, where in applies.value_reads
        if role in rules.never.roles or role in outside.scanned
    )
    return found


def _links_of_applied_roles(links: Iterable[Link], applies: HostApplies) -> tuple[Link, ...]:
    """Return the links a host may follow: unresolved ones always, and those of roles it applies."""
    kept: list[Link] = []
    for link in links:
        parts = link.path.split("/")
        held = link.path.startswith(ROLES_PREFIX) and len(parts) >= 4
        if link.target is None or not held or parts[2] in applies.roles:
            kept.append(link)
    return tuple(kept)


def decide_hosts(
    repo: Path, hosts: Sequence[str], older_rev: str, newer_rev: str
) -> dict[str, Verdict]:
    """Return the verdict of the range for each host, counting only what that host applies.

    A host whose reading fails, or that is not in the playbooks of both commits, is unprovable.

    Raises:
        GitError: a revision is not a commit, or git failed.
    """
    older = _commit(repo, older_rev)
    newer = _commit(repo, newer_rev)
    try:
        rules = load_rules(*_list_text(repo))
    except (ListError, OSError, UnicodeDecodeError) as error:
        stopped = Verdict(
            UNPROVABLE, (Finding(LIST_PATH, f"unreadable list: {error}", UNPROVABLE),)
        )
        return dict.fromkeys(hosts, stopped)
    paths = _changed(repo, older, newer)
    roles = _older_roles(repo, older)
    links = tuple(dict.fromkeys(read_links(repo, older) + read_links(repo, newer)))
    refusals = content_refusals(repo, older, newer, paths, rules)
    trailer = trailer_findings(repo, older, newer, rules)
    found: dict[str, Verdict] = {}
    with tempfile.TemporaryDirectory() as now, tempfile.TemporaryDirectory() as before:
        _extract_ansible(repo, newer, Path(now))
        _extract_ansible(repo, older, Path(before))
        files = _repo_files(repo, newer)
        for host in hosts:
            try:
                applies = host_applies(repo, host, older, newer)
            except HostUndecidableError as error:
                finding = Finding(f"{PLAYBOOKS_PREFIX}{host}.yml", str(error), UNPROVABLE)
                found[host] = _with(Verdict(UNPROVABLE, (finding,)), trailer)
                continue
            try:
                found[host] = _with(
                    _judge_host(
                        paths,
                        rules,
                        roles,
                        links,
                        applies,
                        files,
                        (Path(now), Path(before)),
                        refusals,
                    ),
                    trailer,
                )
            except Exception as error:  # noqa: BLE001 - whatever stops the judging is no proof
                finding = Finding(
                    f"{PLAYBOOKS_PREFIX}{host}.yml",
                    f"cannot judge {host}: {type(error).__name__}: {error}",
                    UNPROVABLE,
                )
                found[host] = _with(Verdict(UNPROVABLE, (finding,)), trailer)
    return found


def _judge_host(
    paths: Sequence[str],
    rules: Rules,
    older_roles: frozenset[str],
    links: Sequence[Link],
    applies: HostApplies,
    files: frozenset[str],
    trees: tuple[Path, Path],
    refusals: Mapping[str, str] | None = None,
) -> Verdict:
    """Return one host's verdict, from the trees of the newer and the older commit.

    A host with an applied role that holds a path the reader cannot follow is read as the
    host-less form reads: every role's files, and every link, count for it.
    """
    now, before = trees
    scoped = None if applies.unresolved else applies.roles
    outside = build_outside(now, rules, files, older_roles, (before,), applied_roles=scoped)
    outside.links = tuple(links) if applies.unresolved else _links_of_applied_roles(links, applies)
    outside.refusals = dict(refusals or {})
    return host_verdict(paths, rules, older_roles, outside, applies)


def decide_host(repo: Path, host: str, older_rev: str, newer_rev: str) -> Verdict:
    """Return the verdict of the range for one host.

    Raises:
        GitError: a revision is not a commit, or git failed.
    """
    return decide_hosts(repo, [host], older_rev, newer_rev)[host]


def main(argv: Sequence[str] | None = None, repo: Path = REPO_ROOT) -> int:
    """Print the class and its findings; exit 0 unless the arguments are wrong."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    host: str | None = None
    if len(arguments) == 4 and arguments[0] == "--host" and HOST_NAME.fullmatch(arguments[1]):
        host = arguments[1]
        arguments = arguments[2:]
    if len(arguments) != 2 or not all(REVISION_ARGUMENT.fullmatch(a) for a in arguments):
        print(UNPROVABLE)
        print("usage: risk_class.py [--host <host>] <older-commit> <newer-commit>", file=sys.stderr)
        return 2
    try:
        if host is None:
            result = decide(repo, arguments[0], arguments[1])
        else:
            result = decide_host(repo, host, arguments[0], arguments[1])
    except (GitError, UnicodeDecodeError, tarfile.TarError, OSError) as error:
        git_error = Finding(f"{arguments[0]}..{arguments[1]}", f"git error: {error}", UNPROVABLE)
        result = Verdict(UNPROVABLE, (git_error,))
    except Exception as error:  # noqa: BLE001 - a per-host answer is a class, never a traceback
        if host is None:
            raise
        stopped = Finding(
            f"{arguments[0]}..{arguments[1]}", f"{type(error).__name__}: {error}", UNPROVABLE
        )
        result = Verdict(UNPROVABLE, (stopped,))
    print(result.cls)
    for finding in result.findings:
        print(f"  {finding.cls}  {finding.path}  {finding.rule}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
