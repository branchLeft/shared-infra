"""Sort the change between two commits into empty, content, proof or unprovable, by one list.

See risk_class.md.
"""

from __future__ import annotations

import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
LIST_PATH = "ansible/checks/risk_class.json"
EMPTY = "empty"
CONTENT = "content"
PROOF = "proof"
UNPROVABLE = "unprovable"
SEVERITY = {EMPTY: 0, CONTENT: 1, PROOF: 2, UNPROVABLE: 3}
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
TEMPLATE_KEY = re.compile(r"^\s*-?\s*(?:ansible\.builtin\.)?(?:template|copy)\s*:")
TASK_START = re.compile(r"^\s*-\s")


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
    """The reviewed path list, read into typed values."""

    lock_out_roles: frozenset[str]
    data_roles: frozenset[str]
    container_roles: frozenset[str]
    content_role_dirs: frozenset[str]
    proof_role_dirs: frozenset[str]
    installed_tools: frozenset[str]
    unprovable_prefixes: tuple[Prefix, ...]
    proof_prefixes: tuple[Prefix, ...]
    drop_prefixes: tuple[str, ...]
    drop_suffixes: tuple[str, ...]
    drop_directory_names: frozenset[str]
    drop_name_prefixes: tuple[str, ...]
    keep: frozenset[str]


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


@dataclass
class Outside:
    """Where the paths outside ansible/ are read by a role or playbook, and at what class."""

    targets: dict[str, tuple[str, str]] = field(default_factory=dict)
    forced_proof_roles: set[str] = field(default_factory=set)

    def lookup(self, path: str) -> tuple[str, str] | None:
        """Return the class and the reference that give ``path`` one, or None."""
        found: tuple[str, str] | None = None
        pieces = path.split("/")
        for depth in range(len(pieces), 0, -1):
            hit = self.targets.get("/".join(pieces[:depth]))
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


def _role_names(value: object, name: str) -> frozenset[str]:
    """Return a set of role names, each a valid role directory name.

    Raises:
        ListError: the list is empty or holds a name that is not a role name.
    """
    names = _strings(value, name)
    if not names:
        message = f"{name} is empty"
        raise ListError(message)
    for role in names:
        if not ROLE_NAME.fullmatch(role):
            message = f"{name} holds {role!r}, which is not a role name"
            raise ListError(message)
    return frozenset(names)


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


def load_rules(text: str) -> Rules:
    """Read the path list from its JSON text.

    Raises:
        ListError: the text is empty, not JSON, or malformed in any part.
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
    if document.get("schema") != 4:
        message = "the list has no schema 4"
        raise ListError(message)
    drop = _section(document, "not_host_reaching")
    return Rules(
        lock_out_roles=_role_names(document.get("lock_out_roles"), "lock_out_roles"),
        data_roles=_role_names(document.get("data_roles"), "data_roles"),
        container_roles=_role_names(
            document.get("container_unexercisable_roles"), "container_unexercisable_roles"
        ),
        content_role_dirs=frozenset(
            _strings(document.get("content_role_dirs"), "content_role_dirs")
        ),
        proof_role_dirs=frozenset(_strings(document.get("proof_role_dirs"), "proof_role_dirs")),
        installed_tools=_tools(document.get("installed_tools"), "installed_tools"),
        unprovable_prefixes=_prefixes(document.get("unprovable_prefixes"), "unprovable_prefixes"),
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

    A malformed path, and every kind the list keeps, always counts.
    """
    if not _well_formed(path) or path in rules.keep or path in rules.installed_tools:
        return True
    if path.startswith(rules.drop_prefixes) or path.endswith(rules.drop_suffixes):
        return False
    if rules.drop_directory_names & set(path.split("/")[:-1]):
        return False
    return not path.split("/")[-1].startswith(rules.drop_name_prefixes)


def _role_of(path: str) -> tuple[str, str]:
    """Return the role and the kind of a path under ansible/roles/ (``kind`` may be empty)."""
    parts = path[len(ROLES_PREFIX) :].split("/")
    return parts[0], parts[1] if len(parts) > 2 else ""


def _finding(path: str, rules: Rules, older_roles: frozenset[str], outside: Outside) -> Finding:
    """Return the class of one host-reaching path, and the rule that gave it."""
    if not _well_formed(path):
        return Finding(path, "malformed path", UNPROVABLE)
    for prefix in rules.unprovable_prefixes:
        if path.startswith(prefix.text):
            return Finding(path, prefix.rule, UNPROVABLE)
    if path in rules.installed_tools:
        return Finding(path, "installed on a host, from ansible/tools", PROOF)
    for prefix in rules.proof_prefixes:
        if path.startswith(prefix.text):
            return Finding(path, prefix.rule, PROOF)
    if path.startswith(ROLES_PREFIX):
        if path.count("/") < 4:
            return Finding(path, "a file at the top of a role directory", UNPROVABLE)
        role, kind = _role_of(path)
        if role in rules.lock_out_roles:
            return Finding(path, f"lock-out role {role}", UNPROVABLE)
        if role in rules.data_roles:
            return Finding(path, f"data role {role}", UNPROVABLE)
        if role in rules.container_roles:
            return Finding(
                path, f"role {role} uses a module a container cannot exercise", UNPROVABLE
            )
        if role not in older_roles:
            return Finding(path, f"new role {role}", PROOF)
        if kind in rules.content_role_dirs:
            cls = CONTENT
            rule = f"{kind} of role {role}, not on the list"
            if role in outside.forced_proof_roles:
                cls = PROOF
                rule = f"{rule}; an unresolvable reference to a path outside ansible/"
            return Finding(path, rule, cls)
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
    it, is empty. A rename arrives as its old and new path, and a deletion as its path.
    """
    kept = [path for path in paths if host_reaching(path, rules)]
    if not kept:
        return Verdict(EMPTY, ())
    found = tuple(_finding(path, rules, older_roles, outside) for path in kept)
    worst = max((finding.cls for finding in found), key=SEVERITY.__getitem__)
    return Verdict(worst, found)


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
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            for number, line in enumerate(lines):
                if line.lstrip().startswith("#"):
                    continue
                module = MODULE_KEY.match(line)
                if module is not None:
                    found.setdefault(base.name, set()).add(module["name"])
                command = COMMAND_KEY.match(line)
                if command is not None:
                    word = _command_word(command["rest"], lines[number + 1 :])
                    if word in COMMANDS:
                        found.setdefault(base.name, set()).add(word)
    return {role: frozenset(names) for role, names in found.items()}


def _command_word(rest: str, following: Iterable[str]) -> str:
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
        for command in COMMANDS:
            if command in templated[1]:
                return command
        return templated[1]
    words = text.split()
    return words[0].strip("\"',[]") if words else ""


def unlisted_container_users(root: Path, rules: Rules) -> list[str]:
    """Return one line per role that uses a container-unexercisable module and is not listed."""
    problems: list[str] = []
    for role, names in sorted(container_users(root).items()):
        if role not in rules.container_roles:
            problems.append(f"{role} uses {', '.join(sorted(names))} and is not on the list")
    return problems


def _site_class(relative: str, lines: list[str], number: int, rules: Rules) -> str:
    """Return the class a reference at ``number`` in ``relative`` gives its path.

    A file under a locked role is unprovable. A template, a copy, or a file under a content
    directory is content; any other read is proof.
    """
    if relative.startswith(ROLES_PREFIX):
        role, kind = _role_of(relative)
        if role in rules.lock_out_roles | rules.data_roles | rules.container_roles:
            return UNPROVABLE
        if kind in rules.content_role_dirs:
            return CONTENT
    start = number
    while start > 0 and not TASK_START.match(lines[start]):
        start -= 1
    if any(TEMPLATE_KEY.match(text) for text in lines[start : number + 1]):
        return CONTENT
    return PROOF


def build_outside(
    root: Path, rules: Rules, repo_files: frozenset[str], older_roles: frozenset[str]
) -> Outside:
    """Read every role, playbook and pattern under ``root`` for references outside ansible/.

    A token that names a file or directory of the repository outside ansible/ is a reference,
    classed by how it is read. A token that starts with a top-level name outside ansible/ and
    names nothing is unresolvable, and makes its referencing role proof.
    """
    outside = Outside()
    dirs = {"/".join(p.split("/")[:d]) for p in repo_files for d in range(1, p.count("/") + 1)}
    tops = {p.split("/")[0] for p in repo_files if not p.startswith("ansible/")}
    for top in SCANNED_ROOTS:
        base = root / top
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            relative = path.relative_to(root).as_posix()
            if not path.is_file() or not host_reaching(relative, rules):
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
                        cls = _site_class(relative, lines, number, rules)
                        known = outside.targets.get(token)
                        if known is None or SEVERITY[cls] > SEVERITY[known[0]]:
                            outside.targets[token] = (cls, site)
                    elif token.split("/")[0] in tops and relative.startswith(ROLES_PREFIX):
                        outside.forced_proof_roles.add(_role_of(relative)[0])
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
    """Return one line per reference into ansible/tools/ that the list does not cover."""
    problems: list[str] = []
    for ref in tool_references(root, rules):
        if ref.status != "file":
            problems.append(f"{ref.file}:{ref.line}: {ref.status} reference to {ref.target}")
        elif ref.target not in rules.installed_tools:
            problems.append(
                f"{ref.file}:{ref.line}: {ref.target} is read on a host, not on the list"
            )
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


def _repo_files(repo: Path, commit: str) -> frozenset[str]:
    """Return every file path the commit tracks."""
    out = _git(repo, "ls-tree", "-r", "--name-only", "-z", commit)
    return frozenset(part.decode("utf-8") for part in out.split(b"\0") if part)


def _extract_ansible(repo: Path, commit: str, into: Path) -> None:
    """Unpack the commit's ansible/ tree into ``into``.

    Raises:
        GitError: git could not archive the tree.
    """
    archive = _git(repo, "archive", "--format=tar", commit, "--", "ansible")
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(into, filter="data")


def _list_text(repo: Path) -> str:
    """Return the reviewed path list from the checkout that runs the check.

    Raises:
        OSError: the list cannot be read.
    """
    return (repo / LIST_PATH).read_text(encoding="utf-8")


def decide(repo: Path, older_rev: str, newer_rev: str) -> Verdict:
    """Return the verdict for the range, with the newer commit's tree as the reference source.

    Raises:
        GitError: a revision is not a commit, or git failed.
    """
    older = _commit(repo, older_rev)
    newer = _commit(repo, newer_rev)
    try:
        rules = load_rules(_list_text(repo))
    except (ListError, OSError, UnicodeDecodeError) as error:
        return Verdict(UNPROVABLE, (Finding(LIST_PATH, f"unreadable list: {error}", UNPROVABLE),))
    paths = _changed(repo, older, newer)
    roles = _older_roles(repo, older)
    with tempfile.TemporaryDirectory() as name:
        snapshot = Path(name)
        _extract_ansible(repo, newer, snapshot)
        outside = build_outside(snapshot, rules, _repo_files(repo, newer), roles)
    return verdict(paths, rules, roles, outside)


def main(argv: Sequence[str] | None = None, repo: Path = REPO_ROOT) -> int:
    """Print the class and its findings; exit 0 unless the arguments are wrong."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    if len(arguments) != 2 or not all(REVISION_ARGUMENT.fullmatch(a) for a in arguments):
        print(UNPROVABLE)
        print("usage: risk_class.py <older-commit> <newer-commit>", file=sys.stderr)
        return 2
    try:
        result = decide(repo, arguments[0], arguments[1])
    except (GitError, UnicodeDecodeError, tarfile.TarError, OSError) as error:
        git_error = Finding(f"{arguments[0]}..{arguments[1]}", f"git error: {error}", UNPROVABLE)
        result = Verdict(UNPROVABLE, (git_error,))
    print(result.cls)
    for finding in result.findings:
        print(f"  {finding.cls}  {finding.path}  {finding.rule}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
