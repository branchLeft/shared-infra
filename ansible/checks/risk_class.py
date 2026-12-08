"""Classify the change between two commits as routine, high-risk or empty, by one reviewed list.

See risk_class.md.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
LIST_PATH = "ansible/checks/risk_class.json"
ROUTINE = "routine"
HIGH = "high-risk"
EMPTY = "empty"
ROLES_PREFIX = "ansible/roles/"
ANSIBLE_PREFIX = "ansible/"
TOOLS_PREFIX = "ansible/tools/"
ROLE_NAME = re.compile(r"[a-z][a-z0-9_]*")
REVISION_ARGUMENT = re.compile(r"[^-\s\x00][^\s\x00]*")
# A reference into ansible/tools/: `tools` after a slash, then the path it names.
TOOLS_REFERENCE = re.compile(r"(?<=/)tools(?P<tail>/[^\s'\":`,)\]}]*)?(?=[\s'\":`,)\]}]|$)")
SCANNED_ROOTS = ("ansible/roles", "ansible/playbooks", "ansible/patterns")


class ListError(ValueError):
    """The path list cannot be read or does not hold the shape this check needs."""


class GitError(RuntimeError):
    """Git refused a command, or a revision is not a commit."""


@dataclass(frozen=True)
class Prefix:
    """A path prefix that makes a change high-risk, and the rule it stands for."""

    text: str
    rule: str


@dataclass(frozen=True)
class Rules:
    """The reviewed path list, read into typed values."""

    lock_out_roles: frozenset[str]
    data_roles: frozenset[str]
    role_routine_dirs: frozenset[str]
    installed_tools: frozenset[str]
    high_prefixes: tuple[Prefix, ...]
    routine_prefixes: tuple[str, ...]
    routine_paths: frozenset[str]
    drop_prefixes: tuple[str, ...]
    drop_suffixes: tuple[str, ...]
    drop_directory_names: frozenset[str]
    drop_name_prefixes: tuple[str, ...]
    keep: frozenset[str]


@dataclass(frozen=True)
class Finding:
    """One path, or one fail-closed reason, that makes the range high-risk."""

    path: str
    rule: str


@dataclass(frozen=True)
class Verdict:
    """The class of a range, and the findings that decided it when it is high-risk."""

    cls: str
    findings: tuple[Finding, ...]


@dataclass(frozen=True)
class ToolReference:
    """One place a role, playbook or pattern names a path in ansible/tools/."""

    file: str
    line: int
    target: str
    status: str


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
    """Return a non-empty set of role names, each a valid role directory name.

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
    """Return the high-risk prefixes, each a relative path with a rule.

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
    if document.get("schema") != 2:
        message = "the list has no schema 2"
        raise ListError(message)
    drop = _section(document, "not_host_reaching")
    return Rules(
        lock_out_roles=_role_names(document.get("lock_out_roles"), "lock_out_roles"),
        data_roles=_role_names(document.get("data_roles"), "data_roles"),
        role_routine_dirs=frozenset(
            _strings(document.get("role_routine_dirs"), "role_routine_dirs")
        ),
        installed_tools=_tools(document.get("installed_tools"), "installed_tools"),
        high_prefixes=_prefixes(document.get("high_risk_prefixes"), "high_risk_prefixes"),
        routine_prefixes=_strings(document.get("routine_prefixes"), "routine_prefixes"),
        routine_paths=frozenset(_strings(document.get("routine_paths"), "routine_paths")),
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

    A malformed path always counts, so that it cannot be dropped as well-known.
    """
    if not _well_formed(path) or path in rules.keep or path in rules.installed_tools:
        return True
    if path.startswith(rules.drop_prefixes) or path.endswith(rules.drop_suffixes):
        return False
    if rules.drop_directory_names & set(path.split("/")[:-1]):
        return False
    return not path.split("/")[-1].startswith(rules.drop_name_prefixes)


def _finding(path: str, rules: Rules, older_roles: frozenset[str]) -> Finding | None:
    """Return why ``path`` is high-risk, or None when it is routine."""
    if not _well_formed(path):
        return Finding(path, "malformed path")
    if path in rules.installed_tools:
        return Finding(path, "installed on a host, from ansible/tools")
    for prefix in rules.high_prefixes:
        if path.startswith(prefix.text):
            return Finding(path, prefix.rule)
    if path.startswith(ROLES_PREFIX):
        parts = path[len(ROLES_PREFIX) :].split("/")
        if len(parts) < 3:
            return Finding(path, "a file at the top of a role directory")
        role, kind = parts[0], parts[1]
        if role in rules.lock_out_roles:
            return Finding(path, f"lock-out role {role}")
        if role in rules.data_roles:
            return Finding(path, f"data role {role}")
        if role not in older_roles:
            return Finding(path, f"new role {role}")
        if kind in rules.role_routine_dirs:
            return None
        return Finding(path, f"role {role} changes outside its data directories")
    if path.startswith(ANSIBLE_PREFIX):
        if path in rules.routine_paths or path.startswith(rules.routine_prefixes):
            return None
        return Finding(path, "ansible path of no routine kind")
    return None


def verdict(paths: Sequence[str], rules: Rules, older_roles: frozenset[str]) -> Verdict:
    """Return the class of ``paths``: empty when none can reach a host, else high or routine.

    A rename arrives as its old and new path, and a deletion as its path, so every path the
    caller lists is judged on its own.
    """
    kept = [path for path in paths if host_reaching(path, rules)]
    if not kept:
        return Verdict(EMPTY, ())
    found = [f for path in kept if (f := _finding(path, rules, older_roles)) is not None]
    return Verdict(HIGH if found else ROUTINE, tuple(found))


def classify(paths: Sequence[str], rules: Rules, older_roles: frozenset[str]) -> list[Finding]:
    """Return the findings that make ``paths`` high-risk; an empty list means not high."""
    return list(verdict(paths, rules, older_roles).findings)


def _resolve(root: Path, file: str, line: int, tail: str) -> ToolReference:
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
                    found.append(_resolve(root, relative, number, match["tail"] or ""))
    return found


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


def _list_text(repo: Path) -> str:
    """Return the reviewed path list from the checkout that runs the check.

    Raises:
        OSError: the list cannot be read.
    """
    return (repo / LIST_PATH).read_text(encoding="utf-8")


def decide(repo: Path, older_rev: str, newer_rev: str) -> Verdict:
    """Return the verdict for the range.

    Raises:
        GitError: a revision is not a commit, or git failed.
    """
    older = _commit(repo, older_rev)
    newer = _commit(repo, newer_rev)
    try:
        rules = load_rules(_list_text(repo))
    except (ListError, OSError, UnicodeDecodeError) as error:
        return Verdict(HIGH, (Finding(LIST_PATH, f"unreadable list: {error}"),))
    return verdict(_changed(repo, older, newer), rules, _older_roles(repo, older))


def main(argv: Sequence[str] | None = None, repo: Path = REPO_ROOT) -> int:
    """Print the class and its deciding paths; exit 0 unless the arguments are wrong."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    if len(arguments) != 2 or not all(REVISION_ARGUMENT.fullmatch(a) for a in arguments):
        print(HIGH)
        print("usage: risk_class.py <older-commit> <newer-commit>", file=sys.stderr)
        return 2
    try:
        result = decide(repo, arguments[0], arguments[1])
    except (GitError, UnicodeDecodeError) as error:
        result = Verdict(HIGH, (Finding(f"{arguments[0]}..{arguments[1]}", f"git error: {error}"),))
    print(result.cls)
    for finding in result.findings:
        print(f"  {finding.path}  {finding.rule}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
