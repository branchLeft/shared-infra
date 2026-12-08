"""Classify the change between two commits as routine or high-risk, by one reviewed path list.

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
ROLES_PREFIX = "ansible/roles/"
ANSIBLE_PREFIX = "ansible/"
ROLE_NAME = re.compile(r"[a-z][a-z0-9_]*")
REVISION_ARGUMENT = re.compile(r"[^-\s\x00][^\s\x00]*")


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
    high_prefixes: tuple[Prefix, ...]
    routine_prefixes: tuple[str, ...]
    routine_paths: frozenset[str]


@dataclass(frozen=True)
class Finding:
    """One path, or one fail-closed reason, that makes the release high-risk."""

    path: str
    rule: str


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
    if document.get("schema") != 1:
        message = "the list has no schema 1"
        raise ListError(message)
    routine_paths = _strings(document.get("routine_paths"), "routine_paths")
    return Rules(
        lock_out_roles=_role_names(document.get("lock_out_roles"), "lock_out_roles"),
        data_roles=_role_names(document.get("data_roles"), "data_roles"),
        role_routine_dirs=frozenset(
            _strings(document.get("role_routine_dirs"), "role_routine_dirs")
        ),
        high_prefixes=_prefixes(document.get("high_risk_prefixes"), "high_risk_prefixes"),
        routine_prefixes=_strings(document.get("routine_prefixes"), "routine_prefixes"),
        routine_paths=frozenset(routine_paths),
    )


def _well_formed(path: str) -> bool:
    """Return whether ``path`` is a relative, normalised repository path."""
    if not path or path.startswith("/") or "\\" in path or path.endswith("/"):
        return False
    return all(part not in ("", ".", "..") for part in path.split("/"))


def _finding(path: str, rules: Rules, older_roles: frozenset[str]) -> Finding | None:
    """Return why ``path`` is high-risk, or None when it is routine."""
    if not _well_formed(path):
        return Finding(path, "malformed path")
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


def classify(paths: Sequence[str], rules: Rules, older_roles: frozenset[str]) -> list[Finding]:
    """Return the findings that make ``paths`` high-risk; an empty list means routine.

    A rename arrives as its old and new path, and a deletion as its path, so every
    path the caller lists is judged on its own.
    """
    found: list[Finding] = []
    for path in paths:
        finding = _finding(path, rules, older_roles)
        if finding is not None:
            found.append(finding)
    return found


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


def decide(repo: Path, older_rev: str, newer_rev: str) -> list[Finding]:
    """Return the findings for the range; an empty list means routine.

    Raises:
        GitError: a revision is not a commit, or git failed.
    """
    older = _commit(repo, older_rev)
    newer = _commit(repo, newer_rev)
    try:
        rules = load_rules(_list_text(repo))
    except (ListError, OSError, UnicodeDecodeError) as error:
        return [Finding(LIST_PATH, f"unreadable list: {error}")]
    return classify(_changed(repo, older, newer), rules, _older_roles(repo, older))


def main(argv: Sequence[str] | None = None, repo: Path = REPO_ROOT) -> int:
    """Print the class and its deciding paths; exit 0 unless the arguments are wrong."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    if len(arguments) != 2 or not all(REVISION_ARGUMENT.fullmatch(a) for a in arguments):
        print(HIGH)
        print("usage: risk_class.py <older-commit> <newer-commit>", file=sys.stderr)
        return 2
    try:
        findings = decide(repo, arguments[0], arguments[1])
    except (GitError, UnicodeDecodeError) as error:
        findings = [Finding(f"{arguments[0]}..{arguments[1]}", f"git error: {error}")]
    if not findings:
        print(ROUTINE)
        return 0
    print(HIGH)
    for finding in findings:
        print(f"  {finding.path}  {finding.rule}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
