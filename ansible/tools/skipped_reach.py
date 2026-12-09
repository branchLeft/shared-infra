# ruff: noqa: TRY003, DOC501
"""Which changed paths reach a role the host round trip skips.

A skipped role is applied on neither side of the round trip, so a change to it shows nowhere.
A change reaches it by its own directory, but also by a tracked symlink that leads out of it, by
a path its files name, by its entry in the host playbook, and by a value in the play or in a file
the play loads that the role's files name, by a role it pulls in or that pulls it in, by a shared
plugin directory, and by any play-level key or the order of the roles around it. `skipped_reach`
reads all of those at both commits and returns the first changed path for each skipped role it can
reach. The rules and the limits are in ansible/tools/README.md.
"""

from __future__ import annotations

import json
import posixpath
import re
import subprocess
import sys
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

CHECKS_DIR: Final = Path(__file__).resolve().parent.parent / "checks"
if str(CHECKS_DIR) not in sys.path:
    sys.path.append(str(CHECKS_DIR))
import risk_class  # noqa: E402 - only its symlink reader is used

ROLES_DIR: Final = "ansible/roles"
PLAYBOOKS_DIR: Final = "ansible/playbooks"
# The directories of a role that are copied to or run on a host; the rest (notes, tests, scenarios)
# are not read for references.
PAYLOAD_DIRS: Final = frozenset(
    {"files", "templates", "defaults", "vars", "tasks", "handlers", "meta", "library"}
)
REGULAR_MODES: Final = frozenset({"100644", "100755"})
PATH_TOKEN: Final = re.compile(r"(?<![A-Za-z0-9_.@-])([A-Za-z0-9_.@-]+(?:/[A-Za-z0-9_.@-]+)+)")
PLAYBOOK_DIR_VAR: Final = re.compile(r"\{\{\s*playbook_dir\s*\}\}")
ROLE_NAME: Final = re.compile(r"[a-z][a-z0-9_]*\Z")
HOST_NAME: Final = re.compile(r"[a-z][a-z0-9]*\Z")
COMMIT_NAME: Final = re.compile(r"[0-9a-f]{7,40}\Z")
MAX_BLOB_BYTES: Final = 8_000_000
# Where a role names another role: its tasks and handlers (`include_role`, `import_role`) and its
# meta (`dependencies`).
REFERENCE_DIRS: Final = frozenset({"tasks", "handlers", "meta"})
REFERENCE_WORDS: Final = re.compile(r"include_role|import_role|dependencies")
# A role name that cannot be read (a template, or a file that does not parse) may be any role.
DYNAMIC: Final = "*"
# What every role on the host can load without naming it: modules and plugins that sit beside the
# playbook or in ansible/, and the configuration that says where they are.
SHARED_PLUGIN_NAMES: Final = (
    "library",
    "module_utils",
    "plugins",
    "action_plugins",
    "become_plugins",
    "cache_plugins",
    "callback_plugins",
    "connection_plugins",
    "filter_plugins",
    "inventory_plugins",
    "lookup_plugins",
    "strategy_plugins",
    "test_plugins",
    "vars_plugins",
)
SHARED_BASES: Final = ("ansible", PLAYBOOKS_DIR)


class ReachError(Exception):
    """The reach could not be read; nothing may be called unreached."""


@dataclass(frozen=True)
class Reached:
    """A skipped role, the first changed path that reaches it, and how it does."""

    role: str
    path: str
    how: str

    def line(self) -> str:
        """Render for the reason of a `not proven` result."""
        return f"{self.role} via {self.path}"


@dataclass(frozen=True)
class Snapshot:
    """What one commit tracks: every entry, every symlink resolved, every directory."""

    commit: str
    entries: Mapping[str, tuple[str, str]]
    links: tuple[risk_class.Link, ...]
    dirs: frozenset[str]

    def has(self, path: str) -> bool:
        """Return whether the commit tracks a file, a link or a directory at this path."""
        return path in self.entries or path in self.dirs


def git(
    repo: Path, *argv: str, stdin: bytes | None = None, env: Mapping[str, str] | None = None
) -> bytes:
    """Run git in a repository and return its output; any failure is an error, never empty."""
    try:
        done = subprocess.run(  # noqa: S603 - argv is built here from constants and checked values
            ["git", "-C", str(repo), *argv],  # noqa: S607 - git from PATH, as the harness does
            input=stdin,
            capture_output=True,
            check=False,
            env=None if env is None else dict(env),
            timeout=600,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ReachError(f"git {argv[0]}: {error}") from error
    if done.returncode != 0:
        detail = done.stderr.decode("utf-8", "replace").strip()[:200]
        raise ReachError(f"git {argv[0]} failed: {detail}")
    return done.stdout


def ancestors(path: str) -> Iterable[str]:
    """Yield a path and then every directory above it."""
    parts = path.split("/")
    for depth in range(len(parts), 0, -1):
        yield "/".join(parts[:depth])


def snapshot(repo: Path, commit: str, env: Mapping[str, str] | None) -> Snapshot:
    """Read the tree of a commit, and its symlinks with the reader the risk check uses."""
    out = git(repo, "ls-tree", "-r", "-z", "--full-tree", commit, env=env)
    entries: dict[str, tuple[str, str]] = {}
    for part in out.split(b"\0"):
        if part:
            meta, _, name = part.decode("utf-8").partition("\t")
            mode, _kind, sha = meta.split(" ")
            entries[name] = (mode, sha)
    try:
        links = risk_class.read_links(repo, commit)
    except risk_class.GitError as error:
        raise ReachError(f"cannot read the symlinks at {commit[:8]}: {error}") from error
    dirs = frozenset(d for path in entries for d in ancestors(path) if d != path)
    return Snapshot(commit, entries, links, dirs)


def read_blobs(repo: Path, shas: Collection[str], env: Mapping[str, str] | None) -> dict[str, str]:
    """Return the text of each blob, in one git process."""
    wanted = sorted(set(shas))
    if not wanted:
        return {}
    out = git(
        repo, "cat-file", "--batch", stdin="".join(f"{s}\n" for s in wanted).encode(), env=env
    )
    texts: dict[str, str] = {}
    position = 0
    for sha in wanted:
        end = out.index(b"\n", position)
        header = out[position:end].decode("ascii").split(" ")
        if len(header) != 3 or header[0] != sha or header[1] != "blob":
            raise ReachError(f"cannot read the blob {sha}")
        size = int(header[2])
        start = end + 1
        if size > MAX_BLOB_BYTES:
            raise ReachError(f"the blob {sha} is {size} bytes, too large to read for references")
        texts[sha] = out[start : start + size].decode("utf-8", "replace")
        position = start + size + 1
    return texts


def load_yaml(text: str, what: str) -> object:
    """Parse YAML; text that does not parse is an error here, so it cannot read as unchanged."""
    try:
        loaded: object = YAML(typ="safe").load(text)
    except Exception as error:  # noqa: BLE001 - whatever the parser raises, the file is unread
        raise ReachError(f"cannot read {what}: {type(error).__name__}") from error
    return loaded


def role_payload(snap: Snapshot, role: str) -> list[tuple[str, str]]:
    """Return the path and blob id of each regular file the role puts on or runs on a host."""
    prefix = f"{ROLES_DIR}/{role}/"
    found: list[tuple[str, str]] = []
    for path, (mode, sha) in sorted(snap.entries.items()):
        parts = path.split("/")
        if path.startswith(prefix) and mode in REGULAR_MODES and parts[3] in PAYLOAD_DIRS:
            found.append((path, sha))
    return found


def token_candidates(token: str, file: str, role: str) -> list[str]:
    """Return the repository paths a path-like token in a role's file could mean.

    A token is read as written, relative to its file, relative to the role, and relative to
    ansible/ with any leading `../` taken off, since a role reaches a pattern as
    `{{ role_path }}/../../patterns/x` and a playbook as `ansible/patterns/x`.
    """
    bare = token
    while bare.startswith(("../", "./")):
        bare = bare.split("/", maxsplit=1)[1]
    role_dir = f"{ROLES_DIR}/{role}"
    guesses = (
        token,
        posixpath.join(posixpath.dirname(file), token),
        posixpath.join(role_dir, token),
        posixpath.join("ansible", token),
        bare,
        posixpath.join("ansible", bare),
    )
    found: list[str] = []
    for guess in guesses:
        clean = posixpath.normpath(guess)
        if clean.startswith(("/", "..")) or clean == "." or clean in found:
            continue
        found.append(clean)
    return found


def token_prefixes(
    snaps: Iterable[Snapshot], texts: Mapping[str, str], role: str
) -> dict[str, str]:
    """Return each repository path the role's own files name, with the file that names it."""
    prefixes: dict[str, str] = {}
    for snap in snaps:
        for file, sha in role_payload(snap, role):
            for line in texts[sha].splitlines():
                if line.lstrip().startswith("#"):
                    continue
                for match in PATH_TOKEN.finditer(line):
                    for candidate in token_candidates(match[1], file, role):
                        if snap.has(candidate) and candidate not in prefixes:
                            prefixes[candidate] = f"{file} names it"
    return prefixes


def link_prefixes(snaps: Iterable[Snapshot], role: str) -> dict[str, str]:
    """Return the target of each tracked link held in the role, at each commit."""
    role_dir = f"{ROLES_DIR}/{role}"
    prefixes: dict[str, str] = {}
    for snap in snaps:
        for link in snap.links:
            if link.target is not None and (
                link.path == role_dir or link.path.startswith(f"{role_dir}/")
            ):
                prefixes.setdefault(link.target, f"{link.path} links to it")
    return prefixes


def follow_links(snaps: Iterable[Snapshot], prefixes: dict[str, str], own: str) -> None:
    """Add the target of every link held inside a reached path, until nothing is added.

    The role's own directory (`own`) is not a start: the links in it are `link_prefixes`' work.
    """
    links = [link for snap in snaps for link in snap.links if link.target is not None]
    grew = True
    while grew:
        grew = False
        for link in links:
            if link.target is not None and link.target not in prefixes:
                if any(a in prefixes and a != own for a in ancestors(link.path)):
                    prefixes[link.target] = f"{link.path} links to it"
                    grew = True


def role_names(snaps: Iterable[Snapshot]) -> frozenset[str]:
    """Return the role directories either commit holds."""
    return frozenset(
        path.split("/")[2]
        for snap in snaps
        for path in snap.entries
        if path.startswith(f"{ROLES_DIR}/") and path.count("/") >= 3
    )


def reference_files(snap: Snapshot) -> list[tuple[str, str, str]]:
    """Return the role, path and blob id of every YAML file where a role names another role."""
    found: list[tuple[str, str, str]] = []
    for path, (mode, sha) in sorted(snap.entries.items()):
        parts = path.split("/")
        if (
            path.startswith(f"{ROLES_DIR}/")
            and len(parts) >= 5
            and parts[3] in REFERENCE_DIRS
            and mode in REGULAR_MODES
            and path.endswith((".yml", ".yaml"))
        ):
            found.append((parts[2], path, sha))
    return found


def role_name_of(name: str) -> str:
    """Return the bare role name of a reference, or DYNAMIC when it is a template."""
    if "{{" in name or "{%" in name:
        return DYNAMIC
    return re.split(r"[/.]", name.strip())[-1]


def included_roles(node: object) -> set[str]:
    """Return the roles an `include_role` or `import_role` anywhere in a document names."""
    found: set[str] = set()
    pending = [node]
    while pending:
        item = pending.pop()
        if isinstance(item, Mapping):
            for key, value in item.items():
                if isinstance(key, str) and key.rsplit(".", maxsplit=1)[-1] in (
                    "include_role",
                    "import_role",
                ):
                    name = value.get("name") if isinstance(value, Mapping) else value
                    found.add(role_name_of(name) if isinstance(name, str) else DYNAMIC)
                pending.append(value)
        elif isinstance(item, list):
            pending.extend(item)
    return found


def dependency_roles(node: object) -> set[str]:
    """Return the roles a `meta/main.yml` lists under `dependencies`."""
    if not isinstance(node, Mapping) or "dependencies" not in node:
        return set()
    listed = node["dependencies"]
    if listed is None:
        return set()
    if not isinstance(listed, list):
        return {DYNAMIC}
    found: set[str] = set()
    for item in listed:
        name = item.get("role", item.get("name")) if isinstance(item, Mapping) else item
        found.add(role_name_of(name) if isinstance(name, str) else DYNAMIC)
    return found


def role_references(text: str) -> set[str]:
    """Return the roles a tasks, handlers or meta file names; a file that does not parse may name
    any role when it says `include_role`, `import_role` or `dependencies` at all."""
    if REFERENCE_WORDS.search(text) is None:
        return set()
    try:
        loaded: object = YAML(typ="safe").load(text)
    except YAMLError:
        return {DYNAMIC}
    return included_roles(loaded) | dependency_roles(loaded)


def expand_dynamic(names: Collection[str], every: Collection[str]) -> set[str]:
    """Return the roles a set of references stands for: an unreadable one stands for every role."""
    return set(every) if DYNAMIC in names else set(names) & set(every)


def reference_graph(snaps: Iterable[Snapshot], texts: Mapping[str, str]) -> dict[str, set[str]]:
    """Return, for each role, the roles it pulls in at either commit."""
    snaps = tuple(snaps)
    every = role_names(snaps)
    graph: dict[str, set[str]] = {}
    for snap in snaps:
        for role, _path, sha in reference_files(snap):
            graph.setdefault(role, set()).update(
                expand_dynamic(role_references(texts[sha]), every) - {role}
            )
    return graph


def pulled_in(graph: Mapping[str, set[str]], role: str) -> set[str]:
    """Return the roles a role pulls in, and those they pull in, and so on."""
    found: set[str] = set()
    pending = [role]
    while pending:
        for other in graph.get(pending.pop(), ()):
            if other not in found and other != role:
                found.add(other)
                pending.append(other)
    return found


def pulling(graph: Mapping[str, set[str]], role: str) -> set[str]:
    """Return the roles that pull a role in, and those that pull them in, and so on."""
    found: set[str] = set()
    pending = [role]
    while pending:
        target = pending.pop()
        for other, pulls in graph.items():
            if target in pulls and other not in found and other != role:
                found.add(other)
                pending.append(other)
    return found


def reference_prefixes(graph: Mapping[str, set[str]], role: str) -> dict[str, str]:
    """Return the directories of the roles on either side of a role's references."""
    prefixes = {
        f"{ROLES_DIR}/{other}": f"{role} pulls in {other}" for other in pulled_in(graph, role)
    }
    for other in pulling(graph, role):
        prefixes.setdefault(f"{ROLES_DIR}/{other}", f"{other} pulls in {role}")
    return prefixes


def shared_prefixes() -> dict[str, str]:
    """Return the shared plugin and module directories and the configuration: every role's reach."""
    names = [f"{base}/{name}" for base in SHARED_BASES for name in SHARED_PLUGIN_NAMES]
    names.append("ansible/ansible.cfg")
    return dict.fromkeys(names, "shared by every role")


def role_prefixes(
    snaps: Iterable[Snapshot], texts: Mapping[str, str], role: str, graph: Mapping[str, set[str]]
) -> dict[str, str]:
    """Return every repository path a change to which reaches the role, with why."""
    snaps = tuple(snaps)
    prefixes = {f"{ROLES_DIR}/{role}": "its directory"}
    prefixes.update(link_prefixes(snaps, role))
    prefixes.update(token_prefixes(snaps, texts, role))
    prefixes.update(reference_prefixes(graph, role))
    prefixes.update(shared_prefixes())
    follow_links(snaps, prefixes, f"{ROLES_DIR}/{role}")
    return prefixes


def reaching_prefix(path: str, prefixes: Mapping[str, str]) -> str | None:
    """Return the prefix a path is, or lies under, or None."""
    return next((a for a in ancestors(path) if a in prefixes), None)


def in_prefixes(path: str, prefixes: Mapping[str, str]) -> bool:
    """Return whether a path is one of the prefixes or lies under one."""
    return reaching_prefix(path, prefixes) is not None


def entries_of(play: Mapping[str, object], role: str) -> str:
    """Return the playbook entries of a role as one comparable text (empty when it has none)."""
    roles = play.get("roles")
    if not isinstance(roles, list):
        raise ReachError("the playbook has no roles list")
    found: list[object] = []
    for entry in roles:
        value = entry.get("role") if isinstance(entry, Mapping) else entry
        if isinstance(value, str) and value.rsplit("/", maxsplit=1)[-1] == role:
            found.append(entry)
    return json.dumps(found, sort_keys=True, default=str) if found else ""


def entry_names(play: Mapping[str, object]) -> list[str]:
    """Return the roles of the play, in order."""
    roles = play.get("roles")
    if not isinstance(roles, list):
        raise ReachError("the playbook has no roles list")
    names: list[str] = []
    for entry in roles:
        value = entry.get("role") if isinstance(entry, Mapping) else entry
        if isinstance(value, str):
            names.append(value.rsplit("/", maxsplit=1)[-1])
    return names


def order_reaches(older: Mapping[str, object], newer: Mapping[str, object], role: str) -> bool:
    """Return whether the roles before or after the role, in order, differ between the commits."""
    before, after = entry_names(older), entry_names(newer)
    if role not in before or role not in after:
        return False
    here, there = before.index(role), after.index(role)
    return (before[:here], before[here + 1 :]) != (after[:there], after[there + 1 :])


def entry_reaches(older: Mapping[str, object], newer: Mapping[str, object], role: str) -> bool:
    """Return whether the role's entry in the playbook, with its `vars:`, differs."""
    return entries_of(older, role) != entries_of(newer, role)


def load_play(
    repo: Path, snap: Snapshot, host: str, env: Mapping[str, str] | None
) -> Mapping[str, object]:
    """Read the host playbook at a commit as its one play."""
    path = f"{PLAYBOOKS_DIR}/{host}.yml"
    if path not in snap.entries:
        raise ReachError(f"{path} is not in {snap.commit[:8]}")
    text = read_blobs(repo, [snap.entries[path][1]], env)[snap.entries[path][1]]
    loaded = load_yaml(text, path)
    if not isinstance(loaded, list) or len(loaded) != 1 or not isinstance(loaded[0], Mapping):
        raise ReachError(f"{path}: a host playbook is exactly one play")
    play: Mapping[str, object] = loaded[0]
    return play


def vars_file_paths(play: Mapping[str, object]) -> list[str]:
    """Return the repository paths of the files the play loads as `vars_files`."""
    raw = play.get("vars_files") or []
    if not isinstance(raw, list):
        raise ReachError("vars_files is not a list")
    found: list[str] = []
    for item in raw:
        names = item if isinstance(item, list) else [item]
        for name in names:
            if not isinstance(name, str):
                raise ReachError("a vars_files entry is not a path")
            replaced = PLAYBOOK_DIR_VAR.sub(PLAYBOOKS_DIR, name)
            if "{{" in replaced or "{%" in replaced or replaced.startswith("/"):
                raise ReachError(f"cannot resolve the vars file {name!r}")
            full = replaced if replaced != name else posixpath.join(PLAYBOOKS_DIR, name)
            found.append(posixpath.normpath(full))
    return found


def changed_keys(older: object, newer: object) -> set[str] | None:
    """Return the top-level keys whose value differs; None when a side is not a mapping."""
    left = {} if older is None else older
    right = {} if newer is None else newer
    if not isinstance(left, Mapping) or not isinstance(right, Mapping):
        return None
    return {str(k) for k in set(left) | set(right) if left.get(k) != right.get(k)}


def names_key(text: str, role: str, keys: Iterable[str]) -> str | None:
    """Return a key the text names as a word, or that starts with the role's own prefix."""
    for key in sorted(keys):
        if key.startswith(f"{role}_") or re.search(
            rf"(?<![A-Za-z0-9_]){re.escape(key)}(?![A-Za-z0-9_])", text
        ):
            return key
    return None


def blob_text(repo: Path, snap: Snapshot, path: str, env: Mapping[str, str] | None) -> str | None:
    """Return the text of a tracked file at a commit, or None when it is not tracked there."""
    if path not in snap.entries:
        return None
    sha = snap.entries[path][1]
    return read_blobs(repo, [sha], env)[sha]


def vars_reach(
    repo: Path,
    snaps: tuple[Snapshot, Snapshot],
    plays: tuple[Mapping[str, object], Mapping[str, object]],
    changed: Collection[str],
    role_text: str,
    role: str,
    env: Mapping[str, str] | None,
) -> str | None:
    """Return a changed vars file whose changed key the role names, or None.

    A file that cannot be compared key by key counts as reaching. An unnamed key does not.
    """
    wanted = dict.fromkeys(vars_file_paths(plays[0]) + vars_file_paths(plays[1]))
    for path in wanted:
        if path not in changed:
            continue
        sides: list[object] = []
        for snap in snaps:
            text = blob_text(repo, snap, path, env)
            sides.append(None if text is None else load_yaml(text, path))
        keys = changed_keys(sides[0], sides[1])
        if keys is None or names_key(role_text, role, keys) is not None:
            return path
    return None


def play_reaches(plays: tuple[Mapping[str, object], Mapping[str, object]]) -> bool:
    """Return whether any play-level key but `roles` differs: vars, vars_files, environment,
    become and the rest all reach every role the play lists."""
    left, right = (
        json.dumps({k: v for k, v in play.items() if k != "roles"}, sort_keys=True, default=str)
        for play in plays
    )
    return left != right


def check_names(host: str, roles: Collection[str], older: str, newer: str) -> None:
    """Refuse a name that is not a plain host, role or commit, before git sees it."""
    if HOST_NAME.fullmatch(host) is None:
        raise ReachError(f"{host!r} is not a host name")
    for role in roles:
        if ROLE_NAME.fullmatch(role) is None:
            raise ReachError(f"{role!r} is not a role name")
    for commit in (older, newer):
        if COMMIT_NAME.fullmatch(commit) is None:
            raise ReachError(f"{commit!r} is not a commit id")


def skipped_reach(
    repo: Path,
    host: str,
    roles: Collection[str],
    older: str,
    newer: str,
    env: Mapping[str, str] | None = None,
) -> list[Reached]:
    """Return each skipped role the pair reaches, with the first changed path that does.

    Raises:
        ReachError: something could not be read; the caller treats that as not proven.
    """
    check_names(host, roles, older, newer)
    if not roles:
        return []
    out = git(
        repo, "diff", "--no-renames", "--no-ext-diff", "--name-only", "-z", older, newer, env=env
    )
    changed = sorted(part.decode("utf-8") for part in out.split(b"\0") if part)
    if not changed:
        return []
    snaps = (snapshot(repo, older, env), snapshot(repo, newer, env))
    plays = (load_play(repo, snaps[0], host, env), load_play(repo, snaps[1], host, env))
    shas = {sha for snap in snaps for role in roles for _, sha in role_payload(snap, role)}
    shas |= {sha for snap in snaps for _role, _path, sha in reference_files(snap)}
    texts = read_blobs(repo, shas, env)
    graph = reference_graph(snaps, texts)
    playbook = f"{PLAYBOOKS_DIR}/{host}.yml"
    found: list[Reached] = []
    for role in sorted(roles):
        prefixes = role_prefixes(snaps, texts, role, graph)
        hit = next((p for p in changed if reaching_prefix(p, prefixes) is not None), None)
        if hit is not None:
            found.append(Reached(role, hit, prefixes.get(reaching_prefix(hit, prefixes) or "", "")))
            continue
        role_text = "\n".join(
            [texts[sha] for snap in snaps for _, sha in role_payload(snap, role)]
            + [entries_of(plays[0], role), entries_of(plays[1], role)]
        )
        if entry_reaches(plays[0], plays[1], role):
            found.append(Reached(role, playbook, "its entry in the playbook"))
        elif order_reaches(plays[0], plays[1], role):
            found.append(Reached(role, playbook, "the order of the roles around it"))
        elif play_reaches(plays):
            found.append(Reached(role, playbook, "a play-level key"))
        else:
            through = vars_reach(repo, snaps, plays, changed, role_text, role, env)
            if through is not None:
                found.append(Reached(role, through, "a vars file value it names"))
    return found
