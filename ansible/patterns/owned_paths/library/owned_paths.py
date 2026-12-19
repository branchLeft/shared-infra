#!/usr/bin/python
"""Remove what an older release no longer delivers, using a host-side record of what was.

A role declares the paths it delivers. This module keeps a manifest of them on the host and, on a
later run, removes the paths the manifest lists and the present release no longer declares, so an
older release applied after a newer one leaves what a fresh older release leaves. It cannot be a
role that other roles call (ANS-12), so each role links this file into its own library/.

It decides and removes; it never stops a unit, reloads systemd or places a file. The role does
those, in the order the pattern's README gives. It never reads a secret: a path marked secret or
state is recorded by name and never opened, hashed, moved or removed.
"""

import dataclasses
import errno
import hashlib
import json
import os
import re
import stat
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Literal

from ansible.module_utils.basic import AnsibleModule

DOCUMENTATION = r"""
module: owned_paths
short_description: Remove what the present release no longer delivers, from a host-side manifest
description:
  - V(state=plan) reads the manifest of O(owner) and says what the present release would remove,
    quarantine or leave. It changes nothing and runs in check mode.
  - V(state=apply) does what plan says, then writes the manifest as the old entries plus the
    declared ones. A path whose sha256 still matches the manifest is removed. A changed path is
    moved to a quarantine directory and never deleted. In check mode it reports and changes
    nothing.
  - V(state=record) writes the manifest as the declared entries, with their sha256, as the last
    step of a run, plus the retained entries below. In check mode it does nothing.
  - A listed path that the sweep refuses to touch, and that still exists, is kept in the manifest
    marked retained with its reason, so every later run tries it again and names it. It leaves the
    manifest when it is removed or gone, or when a release declares it again. A path that is
    the role's own root, or that another owner lists, is not retained.
  - A path the manifest lists as declared but not yet delivered (a run died between the first
    write and the record) is pending. The sweep never touches it and names it in
    RV(undelivered).
  - A missing manifest is the first run only when the module has never written one for this
    owner, which the marker file C(OWNER.adopted) beside it says. A missing manifest with the
    marker present, a malformed, symlinked or wrong-owner manifest, and a format other than 1 stop
    the run with nothing changed.
  - A path marked secret or state is never opened, hashed, moved or removed.
version_added: "1.0.0"
author:
  - AUTHOR_NAME
options:
  state:
    description: The step to run.
    type: str
    required: true
    choices: [plan, apply, record]
  owner:
    description: The role's name, which names C(/var/lib/branchleft/owned_paths/OWNER.json).
    type: str
    required: true
  roots:
    description:
      - The directories this role owns. The module acts on nothing outside them and never removes
        a root itself.
      - A root must be a real directory at least three parts deep, never a mount point, and never
        one of the system directories the module names. A directory other roles also write into
        (such as C(/etc/systemd/system)) needs O(roots[].name_prefixes).
    type: list
    elements: dict
    required: true
    suboptions:
      path:
        description: Absolute path of the directory.
        type: str
        required: true
      name_prefixes:
        description: The first part of a path owned under this root starts with one of these.
        type: list
        elements: str
        default: []
  declared:
    description: What the release delivers. A path outside every root must be secret or state.
    type: list
    elements: dict
    required: true
    suboptions:
      path:
        description: Absolute path.
        type: str
        required: true
      kind:
        description: What the path is. A V(unit) is a systemd unit file, stopped before removal.
        type: str
        required: true
        choices: [file, directory, link, unit]
      protect:
        description: V(secret) or V(state) exempts the path from every removal and from being read.
        type: str
        choices: [secret, state]
  stopped_units:
    description:
      - The unit names the role stopped and disabled this run, taken from C(units_to_stop) of plan.
      - Apply refuses to remove a unit file whose name is not here.
    type: list
    elements: str
    default: []
attributes:
  check_mode:
    support: full
    description: Plan runs as in an apply. Apply reports what it would remove. Record does nothing.
  diff_mode:
    support: partial
    description: Apply lists the paths it removes. No file content is ever returned.
"""

EXAMPLES = r"""
- name: Plan the sweep
  owned_paths:
    state: plan
    owner: EXAMPLE_ROLE
    roots:
      - path: /opt/EXAMPLE_ROLE/files
      - path: /etc/systemd/system
        name_prefixes: [EXAMPLE_ROLE]
    declared:
      - { path: /opt/EXAMPLE_ROLE/files/app.conf, kind: file }
      - { path: /etc/systemd/system/EXAMPLE_ROLE.service, kind: unit }
  register: example_role_plan
"""

RETURN = r"""
changed:
  description: Whether apply removed, quarantined or wrote something, or in check mode would.
  returned: always
  type: bool
first_run:
  description: No manifest exists and none was ever written, so nothing is removed.
  returned: when state is plan or apply
  type: bool
to_remove:
  description: Paths this step removes, or would remove.
  returned: when state is plan or apply
  type: list
  elements: str
to_quarantine:
  description: Paths whose sha256 differs or was not recorded, moved to quarantine or that would be.
  returned: when state is plan or apply
  type: list
  elements: str
units_to_stop:
  description: Names of the units in to_remove and to_quarantine to stop and disable before apply.
  returned: when state is plan or apply
  type: list
  elements: str
reload_needed:
  description: A listed unit the release does not declare, so systemd must be reloaded.
  returned: when state is plan or apply
  type: bool
gone:
  description: Listed paths that are already absent.
  returned: when state is plan or apply
  type: list
  elements: str
exempt:
  description: Listed paths marked secret or state, left alone.
  returned: when state is plan or apply
  type: list
  elements: str
refused:
  description: Listed paths the module will not touch, each with the reason.
  returned: when state is plan or apply
  type: list
  elements: dict
retained:
  description:
    - Refused paths that still exist, which stay in the manifest, each with the reason.
    - With state record, the retained entries the manifest already held.
  returned: always
  type: list
  elements: dict
undelivered:
  description: Listed paths the manifest recorded as declared but never as delivered, left alone.
  returned: when state is plan or apply
  type: list
  elements: str
quarantine_dir:
  description: Where this run's quarantined paths went.
  returned: when apply moved a path
  type: str
"""

State = Literal["plan", "apply", "record"]
STATES: tuple[State, ...] = ("plan", "apply", "record")
Kind = Literal["file", "directory", "link", "unit"]
KINDS: tuple[Kind, ...] = ("file", "directory", "link", "unit")
Protect = Literal["secret", "state"]
PROTECTS: tuple[Protect, ...] = ("secret", "state")
Status = Literal["pending", "retained"]
STATUSES: tuple[Status, ...] = ("pending", "retained")
Action = Literal["remove", "quarantine", "gone", "exempt", "refused", "undelivered"]

FORMAT = 1
OWNER_NAME = re.compile(r"[a-z][a-z0-9_]{0,62}")
SHA256 = re.compile(r"[0-9a-f]{64}")
PREFIX = re.compile(r"[A-Za-z0-9_.@-]{3,64}")
UNIT_NAME = re.compile(r"[A-Za-z0-9:_.@\\-]+\.(?:service|timer|path|socket)")
MANIFEST_NAME = re.compile(r"([a-z][a-z0-9_]{0,62})\.json")
MIN_ROOT_DEPTH = 3
MAX_ROOTS = 16
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
CHUNK = 1024 * 1024
QUARANTINE = "quarantine"
# A quarantine name is the path with its slashes changed. Past this many bytes it is shortened,
# leaving room under the filesystem's 255 for the number _free_name may add.
QUARANTINE_NAME_MAX = 200
QUARANTINE_DIGEST_CHARS = 16
# A refused path that still exists stays in the manifest, marked retained, so that a later run
# tries it again. These two reasons are the exceptions: a root is the role's own and is never
# removed, and a path another owner lists is that owner's to remove.
NOT_RETAINED = frozenset(("is_a_root", "claimed_by_another_owner"))
RETAINED_REASONS = (
    "outside_roots",
    "name_not_allowed",
    "link_in_path",
    "not_a_regular_file",
    "not_a_link",
    "not_a_directory",
    "not_empty",
    "mount_point",
    "unit_not_stopped",
    "changed_during_run",
)

# A root that is exactly one of these, or lies inside one of the trees, is refused.
FORBIDDEN_ROOTS = frozenset(
    "/ /etc /var /var/lib /var/log /var/tmp /tmp /opt /usr /usr/local /usr/bin /usr/sbin /usr/lib"
    " /lib /bin /sbin /home /root /srv /boot /etc/ssh /etc/sudoers.d /etc/systemd"
    " /var/lib/docker".split()
)
FORBIDDEN_TREES = ("/proc", "/sys", "/dev", "/run", "/boot", "/var/lib/docker")
# Directories other roles write into: a root here must name its files by prefix.
SHARED_ROOTS = frozenset(
    "/etc/systemd/system /usr/local/bin /usr/local/sbin /etc/cron.d /etc/sysctl.d"
    " /etc/logrotate.d /etc/default /etc/profile.d".split()
)

OPEN_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
OPEN_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class OwnedPathsError(Exception):
    """A value or a file the module refuses. Each subclass owns its message."""


class OwnerNameError(OwnedPathsError):
    """An owner that is not a plain role name."""

    def __init__(self, owner: str) -> None:
        super().__init__(f"owner {owner!r} must be lower-case letters, digits and underscores")


class RootRefusedError(OwnedPathsError):
    """A root the module will not act under."""

    def __init__(self, path: str, reason: str) -> None:
        super().__init__(f"root {path} refused: {reason}")


class DeclaredRefusedError(OwnedPathsError):
    """A declared path the module will not record."""

    def __init__(self, path: str, reason: str) -> None:
        super().__init__(f"declared path {path} refused: {reason}")


class DeclaredMissingError(OwnedPathsError):
    """A declared path that the release did not deliver, found at record."""

    def __init__(self, path: str, reason: str) -> None:
        super().__init__(f"declared path {path} is not as declared: {reason}")


class ManifestDirectoryError(OwnedPathsError):
    """The manifest directory is not one the module trusts."""

    def __init__(self, path: Path, reason: str) -> None:
        super().__init__(f"manifest directory {path} refused: {reason}")


class ManifestDeletedError(OwnedPathsError):
    """The manifest is gone and the marker says one was written."""

    def __init__(self, manifest: Path, marker: Path) -> None:
        super().__init__(
            f"{manifest} is missing but {marker} shows it was written: the manifest was deleted, "
            "so nothing is changed. An operator who means to start again removes both files."
        )


class ManifestSymlinkError(OwnedPathsError):
    """The manifest is a link."""

    def __init__(self, path: Path) -> None:
        super().__init__(f"manifest {path} is a symbolic link")


class ManifestNotRegularError(OwnedPathsError):
    """The manifest is not a regular file."""

    def __init__(self, path: Path) -> None:
        super().__init__(f"manifest {path} is not a regular file")


class ManifestOwnerError(OwnedPathsError):
    """The manifest belongs to someone else, or others can write it."""

    def __init__(self, path: Path, reason: str) -> None:
        super().__init__(f"manifest {path} refused: {reason}")


class ManifestMalformedError(OwnedPathsError):
    """The manifest does not read as format 1."""

    def __init__(self, path: Path, reason: str) -> None:
        super().__init__(f"manifest {path} is malformed: {reason}")


class ManifestFormatError(OwnedPathsError):
    """The manifest is a format this version does not read."""

    def __init__(self, path: Path, found: object) -> None:
        super().__init__(f"manifest {path} has format {found!r}; this version reads {FORMAT}")


class ParamTypeError(TypeError):
    """A value AnsibleModule validated is not the type this module reads it as."""

    def __init__(self, key: str, expected: str) -> None:
        super().__init__(f"{key} is not {expected}")


class PathThroughLinkError(Exception):
    """A part of a path is a link or not a directory; internal, becomes a refusal."""


class ChangedDuringRunError(Exception):
    """A path was swapped between the check and the act; internal, becomes a refusal."""


@dataclasses.dataclass(frozen=True)
class Settings:
    """Where the manifests live and who must own them."""

    manifest_dir: Path
    uid: int
    gid: int


DEFAULT = Settings(Path("/var/lib/branchleft/owned_paths"), 0, 0)


@dataclasses.dataclass(frozen=True)
class Root:
    """A directory the role owns, and the name prefixes its files carry there."""

    path: str
    name_prefixes: tuple[str, ...] = ()


@dataclasses.dataclass(frozen=True)
class Declared:
    """One path the present release delivers."""

    path: str
    kind: Kind
    protect: Protect | None = None


@dataclasses.dataclass(frozen=True)
class Entry:
    """One path the manifest lists. A protected path carries no hash and no target.

    ``status`` is ``pending`` for a path a release declared and the module has not yet recorded as
    delivered, and ``retained`` for a path no release declares that a sweep refused to remove while
    it still exists; ``reason`` then says why. Every other entry has neither.
    """

    path: str
    kind: Kind
    protect: Protect | None = None
    sha256: str | None = None
    target: str | None = None
    status: Status | None = None
    reason: str | None = None

    def as_json(self) -> dict[str, str]:
        """Return the entry as the manifest holds it; a key with no value is left out."""
        document = {"kind": self.kind, "path": self.path}
        for key, value in (
            ("protect", self.protect),
            ("reason", self.reason),
            ("sha256", self.sha256),
            ("status", self.status),
            ("target", self.target),
        ):
            if value is not None:
                document[key] = value
        return document


@dataclasses.dataclass(frozen=True)
class Manifest:
    """What the host holds for one owner."""

    owner: str
    entries: tuple[Entry, ...]


@dataclasses.dataclass(frozen=True)
class Verdict:
    """What the sweep does, or would do, with one listed path."""

    entry: Entry
    action: Action
    reason: str = ""


@dataclasses.dataclass(frozen=True)
class Sweep:
    """The verdicts on every listed path the release no longer declares."""

    first_run: bool
    verdicts: tuple[Verdict, ...] = ()
    kept: frozenset[str] = frozenset()

    def paths(self, action: Action) -> list[str]:
        """Return the paths with this action, in the order the sweep acted."""
        return [item.entry.path for item in self.verdicts if item.action == action]

    def retained(self) -> list[dict[str, str]]:
        """Return each refused path that stays in the manifest, with its reason."""
        return [
            {"path": item.entry.path, "reason": item.reason}
            for item in self.verdicts
            if item.entry.path in self.kept
        ]

    def units_to_stop(self) -> list[str]:
        """Return the names of the non-template units to be removed or quarantined."""
        names = [
            PurePosixPath(item.entry.path).name
            for item in self.verdicts
            if item.entry.kind == "unit" and item.action in ("remove", "quarantine")
        ]
        return sorted(name for name in names if "@." not in name)

    def reload_needed(self) -> bool:
        """Return whether a listed unit is, or was, removed so that systemd must reload."""
        return any(
            item.entry.kind == "unit" and item.action in ("remove", "quarantine", "gone")
            for item in self.verdicts
        )


@dataclasses.dataclass
class Run:
    """One run's settings and the lazily made quarantine directory."""

    settings: Settings
    owner: str
    act: bool
    stamp: str
    stopped: frozenset[str] | None
    claims: Callable[[], frozenset[str]]
    quarantine_path: Path | None = None
    removed: set[str] = dataclasses.field(default_factory=set)


ARGUMENT_SPEC: dict[str, dict[str, object]] = {
    "state": {"type": "str", "required": True, "choices": list(STATES)},
    "owner": {"type": "str", "required": True},
    "roots": {
        "type": "list",
        "elements": "dict",
        "required": True,
        "options": {
            "path": {"type": "str", "required": True},
            "name_prefixes": {"type": "list", "elements": "str", "default": []},
        },
    },
    "declared": {
        "type": "list",
        "elements": "dict",
        "required": True,
        "options": {
            "path": {"type": "str", "required": True},
            "kind": {"type": "str", "required": True, "choices": list(KINDS)},
            "protect": {"type": "str", "choices": list(PROTECTS)},
        },
    },
    "stopped_units": {"type": "list", "elements": "str", "default": []},
}


def _text(values: Mapping[str, object], key: str) -> str:
    """Return ``values[key]`` as a string.

    Raises:
        ParamTypeError: when the value is not a string.
    """
    value = values.get(key)
    if not isinstance(value, str):
        raise ParamTypeError(key, "a string")
    return value


def _texts(values: Mapping[str, object], key: str) -> tuple[str, ...]:
    """Return ``values[key]`` as a tuple of strings, empty when it is not given.

    Raises:
        ParamTypeError: when the value is given and is not a list of strings.
    """
    value = values.get(key)
    if value is None:
        return ()
    if not isinstance(value, Sequence) or isinstance(value, str):
        raise ParamTypeError(key, "a list of strings")
    if not all(isinstance(item, str) for item in value):
        raise ParamTypeError(key, "a list of strings")
    return tuple(str(item) for item in value)


def _mappings(values: Mapping[str, object], key: str) -> list[Mapping[str, object]]:
    """Return ``values[key]`` as a list of mappings.

    Raises:
        ParamTypeError: when the value is not a list of mappings.
    """
    value = values.get(key)
    if not isinstance(value, Sequence) or isinstance(value, str):
        raise ParamTypeError(key, "a list")
    found: list[Mapping[str, object]] = []
    for item in value:
        if not isinstance(item, Mapping):
            raise ParamTypeError(key, "a list of mappings")
        found.append(item)
    return found


def kind_of(value: str, path: str) -> Kind:
    """Return ``value`` as a kind.

    Raises:
        DeclaredRefusedError: when it is not one of the four kinds.
    """
    for kind in KINDS:
        if kind == value:
            return kind
    raise DeclaredRefusedError(path, f"kind {value!r} is not one of {', '.join(KINDS)}")


def protect_of(value: str | None, path: str) -> Protect | None:
    """Return ``value`` as a protect mark, or None.

    Raises:
        DeclaredRefusedError: when it is given and is not secret or state.
    """
    if value is None:
        return None
    for protect in PROTECTS:
        if protect == value:
            return protect
    raise DeclaredRefusedError(path, f"protect {value!r} is not secret or state")


def is_clean(path: str) -> bool:
    """Return whether ``path`` is absolute, normal and holds no dot part, NUL or newline."""
    if not path.startswith("/") or path.startswith("//") or "\0" in path or "\n" in path:
        return False
    pure = PurePosixPath(path)
    return str(pure) == path and all(part not in (".", "..") for part in pure.parts)


def depth(path: str) -> int:
    """Return how many parts a clean absolute path has below the filesystem root."""
    return len(PurePosixPath(path).parts) - 1


def under(root: str, path: str) -> bool:
    """Return whether ``path`` is strictly inside ``root``."""
    return path.startswith(root.rstrip("/") + "/")


def owner_of(raw: str) -> str:
    """Return ``raw`` as an owner name.

    Raises:
        OwnerNameError: when it is not a plain role name.
    """
    if OWNER_NAME.fullmatch(raw) is None:
        raise OwnerNameError(raw)
    return raw


def roots_from(values: Sequence[Mapping[str, object]]) -> tuple[Root, ...]:
    """Build the roots from the list AnsibleModule validated."""
    return tuple(
        Root(path=_text(item, "path"), name_prefixes=_texts(item, "name_prefixes"))
        for item in values
    )


def declared_from(values: Sequence[Mapping[str, object]]) -> tuple[Declared, ...]:
    """Build the declared paths from the list AnsibleModule validated."""
    found: list[Declared] = []
    for item in values:
        path = _text(item, "path")
        raw_protect = item.get("protect")
        found.append(
            Declared(
                path=path,
                kind=kind_of(_text(item, "kind"), path),
                protect=protect_of(raw_protect if isinstance(raw_protect, str) else None, path),
            )
        )
    return tuple(found)


def check_roots(roots: Sequence[Root], settings: Settings) -> tuple[Root, ...]:
    """Return the roots if every one is a directory the module may act under.

    Raises:
        RootRefusedError: when a root is shallow, a system directory, a link, a mount point,
            nested in another root, around the manifest directory, or shared and unprefixed.
    """
    if not roots or len(roots) > MAX_ROOTS:
        raise RootRefusedError("(roots)", f"give between 1 and {MAX_ROOTS} roots")
    for root in roots:
        if not is_clean(root.path):
            raise RootRefusedError(root.path, "not an absolute normalised path")
        if depth(root.path) < MIN_ROOT_DEPTH or root.path in FORBIDDEN_ROOTS:
            raise RootRefusedError(root.path, f"must be at least {MIN_ROOT_DEPTH} parts deep")
        if any(root.path == tree or under(tree, root.path) for tree in FORBIDDEN_TREES):
            raise RootRefusedError(root.path, "lies inside a system tree")
        manifests = str(settings.manifest_dir)
        if root.path == manifests or under(manifests, root.path) or under(root.path, manifests):
            raise RootRefusedError(root.path, "overlaps the manifest directory")
        if any(PREFIX.fullmatch(prefix) is None for prefix in root.name_prefixes):
            raise RootRefusedError(root.path, "a name prefix is not 3 to 64 plain characters")
        if root.path in SHARED_ROOTS and not root.name_prefixes:
            raise RootRefusedError(root.path, "other roles write here, so name prefixes are needed")
        if os.path.lexists(root.path):
            if os.path.realpath(root.path) != root.path or not Path(root.path).is_dir():
                raise RootRefusedError(root.path, "is a link, or has a link above it, or is a file")
            if os.path.ismount(root.path):
                raise RootRefusedError(root.path, "is a mount point")
    paths = [root.path for root in roots]
    for first in paths:
        if paths.count(first) > 1 or any(under(first, other) for other in paths):
            raise RootRefusedError(first, "is repeated or lies inside another root")
    return tuple(roots)


def root_for(path: str, roots: Sequence[Root]) -> Root | str:
    """Return the root that owns ``path``, or the reason no root does."""
    for root in roots:
        if path == root.path:
            return "is_a_root"
        if under(root.path, path):
            first = PurePosixPath(path).relative_to(root.path).parts[0]
            if root.name_prefixes and not first.startswith(root.name_prefixes):
                return "name_not_allowed"
            return root
    return "outside_roots"


def check_declared(declared: Sequence[Declared], roots: Sequence[Root]) -> tuple[Declared, ...]:
    """Return the declared paths if each may be recorded.

    Raises:
        DeclaredRefusedError: when a path is repeated, not clean, a unit with a bad name, or an
            unprotected path that is not strictly inside a root.
    """
    seen: set[str] = set()
    for item in declared:
        if not is_clean(item.path):
            raise DeclaredRefusedError(item.path, "not an absolute normalised path")
        if item.path in seen:
            raise DeclaredRefusedError(item.path, "declared twice")
        seen.add(item.path)
        if item.kind == "unit" and UNIT_NAME.fullmatch(PurePosixPath(item.path).name) is None:
            raise DeclaredRefusedError(
                item.path, "a unit name ends .service, .timer, .path or .socket"
            )
        if item.protect is None and isinstance(root_for(item.path, roots), str):
            raise DeclaredRefusedError(item.path, "not inside a root, so it cannot be swept")
    return tuple(declared)


def check_directory(settings: Settings) -> bool:
    """Return whether the manifest directory exists, after checking that it is one to trust.

    Raises:
        ManifestDirectoryError: when it is a link, has a link above it, is not a directory, is
            owned by someone else, or can be entered by group or others.
    """
    directory = settings.manifest_dir
    try:
        info = directory.lstat()
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(info.st_mode) or os.path.realpath(directory) != str(directory):
        raise ManifestDirectoryError(directory, "it is a link or has a link above it")
    if not stat.S_ISDIR(info.st_mode):
        raise ManifestDirectoryError(directory, "it is not a directory")
    if info.st_uid != settings.uid or stat.S_IMODE(info.st_mode) & 0o077:
        raise ManifestDirectoryError(
            directory, "it must be owned by root with no group or other access"
        )
    return True


def _object(value: object, path: Path, what: str) -> Mapping[str, object]:
    """Return ``value`` as a mapping.

    Raises:
        ManifestMalformedError: when it is not one.
    """
    if not isinstance(value, Mapping):
        raise ManifestMalformedError(path, f"{what} is not an object")
    return value


def _entry_from(raw: Mapping[str, object], path: Path) -> Entry:
    """Build one entry from the manifest's JSON.

    Raises:
        ManifestMalformedError: when a key is unknown, a value has the wrong type or form, or a
            protected path carries a hash or a target.
    """
    keys = ("kind", "path", "protect", "reason", "sha256", "status", "target")
    unknown = set(raw) - set(keys)
    if unknown:
        raise ManifestMalformedError(path, f"an entry has the unknown key {sorted(unknown)[0]!r}")
    text = {key: raw.get(key) for key in keys}
    entry_path, kind, protect = text["path"], text["kind"], text["protect"]
    if not isinstance(entry_path, str) or not is_clean(entry_path):
        raise ManifestMalformedError(path, "an entry has a path that is not absolute and normal")
    if not isinstance(kind, str) or kind not in KINDS:
        raise ManifestMalformedError(path, f"{entry_path} has an unknown kind")
    if protect is not None and protect not in PROTECTS:
        raise ManifestMalformedError(path, f"{entry_path} has an unknown protect mark")
    digest, target = text["sha256"], text["target"]
    if digest is not None and (not isinstance(digest, str) or SHA256.fullmatch(digest) is None):
        raise ManifestMalformedError(path, f"{entry_path} has a hash that is not a sha256")
    if target is not None and not isinstance(target, str):
        raise ManifestMalformedError(path, f"{entry_path} has a target that is not text")
    if protect is not None and (digest is not None or target is not None):
        raise ManifestMalformedError(
            path, f"{entry_path} is protected and carries a hash or target"
        )
    status, reason = text["status"], text["reason"]
    _check_marks(entry_path, status, reason, (protect, digest, target), path)
    return Entry(
        path=entry_path,
        kind=kind_of(kind, entry_path),
        protect=protect_of(protect if isinstance(protect, str) else None, entry_path),
        sha256=digest if isinstance(digest, str) else None,
        target=target if isinstance(target, str) else None,
        status=_status_of(status),
        reason=reason if isinstance(reason, str) else None,
    )


def _status_of(value: object) -> Status | None:
    """Return ``value`` as a status; it was checked by ``_check_marks``."""
    for status in STATUSES:
        if status == value:
            return status
    return None


def _check_marks(
    entry_path: str,
    status: object,
    reason: object,
    others: tuple[object, object, object],
    path: Path,
) -> None:
    """Refuse an entry whose status and reason do not fit each other and its other keys.

    A pending entry carries no hash or target and no reason. A retained entry carries one of the
    reasons a refused path is retained for. A protected entry carries neither.

    Raises:
        ManifestMalformedError: when they do not fit.
    """
    protect, digest, target = others
    if status is not None and status not in STATUSES:
        raise ManifestMalformedError(path, f"{entry_path} has an unknown status")
    if status == "retained":
        if reason not in RETAINED_REASONS:
            raise ManifestMalformedError(path, f"{entry_path} is retained for an unknown reason")
    elif reason is not None:
        raise ManifestMalformedError(path, f"{entry_path} has a reason but is not retained")
    if status is not None and protect is not None:
        raise ManifestMalformedError(path, f"{entry_path} is protected and has a status")
    if status == "pending" and (digest is not None or target is not None):
        raise ManifestMalformedError(path, f"{entry_path} is pending and carries a hash or target")


def decode(owner: str, raw: bytes, path: Path) -> Manifest:
    """Return the manifest in ``raw``.

    Raises:
        ManifestMalformedError: when it is not JSON of the shape format 1 has.
        ManifestFormatError: when its format is not 1.
    """
    try:
        document = _object(json.loads(raw.decode("utf-8")), path, "the document")
    except (UnicodeDecodeError, ValueError) as error:
        raise ManifestMalformedError(path, "it is not JSON") from error
    found = document.get("format")
    # Python reads true as 1 and 1.0 as 1, so the type is checked as well as the value.
    if type(found) is not int or found != FORMAT:
        raise ManifestFormatError(path, found)
    if set(document) != {"format", "owner", "entries"} or document.get("owner") != owner:
        raise ManifestMalformedError(
            path, "its keys are not format, owner and entries, or the owner differs"
        )
    listed = document.get("entries")
    if not isinstance(listed, list):
        raise ManifestMalformedError(path, "entries is not a list")
    entries = tuple(_entry_from(_object(item, path, "an entry"), path) for item in listed)
    if len({entry.path for entry in entries}) != len(entries):
        raise ManifestMalformedError(path, "a path is listed twice")
    return Manifest(owner=owner, entries=entries)


def encode(owner: str, entries: Sequence[Entry]) -> bytes:
    """Return the manifest bytes: sorted, no timestamps, so a round trip is byte-identical."""
    document = {
        "entries": [item.as_json() for item in sorted(entries, key=lambda item: item.path)],
        "format": FORMAT,
        "owner": owner,
    }
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _check_manifest_file(info: os.stat_result, path: Path, settings: Settings) -> None:
    """Refuse a manifest file that is not a regular file of the trusted user.

    Raises:
        ManifestNotRegularError: when it is not a regular file.
        ManifestOwnerError: when it is owned by someone else or group or others can use it.
    """
    if not stat.S_ISREG(info.st_mode):
        raise ManifestNotRegularError(path)
    if info.st_uid != settings.uid:
        raise ManifestOwnerError(path, f"it is owned by uid {info.st_uid}, not {settings.uid}")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise ManifestOwnerError(path, "group or others can use it")


def _read_trusted(path: Path, settings: Settings) -> bytes:
    """Return the bytes of a manifest file, read without following a link.

    Raises:
        ManifestSymlinkError: when the file is a link.
        ManifestNotRegularError: when it is not a regular file.
        ManifestOwnerError: when it is owned by someone else or group or others can use it.
        ManifestMalformedError: when it is larger than the limit.
        OSError: when the file cannot be opened for another reason.
    """
    try:
        descriptor = os.open(path, OPEN_FILE)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ManifestSymlinkError(path) from error
        raise
    try:
        _check_manifest_file(os.fstat(descriptor), path, settings)
    except BaseException:
        os.close(descriptor)
        raise
    with os.fdopen(descriptor, "rb") as handle:
        raw = handle.read(MAX_MANIFEST_BYTES + 1)
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ManifestMalformedError(path, "it is larger than the limit")
    return raw


def manifest_path(settings: Settings, owner: str) -> Path:
    """Return where an owner's manifest is."""
    return settings.manifest_dir / f"{owner}.json"


def marker_path(settings: Settings, owner: str) -> Path:
    """Return the marker the module writes once it has written an owner's manifest."""
    return settings.manifest_dir / f"{owner}.adopted"


def read_manifest(settings: Settings, owner: str) -> Manifest | None:
    """Return the owner's manifest, or None on the first run.

    The first run is a missing manifest with no marker. The marker is written after the first
    manifest and never removed, so a deleted manifest is not mistaken for a first run.

    Raises:
        ManifestDeletedError: when the manifest is missing and the marker is there.
    """
    if not check_directory(settings):
        return None
    path = manifest_path(settings, owner)
    if not os.path.lexists(path):
        if os.path.lexists(marker_path(settings, owner)):
            raise ManifestDeletedError(path, marker_path(settings, owner))
        return None
    return decode(owner, _read_trusted(path, settings), path)


def other_claims(settings: Settings, owner: str) -> frozenset[str]:
    """Return every path another owner's manifest lists; any unreadable manifest stops the run."""
    claimed: set[str] = set()
    if not check_directory(settings):
        return frozenset()
    for item in sorted(settings.manifest_dir.iterdir()):
        match = MANIFEST_NAME.fullmatch(item.name)
        if match is None or match.group(1) == owner:
            continue
        other = decode(match.group(1), _read_trusted(item, settings), item)
        claimed.update(entry.path for entry in other.entries)
    return frozenset(claimed)


def _sync(descriptor: int) -> None:
    """Flush a descriptor's data to disk."""
    os.fsync(descriptor)


def _private_directory(path: Path, settings: Settings) -> None:
    """Make ``path`` as a private directory unless it is already a real one.

    Raises:
        FileExistsError: when something that is not a real directory is there.
    """
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        if path.is_symlink() or not path.is_dir():
            raise
        return
    os.chown(path, settings.uid, settings.gid)


def write_atomically(directory: Path, name: str, content: bytes, settings: Settings) -> None:
    """Write ``content`` to a temporary file beside ``name``, then rename it into place.

    A crash leaves the old file whole, and at most a stray temporary the next write removes.
    """
    for stray in directory.glob(f".{name}.*"):
        if stray.is_file() and not stray.is_symlink():
            stray.unlink(missing_ok=True)
    descriptor, temporary = tempfile.mkstemp(dir=directory, prefix=f".{name}.")
    try:
        with os.fdopen(descriptor, "wb") as handle:
            os.fchmod(handle.fileno(), 0o600)
            os.fchown(handle.fileno(), settings.uid, settings.gid)
            handle.write(content)
            handle.flush()
            _sync(handle.fileno())
        os.replace(temporary, directory / name)
        directory_descriptor = os.open(directory, OPEN_DIRECTORY)
        try:
            _sync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
    finally:
        Path(temporary).unlink(missing_ok=True)


def write_manifest(settings: Settings, owner: str, entries: Sequence[Entry]) -> None:
    """Write the owner's manifest, then its marker, making the directory on the first write.

    The marker goes last: a crash between the two leaves a manifest and no marker, which reads
    as a normal run, and the next write adds the marker.
    """
    if not check_directory(settings):
        settings.manifest_dir.parent.mkdir(parents=True, exist_ok=True)
        _private_directory(settings.manifest_dir, settings)
    write_atomically(settings.manifest_dir, f"{owner}.json", encode(owner, entries), settings)
    marker = marker_path(settings, owner)
    if not os.path.lexists(marker):
        write_atomically(settings.manifest_dir, marker.name, b"", settings)


def after_sweep(verdict: Verdict, kept: frozenset[str]) -> Entry:
    """Return the entry as the intent manifest holds it once the sweep has judged it.

    A refused path that still exists is marked retained with its reason. Any other path the
    sweep judged loses an earlier retained mark: it was removed, quarantined or is gone, so the
    record drops it.
    """
    entry = verdict.entry
    if entry.path in kept:
        return dataclasses.replace(entry, status="retained", reason=verdict.reason)
    if entry.status == "retained":
        return dataclasses.replace(entry, status=None, reason=None)
    return entry


def intent_entries(
    old: Manifest | None, declared: Sequence[Declared], result: Sweep
) -> tuple[Entry, ...]:
    """Return the old entries plus the declared ones, written before the release delivers.

    A crash while the release delivers then leaves the manifest listing everything that may have
    been placed. A declared path keeps its recorded hash while its kind and mark are unchanged.
    A declared path the manifest did not list as delivered is written as pending: no hash, and a
    later sweep never touches it, because the module cannot tell that it put what is there.
    """
    judged = {verdict.entry.path: verdict for verdict in result.verdicts}
    by_path = {
        item.path: after_sweep(judged[item.path], result.kept) if item.path in judged else item
        for item in (old.entries if old else ())
    }
    for item in declared:
        before = by_path.get(item.path)
        delivered = (
            before is not None
            and before.kind == item.kind
            and before.protect is None
            and before.status != "pending"
        )
        keep = delivered and item.protect is None
        by_path[item.path] = Entry(
            path=item.path,
            kind=item.kind,
            protect=item.protect,
            sha256=before.sha256 if before is not None and keep else None,
            target=before.target if before is not None and keep else None,
            status="pending" if item.protect is None and not delivered else None,
        )
    return tuple(sorted(by_path.values(), key=lambda item: item.path))


def _digest(parent: int, name: str, info: os.stat_result) -> str:
    """Return the sha256 of a regular file, opened without following a link.

    Raises:
        ChangedDuringRunError: when the file opened is not the one that was examined.
    """
    descriptor = os.open(name, OPEN_FILE, dir_fd=parent)
    with os.fdopen(descriptor, "rb") as handle:
        opened = os.fstat(handle.fileno())
        if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise ChangedDuringRunError
        digest = hashlib.sha256()
        for block in iter(lambda: handle.read(CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def _descend(parent: int, name: str) -> int:
    """Open a directory below ``parent`` without following a link.

    Raises:
        PathThroughLinkError: when the part is a link or not a directory.
        OSError: when it cannot be opened for another reason.
    """
    try:
        return os.open(name, OPEN_DIRECTORY, dir_fd=parent)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR):
            raise PathThroughLinkError from error
        raise


def open_parent(root: str, parts: Sequence[str]) -> int:
    """Return a descriptor of the directory that holds the last of ``parts``, below ``root``.

    Every directory on the way is opened with O_NOFOLLOW, so no link is ever followed.

    Raises:
        PathThroughLinkError: when the root or a part is a link or not a directory.
        OSError: when it cannot be opened for another reason.
    """
    try:
        descriptor = os.open(root, OPEN_DIRECTORY)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR):
            raise PathThroughLinkError from error
        raise
    try:
        for part in parts[:-1]:
            child = _descend(descriptor, part)
            os.close(descriptor)
            descriptor = child
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def is_absent(path: str) -> bool:
    """Return whether ``path`` is certainly not there, walking from ``/`` and following no link.

    A path that exists, or that cannot be told apart from one that does (a link on the way, an
    error), is not absent. A part that is not a directory cannot hold the rest, so the rest is.
    """
    parts = PurePosixPath(path).parts[1:]
    descriptor = os.open("/", OPEN_DIRECTORY)
    try:
        for index, part in enumerate(parts):
            try:
                info = os.stat(part, dir_fd=descriptor, follow_symlinks=False)
            except FileNotFoundError:
                return True
            except OSError:
                return False
            if index == len(parts) - 1 or stat.S_ISLNK(info.st_mode):
                return False
            if not stat.S_ISDIR(info.st_mode):
                return True
            try:
                child = os.open(part, OPEN_DIRECTORY, dir_fd=descriptor)
            except FileNotFoundError:
                return True
            except OSError:
                return False
            os.close(descriptor)
            descriptor = child
        return False
    finally:
        os.close(descriptor)


def same_device(parent: os.stat_result, child: os.stat_result) -> bool:
    """Return whether a directory is on its parent's filesystem, so is not a mount point."""
    return parent.st_dev == child.st_dev


def _judge(
    entry: Entry, parent: int, name: str, info: os.stat_result, run: Run
) -> tuple[Action, str]:
    """Decide what to do with a path that exists, from what the manifest recorded of it.

    A directory is empty when only paths this run removes are left in it, so a plan agrees
    with the apply that follows it.
    """
    mode = info.st_mode
    if entry.kind in ("file", "unit"):
        if not stat.S_ISREG(mode):
            return "refused", "not_a_regular_file"
        digest = _digest(parent, name, info)
        if entry.sha256 is None:
            return "quarantine", "no_recorded_hash"
        if digest != entry.sha256:
            return "quarantine", "changed"
        return "remove", ""
    if entry.kind == "link":
        if not stat.S_ISLNK(mode):
            return "refused", "not_a_link"
        if entry.target is None:
            return "quarantine", "no_recorded_hash"
        if os.readlink(name, dir_fd=parent) != entry.target:
            return "quarantine", "changed"
        return "remove", ""
    if not stat.S_ISDIR(mode):
        return "refused", "not_a_directory"
    if not same_device(os.fstat(parent), info):
        return "refused", "mount_point"
    inside = os.open(name, OPEN_DIRECTORY, dir_fd=parent)
    try:
        if [n for n in os.listdir(inside) if f"{entry.path}/{n}" not in run.removed]:
            return "refused", "not_empty"
    finally:
        os.close(inside)
    return "remove", ""


def _quarantine_directory(run: Run) -> Path:
    """Return this run's quarantine directory, making it private on first use."""
    if run.quarantine_path is None:
        base = run.settings.manifest_dir / QUARANTINE
        for step in (base, base / run.owner, base / run.owner / run.stamp):
            _private_directory(step, run.settings)
        run.quarantine_path = base / run.owner / run.stamp
    return run.quarantine_path


def quarantine_name(path: str) -> str:
    """Return the name a path is kept under in quarantine: its slashes changed to two underscores.

    A name longer than ``QUARANTINE_NAME_MAX`` bytes would fail every run at that path, since the
    filesystem allows 255. It is cut and ends with a digest of the whole path, so the same path
    always gets the same name and two long paths with one start do not share one.
    """
    raw = os.fsencode(path.lstrip("/").replace("/", "__"))
    if len(raw) <= QUARANTINE_NAME_MAX:
        return os.fsdecode(raw)
    digest = hashlib.sha256(raw).hexdigest()[:QUARANTINE_DIGEST_CHARS]
    head = raw[: QUARANTINE_NAME_MAX - QUARANTINE_DIGEST_CHARS - 1]
    return os.fsdecode(head + b"~" + digest.encode("ascii"))


def _free_name(directory: int, wanted: str) -> str:
    """Return a name in the quarantine directory that is not taken."""
    candidate, number = wanted, 0
    while True:
        try:
            os.stat(candidate, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            return candidate
        number += 1
        candidate = f"{wanted}.{number}"


def _copy_out(parent: int, name: str, info: os.stat_result, directory: int, target: str) -> None:
    """Copy a path across filesystems into quarantine, then unlink the original."""
    if stat.S_ISLNK(info.st_mode):
        os.symlink(os.readlink(name, dir_fd=parent), target, dir_fd=directory)
    else:
        source = os.open(name, OPEN_FILE, dir_fd=parent)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        with os.fdopen(source, "rb") as reader:
            copy = os.open(target, flags, 0o600, dir_fd=directory)
            with os.fdopen(copy, "wb") as writer:
                for block in iter(lambda: reader.read(CHUNK), b""):
                    writer.write(block)
                writer.flush()
                os.fchmod(writer.fileno(), stat.S_IMODE(info.st_mode))
                _sync(writer.fileno())
    os.unlink(name, dir_fd=parent)


def _quarantine(run: Run, entry: Entry, parent: int, name: str, info: os.stat_result) -> None:
    """Move a changed path into this run's quarantine directory; it is never deleted.

    Raises:
        OSError: when the move fails for a reason other than a second filesystem.
    """
    destination = _quarantine_directory(run)
    directory = os.open(destination, OPEN_DIRECTORY)
    try:
        target = _free_name(directory, quarantine_name(entry.path))
        try:
            os.rename(name, target, src_dir_fd=parent, dst_dir_fd=directory)
        except OSError as error:
            if error.errno != errno.EXDEV:
                raise
            _copy_out(parent, name, info, directory, target)
    finally:
        os.close(directory)


def examine(entry: Entry, root: Root, run: Run) -> Verdict:
    """Decide, and when ``run.act`` is set carry out, what happens to one listed path."""
    parts = PurePosixPath(entry.path).relative_to(root.path).parts
    try:
        parent = open_parent(root.path, parts)
    except FileNotFoundError:
        return Verdict(entry, "gone")
    except PathThroughLinkError:
        return Verdict(entry, "refused", "link_in_path")
    name = parts[-1]
    try:
        try:
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return Verdict(entry, "gone")
        try:
            action, reason = _judge(entry, parent, name, info, run)
        except ChangedDuringRunError:
            return Verdict(entry, "refused", "changed_during_run")
        if action not in ("remove", "quarantine"):
            return Verdict(entry, action, reason)
        if entry.kind == "unit" and run.stopped is not None and not _stopped(entry, run.stopped):
            return Verdict(entry, "refused", "unit_not_stopped")
        if run.act:
            _act(run, entry, action, parent, name, info)
        run.removed.add(entry.path)
        return Verdict(entry, action, reason)
    finally:
        os.close(parent)


def _stopped(entry: Entry, stopped: frozenset[str]) -> bool:
    """Return whether the role stopped a unit, or the unit is a template the role cannot stop."""
    name = PurePosixPath(entry.path).name
    return name in stopped or "@." in name


def _act(
    run: Run, entry: Entry, action: Action, parent: int, name: str, info: os.stat_result
) -> None:
    """Remove or quarantine one path that was just examined.

    Raises:
        ChangedDuringRunError: when the path is no longer the one that was examined.
    """
    current = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
        raise ChangedDuringRunError
    if action == "quarantine":
        _quarantine(run, entry, parent, name, info)
    elif entry.kind == "directory":
        os.rmdir(name, dir_fd=parent)
    else:
        os.unlink(name, dir_fd=parent)


def judge_entry(entry: Entry, roots: Sequence[Root], run: Run) -> Verdict:
    """Return the verdict on one listed path the release no longer declares."""
    if entry.protect is not None:
        return Verdict(entry, "exempt", entry.protect)
    if entry.status == "pending":
        return Verdict(entry, "undelivered")
    root = root_for(entry.path, roots)
    if isinstance(root, str):
        return Verdict(entry, "refused", root)
    if entry.path in run.claims():
        return Verdict(entry, "refused", "claimed_by_another_owner")
    try:
        return examine(entry, root, run)
    except ChangedDuringRunError:
        return Verdict(entry, "refused", "changed_during_run")


def sweep(
    manifest: Manifest | None, declared: Sequence[Declared], roots: Sequence[Root], run: Run
) -> Sweep:
    """Return what the release no longer declares of what the manifest lists, deepest first.

    A host with no manifest adopts and removes nothing.
    """
    if manifest is None:
        return Sweep(first_run=True)
    kept = {item.path for item in declared}
    stale = [entry for entry in manifest.entries if entry.path not in kept]
    stale.sort(key=lambda entry: (-depth(entry.path), entry.path))
    verdicts = tuple(judge_entry(item, roots, run) for item in stale)
    retained = frozenset(
        item.entry.path
        for item in verdicts
        if item.action == "refused"
        and item.reason not in NOT_RETAINED
        and not is_absent(item.entry.path)
    )
    return Sweep(first_run=False, verdicts=verdicts, kept=retained)


def observe(item: Declared, roots: Sequence[Root]) -> Entry:
    """Return the entry for a declared path as the host holds it, hashing a file.

    Raises:
        DeclaredMissingError: when the path is absent, is a link in the path or of the wrong kind.
    """
    if item.protect is not None:
        return Entry(path=item.path, kind=item.kind, protect=item.protect)
    root = root_for(item.path, roots)
    if isinstance(root, str):
        raise DeclaredMissingError(item.path, root)
    parts = PurePosixPath(item.path).relative_to(root.path).parts
    try:
        parent = open_parent(root.path, parts)
    except (FileNotFoundError, PathThroughLinkError) as error:
        raise DeclaredMissingError(
            item.path, "it is not there, or a link is in its path"
        ) from error
    try:
        try:
            info = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError as error:
            raise DeclaredMissingError(item.path, "it is not there") from error
        wanted = {"file": stat.S_ISREG, "unit": stat.S_ISREG, "directory": stat.S_ISDIR}
        if item.kind == "link":
            if not stat.S_ISLNK(info.st_mode):
                raise DeclaredMissingError(item.path, "it is not a link")
            return Entry(item.path, "link", target=os.readlink(parts[-1], dir_fd=parent))
        if not wanted[item.kind](info.st_mode):
            raise DeclaredMissingError(item.path, f"it is not a {item.kind}")
        if item.kind == "directory":
            return Entry(item.path, "directory")
        try:
            return Entry(item.path, item.kind, sha256=_digest(parent, parts[-1], info))
        except ChangedDuringRunError as error:
            raise DeclaredMissingError(item.path, "it changed while it was read") from error
    finally:
        os.close(parent)


def report(result: Sweep) -> dict[str, object]:
    """Return the sweep as the module's result."""
    return {
        "first_run": result.first_run,
        "to_remove": result.paths("remove"),
        "to_quarantine": result.paths("quarantine"),
        "units_to_stop": result.units_to_stop(),
        "reload_needed": result.reload_needed(),
        "gone": result.paths("gone"),
        "exempt": result.paths("exempt"),
        "undelivered": result.paths("undelivered"),
        "retained": result.retained(),
        "refused": [
            {"path": item.entry.path, "reason": item.reason}
            for item in result.verdicts
            if item.action == "refused"
        ],
    }


def make_run(settings: Settings, owner: str, *, act: bool, stopped: frozenset[str] | None) -> Run:
    """Return a run whose claims are read from the other manifests only when first needed."""
    cache: list[frozenset[str]] = []

    def claims() -> frozenset[str]:
        if not cache:
            cache.append(other_claims(settings, owner))
        return cache[0]

    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    return Run(settings, owner, act, stamp, stopped, claims)


def apply_step(
    settings: Settings,
    owner: str,
    declared: Sequence[Declared],
    roots: Sequence[Root],
    stopped: frozenset[str],
    *,
    check_mode: bool,
) -> dict[str, object]:
    """Remove what is no longer declared, then write the manifest as old plus declared.

    The manifest is written only after every removal has succeeded, by write then rename.
    """
    manifest = read_manifest(settings, owner)
    run = make_run(settings, owner, act=not check_mode, stopped=stopped)
    result = sweep(manifest, declared, roots, run)
    wanted = intent_entries(manifest, declared, result)
    would_write = manifest is None or wanted != manifest.entries
    if would_write and not check_mode:
        write_manifest(settings, owner, wanted)
    answer = report(result)
    answer["changed"] = bool(result.paths("remove") or result.paths("quarantine") or would_write)
    if run.quarantine_path is not None:
        answer["quarantine_dir"] = str(run.quarantine_path)
    return answer


def record_step(
    settings: Settings,
    owner: str,
    declared: Sequence[Declared],
    roots: Sequence[Root],
    *,
    check_mode: bool,
) -> dict[str, object]:
    """Write the manifest as the declared entries, with the hashes the host holds now.

    The retained entries no release declares stay, until they are gone or declared again.
    Check mode does nothing: no action ran.
    """
    manifest = read_manifest(settings, owner)
    named = {item.path for item in declared}
    keep = tuple(
        entry
        for entry in (manifest.entries if manifest else ())
        if entry.status == "retained" and entry.path not in named
    )
    retained = [{"path": entry.path, "reason": entry.reason or ""} for entry in keep]
    if check_mode:
        return {"changed": False, "retained": retained}
    entries = (*(observe(item, roots) for item in declared), *keep)
    path = manifest_path(settings, owner)
    wanted = encode(owner, entries)
    current = _read_trusted(path, settings) if os.path.lexists(path) else None
    if current == wanted and os.path.lexists(marker_path(settings, owner)):
        return {"changed": False, "retained": retained}
    write_manifest(settings, owner, entries)
    return {"changed": current != wanted, "retained": retained}


def diff_of(answer: Mapping[str, object]) -> dict[str, str]:
    """Return the paths an apply removes or quarantines as a before and after, for diff mode."""
    gone: list[str] = []
    for key in ("to_remove", "to_quarantine"):
        value = answer.get(key)
        if isinstance(value, list):
            gone.extend(str(item) for item in value)
    return {"before": "".join(f"{path}\n" for path in gone), "after": ""}


def main() -> None:
    """Run as an Ansible module."""
    module = AnsibleModule(argument_spec=ARGUMENT_SPEC, supports_check_mode=True)
    params: dict[str, object] = dict(module.params)
    try:
        owner = owner_of(_text(params, "owner"))
        roots = check_roots(roots_from(_mappings(params, "roots")), DEFAULT)
        declared = check_declared(declared_from(_mappings(params, "declared")), roots)
        state = _text(params, "state")
        if state == "record":
            answer = record_step(DEFAULT, owner, declared, roots, check_mode=module.check_mode)
        elif state == "apply":
            stopped = frozenset(_texts(params, "stopped_units"))
            answer = apply_step(
                DEFAULT, owner, declared, roots, stopped, check_mode=module.check_mode
            )
        else:
            run = make_run(DEFAULT, owner, act=False, stopped=None)
            answer = report(sweep(read_manifest(DEFAULT, owner), declared, roots, run))
            answer["changed"] = False
    except (OwnedPathsError, ParamTypeError, OSError) as error:
        module.fail_json(msg=str(error))
    for key, wording in (
        ("refused", "refused"),
        ("retained", "keeps in the manifest"),
        ("undelivered", "found no record of delivering"),
    ):
        listed = answer.get(key)
        if isinstance(listed, list):
            for item in listed:
                module.warn(f"owned_paths {wording} {item}")
    if module._diff and answer.get("changed"):  # noqa: SLF001 - Ansible's own flag for diff mode
        answer["diff"] = diff_of(answer)
    module.exit_json(**answer)


if __name__ == "__main__":
    main()
