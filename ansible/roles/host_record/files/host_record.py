#!/usr/bin/python3
"""Record what a host has after an apply, and compare the host with that record.

Commands: `record COMMIT`, `compare COMMIT`, `list`. Exit 0 clean, 1 differences, 2 failure.
The record's shape, the exclusion rules and the limits are in the role's README.
"""

from __future__ import annotations

import argparse
import fcntl
import fnmatch
import grp
import hashlib
import ipaddress
import json
import os
import pwd
import re
import signal
import socket
import stat
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Final, NoReturn, TextIO

SCHEMA: Final = 1
KEEP: Final = 10
STATE_DIR: Final = "/var/lib/host-record"
DECLARATION_DIR: Final = "/etc/host-record.d"
SYSTEMCTL: Final = "/usr/bin/systemctl"
DPKG_QUERY: Final = "/usr/bin/dpkg-query"
DOCKER: Final = "/usr/bin/docker"
PROC_NET: Final = "/proc/net"
ACCOUNTS_FILE: Final = "/etc/passwd"
GROUP: Final = "/etc/group"

COMMIT: Final = re.compile(r"\A[0-9a-f]{40}\Z")
RECORD_NAME: Final = re.compile(r"\A[0-9a-f]{40}\.json\Z")
DECLARATION_NAME: Final = re.compile(r"\A[a-z0-9][a-z0-9_.-]*\.dirs\Z")
# At least two components, so a whole top-level tree such as /etc cannot be declared.
DIRECTORY: Final = re.compile(r"\A(?:/[A-Za-z0-9._@+-]+){2,}\Z")
TEMP_PREFIX: Final = ".tmp-"

# Never declared: the kernel's views, scratch space, and the stores that change on their own.
FORBIDDEN_ROOTS: Final = (
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/tmp",  # noqa: S108 (a path that is refused, never used)
    "/var/tmp",  # noqa: S108 (a path that is refused, never used)
    "/var/run",
    "/var/lib/docker",
    "/var/lib/containerd",
    STATE_DIR,
)
# File names left out of the files section: editor, interpreter and scratch leftovers.
EXCLUDED_NAMES: Final = ("__pycache__", "*.pyc", "*.swp", "*.swo", "*~", "*.tmp", ".#*")
# Units whose names carry a login session's number, so they come and go with who is logged in.
SESSION_UNIT: Final = re.compile(r"\A(?:user|user-runtime-dir)@[0-9]+\.service\Z")
UNIT_TYPES: Final = "service,timer,socket,path"
UNIT_PROPERTIES: Final = "Id,LoadState,ActiveState,UnitFileState,Type,RemainAfterExit,Transient"
# Linux starts its ephemeral range here; a listener above it is a client socket, not a service.
EPHEMERAL_PORT: Final = 32768

MAX_ENTRIES: Final = 100_000
MAX_DEPTH: Final = 24
MAX_SMALL_FILE: Final = 8 * 1024 * 1024
MAX_RECORD: Final = 256 * 1024 * 1024
COMMAND_TIMEOUT: Final = 120
CHUNK: Final = 1024 * 1024
BATCH: Final = 100

SECTION_ORDER: Final = (
    "units",
    "ports",
    "packages",
    "users",
    "groups",
    "compose_projects",
    "compose_services",
    "files",
)
# The word each line uses for what changed. The files section names each entry by its own type.
NOUNS: Final = {
    "units": "unit",
    "ports": "port",
    "packages": "package",
    "users": "user",
    "groups": "group",
    "compose_projects": "compose project",
    "compose_services": "compose service",
}

Attrs = dict[str, str]
Section = dict[str, Attrs]
Sections = dict[str, Section]
Runner = Callable[[Sequence[str]], str]
Collector = Callable[[], Section]
CollectorFactory = Callable[[Sequence[str]], Mapping[str, Collector]]


class Failure(Exception):  # noqa: N818 (a run that could not finish, named for what it says)
    """The program could not do what was asked. It ends in exit 2 and is never read as clean."""


@dataclass(frozen=True)
class Config:
    """Where the program reads and writes. Only the tests use anything but the defaults."""

    state_dir: str = STATE_DIR
    declaration_dir: str = DECLARATION_DIR
    passwd: str = ACCOUNTS_FILE
    group: str = GROUP
    proc_net: str = PROC_NET
    docker: str = DOCKER
    owner_uid: int = 0
    keep: int = KEEP


@dataclass(frozen=True)
class Record:
    """What `record` stores: the commit, the directories it looked in, and every section."""

    commit: str
    declared_dirs: tuple[str, ...]
    sections: Sections


def run_command(argv: Sequence[str]) -> str:
    """Run one fixed argument list with no shell and return its output.

    Raises:
        Failure: the command could not start, timed out or exited non-zero. Its output is
            never repeated, because a container's inspect output can hold a secret.
    """
    name = Path(argv[0]).name
    try:
        done = subprocess.run(  # noqa: S603 (every argv is built here from fixed words)
            list(argv),
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "SYSTEMD_COLORS": "0"},
            timeout=COMMAND_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        message = f"{name} could not run ({type(error).__name__})"
        raise Failure(message) from error
    if done.returncode != 0:
        message = f"{name} exited {done.returncode}"
        raise Failure(message)
    try:
        return done.stdout.decode("utf-8")
    except UnicodeDecodeError as error:
        message = f"{name} printed text that is not UTF-8"
        raise Failure(message) from error


def fail(message: str) -> NoReturn:
    """End the run as a failure.

    Raises:
        Failure: always.
    """
    raise Failure(message)


# ---------------------------------------------------------------------------------------------
# Reading the host: parsers of text are pure, so they are tested on fixtures.
# ---------------------------------------------------------------------------------------------


def parse_unit_names(*listings: str) -> list[str]:
    """The sorted, de-duplicated unit names in the first column of systemctl listings.

    A template (`name@.service`) is left out: its instances are the units that run.
    """
    names: set[str] = set()
    for listing in listings:
        for line in listing.splitlines():
            fields = line.split()
            if fields and "." in fields[0] and not fields[0].endswith("@.service"):
                names.add(fields[0])
    return sorted(names)


def parse_property_blocks(text: str) -> list[dict[str, str]]:
    """The `Key=value` blocks `systemctl show` prints for several units, one per blank line."""
    blocks: list[dict[str, str]] = []
    for chunk in text.split("\n\n"):
        block = dict(line.partition("=")[::2] for line in chunk.splitlines() if "=" in line)
        if block:
            blocks.append(block)
    return blocks


def units_section(blocks: Sequence[Mapping[str, str]]) -> Section:
    """Each unit's enabled and active state, with the volatile units left out by rule.

    Raises:
        Failure: a block names no unit.
    """
    timers = {
        block.get("Id", "")[: -len(".timer")]
        for block in blocks
        if block.get("Id", "").endswith(".timer")
    }
    section: Section = {}
    for block in blocks:
        name = block.get("Id", "")
        if not name:
            fail("systemctl show printed a block with no Id")
        if block.get("Transient") == "yes" or block.get("LoadState") == "not-found":
            continue
        if SESSION_UNIT.match(name):
            continue
        active = block.get("ActiveState", "")
        # A unit that runs and stops on its own, or on its timer, is idle between runs.
        runs_on_its_own = (
            block.get("Type") == "oneshot" and block.get("RemainAfterExit") == "no"
        ) or (name.endswith(".service") and name[: -len(".service")] in timers)
        if runs_on_its_own and active != "failed":
            active = "idle"
        section[name] = {"active": active, "enabled": block.get("UnitFileState") or "none"}
    return section


def packages_section(text: str) -> Section:
    """Each installed package's version, from `dpkg-query --show` with a tab-separated format.

    Raises:
        Failure: a line is not four tab-separated fields.
    """
    section: Section = {}
    for line in text.splitlines():
        fields = line.split("\t")
        if len(fields) != 4:  # noqa: PLR2004 (package, architecture, version, status)
            fail("dpkg-query printed a line that is not four fields")
        package, architecture, version, status = fields
        if status.strip() == "ii":
            section[f"{package}:{architecture}"] = {"version": version}
    return section


def _address(word: str) -> str:
    raw = bytes.fromhex(word)
    if len(raw) == 4:  # noqa: PLR2004 (an IPv4 address)
        return socket.inet_ntoa(raw[::-1])
    if len(raw) == 16:  # noqa: PLR2004 (an IPv6 address)
        swapped = b"".join(raw[start : start + 4][::-1] for start in range(0, 16, 4))
        return f"[{ipaddress.IPv6Address(swapped).compressed}]"
    return fail("a socket address has an unexpected length")


def ports_section(protocol: str, text: str) -> Section:
    """The listening sockets of one `/proc/net/<protocol>` table, ephemeral ports left out.

    Raises:
        Failure: a row cannot be read.
    """
    listening = "0A" if protocol.startswith("tcp") else "07"
    section: Section = {}
    for line in text.splitlines()[1:]:
        fields = line.split()
        if not fields:
            continue
        if len(fields) < 4:  # noqa: PLR2004 (slot, local, remote, state)
            fail(f"{protocol} has a row that cannot be read")
        address, _, port_hex = fields[1].partition(":")
        try:
            port = int(port_hex, 16)
            shown = _address(address)
        except ValueError as error:
            message = f"{protocol} has an address that cannot be read"
            raise Failure(message) from error
        if fields[3] == listening and port < EPHEMERAL_PORT:
            section[f"{protocol} {shown}:{port}"] = {}
    return section


def users_section(text: str) -> Section:
    """Each account's uid, gid, home and shell from the passwd file. No password field is read.

    Raises:
        Failure: a line is not seven colon-separated fields.
    """
    section: Section = {}
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) != 7:  # noqa: PLR2004 (the passwd format)
            fail("the passwd file has a line that is not seven fields")
        name, _, uid, gid, _, home, shell = fields
        section[name] = {"gid": gid, "home": home, "shell": shell, "uid": uid}
    return section


def groups_section(text: str) -> Section:
    """Each group's gid and sorted members from the group file.

    Raises:
        Failure: a line is not four colon-separated fields.
    """
    section: Section = {}
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) != 4:  # noqa: PLR2004 (the group format)
            fail("the group file has a line that is not four fields")
        name, _, gid, members = fields
        section[name] = {
            "gid": gid,
            "members": ",".join(sorted(m for m in members.split(",") if m)),
        }
    return section


def containers_sections(lines: str) -> tuple[Section, Section]:
    """The compose projects and services from one JSON object per container (see the README).

    Raises:
        Failure: a line is not a JSON object of the expected shape.
    """
    projects: Section = {}
    gathered: dict[str, dict[str, set[str]]] = {}
    seen: dict[str, list[str]] = {}
    for line in lines.splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except ValueError as error:
            message = "docker inspect printed a line that is not JSON"
            raise Failure(message) from error
        if not isinstance(item, dict):
            fail("docker inspect printed a line that is not an object")
        labels = item.get("labels")
        image, image_id, state = item.get("image"), item.get("image_id"), item.get("state")
        if not (
            isinstance(labels, dict) and all(isinstance(v, str) for v in (image, image_id, state))
        ):
            fail("docker inspect printed an object of the wrong shape")
        project = labels.get("com.docker.compose.project")
        service = labels.get("com.docker.compose.service")
        if not isinstance(project, str) or not isinstance(service, str):
            fail("a compose container has no project or service label")
        if labels.get("com.docker.compose.oneoff") == "True":
            continue
        projects[project] = {}
        key = f"{project}/{service}"
        parts = gathered.setdefault(key, {"image_ids": set(), "refs": set()})
        parts["image_ids"].add(str(image_id))
        parts["refs"].add(str(image))
        seen.setdefault(key, []).append(str(state))
    services: Section = {}
    for key, parts in gathered.items():
        services[key] = {
            "image_ids": ",".join(sorted(parts["image_ids"])),
            "refs": ",".join(sorted(parts["refs"])),
            "states": ",".join(sorted(seen[key])),
        }
    return projects, services


# ---------------------------------------------------------------------------------------------
# Collectors: the only code that touches the host. Each returns one section or raises Failure.
# ---------------------------------------------------------------------------------------------


def _batches(items: Sequence[str]) -> list[Sequence[str]]:
    return [items[start : start + BATCH] for start in range(0, len(items), BATCH)]


def collect_units(run: Runner) -> Section:
    """Systemd service, timer, socket and path units, with their enabled and active states."""
    flags = ["--no-legend", "--no-pager", "--plain", f"--type={UNIT_TYPES}"]
    listed = run([SYSTEMCTL, "list-unit-files", *flags])
    loaded = run([SYSTEMCTL, "list-units", "--all", *flags])
    blocks: list[dict[str, str]] = []
    for batch in _batches(parse_unit_names(listed, loaded)):
        text = run([SYSTEMCTL, "show", "--no-pager", f"--property={UNIT_PROPERTIES}", *batch])
        blocks.extend(parse_property_blocks(text))
    return units_section(blocks)


def collect_packages(run: Runner) -> Section:
    """Installed Debian packages and their versions."""
    fmt = "--showformat=${Package}\t${Architecture}\t${Version}\t${db:Status-Abbrev}\n"
    return packages_section(run([DPKG_QUERY, "--show", fmt]))


def collect_ports(proc_net: str) -> Section:
    """Listening TCP and UDP sockets, read from the kernel's tables."""
    section: Section = {}
    for protocol in ("tcp", "tcp6", "udp", "udp6"):
        table = Path(proc_net, protocol)
        if protocol.endswith("6") and not table.exists():
            continue
        text = table.read_text(encoding="ascii")
        section.update(ports_section(protocol, text))
    return section


def _read_small(path: str) -> str:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SMALL_FILE:
            fail(f"{path} is not a regular file of a readable size")
        return handle.read().decode("utf-8")


def collect_compose(docker: str, run: Runner) -> tuple[Section, Section]:
    """Compose projects and services, and the image of each. Empty where Docker is not installed."""
    if not os.path.lexists(docker):
        return {}, {}
    ids = run(
        [
            docker,
            "container",
            "ls",
            "--all",
            "--no-trunc",
            "--filter",
            "label=com.docker.compose.project",
            "--format",
            "{{.ID}}",
        ]
    ).split()
    template = (
        '{"labels":{{json .Config.Labels}},"image":{{json .Config.Image}},'
        '"image_id":{{json .Image}},"state":{{json .State.Status}}}'
    )
    lines = "".join(
        run([docker, "container", "inspect", "--format", template, *batch])
        for batch in _batches(ids)
    )
    return containers_sections(lines)


# ---------------------------------------------------------------------------------------------
# Directories: declared by the roles, opened one component at a time without following a link.
# ---------------------------------------------------------------------------------------------

_DIR_FLAGS: Final = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def valid_directory(path: str) -> bool:
    """Whether a declared path is a plain absolute directory path outside the forbidden roots."""
    if not DIRECTORY.match(path) or any(part in (".", "..") for part in path.split("/")):
        return False
    return not any(path == root or path.startswith(root + "/") for root in FORBIDDEN_ROOTS)


def open_parent(path: str) -> tuple[int, str] | None:
    """Open the parent of `path` with no link followed; None when a parent is absent.

    Raises:
        Failure: a parent component is a link or is not a directory.
    """
    parts = path.strip("/").split("/")
    descriptor = os.open("/", _DIR_FLAGS)
    try:
        for part in parts[:-1]:
            try:
                following = os.open(part, _DIR_FLAGS, dir_fd=descriptor)
            except FileNotFoundError:
                os.close(descriptor)
                return None
            except OSError as error:
                os.close(descriptor)
                message = f"{path} passes through a link or a file"
                raise Failure(message) from error
            os.close(descriptor)
            descriptor = following
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise
    return descriptor, parts[-1]


def _check_store_dir(descriptor: int, owner_uid: int, what: str) -> None:
    info = os.fstat(descriptor)
    if info.st_uid != owner_uid or info.st_mode & 0o022:
        fail(f"{what} is not owned by root or can be written by others")


def read_declarations(config: Config) -> list[str]:
    """The directories the roles declare, from the root-owned files in the declaration directory.

    Raises:
        Failure: a file or a line is not what the roles write.
    """
    opened = open_parent(config.declaration_dir)
    if opened is None:
        return []
    parent, name = opened
    try:
        try:
            descriptor = os.open(name, _DIR_FLAGS, dir_fd=parent)
        except FileNotFoundError:
            return []
    finally:
        os.close(parent)
    try:
        _check_store_dir(descriptor, config.owner_uid, "the declaration directory")
        directories: set[str] = set()
        with os.scandir(descriptor) as entries:
            files = sorted(e.name for e in entries if DECLARATION_NAME.match(e.name))
        for file_name in files:
            directories.update(_read_declaration(descriptor, file_name, config.owner_uid))
    finally:
        os.close(descriptor)
    return sorted(directories)


def _read_declaration(directory: int, name: str, owner_uid: int) -> list[str]:
    try:
        handle_fd = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory
        )
    except OSError as error:
        message = f"declaration {name} cannot be opened"
        raise Failure(message) from error
    with os.fdopen(handle_fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid or info.st_mode & 0o022:
            fail(f"declaration {name} is not a regular file of root's that others cannot write")
        if info.st_size > MAX_SMALL_FILE:
            fail(f"declaration {name} is too large")
        try:
            text = handle.read().decode("utf-8")
        except UnicodeDecodeError as error:
            message = f"declaration {name} is not UTF-8"
            raise Failure(message) from error
    found: list[str] = []
    for number, line in enumerate(text.splitlines(), start=1):
        word = line.strip()
        if not word or word.startswith("#"):
            continue
        if not valid_directory(word):
            fail(f"declaration {name} line {number} is not a directory that may be declared")
        found.append(word)
    return found


class _Owners:
    """Account and group names for ids, looked up once. An id with no name is shown as a number."""

    def __init__(self) -> None:
        self._users: dict[int, str] = {}
        self._groups: dict[int, str] = {}

    def user(self, uid: int) -> str:
        if uid not in self._users:
            try:
                self._users[uid] = pwd.getpwuid(uid).pw_name
            except KeyError:
                self._users[uid] = str(uid)
        return self._users[uid]

    def group(self, gid: int) -> str:
        if gid not in self._groups:
            try:
                self._groups[gid] = grp.getgrgid(gid).gr_name
            except KeyError:
                self._groups[gid] = str(gid)
        return self._groups[gid]


def _kind(mode: int) -> str:
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "dir"
    if stat.S_ISLNK(mode):
        return "symlink"
    return "other"


def _digest(parent: int, name: str, expected: os.stat_result, shown: str) -> str:
    """The sha256 of one regular file, opened with no link followed and checked after opening.

    Raises:
        FileNotFoundError: the file is gone, which the walk reads as no entry.
        Failure: the file cannot be opened or is not the one that was listed.
    """
    try:
        descriptor = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent
        )
    except FileNotFoundError:
        raise
    except OSError as error:
        message = f"{shown} cannot be opened"
        raise Failure(message) from error
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != (
            expected.st_dev,
            expected.st_ino,
        ):
            fail(f"{shown} changed while it was being read")
        digest = hashlib.sha256()
        while chunk := handle.read(CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def _describe(parent: int, name: str, info: os.stat_result, shown: str, owners: _Owners) -> Attrs:
    kind = _kind(info.st_mode)
    attrs: Attrs = {
        "group": owners.group(info.st_gid),
        "mode": format(stat.S_IMODE(info.st_mode), "04o"),
        "owner": owners.user(info.st_uid),
        "type": kind,
    }
    if kind == "file":
        attrs["sha256"] = _digest(parent, name, info, shown)
    elif kind == "symlink":
        attrs["target"] = os.fsdecode(os.readlink(name, dir_fd=parent))
    return attrs


def _device(info: os.stat_result) -> int:
    return info.st_dev


@dataclass
class _Walk:
    section: Section
    owners: _Owners
    root_device: int
    count: int = 0

    def add(self, shown: str, attrs: Attrs) -> None:
        self.count += 1
        if self.count > MAX_ENTRIES:
            fail("the declared directories hold more entries than the program will record")
        self.section[shown] = attrs

    def descend(self, directory: int, shown: str, depth: int) -> None:
        if depth > MAX_DEPTH:
            fail(f"{shown} is nested deeper than the program will record")
        with os.scandir(directory) as entries:
            found = sorted(entries, key=lambda entry: entry.name)
        for entry in found:
            if any(fnmatch.fnmatchcase(entry.name, pattern) for pattern in EXCLUDED_NAMES):
                continue
            child = f"{shown}/{os.fsdecode(entry.name)}"
            try:
                info = entry.stat(follow_symlinks=False)
                attrs = _describe(directory, entry.name, info, child, self.owners)
            except FileNotFoundError:
                continue
            self.add(child, attrs)
            if stat.S_ISDIR(info.st_mode) and _device(info) == self.root_device:
                self._into(directory, entry.name, info, child, depth)

    def _into(self, parent: int, name: str, info: os.stat_result, shown: str, depth: int) -> None:
        try:
            descriptor = os.open(name, _DIR_FLAGS, dir_fd=parent)
        except FileNotFoundError:
            return
        except OSError as error:
            message = f"{shown} cannot be opened"
            raise Failure(message) from error
        try:
            opened = os.fstat(descriptor)
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                fail(f"{shown} changed while it was being read")
            self.descend(descriptor, shown, depth + 1)
        finally:
            os.close(descriptor)


def collect_files(directories: Sequence[str]) -> Section:
    """Name, type, mode, owner, group, and the sha256 or link target of every entry.

    Each declared directory is walked with no link followed and nothing outside it opened. A
    directory on another filesystem than its declared root is listed and not entered.
    """
    section: Section = {}
    owners = _Owners()
    for directory in directories:
        opened = open_parent(directory)
        if opened is None:
            continue
        parent, name = opened
        try:
            try:
                info = os.lstat(name, dir_fd=parent)
            except FileNotFoundError:
                continue
            walk = _Walk(section, owners, info.st_dev)
            walk.add(directory, _describe(parent, name, info, directory, owners))
            if stat.S_ISDIR(info.st_mode):
                walk._into(parent, name, info, directory, 0)  # noqa: SLF001 (the walk's own entry)
        finally:
            os.close(parent)
    return section


def production_collectors(
    config: Config, run: Runner, directories: Sequence[str]
) -> dict[str, Collector]:
    """The collector of every section, reading the real host."""
    compose = partial(collect_compose, config.docker, run)
    return {
        "units": partial(collect_units, run),
        "ports": partial(collect_ports, config.proc_net),
        "packages": partial(collect_packages, run),
        "users": lambda: users_section(_read_small(config.passwd)),
        "groups": lambda: groups_section(_read_small(config.group)),
        "compose_projects": lambda: compose()[0],
        "compose_services": lambda: compose()[1],
        "files": partial(collect_files, directories),
    }


def collect_sections(collectors: Mapping[str, Collector]) -> Sections:
    """Run every collector. Any crash, or an answer of the wrong shape, is a Failure.

    Raises:
        Failure: a collector raised, a section is missing or extra, or a value is not a string.
    """
    if set(collectors) != set(SECTION_ORDER):
        fail("the collectors are not exactly the record's sections")
    sections: Sections = {}
    for name in SECTION_ORDER:
        try:
            section = collectors[name]()
        except Failure as error:
            message = f"{name}: {error}"
            raise Failure(message) from error
        except Exception as error:  # noqa: BLE001 (any crash is a failed run, never a clean one)
            message = f"{name}: collector crashed ({type(error).__name__})"
            raise Failure(message) from error
        if not _is_section(section):
            fail(f"{name}: collector returned a value of the wrong shape")
        sections[name] = section
    return sections


def _is_section(value: object) -> bool:
    if not isinstance(value, dict):
        return False
    return all(
        isinstance(key, str)
        and isinstance(attrs, dict)
        and all(isinstance(k, str) and isinstance(v, str) for k, v in attrs.items())
        for key, attrs in value.items()
    )


# ---------------------------------------------------------------------------------------------
# The record: canonical text, strict parsing, and the comparison.
# ---------------------------------------------------------------------------------------------


def canonical(record: Record) -> str:
    """The record as canonical JSON: sorted keys, fixed layout, one newline at the end."""
    document = {
        "commit": record.commit,
        "declared_dirs": sorted(record.declared_dirs),
        "schema": SCHEMA,
        "sections": {name: record.sections[name] for name in SECTION_ORDER},
    }
    return json.dumps(document, sort_keys=True, indent=1, ensure_ascii=True) + "\n"


def parse_record(text: str, commit: str) -> Record:
    """Read a record back, refusing anything that is not exactly what `canonical` writes.

    Raises:
        Failure: the text is not such a record, or it is the record of another commit.
    """
    try:
        document = json.loads(text)
    except ValueError as error:
        message = "the record is not JSON"
        raise Failure(message) from error
    if not isinstance(document, dict) or set(document) != {
        "commit",
        "declared_dirs",
        "schema",
        "sections",
    }:
        fail("the record does not have the expected keys")
    if document["schema"] != SCHEMA or document["commit"] != commit:
        fail("the record is of another schema or another commit")
    directories = document["declared_dirs"]
    sections = document["sections"]
    if not (
        isinstance(directories, list)
        and all(isinstance(d, str) and valid_directory(d) for d in directories)
    ):
        fail("the record's declared directories are not valid")
    if not (
        isinstance(sections, dict)
        and set(sections) == set(SECTION_ORDER)
        and all(_is_section(section) for section in sections.values())
    ):
        fail("the record's sections are not valid")
    return Record(commit, tuple(directories), sections)


def _plain(text: str) -> str:
    """Printable ASCII as it is; every other character, and the backslash, as an escape."""
    shown: list[str] = []
    for char in text:
        code = ord(char)
        if 0x20 <= code < 0x7F and char != "\\":
            shown.append(char)
        elif code < 0x100:  # noqa: PLR2004 (one byte)
            shown.append(f"\\x{code:02x}")
        elif code < 0x10000:  # noqa: PLR2004 (one BMP character)
            shown.append(f"\\u{code:04x}")
        else:
            shown.append(f"\\U{code:08x}")
    return "".join(shown)


def _noun(section: str, attrs: Attrs) -> str:
    return attrs.get("type", "path") if section == "files" else NOUNS[section]


def diff_sections(before: Sections, after: Sections) -> list[str]:
    """One plain line for each difference, in a fixed order: section, then name.

    A change of file content is named without either hash.
    """
    lines: list[str] = []
    for name in SECTION_ORDER:
        old, new = before[name], after[name]
        for key in sorted(old.keys() | new.keys()):
            shown = _plain(key)
            if key not in old:
                lines.append(f"added {_noun(name, new[key])} {shown}")
            elif key not in new:
                lines.append(f"missing {_noun(name, old[key])} {shown}")
            else:
                noun = _noun(name, old[key])
                for attr in sorted(old[key].keys() | new[key].keys()):
                    was, now = old[key].get(attr), new[key].get(attr)
                    if was == now:
                        continue
                    if attr == "sha256":
                        lines.append(f"changed {noun} {shown} content")
                    else:
                        change = f"{_plain(was or '-')} -> {_plain(now or '-')}"
                        lines.append(f"changed {noun} {shown} {attr} {change}")
    return lines


# ---------------------------------------------------------------------------------------------
# The store: one root-only file per commit, written whole or not at all, the last few kept.
# ---------------------------------------------------------------------------------------------


def _open_store(config: Config, *, create: bool) -> int:
    opened = open_parent(config.state_dir)
    if opened is None:
        fail("the directory above the record store is missing")
    parent, name = opened
    try:
        if create:
            try:
                os.mkdir(name, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
        try:
            descriptor = os.open(name, _DIR_FLAGS, dir_fd=parent)
        except OSError as error:
            message = "the record store cannot be opened (absent, a link, or not a directory)"
            raise Failure(message) from error
    finally:
        os.close(parent)
    info = os.fstat(descriptor)
    if info.st_uid != config.owner_uid or info.st_mode & 0o077:
        os.close(descriptor)
        fail("the record store is not owned by root with no access for others")
    return descriptor


def _stored(store: int) -> list[str]:
    """The record file names, newest first (modification time, then name)."""
    found: list[tuple[int, str]] = []
    with os.scandir(store) as entries:
        for entry in entries:
            if RECORD_NAME.match(entry.name):
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISREG(info.st_mode):
                    found.append((info.st_mtime_ns, entry.name))
    return [name for _, name in sorted(found, reverse=True)]


def write_record(config: Config, record: Record) -> None:
    """Write the record whole or not at all, then drop all but the newest `keep`.

    Raises:
        Failure: the store is unsafe or busy, or a write failed.
    """
    store = _open_store(config, create=True)
    temp = f"{TEMP_PREFIX}{record.commit}"
    try:
        try:
            fcntl.flock(store, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            message = "another record is being written"
            raise Failure(message) from error
        with os.scandir(store) as entries:
            leftovers = [e.name for e in entries if e.name.startswith(TEMP_PREFIX)]
        for name in leftovers:
            os.unlink(name, dir_fd=store)
        descriptor = os.open(
            temp,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=store,
        )
        try:
            with os.fdopen(descriptor, "wb") as handle:
                os.fchmod(handle.fileno(), 0o600)
                handle.write(canonical(record).encode("ascii"))
                handle.flush()
                os.fsync(handle.fileno())
            os.rename(temp, f"{record.commit}.json", src_dir_fd=store, dst_dir_fd=store)
        except BaseException:
            try:
                os.unlink(temp, dir_fd=store)
            except FileNotFoundError:
                pass
            raise
        os.fsync(store)
        for name in _stored(store)[config.keep :]:
            if name != f"{record.commit}.json":
                os.unlink(name, dir_fd=store)
    finally:
        os.close(store)


def read_record(config: Config, commit: str) -> Record:
    """Read and strictly parse the record of one commit.

    Raises:
        Failure: there is no such record, or it is not safe or not valid.
    """
    store = _open_store(config, create=False)
    try:
        try:
            descriptor = os.open(
                f"{commit}.json",
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                dir_fd=store,
            )
        except OSError as error:
            message = "there is no readable record for that commit"
            raise Failure(message) from error
        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != config.owner_uid
                or info.st_mode & 0o077
            ):
                fail("the record is not a regular file of root's with no access for others")
            if info.st_size > MAX_RECORD:
                fail("the record is larger than the program will read")
            try:
                text = handle.read().decode("ascii")
            except UnicodeDecodeError as error:
                message = "the record is not ASCII"
                raise Failure(message) from error
    finally:
        os.close(store)
    return parse_record(text, commit)


def list_commits(config: Config) -> list[str]:
    """The commits that have a record, newest first."""
    store = _open_store(config, create=False)
    try:
        return [name.removesuffix(".json") for name in _stored(store)]
    finally:
        os.close(store)


# ---------------------------------------------------------------------------------------------
# The commands.
# ---------------------------------------------------------------------------------------------


def command_record(config: Config, commit: str, factory: CollectorFactory) -> int:
    """Collect everything and store it as the record of `commit`. Exit 0 once it is written."""
    directories = read_declarations(config)
    sections = collect_sections(factory(directories))
    write_record(config, Record(commit, tuple(directories), sections))
    return 0


def command_compare(config: Config, commit: str, factory: CollectorFactory, out: TextIO) -> int:
    """Collect now and print each difference from the record of `commit`. Exit 1 on any."""
    record = read_record(config, commit)
    now = collect_sections(factory(record.declared_dirs))
    lines = diff_sections(record.sections, now)
    out.write("".join(f"{line}\n" for line in lines) if lines else "clean\n")
    return 1 if lines else 0


def _commit(text: str) -> str:
    if not COMMIT.match(text):
        message = "a commit is 40 lower-case hex digits"
        raise argparse.ArgumentTypeError(message)
    return text


def _terminated(_signal: int, _frame: object) -> NoReturn:
    fail("the run was terminated")


def main(
    argv: Sequence[str] | None = None,
    *,
    config: Config | None = None,
    run: Runner = run_command,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    """Run one command and return its exit status: 0 clean, 1 differences, 2 failure."""
    out = out or sys.stdout
    err = err or sys.stderr
    config = config or Config()
    parser = argparse.ArgumentParser(prog="host-record", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("record", help="record the host for a commit").add_argument(
        "commit", type=_commit
    )
    commands.add_parser("compare", help="compare the host with a commit's record").add_argument(
        "commit", type=_commit
    )
    commands.add_parser("list", help="list the commits that have a record, newest first")
    args = parser.parse_args(argv)

    def factory(directories: Sequence[str]) -> Mapping[str, Collector]:
        return production_collectors(config, run, directories)

    try:
        if os.geteuid() != config.owner_uid:
            fail("the program must run as root")
        os.umask(0o077)
        if args.command == "record":
            return command_record(config, args.commit, factory)
        if args.command == "compare":
            return command_compare(config, args.commit, factory, out)
        out.write("".join(f"{commit}\n" for commit in list_commits(config)))
    except Failure as error:
        err.write(f"host-record: {error}\n")
        return 2
    except Exception as error:  # noqa: BLE001 (every failure ends in 2, never in 0 or a traceback)
        err.write(f"host-record: failed ({type(error).__name__})\n")
        return 2
    return 0


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, _terminated)
    sys.exit(main())
