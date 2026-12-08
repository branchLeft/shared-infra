#!/usr/bin/python3
"""Record what a host has after an apply, and compare the host with that record.

Commands: `record COMMIT`, `compare COMMIT`, `list`, `pin COMMIT`, `unpin COMMIT`. Exit 0 clean,
1 differences, 2 failure. The record's shape, the exclusion rules and the limits are in the role's
README.
"""

from __future__ import annotations

import argparse
import contextlib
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
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Final, NoReturn, TextIO

SCHEMA: Final = 2
INDEX_SCHEMA: Final = 1
KEEP: Final = 10
MAX_PINS: Final = 10
STATE_DIR: Final = "/var/lib/host-record"
DECLARATION_DIR: Final = "/etc/host-record.d"
SYSTEMCTL: Final = "/usr/bin/systemctl"
DPKG_QUERY: Final = "/usr/bin/dpkg-query"
DOCKER: Final = "/usr/bin/docker"
PROC: Final = "/proc"
PROC_NET: Final = "/proc/net"
ACCOUNTS_FILE: Final = "/etc/passwd"
GROUP: Final = "/etc/group"

COMMIT: Final = re.compile(r"\A[0-9a-f]{40}\Z")
RECORD_NAME: Final = re.compile(r"\A[0-9a-f]{40}\.json\Z")
DECLARATION_NAME: Final = re.compile(r"\A[a-z0-9][a-z0-9_.-]*\.dirs\Z")
# At least two components, so a whole top-level tree such as /etc cannot be declared.
DIRECTORY: Final = re.compile(r"\A(?:/[A-Za-z0-9._@+-]+){2,}\Z")
# What `readlink` of a descriptor says for a socket, with the socket's inode in the brackets.
SOCKET_LINK: Final = re.compile(r"socket:\[([0-9]+)\]")
TEMP_PREFIX: Final = ".tmp-"
INDEX_NAME: Final = "index.json"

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
# A template (`name@.service`, `name@.socket`, ...): systemd cannot show it, and its instances run.
TEMPLATE_UNIT: Final = re.compile(r"@\.[a-z]+\Z")
UNIT_TYPES: Final = "service,timer,socket,path"
UNIT_PROPERTIES: Final = (
    "Id,LoadState,ActiveState,UnitFileState,Type,RemainAfterExit,Transient,TriggeredBy,BusName"
)
# A unit in one of these states is on its way to another, so a record taken now would not repeat.
TRANSITIONAL_STATES: Final = ("activating", "deactivating", "reloading", "refreshing")
COMPOSE_TRANSITIONAL: Final = ("restarting", "removing")
# How long to wait for the host to settle, and how often to look again.
SETTLE_SECONDS: Final = 60.0
SETTLE_POLL: Final = 1.0
# Linux starts its ephemeral range here; a listener above it is a client socket, not a service.
EPHEMERAL_PORT: Final = 32768

MAX_ENTRIES: Final = 100_000
MAX_DEPTH: Final = 24
MAX_NAMED: Final = 10
MAX_SMALL_FILE: Final = 8 * 1024 * 1024
# One file may be this large, and take this long to hash, before the run fails naming it.
MAX_FILE_BYTES: Final = 512 * 1024 * 1024
FILE_SECONDS: Final = 60.0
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
    proc: str = PROC
    proc_net: str = PROC_NET
    docker: str = DOCKER
    owner_uid: int = 0
    keep: int = KEEP
    settle_seconds: float = SETTLE_SECONDS
    settle_poll: float = SETTLE_POLL


@dataclass(frozen=True)
class Record:
    """What `record` stores: the commit, the directories it looked in, and every section.

    `files_compared` is False only for a record made with `--no-files`: it covers no file, and
    `compare` says so and never calls such a host clean.
    """

    commit: str
    declared_dirs: tuple[str, ...]
    sections: Sections
    files_compared: bool = True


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

    A template (`name@.service`, `name@.socket`) is left out: its instances are the units that run.
    """
    names: set[str] = set()
    for listing in listings:
        for line in listing.splitlines():
            fields = line.split()
            if fields and "." in fields[0] and not TEMPLATE_UNIT.search(fields[0]):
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


def _timer_names(blocks: Sequence[Mapping[str, str]]) -> set[str]:
    return {
        block.get("Id", "")[: -len(".timer")]
        for block in blocks
        if block.get("Id", "").endswith(".timer")
    }


def _left_out(block: Mapping[str, str]) -> bool:
    """Whether a unit is volatile by rule: transient, with no unit file, or a login's own."""
    return (
        block.get("Transient") == "yes"
        or block.get("LoadState") == "not-found"
        or bool(SESSION_UNIT.match(block.get("Id", "")))
    )


def _on_demand(block: Mapping[str, str], timers: set[str]) -> bool:
    """Whether a service starts and stops by itself, so that its state flips with no change.

    That is a oneshot that does not stay active, and a service something else starts: a timer (of
    its own name or any other), a socket, a path unit (all named by `TriggeredBy`) or a bus name.
    """
    name = block.get("Id", "")
    if not name.endswith(".service"):
        return False
    return (
        (block.get("Type") == "oneshot" and block.get("RemainAfterExit") == "no")
        or bool(block.get("TriggeredBy", "").strip())
        or bool(block.get("BusName", "").strip())
        or name[: -len(".service")] in timers
    )


def units_section(blocks: Sequence[Mapping[str, str]]) -> Section:
    """Each unit's enabled and active state, with the volatile units left out by rule.

    A service that starts and stops on demand is `idle` whatever it is doing, unless `failed`.

    Raises:
        Failure: a block names no unit.
    """
    timers = _timer_names(blocks)
    section: Section = {}
    for block in blocks:
        name = block.get("Id", "")
        if not name:
            fail("systemctl show printed a block with no Id")
        if _left_out(block):
            continue
        active = block.get("ActiveState", "")
        if _on_demand(block, timers) and active != "failed":
            active = "idle"
        section[name] = {"active": active, "enabled": block.get("UnitFileState") or "none"}
    return section


def parse_job_units(text: str) -> list[str]:
    """The unit of each pending job in `systemctl list-jobs` output (JOB UNIT TYPE STATE).

    Raises:
        Failure: a line is neither a job nor one of systemctl's two summary lines.
    """
    units: list[str] = []
    for line in text.splitlines():
        fields = line.split()
        if (
            not fields
            or line.strip() == "No jobs running."
            or line.strip().endswith("jobs listed.")
        ):
            continue
        if len(fields) < 4 or not fields[0].isdigit():  # noqa: PLR2004 (job, unit, type, state)
            fail("systemctl list-jobs printed a line that is not a job")
        units.append(fields[1])
    return units


def busy_units(blocks: Sequence[Mapping[str, str]], jobs: Sequence[str]) -> list[str]:
    """The units that stop the host from being settled: in transition, or with a job pending.

    A unit the record leaves out, or folds to `idle` because it runs on demand, never counts: its
    state is not recorded, so what it is doing cannot change the comparison.
    """
    timers = _timer_names(blocks)
    ignored = {
        block.get("Id", "") for block in blocks if _left_out(block) or _on_demand(block, timers)
    }
    busy = {
        block.get("Id", "")
        for block in blocks
        if block.get("ActiveState") in TRANSITIONAL_STATES and block.get("Id", "") not in ignored
    }
    busy.update(unit for unit in jobs if unit not in ignored)
    return sorted(busy)


def _clock() -> float:
    return time.monotonic()


def _pause(seconds: float) -> None:
    time.sleep(seconds)


def wait_until_settled[T](
    attempt: Callable[[], tuple[T, list[str]]], config: Config, what: str
) -> T:
    """Run `attempt` until it reports nothing busy, for at most `config.settle_seconds`.

    `attempt` returns what it read and the names it found in transition.

    Raises:
        Failure: it never settled; the message names the units that were still busy.
    """
    deadline = _clock() + config.settle_seconds
    while True:
        result, busy = attempt()
        if not busy:
            return result
        if _clock() >= deadline:
            shown = ", ".join(_plain(name) for name in busy[:MAX_NAMED])
            more = f" and {len(busy) - MAX_NAMED} more" if len(busy) > MAX_NAMED else ""
            fail(f"{what} did not settle in {config.settle_seconds:g} seconds: {shown}{more}")
        _pause(config.settle_poll)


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


@dataclass(frozen=True)
class Listener:
    """One listening socket of a `/proc/net` table: how it is named, and its inode."""

    name: str
    inode: int


def parse_listeners(protocol: str, text: str) -> list[Listener]:
    """The listening sockets of one `/proc/net/<protocol>` table, ephemeral ports left out.

    Raises:
        Failure: a row cannot be read.
    """
    listening = "0A" if protocol.startswith("tcp") else "07"
    found: list[Listener] = []
    for line in text.splitlines()[1:]:
        fields = line.split()
        if not fields:
            continue
        if len(fields) < 10:  # noqa: PLR2004 (slot, local, remote, state ... uid, timeout, inode)
            fail(f"{protocol} has a row that cannot be read")
        address, _, port_hex = fields[1].partition(":")
        try:
            port = int(port_hex, 16)
            shown = _address(address)
            inode = int(fields[9])
        except ValueError as error:
            message = f"{protocol} has a row that cannot be read"
            raise Failure(message) from error
        if fields[3] == listening and port < EPHEMERAL_PORT:
            found.append(Listener(f"{protocol} {shown}:{port}", inode))
    return found


def owner_is_system_service(cgroup: str) -> bool:
    """Whether a process's control group is a system service, or the system manager itself.

    A process of a login (a path through `user.slice`, such as an `ssh -L` forward, an X11
    forward or a shell), of a container's scope, or of no unit at all is not. The test reads the
    deepest unit in the path, so it holds on a host and under a parent control group alike.
    """
    parts = [part for part in cgroup.split("/") if part]
    if "user.slice" in parts:
        return False
    units = [part for part in parts if part.endswith((".service", ".scope"))]
    return bool(units) and (units[-1] == "init.scope" or units[-1].endswith(".service"))


def _control_group(text: str) -> str:
    for line in text.splitlines():
        if line.startswith("0::"):
            return line[3:]
    return ""


def socket_owners(proc: str, inodes: set[int]) -> dict[int, list[str]]:
    """The control group of every process that holds each of the given socket inodes.

    A process that has gone, or whose descriptors this run may not read, is skipped: its sockets
    then have no known owner and are not recorded (see the README).
    """
    owners: dict[int, list[str]] = {}
    if not inodes:
        return owners
    with os.scandir(proc) as entries:
        pids = sorted(entry.name for entry in entries if entry.name.isdigit())
    for pid in pids:
        held: set[int] = set()
        try:
            with os.scandir(f"{proc}/{pid}/fd") as descriptors:
                for descriptor in descriptors:
                    link = SOCKET_LINK.fullmatch(os.readlink(descriptor.path))
                    if link and int(link.group(1)) in inodes:
                        held.add(int(link.group(1)))
            if not held:
                continue
            group = _control_group(Path(proc, pid, "cgroup").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for number in held:
            owners.setdefault(number, []).append(group)
    return owners


def ports_section(protocol: str, text: str, owners: Mapping[int, Sequence[str]]) -> Section:
    """The listening sockets of one table that a system service owns.

    Raises:
        Failure: a row cannot be read.
    """
    return {
        listener.name: {}
        for listener in parse_listeners(protocol, text)
        if any(owner_is_system_service(group) for group in owners.get(listener.inode, ()))
    }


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


def read_unit_blocks(run: Runner) -> list[dict[str, str]]:
    """The properties of every service, timer, socket and path unit, as `systemctl show` prints."""
    flags = ["--no-legend", "--no-pager", "--plain", f"--type={UNIT_TYPES}"]
    listed = run([SYSTEMCTL, "list-unit-files", *flags])
    loaded = run([SYSTEMCTL, "list-units", "--all", *flags])
    blocks: list[dict[str, str]] = []
    for batch in _batches(parse_unit_names(listed, loaded)):
        text = run([SYSTEMCTL, "show", "--no-pager", f"--property={UNIT_PROPERTIES}", *batch])
        blocks.extend(parse_property_blocks(text))
    return blocks


def collect_units(config: Config, run: Runner) -> Section:
    """Systemd units with their enabled and active states, read once the host has settled.

    Raises:
        Failure: units still had jobs pending or were still changing state when the wait ended.
    """

    def attempt() -> tuple[Section, list[str]]:
        blocks = read_unit_blocks(run)
        jobs = parse_job_units(
            run([SYSTEMCTL, "list-jobs", "--no-legend", "--no-pager", "--plain"])
        )
        return units_section(blocks), busy_units(blocks, jobs)

    return wait_until_settled(attempt, config, "the units")


def collect_packages(run: Runner) -> Section:
    """Installed Debian packages and their versions."""
    fmt = "--showformat=${Package}\t${Architecture}\t${Version}\t${db:Status-Abbrev}\n"
    return packages_section(run([DPKG_QUERY, "--show", fmt]))


def collect_ports(config: Config) -> Section:
    """Listening TCP and UDP sockets that a system service owns, read from the kernel's tables."""
    tables: dict[str, str] = {}
    for protocol in ("tcp", "tcp6", "udp", "udp6"):
        table = Path(config.proc_net, protocol)
        if protocol.endswith("6") and not table.exists():
            continue
        tables[protocol] = table.read_text(encoding="ascii")
    inodes = {
        listener.inode
        for protocol, text in tables.items()
        for listener in parse_listeners(protocol, text)
    }
    owners = socket_owners(config.proc, inodes)
    section: Section = {}
    for protocol, text in tables.items():
        section.update(ports_section(protocol, text, owners))
    return section


def _read_small(path: str) -> str:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SMALL_FILE:
            fail(f"{path} is not a regular file of a readable size")
        return handle.read().decode("utf-8")


def _read_compose(docker: str, run: Runner) -> tuple[Section, Section]:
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


def collect_compose(config: Config, run: Runner) -> tuple[Section, Section]:
    """Compose projects and services, and the image of each. Empty where Docker is not installed.

    The containers are read again until none is restarting or being removed.

    Raises:
        Failure: a container was still changing state when the wait ended, or Docker failed.
    """
    if not os.path.lexists(config.docker):
        return {}, {}

    def attempt() -> tuple[tuple[Section, Section], list[str]]:
        projects, services = _read_compose(config.docker, run)
        busy = sorted(
            key
            for key, attrs in services.items()
            if any(state in COMPOSE_TRANSITIONAL for state in attrs["states"].split(","))
        )
        return (projects, services), busy

    return wait_until_settled(attempt, config, "the containers")


# ---------------------------------------------------------------------------------------------
# Directories: declared by the roles, opened one component at a time without following a link.
# ---------------------------------------------------------------------------------------------

_DIR_FLAGS: Final = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _in_or_above(path: str, root: str) -> bool:
    """Whether `path` is `root`, below it, or a directory that holds it."""
    return path == root or path.startswith(root + "/") or root.startswith(path + "/")


def valid_directory(path: str, protected: Sequence[str] = ()) -> bool:
    """Whether a declared path is a plain absolute directory path that may be declared.

    A path may not be, be below, or be a parent of a forbidden root or a protected path (the
    record store), because the walk of a parent would enter the child.
    """
    if not DIRECTORY.match(path) or any(part in (".", "..") for part in path.split("/")):
        return False
    return not any(_in_or_above(path, root) for root in (*FORBIDDEN_ROOTS, *protected))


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
        Failure: the directory is absent, holds an entry that is not a `*.dirs` file with a
            valid name, or a file or a line is not what the roles write.
    """
    opened = open_parent(config.declaration_dir)
    if opened is None:
        fail("the declaration directory is absent")
    parent, name = opened
    try:
        try:
            descriptor = os.open(name, _DIR_FLAGS, dir_fd=parent)
        except FileNotFoundError as error:
            message = "the declaration directory is absent"
            raise Failure(message) from error
    finally:
        os.close(parent)
    try:
        _check_store_dir(descriptor, config.owner_uid, "the declaration directory")
        directories: set[str] = set()
        with os.scandir(descriptor) as entries:
            names = sorted(e.name for e in entries)
        for file_name in names:
            if not DECLARATION_NAME.match(file_name):
                fail(
                    f"the declaration directory holds {_plain(file_name)}, not a valid *.dirs name"
                )
        for file_name in names:
            directories.update(_read_declaration(descriptor, file_name, config))
    finally:
        os.close(descriptor)
    return sorted(directories)


def _read_declaration(directory: int, name: str, config: Config) -> list[str]:
    owner_uid = config.owner_uid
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
        if not valid_directory(word, (config.state_dir,)):
            fail(f"declaration {name} line {number} is not a directory that may be declared")
        found.append(word)
    return found


def require_present(directories: Sequence[str]) -> None:
    """Fail on a declared directory that does not exist, so a misspelt declaration is not silent.

    Raises:
        Failure: a declared path has no entry at all (a link, even a dangling one, is an entry).
    """
    for directory in directories:
        opened = open_parent(directory)
        if opened is not None:
            parent, name = opened
            try:
                os.lstat(name, dir_fd=parent)
                continue
            except FileNotFoundError:
                pass
            finally:
                os.close(parent)
        fail(f"the declared directory {_plain(directory)} does not exist")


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


def _same_file(opened: os.stat_result, listed: os.stat_result) -> bool:
    """Whether a file or directory just opened is the one that was listed: same device and inode."""
    return (opened.st_dev, opened.st_ino) == (listed.st_dev, listed.st_ino)


def _digest(parent: int, name: str, expected: os.stat_result, shown: str) -> str:
    """The sha256 of one regular file, opened with no link followed and checked after opening.

    Raises:
        FileNotFoundError: the file is gone, which the walk reads as no entry.
        Failure: the file cannot be opened, is not the one that was listed, is larger than
            `MAX_FILE_BYTES`, or takes longer than `FILE_SECONDS` to read.
    """
    try:
        descriptor = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent
        )
    except FileNotFoundError:
        raise
    except OSError as error:
        message = f"{_plain(shown)} cannot be opened"
        raise Failure(message) from error
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or not _same_file(info, expected):
            fail(f"{_plain(shown)} changed while it was being read")
        if info.st_size > MAX_FILE_BYTES:
            fail(f"{_plain(shown)} is larger than the program will read")
        deadline = _clock() + FILE_SECONDS
        digest = hashlib.sha256()
        while chunk := handle.read(CHUNK):
            digest.update(chunk)
            if _clock() > deadline:
                fail(f"{_plain(shown)} took longer than {FILE_SECONDS:g} seconds to read")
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
    forbidden: tuple[str, ...]
    count: int = 0

    def add(self, shown: str, attrs: Attrs) -> None:
        self.count += 1
        if self.count > MAX_ENTRIES:
            fail("the declared directories hold more entries than the program will record")
        self.section[shown] = attrs

    def _entries(self, directory: int) -> list[os.DirEntry[str]]:
        """The entries of one directory, sorted, and a failure once there are too many to keep.

        The limit is checked as entries are read, before any of them is sorted.
        """
        found: list[os.DirEntry[str]] = []
        with os.scandir(directory) as entries:
            for entry in entries:
                found.append(entry)
                if self.count + len(found) > MAX_ENTRIES:
                    fail("the declared directories hold more entries than the program will record")
        return sorted(found, key=lambda entry: entry.name)

    def descend(self, directory: int, shown: str, depth: int) -> None:
        if depth > MAX_DEPTH:
            fail(f"{_plain(shown)} is nested deeper than the program will record")
        for entry in self._entries(directory):
            if any(fnmatch.fnmatchcase(entry.name, pattern) for pattern in EXCLUDED_NAMES):
                continue
            child = f"{shown}/{os.fsdecode(entry.name)}"
            if any(child == root or child.startswith(root + "/") for root in self.forbidden):
                continue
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
            message = f"{_plain(shown)} cannot be opened"
            raise Failure(message) from error
        try:
            if not _same_file(os.fstat(descriptor), info):
                fail(f"{_plain(shown)} changed while it was being read")
            self.descend(descriptor, shown, depth + 1)
        finally:
            os.close(descriptor)


def collect_files(directories: Sequence[str], protected: Sequence[str] = ()) -> Section:
    """Name, type, mode, owner, group, and the sha256 or link target of every entry.

    Each declared directory is walked with no link followed and nothing outside it opened. A
    directory on another filesystem than its declared root is listed and not entered. An entry
    that is, or is below, a forbidden root or a protected path (the record store) is skipped
    whatever declared the directory above it.
    """
    section: Section = {}
    owners = _Owners()
    forbidden = (*FORBIDDEN_ROOTS, *protected)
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
            walk = _Walk(section, owners, info.st_dev, forbidden)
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
    cache: dict[str, tuple[Section, Section]] = {}

    def compose() -> tuple[Section, Section]:
        # Both compose sections come from one reading, so they cannot disagree.
        if "read" not in cache:
            cache["read"] = collect_compose(config, run)
        return cache["read"]

    return {
        "units": partial(collect_units, config, run),
        "ports": partial(collect_ports, config),
        "packages": partial(collect_packages, run),
        "users": lambda: users_section(_read_small(config.passwd)),
        "groups": lambda: groups_section(_read_small(config.group)),
        "compose_projects": lambda: compose()[0],
        "compose_services": lambda: compose()[1],
        "files": partial(collect_files, directories, (config.state_dir,)),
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
        "files_compared": record.files_compared,
        "schema": SCHEMA,
        "sections": {name: record.sections[name] for name in SECTION_ORDER},
    }
    return json.dumps(document, sort_keys=True, indent=1, ensure_ascii=True) + "\n"


def parse_record(text: str, commit: str, protected: Sequence[str] = ()) -> Record:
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
        "files_compared",
        "schema",
        "sections",
    }:
        fail("the record does not have the expected keys")
    if document["schema"] != SCHEMA or document["commit"] != commit:
        fail("the record is of another schema or another commit")
    directories = document["declared_dirs"]
    sections = document["sections"]
    files_compared = document["files_compared"]
    if not (
        isinstance(directories, list)
        and all(isinstance(d, str) and valid_directory(d, protected) for d in directories)
    ):
        fail("the record's declared directories are not valid")
    if not isinstance(files_compared, bool) or files_compared != bool(directories):
        fail("the record's declared directories do not fit its files_compared flag")
    if not (
        isinstance(sections, dict)
        and set(sections) == set(SECTION_ORDER)
        and all(_is_section(section) for section in sections.values())
    ):
        fail("the record's sections are not valid")
    if not files_compared and sections["files"]:
        fail("a record made with no files holds a files section")
    return Record(commit, tuple(directories), sections, files_compared)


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


def _weight(char: str) -> int:
    """How one character sorts in a Debian version: `~` before everything, letters before marks."""
    if char == "~":
        return -1
    if char.isdigit() or not char:
        return 0
    return ord(char) if char.isalpha() else ord(char) + 256


def _compare_part(left: str, right: str) -> int:
    """Debian's comparison of one part of a version: runs of non-digits, then runs of digits."""
    i = j = 0
    while i < len(left) or j < len(right):
        while (i < len(left) and not left[i].isdigit()) or (
            j < len(right) and not right[j].isdigit()
        ):
            a = _weight(left[i] if i < len(left) else "")
            b = _weight(right[j] if j < len(right) else "")
            if a != b:
                return -1 if a < b else 1
            i += 1
            j += 1
        while i < len(left) and left[i] == "0":
            i += 1
        while j < len(right) and right[j] == "0":
            j += 1
        first = 0
        while i < len(left) and left[i].isdigit() and j < len(right) and right[j].isdigit():
            if not first:
                first = ord(left[i]) - ord(right[j])
            i += 1
            j += 1
        if i < len(left) and left[i].isdigit():
            return 1
        if j < len(right) and right[j].isdigit():
            return -1
        if first:
            return -1 if first < 0 else 1
    return 0


def _split_version(version: str) -> tuple[int, str, str]:
    epoch, colon, rest = version.partition(":")
    if not colon or not epoch.isdigit():
        epoch, rest = "0", version
    upstream, dash, revision = rest.rpartition("-")
    if not dash:
        upstream, revision = rest, ""
    return int(epoch), upstream, revision


def compare_versions(left: str, right: str) -> int:
    """-1, 0 or 1 as the Debian version `left` is older than, the same as, or newer than `right`."""
    one, two = _split_version(left), _split_version(right)
    if one[0] != two[0]:
        return -1 if one[0] < two[0] else 1
    return _compare_part(one[1], two[1]) or _compare_part(one[2], two[2])


def _attribute_line(section: str, noun: str, shown: str, attr: str, was: str, now: str) -> str:
    if attr == "sha256":
        return f"changed {noun} {shown} content"
    if section == "packages" and attr == "version" and was != "-" and now != "-":
        # A package that changed between record and compare is often the host's own unattended
        # upgrade, not the release, so it gets its own word and the caller can tell them apart.
        order = compare_versions(was, now)
        if order:
            word = "upgraded" if order < 0 else "downgraded"
            return f"{word} {noun} {shown} {_plain(was)} -> {_plain(now)}"
    return f"changed {noun} {shown} {attr} {_plain(was)} -> {_plain(now)}"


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
                    if was != now:
                        lines.append(
                            _attribute_line(name, noun, shown, attr, was or "-", now or "-")
                        )
    return lines


# ---------------------------------------------------------------------------------------------
# The store: one root-only file per commit and an index, written whole or not at all.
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


@dataclass(frozen=True)
class Index:
    """The order and the pins of the records: what pruning goes by, never a file's age.

    `records` maps each commit to the sequence number it was recorded under (1, 2, 3 ...); a
    commit that has a file and no entry here ranks as the oldest. `pins` are never pruned.
    """

    sequence: int = 0
    records: Mapping[str, int] = field(default_factory=dict)
    pins: tuple[str, ...] = ()


def _is_number(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def parse_index(text: str) -> Index:
    """Read the index back, refusing anything that is not exactly what `_index_text` writes.

    Raises:
        Failure: the text is not such an index.
    """
    try:
        document = json.loads(text)
    except ValueError as error:
        message = "the index is not JSON"
        raise Failure(message) from error
    if not isinstance(document, dict) or set(document) != {"pins", "records", "schema", "sequence"}:
        fail("the index does not have the expected keys")
    records, pins, sequence = document["records"], document["pins"], document["sequence"]
    if document["schema"] != INDEX_SCHEMA or not (isinstance(sequence, int) and sequence >= 0):
        fail("the index is of another schema or has no sequence")
    if not (
        isinstance(records, dict)
        and all(COMMIT.match(c) and _is_number(n) and n <= sequence for c, n in records.items())
    ):
        fail("the index's records are not valid")
    if not (
        isinstance(pins, list)
        and all(isinstance(c, str) and COMMIT.match(c) for c in pins)
        and len(set(pins)) == len(pins)
    ):
        fail("the index's pins are not valid")
    return Index(sequence, dict(records), tuple(pins))


def _index_text(index: Index) -> str:
    document = {
        "pins": sorted(index.pins),
        "records": dict(sorted(index.records.items())),
        "schema": INDEX_SCHEMA,
        "sequence": index.sequence,
    }
    return json.dumps(document, sort_keys=True, indent=1) + "\n"


def _read_root_file(store: int, name: str, owner_uid: int, what: str) -> str | None:
    """The text of a file in the store, or None if there is none. It must be root's and private.

    Raises:
        Failure: the file is a link, not a regular file, not root's, open to others or too large.
    """
    try:
        descriptor = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=store
        )
    except FileNotFoundError:
        return None
    except OSError as error:
        message = f"the {what} cannot be opened (a link, or not readable)"
        raise Failure(message) from error
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid or info.st_mode & 0o077:
            fail(f"the {what} is not a regular file of root's with no access for others")
        if info.st_size > MAX_RECORD:
            fail(f"the {what} is larger than the program will read")
        try:
            return handle.read().decode("ascii")
        except UnicodeDecodeError as error:
            message = f"the {what} is not ASCII"
            raise Failure(message) from error


def read_index(store: int, owner_uid: int) -> Index:
    """The store's index; an empty one where there is none yet."""
    text = _read_root_file(store, INDEX_NAME, owner_uid, "index")
    return Index() if text is None else parse_index(text)


def _write_whole(store: int, final: str, text: str, temp: str) -> None:
    """Write a file whole or not at all: a temporary name, fsync, then one rename."""
    descriptor = os.open(
        temp,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
        dir_fd=store,
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(text.encode("ascii"))
            handle.flush()
            os.fsync(handle.fileno())
        os.rename(temp, final, src_dir_fd=store, dst_dir_fd=store)
    except BaseException:
        try:
            os.unlink(temp, dir_fd=store)
        except FileNotFoundError:
            pass
        raise
    os.fsync(store)


@contextlib.contextmanager
def _locked_store(config: Config, *, create: bool) -> Iterator[int]:
    """The store, locked against a second writer, with any half-written file of a crash removed.

    Raises:
        Failure: the store is unsafe, or another writer holds it.
    """
    store = _open_store(config, create=create)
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
        yield store
    finally:
        os.close(store)


def _exists(store: int, name: str) -> bool:
    try:
        os.lstat(name, dir_fd=store)
    except FileNotFoundError:
        return False
    return True


def _present(store: int) -> list[str]:
    """The commits that have a record file."""
    commits: list[str] = []
    with os.scandir(store) as entries:
        for entry in entries:
            if RECORD_NAME.match(entry.name) and stat.S_ISREG(
                entry.stat(follow_symlinks=False).st_mode
            ):
                commits.append(entry.name.removesuffix(".json"))
    return commits


def _newest_first(commits: Sequence[str], index: Index) -> list[str]:
    """Newest first by recorded sequence number; a commit with none ranks last, by name."""
    return sorted(commits, key=lambda c: (index.records.get(c, 0), c), reverse=True)


def write_record(config: Config, record: Record, *, replace: bool = False) -> None:
    """Write the record whole or not at all, then drop the unpinned all but the newest `keep`.

    A record of the same commit is never replaced unless `replace` is set, and never when it is
    pinned. The order of the records is the index's sequence, not a file's age.

    Raises:
        Failure: the store is unsafe or busy, a record of that commit exists, or a write failed.
    """
    name = f"{record.commit}.json"
    with _locked_store(config, create=True) as store:
        index = read_index(store, config.owner_uid)
        if _exists(store, name):
            if record.commit in index.pins:
                fail("the record of that commit is pinned: unpin it first")
            if not replace:
                fail("a record of that commit exists: pass --replace to replace it")
        _write_whole(store, name, canonical(record), f"{TEMP_PREFIX}{record.commit}")
        sequence = index.sequence + 1
        present = _present(store)
        numbered = Index(
            sequence,
            {c: n for c, n in {**index.records, record.commit: sequence}.items() if c in present},
            index.pins,
        )
        ranked = _newest_first([c for c in present if c not in index.pins], numbered)
        dropped = ranked[max(config.keep, 1) :]
        kept = Index(
            sequence, {c: n for c, n in numbered.records.items() if c not in dropped}, index.pins
        )
        _write_whole(store, INDEX_NAME, _index_text(kept), f"{TEMP_PREFIX}{INDEX_NAME}")
        for dropped_commit in dropped:
            os.unlink(f"{dropped_commit}.json", dir_fd=store)


def pin_record(config: Config, commit: str) -> None:
    """Keep the record of `commit` for good: pruning never removes a pinned record.

    Raises:
        Failure: there is no record of that commit, or there are already `MAX_PINS` pins.
    """
    with _locked_store(config, create=False) as store:
        index = read_index(store, config.owner_uid)
        if commit not in _present(store):
            fail("there is no record of that commit to pin")
        if commit in index.pins:
            return
        if len(index.pins) >= MAX_PINS:
            fail(f"{MAX_PINS} records are pinned already: unpin one first")
        _write_whole(
            store,
            INDEX_NAME,
            _index_text(Index(index.sequence, index.records, (*index.pins, commit))),
            f"{TEMP_PREFIX}{INDEX_NAME}",
        )


def unpin_record(config: Config, commit: str) -> None:
    """Let `commit`'s record be pruned again. It is kept until a later `record` prunes it.

    Raises:
        Failure: the commit is not pinned and has no record, so the name is likely a mistake.
    """
    with _locked_store(config, create=False) as store:
        index = read_index(store, config.owner_uid)
        if commit not in index.pins:
            if commit not in _present(store):
                fail("that commit is not pinned and has no record")
            return
        _write_whole(
            store,
            INDEX_NAME,
            _index_text(
                Index(index.sequence, index.records, tuple(c for c in index.pins if c != commit))
            ),
            f"{TEMP_PREFIX}{INDEX_NAME}",
        )


def record_exists(config: Config, commit: str) -> bool:
    """Whether the store holds a record file for `commit`. A missing store holds none."""
    opened = open_parent(config.state_dir)
    if opened is None:
        return False
    parent, name = opened
    try:
        if not _exists(parent, name):
            return False
    finally:
        os.close(parent)
    store = _open_store(config, create=False)
    try:
        return commit in _present(store)
    finally:
        os.close(store)


def read_record(config: Config, commit: str) -> Record:
    """Read and strictly parse the record of one commit.

    Raises:
        Failure: there is no such record, or it is not safe or not valid.
    """
    store = _open_store(config, create=False)
    try:
        text = _read_root_file(store, f"{commit}.json", config.owner_uid, "record")
    finally:
        os.close(store)
    if text is None:
        fail("there is no readable record for that commit")
    return parse_record(text, commit, (config.state_dir,))


def list_entries(config: Config) -> list[tuple[str, bool]]:
    """The commits that have a record, newest first, each with whether it is pinned."""
    store = _open_store(config, create=False)
    try:
        index = read_index(store, config.owner_uid)
        return [(c, c in index.pins) for c in _newest_first(_present(store), index)]
    finally:
        os.close(store)


def list_commits(config: Config) -> list[str]:
    """The commits that have a record, newest first (by recorded sequence, not file age)."""
    return [commit for commit, _pinned in list_entries(config)]


# ---------------------------------------------------------------------------------------------
# The commands.
# ---------------------------------------------------------------------------------------------

NOT_COMPARED: Final = "files not compared: the record was made with --no-files"


def command_record(
    config: Config,
    commit: str,
    factory: CollectorFactory,
    *,
    replace: bool = False,
    no_files: bool = False,
) -> int:
    """Collect everything and store it as the record of `commit`. Exit 0 once it is written.

    A record that covers no file is made only with `no_files`: without it, no declaration, or a
    declaration naming no directory, is a failure, and so is a declared directory that is absent.

    Raises:
        Failure: see above, or a record of the commit exists and `replace` is not set.
    """
    if not replace and record_exists(config, commit):
        fail("a record of that commit exists: pass --replace to replace it")
    directories: list[str] = []
    if not no_files:
        directories = read_declarations(config)
        if not directories:
            fail("no directory is declared, so the record would cover no file: pass --no-files")
        require_present(directories)
    sections = collect_sections(factory(directories))
    write_record(
        config, Record(commit, tuple(directories), sections, not no_files), replace=replace
    )
    return 0


def command_compare(config: Config, commit: str, factory: CollectorFactory, out: TextIO) -> int:
    """Collect now and print each difference from the record of `commit`.

    Exit 1 on any difference. A record made with `--no-files` compared no file, so it prints
    that and exits 2, whatever else it found: it is never clean.
    """
    record = read_record(config, commit)
    now = collect_sections(factory(record.declared_dirs))
    lines = diff_sections(record.sections, now)
    if not record.files_compared:
        out.write("".join(f"{line}\n" for line in (*lines, NOT_COMPARED)))
        return 2
    out.write("".join(f"{line}\n" for line in lines) if lines else "clean\n")
    return 1 if lines else 0


def _commit(text: str) -> str:
    if not COMMIT.match(text):
        message = "a commit is 40 lower-case hex digits"
        raise argparse.ArgumentTypeError(message)
    return text


def _terminated(_signal: int, _frame: object) -> NoReturn:
    fail("the run was terminated")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="host-record", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    record = commands.add_parser("record", help="record the host for a commit")
    record.add_argument("commit", type=_commit)
    record.add_argument(
        "--replace", action="store_true", help="replace the record of that commit if it exists"
    )
    record.add_argument(
        "--no-files",
        action="store_true",
        help="record no file at all; a compare of such a record is never clean",
    )
    commands.add_parser("compare", help="compare the host with a commit's record").add_argument(
        "commit", type=_commit
    )
    commands.add_parser("list", help="list the commits that have a record, newest first")
    commands.add_parser("pin", help="never prune the record of a commit").add_argument(
        "commit", type=_commit
    )
    commands.add_parser("unpin", help="let the record of a commit be pruned again").add_argument(
        "commit", type=_commit
    )
    return parser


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

    def factory(directories: Sequence[str]) -> Mapping[str, Collector]:
        return production_collectors(config, run, directories)

    try:
        # A SIGTERM that arrives while the arguments are read is a failure too, never a traceback.
        args = _parser().parse_args(argv)
        if os.geteuid() != config.owner_uid:
            fail("the program must run as root")
        os.umask(0o077)
        if args.command == "record":
            return command_record(
                config, args.commit, factory, replace=args.replace, no_files=args.no_files
            )
        if args.command == "compare":
            return command_compare(config, args.commit, factory, out)
        if args.command == "pin":
            pin_record(config, args.commit)
        elif args.command == "unpin":
            unpin_record(config, args.commit)
        else:
            out.write(
                "".join(
                    f"{commit} pinned\n" if pinned else f"{commit}\n"
                    for commit, pinned in list_entries(config)
                )
            )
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
