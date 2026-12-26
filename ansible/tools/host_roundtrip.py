# ruff: noqa: TRY003, DOC501
"""Container round trip of a host playbook: is a commit pair returnable?

Builds a container from the role tests' pinned Debian 13 systemd image, applies the host's whole
playbook at the older commit, at the newer, and at the older again, and compares the container
with a second one that started from the same prepared snapshot and only ever had the older commit.
Prints `clean` only when four complete captures were compared, else each difference by name or
`not proven: <reason>`, and lists what the container cannot prove. Containers on this machine
only, one at a time. The rules, the scenario files and the limits are in ansible/tools/README.md.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from collections import Counter
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import cache
from pathlib import Path
from typing import Final

import host_roundtrip_canary as canary
import host_roundtrip_guard as guard
import host_roundtrip_probe as scope
import host_roundtrip_world as world
import skipped_reach
from ruamel.yaml import YAML

TOOLS_DIR: Final = Path(__file__).resolve().parent
ANSIBLE_DIR: Final = TOOLS_DIR.parent
REPO_ROOT: Final = ANSIBLE_DIR.parent
SCENARIO_DIR: Final = TOOLS_DIR / "host_roundtrip_scenarios"
PROBE: Final = TOOLS_DIR / "host_roundtrip_probe.py"
PLANT: Final = TOOLS_DIR / "host_roundtrip_plant.py"
# The callback that records what each failed task was, loaded from the tool's own checkout and
# never from a commit being compared; the file it appends to is named by FAILURES_VARIABLE.
CALLBACK_DIR: Final = TOOLS_DIR / "host_roundtrip_callbacks"
CALLBACK_NAME: Final = "roundtrip_failures"
FAILURES_VARIABLE: Final = "HOST_ROUNDTRIP_FAILURES"
# The interrupted case (`--interrupt notify`): the newer release is stopped by the callback of the
# same name just after the first changed task that notifies a handler, before any handler runs.
# The callback writes the handlers pending to the file named by INTERRUPT_FILE_VARIABLE.
INTERRUPT_CALLBACK_NAME: Final = "roundtrip_interrupt"
INTERRUPT_NOTIFY: Final = "notify"
INTERRUPT_STEP: Final = "newer"
INTERRUPT_MODE_VARIABLE: Final = "HOST_ROUNDTRIP_INTERRUPT"
INTERRUPT_FILE_VARIABLE: Final = "HOST_ROUNDTRIP_INTERRUPT_FILE"
IMAGE_SOURCE: Final = "roles/host_baseline/molecule/default/molecule.yml"
IMAGE_PATTERN: Final = re.compile(r"^[a-z0-9./_-]+(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}\Z")
CAPABILITY: Final = re.compile(r"[A-Z][A-Z_]+\Z")
# An address a scenario may give its container: one of the network's hosts, never its network,
# its gateway (.1) or its broadcast address.
ADDRESS: Final = re.compile(r"10\.20\.1\.(?:[2-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-4])\Z")
HOST_NAME: Final = re.compile(r"[a-z][a-z0-9]*\Z")
# How a role gives a container its name: `--name X` in a command line, `container_name: X` in a
# compose file. A literal one is a name the probe must compare by name; any other way the role
# could name one (a variable, an argument list, the docker_container module) is not read, and then
# no name is taken as generated.
SHELL_NAME: Final = re.compile(r"""--name[ =]["']?([A-Za-z0-9][A-Za-z0-9_.-]*)["']?(?:\s|\Z)""")
COMPOSE_NAME: Final = re.compile(
    r"""container_name:[ \t]*["']?([A-Za-z0-9][A-Za-z0-9_.-]*)["']?[ \t]*$""", re.MULTILINE
)
NAMING_MARKS: Final = ("--name", "container_name:", "docker_container")
NAME_SCAN_SKIP: Final = ("molecule", "tests", "node_modules", ".git", "__pycache__")
NAME_SCAN_LARGEST: Final = 2_000_000
COMMIT_NAME: Final = re.compile(r"[0-9a-f]{7,40}\Z")
LABEL: Final = "branchleft.host-roundtrip"
# The network the containers sit on: the estate's private prefix, so a role that binds it
# finds an address there, and one fixed address so both containers hold the same one.
NETWORK_SUBNET: Final = "10.20.1.0/24"
CONTAINER_ADDRESS: Final = "10.20.1.10"
INVENTORY_CONNECTION: Final = "community.docker.docker"
READY_SECONDS: Final = 120
# What `systemctl is-system-running --wait` prints once boot is over.
SETTLED_STATES: Final = ("running", "degraded")
APPLY_SECONDS: Final = 1800
PROBE_SECONDS: Final = 900
PLANT_SECONDS: Final = 600
PULL_SECONDS: Final = 900
# The whole canary pass (every plant, capture and wait in it) gets this long, then it is a
# canary failure like any other: it runs after the real result, so a hung daemon in it must
# not hold the job until its own limit cancels it.
CANARY_PASS_SECONDS: Final = 600
# The mode of result.json, as a plain write leaves it under the usual umask.
RESULT_FILE_MODE: Final = 0o644
# How long a container gets to go quiet before a capture, and how often it is asked. It is quiet
# after this many polls in a row find nothing on its way from one state to another.
QUIET_SECONDS: Final = 180
QUIET_POLL_SECONDS: Final = 2
QUIET_POLLS: Final = 2
SIGNS_SECONDS: Final = 30
# How long one timer's unit gets to finish when it is run for a capture, and the status `sh`
# returns for a command that ran out of time.
FIRE_SECONDS: Final = 300
# What systemd parses of a timer: the wall-clock triggers and the time-elapsed ones.
TIMER_PROPERTIES: Final = ("TimersCalendar", "TimersMonotonic")
TIMED_OUT: Final = 124
# The states a unit is passing through; a capture taken in one reads a phase, not a state.
TRANSITION_STATES: Final = frozenset({"activating", "deactivating", "reloading", "refreshing"})
# A timer in one of these is armed, and is stopped for the capture and started again after it.
ARMED_STATES: Final = frozenset({"active", "activating", "reloading"})
# What a docker command prints and returns when the program it was asked to run is not there.
NO_PROGRAM: Final = 127
# What a stopped timer leaves in the capture: its name and its active state before it was stopped.
QUIET_RECORD: Final = "quiesce:timer:"
# units.json: the units and compose facts the newer release left, next to result.json. The keys are
# the probe's own (see host_roundtrip_probe.units and compose_entries and container_entries).
UNITS_FILE: Final = "units.json"
# Why units.json was refused, in fixed words: the log is public, so no unit, container or
# probe text is ever printed here.
REFUSED_BEFORE_FIRST_APPLY: Final = "the container before the first apply could not be read"
REFUSED_UNREADABLE_UNITS: Final = "the units of the two releases could not be compared"
UNIT_KEY: Final = "unit:"
COMPOSE_PROJECT_KEY: Final = "compose:"
CONTAINER_KEY: Final = "container:"
NOT_LISTED: Final = "none"
CONTAINER_FIELDS: Final = (
    "{{.Name}}|{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}"
    "|{{.RestartCount}}|{{.State.StartedAt}}"
)
# A container still on its way up or down; a running one is never waited for and never stopped.
TRANSIENT_CONTAINERS: Final = frozenset({"restarting", "removing"})
RECAP: Final = re.compile(
    r"^\S+\s*:\s+ok=(\d+)\s+changed=(\d+)\s+unreachable=(\d+)\s+failed=(\d+)", re.MULTILINE
)
CHANGED_LINE: Final = re.compile(r"^changed: \[")
TASK_LINE: Final = re.compile(r"^(?:TASK|RUNNING HANDLER) \[(.*?)\]")

# Exit codes: 0 clean, 1 a leftover, 2 refused before anything ran, 3 not proven (anything that
# stopped the run, or a capture that could not be complete, or a release the run cannot vouch for).
EXIT_CLEAN: Final = 0
EXIT_LEFTOVER: Final = 1
EXIT_REFUSED: Final = 2
EXIT_NOT_PROVEN: Final = 3
# What a result describes: a playbook applied in a container, not a machine. The playbook's host
# name may have no delivered host behind it, so the printed header and result.json say so.
SUBJECT: Final = "playbook-in-container"
SUBJECT_LABEL: Final = "playbook"
CLEAN: Final = "clean"
CLEAN_NOTHING_CHANGED: Final = "clean (newer release changed nothing on this host)"
LEFTOVER: Final = "leftover"
NOT_PROVEN: Final = "not proven"
# What a Docker object prints in place of its value: a result names an object, never what it holds.
WITHHELD: Final = "(value withheld)"
# `clean` is printed only when this many complete captures were compared: the older and the newer
# and the older again of the container that was returned, and the control.
CAPTURES_REQUIRED: Final = 4
# What every captured host holds at least: a capture without these is partial, never clean.
MIN_ENTRIES: Final = {"file": 1000, "unit": 20, "package": 50, "user": 5, "group": 5}
ANCHORS: Final = ("user:root", "group:root", "file:/etc/passwd", "file:/usr/lib/systemd/systemd")
RULE_KINDS: Final = ("file:/", "unit:", "package:", "user:", "group:")

# What no container can prove, printed with every result.
CANNOT_PROVE: Final = (
    "firewall rules (no network admin in the container; a stand-in or a skip, never the kernel)",
    "kernel settings (sysctl)",
    "mounts and disks (the container's own mounts)",
    "what a Docker object does (containers, images, volumes, networks and compose projects are "
    "compared by name, reference, state, a `config` hash and a volume's files, not by running "
    "behaviour), and Docker plugins, the build cache and swarm objects (not captured)",
    "data in databases (only names, modes and owners where a tree is listed so)",
    "package installation against a changed mirror (the mirror is today's)",
)
# Per-container throwaway state, never role state: a state-name pattern and the reason it is
# excluded. `*` does not cross `/`; `**` does and is written out. Each rule is an exact path or
# one path segment with a wildcard. What differs from host to host (the names Docker writes per
# container, a resolver a role manages) belongs in the host's scenario, not here.
DEFAULT_EXCLUDES: Final = (
    ("file:/etc/machine-id", "machine id, made per container"),
    ("file:/etc/mtab", "link into /proc"),
    (
        "file:/etc/ssh/ssh_host_*",
        "host keys, made per container; one segment, so no directory below",
    ),
    ("file:/etc/ld.so.cache", "rebuilt by ldconfig"),
    ("file:/etc/.pwd.lock", "lock file"),
    ("file:/etc/passwd-", "backup the account tools write"),
    ("file:/etc/group-", "backup the account tools write"),
    ("file:/etc/shadow-", "backup the account tools write"),
    ("file:/etc/gshadow-", "backup the account tools write"),
    ("file:/etc/subuid-", "backup the account tools write"),
    ("file:/etc/subgid-", "backup the account tools write"),
)

# What a container needs to run its own dockerd under systemd, given only to a scenario that
# carries `nested_docker`, and never `--privileged`. MEASURED on a GitHub-hosted runner and on a
# laptop: a container without these cannot start dockerd, so systemd never settles. Each flag:
# SYS_ADMIN for the daemon's mounts and namespaces; NET_ADMIN and NET_RAW for its bridge, its
# address translation and its raw sockets; MKNOD for the device nodes its storage driver makes;
# SYS_RESOURCE for the limits it raises; SYS_PTRACE so a root shell can bind-mount the network
# namespace of a child running as a non-root uid (media-cache, uid 101, in the edge stack), which
# a host's own daemon already allows; seccomp and apparmor unconfined because the runtime's
# default profiles refuse the mount and namespace calls above; systempaths unconfined and one
# sysctl because dockerd writes a network setting under /proc/sys for every container it starts;
# a volume each for /var/lib/docker and /var/lib/containerd, because the daemon's overlay
# snapshots cannot sit on the container's own overlay layer. `rm -v` takes the volumes with the
# container. `--privileged` is not used: on a laptop a privileged container's systemd wrote the
# Docker VM's own binfmt table on stop, which stopped every x86-64 image on the machine.
NESTED_DOCKER_CAPABILITIES: Final = (
    "SYS_ADMIN",
    "NET_ADMIN",
    "NET_RAW",
    "MKNOD",
    "SYS_RESOURCE",
    "SYS_PTRACE",
)
NESTED_DOCKER_FLAGS: Final = (
    *(f"--cap-add={c}" for c in NESTED_DOCKER_CAPABILITIES),
    "--security-opt",
    "seccomp=unconfined",
    "--security-opt",
    "apparmor=unconfined",
    "--security-opt",
    "systempaths=unconfined",
    "--sysctl",
    "net.ipv4.ip_forward=1",
    "-v",
    "/var/lib/docker",
    "-v",
    "/var/lib/containerd",
)
# These units are masked in a nested container: a unit that is a link to /dev/null does not start,
# so systemd there never writes the machine's table of interpreters or its kernel settings, which
# the writable /proc/sys above would otherwise reach.
GLOBAL_SETTING_UNITS: Final = (
    "proc-sys-fs-binfmt_misc.automount",
    "proc-sys-fs-binfmt_misc.mount",
    "systemd-binfmt.service",
    "systemd-sysctl.service",
)
GLOBAL_SETTING_MASKS: Final = tuple(
    arg for unit in GLOBAL_SETTING_UNITS for arg in ("-v", f"/dev/null:/etc/systemd/system/{unit}")
)
# A role that writes a kernel setting is refused in a nested run: the container shares the
# machine's kernel and /proc/sys is writable there.
GLOBAL_SETTING_WORDS: Final = re.compile(r"\bsysctl\b|/proc/sys/|binfmt", re.IGNORECASE)
# A systemd unit name, as `systemctl` prints it: all a settle failure prints about a unit.
UNIT_KINDS: Final = "service|socket|target|mount|automount|timer|path|swap|slice|scope|device"
UNIT_NAME: Final = re.compile(rf"[A-Za-z0-9:_.@\\-]{{1,200}}\.(?:{UNIT_KINDS})\Z")
SYSTEM_STATE: Final = re.compile(r"[a-z-]{1,20}\Z")
# What `docker inspect` prints of a container: its status word and its exit code.
CONTAINER_STATE: Final = re.compile(r"([a-z]{1,20}) (\d{1,3})\Z")
UNITS_NAMED: Final = 8

State = dict[str, str]


class RoundTripError(Exception):
    """The round trip could not run; the message says why."""


class CaptureError(RoundTripError):
    """A capture is missing, partial or unreadable: nothing is proven from it."""


class InfrastructureError(RoundTripError):
    """The run stopped for the runner's trouble, one of guard.KINDS.

    The result is `not proven` all the same: this only says which kind of `not proven` it is. It is
    raised at the few places that can tell (the floor, the pull, the network, a failed apply read
    by `guard.classify_apply`), and nowhere else.
    """

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(f"{kind}: {message}")
        self.kind = kind


@dataclass(frozen=True)
class Scenario:
    """What one host needs to converge in a container, every item with its reason."""

    host: str
    skip_roles: Mapping[str, str]
    capabilities: Mapping[str, str]
    prepare: Path | None
    extra_vars: Mapping[str, str]
    excludes: tuple[tuple[str, str], ...]
    excluded_trees: tuple[tuple[str, str], ...] = ()
    names_only_trees: tuple[tuple[str, str], ...] = ()
    # Environment variables a host generates for itself, with the reason: compared by name only.
    secret_env: tuple[tuple[str, str], ...] = ()
    # The reason the scenario gives for expecting a Docker daemon in the container, or empty. With
    # one, a capture that finds no daemon, or one that does not answer, is not proven.
    docker_expected: str = ""
    # The reason the scenario gives for a Docker client that is a stand-in with no daemon behind
    # it, or empty. With one, the layer reads absent and a daemon that answers is not proven.
    docker_stand_in: str = ""
    # The reason the scenario gives for the container running its own dockerd, or empty. With one,
    # the container starts with NESTED_DOCKER_FLAGS; without, it starts exactly as every other.
    nested_docker: str = ""
    # The address both containers hold. A role that refuses the estate's gateway address
    # (10.20.1.10, edge1's) needs the host's own, so the scenario of such a host names it.
    address: str = CONTAINER_ADDRESS

    @property
    def docker_mode(self) -> str:
        """How the probe reads the Docker layer for this scenario."""
        if self.docker_expected:
            return scope.MODE_EXPECTED
        return scope.MODE_STAND_IN if self.docker_stand_in else scope.MODE_AUTO


@dataclass
class Apply:
    """One playbook run in the container."""

    step: str
    seconds: float
    returncode: int
    ok: int = 0
    changed: int = 0
    failed: int = 0
    changed_tasks: list[str] = field(default_factory=list)
    tail: str = ""
    recap: bool = True
    unreachable: int = 0
    # How many failures the recap says were rescued; None without a recap.
    rescued: int | None = None
    # The kind of runner trouble `guard.classify_apply` read from a failed apply, or empty.
    infrastructure: str = ""
    # For the interrupted step: the handlers its callback found pending when it stopped the run;
    # None when the run was not stopped at the stop point.
    stopped_pending: list[str] | None = None


@dataclass(frozen=True)
class Difference:
    """One name on which the returned container and the control disagree."""

    name: str
    returned: str | None
    control: str | None

    def docker_line(self) -> str:
        """Render a Docker object: its name and how it differs, never what it holds."""
        if self.control is None:
            return f"left behind: {self.name} = {WITHHELD}"
        if self.returned is None:
            return f"missing after return: {self.name} (control has {WITHHELD})"
        return (
            f"differs: {self.name}: returned {WITHHELD} / control {WITHHELD}; "
            f"fields that differ: {', '.join(differing_fields(self.returned, self.control))}"
        )

    def line(self) -> str:
        """Render for the result."""
        if is_docker_name(self.name):
            return self.docker_line()
        if self.control is None:
            return f"left behind: {self.name} = {self.returned}"
        if self.returned is None:
            return f"missing after return: {self.name} (control has {self.control})"
        return f"differs: {self.name}: returned {self.returned} / control {self.control}"


def is_docker_name(name: str) -> bool:
    """Return True for a name of the Docker layer, which a result names and never describes."""
    return name.startswith(scope.DOCKER_KINDS)


def field_values(value: str) -> dict[str, str]:
    """Return the `key=value` words of a Docker layer value."""
    return dict(word.split("=", maxsplit=1) for word in value.split() if "=" in word)


def differing_fields(returned: str, control: str) -> list[str]:
    """Return the names of the fields on which two Docker layer values differ, not their values."""
    one, other = field_values(returned), field_values(control)
    found = sorted(key for key in {*one, *other} if one.get(key) != other.get(key))
    return found or ["value"]


def mapping(node: object, what: str) -> Mapping[str, object]:
    """Return node as a string-keyed mapping or refuse."""
    if not isinstance(node, Mapping) or not all(isinstance(k, str) for k in node):
        raise RoundTripError(f"{what}: not a mapping")
    return node


def reasons(node: object, what: str) -> dict[str, str]:
    """Return a mapping of name to reason, each a non-empty string."""
    found: dict[str, str] = {}
    for name, why in mapping(node if node is not None else {}, what).items():
        if not isinstance(why, str) or not why.strip():
            raise RoundTripError(f"{what}: {name} has no reason")
        found[name] = why
    return found


def load_scenario(host: str, directory: Path = SCENARIO_DIR) -> Scenario:
    """Read the scenario file of a host; a host without one is refused."""
    if HOST_NAME.fullmatch(host) is None:
        raise RoundTripError(f"{host!r} is not a host name")
    path = directory / f"{host}.yml"
    if not path.is_file():
        raise RoundTripError(f"no scenario for {host}: {path.name} is not in {directory.name}")
    doc = mapping(YAML(typ="safe").load(path.read_text(encoding="utf-8")), path.name)
    allowed = {
        "host",
        "skip_roles",
        "capabilities",
        "extra_vars",
        "excludes",
        "excluded_trees",
        "names_only_trees",
        "secret_env",
        "docker_expected",
        "docker_stand_in",
        "nested_docker",
        "address",
    }
    unknown = set(doc) - allowed
    if unknown or doc.get("host") != host:
        raise RoundTripError(f"{path.name}: unknown key or wrong host: {sorted(unknown)}")
    variables = mapping(doc.get("extra_vars") or {}, "extra_vars")
    excludes = reasons(doc.get("excludes"), "excludes")
    for pattern in excludes:
        if not pattern.startswith(RULE_KINDS):
            raise RoundTripError(f"excludes: {pattern!r} names no kind of state it applies to")
    excluded_trees = reasons(doc.get("excluded_trees"), "excluded_trees")
    names_only_trees = reasons(doc.get("names_only_trees"), "names_only_trees")
    secret_env = reasons(doc.get("secret_env"), "secret_env")
    for name in secret_env:
        if not scope.ENV_NAME.fullmatch(name):
            raise RoundTripError(f"secret_env: {name!r} is not an environment variable name")
    for tree in (*excluded_trees, *names_only_trees):
        if not scope.valid_tree(tree):
            raise RoundTripError(f"{tree!r} is not an absolute normalised tree path")
    docker_reasons: dict[str, str] = {}
    for key in ("docker_expected", "docker_stand_in", "nested_docker"):
        value = doc.get(key, "")
        if not isinstance(value, str) or (key in doc and not value.strip()):
            raise RoundTripError(f"{key}: the reason is missing")
        docker_reasons[key] = value
    if docker_reasons["docker_expected"] and docker_reasons["docker_stand_in"]:
        raise RoundTripError("docker_expected and docker_stand_in cannot both be given")
    if docker_reasons["nested_docker"] and not docker_reasons["docker_expected"]:
        raise RoundTripError("nested_docker is allowed only together with docker_expected")
    address = str(doc.get("address", CONTAINER_ADDRESS))
    if not ADDRESS.fullmatch(address):
        raise RoundTripError(f"address: {address!r} is not an address of {NETWORK_SUBNET}")
    prepare = directory / f"{host}.prepare.yml"
    return Scenario(
        host=host,
        skip_roles=reasons(doc.get("skip_roles"), "skip_roles"),
        capabilities=reasons(doc.get("capabilities"), "capabilities"),
        prepare=prepare if prepare.is_file() else None,
        extra_vars={k: str(v) for k, v in variables.items()},
        excludes=tuple(excludes.items()),
        excluded_trees=tuple(excluded_trees.items()),
        names_only_trees=tuple(names_only_trees.items()),
        secret_env=tuple(secret_env.items()),
        docker_expected=docker_reasons["docker_expected"],
        docker_stand_in=docker_reasons["docker_stand_in"],
        nested_docker=docker_reasons["nested_docker"],
        address=address,
    )


def role_entries(play: Mapping[str, object]) -> list[object]:
    """Return the roles list of a one-play host playbook."""
    roles = play.get("roles")
    if not isinstance(roles, list):
        raise RoundTripError("the playbook has no roles list")
    return list(roles)


def entry_name(entry: object) -> str:
    """Return the role directory name of one roles entry."""
    value = entry.get("role") if isinstance(entry, Mapping) else entry
    if not isinstance(value, str):
        raise RoundTripError("a roles entry names no role")
    return value.rsplit("/", maxsplit=1)[-1]


def load_playbook(path: Path) -> list[Mapping[str, object]]:
    """Read a host playbook as its list of plays."""
    loaded = YAML(typ="safe").load(path.read_text(encoding="utf-8"))
    if not isinstance(loaded, list) or len(loaded) != 1:
        raise RoundTripError(f"{path.name}: a host playbook is exactly one play")
    return [mapping(loaded[0], path.name)]


def host_roles(playbook: Path) -> list[str]:
    """Return the roles of a host playbook, in order."""
    return [entry_name(e) for e in role_entries(load_playbook(playbook)[0])]


def absent_role_notes(
    side: str, skip: Collection[str], here: Collection[str], peer: Collection[str]
) -> list[str]:
    """Note each skipped role the other commit's playbook has and this one's does not."""
    return [
        f"{role}: role absent at {side}" for role in sorted((set(skip) & set(peer)) - set(here))
    ]


def derive_playbook(
    source: Path, dest: Path, skip: Collection[str], peer: Collection[str] = ()
) -> list[str]:
    """Write the playbook without the skipped roles beside the original; return the kept roles.

    A skipped role missing here is an error only when the other commit's playbook (`peer`) lacks
    it too: a role the older commit does not yet have is skipped where it is present, not refused.
    """
    yaml = YAML()
    yaml.width = 4096
    play = yaml.load(source.read_text(encoding="utf-8"))
    names = [entry_name(e) for e in role_entries(play[0])]
    absent = sorted(set(skip) - set(names) - set(peer))
    if absent:
        raise RoundTripError(f"{source.name} has no role {absent} to skip")
    play[0]["roles"] = [e for e, n in zip(play[0]["roles"], names, strict=True) if n not in skip]
    with dest.open("w", encoding="utf-8") as handle:
        yaml.dump(play, handle)
    return [n for n in names if n not in skip]


def pinned_image(repo_ansible: Path = ANSIBLE_DIR) -> str:
    """Return the image the role tests run on, read from one role's scenario."""
    doc = mapping(
        YAML(typ="safe").load((repo_ansible / IMAGE_SOURCE).read_text(encoding="utf-8")),
        IMAGE_SOURCE,
    )
    platforms = doc.get("platforms")
    image = platforms[0].get("image") if isinstance(platforms, list) and platforms else None
    if not isinstance(image, str) or IMAGE_PATTERN.fullmatch(image) is None:
        raise RoundTripError(f"{IMAGE_SOURCE}: no image pinned by digest")
    return image


@cache
def pattern_regex(pattern: str) -> re.Pattern[str]:
    """Compile a state-name pattern: `*` stays inside one path segment, `**` crosses them."""
    out: list[str] = []
    index = 0
    while index < len(pattern):
        if pattern.startswith("**", index):
            out.append(".*")
            index += 2
        elif pattern[index] == "*":
            out.append("[^/]*")
            index += 1
        elif pattern[index] == "?":
            out.append("[^/]")
            index += 1
        else:
            out.append(re.escape(pattern[index]))
            index += 1
    return re.compile("".join(out))


def keep(name: str, excludes: Sequence[tuple[str, str]]) -> bool:
    """Return True when a state name is role state, False when a rule excludes it."""
    return not any(pattern_regex(pattern).fullmatch(name) for pattern, _ in excludes)


def compare(
    returned: State, control: State, excludes: Sequence[tuple[str, str]]
) -> list[Difference]:
    """Return one Difference per name that is on one side only or differs, in name order."""
    found: list[Difference] = []
    for name in sorted(set(returned) | set(control)):
        if not keep(name, excludes):
            continue
        if returned.get(name) != control.get(name):
            found.append(Difference(name, returned.get(name), control.get(name)))
    return found


def named_differences(
    returned: State, control: State, excludes: Sequence[tuple[str, str]]
) -> tuple[set[str], dict[str, list[str]]]:
    """Return what `compare` names as left behind, and for each name on both sides that differs
    the fields that do. The canary check reads the comparison's own answer, never a copy of it."""
    found = compare(returned, control, excludes)
    left = {d.name for d in found if d.control is None}
    changed = {
        d.name: changed_fields(d.name, d.returned, d.control)
        for d in found
        if d.returned is not None and d.control is not None
    }
    return left, changed


# The words of a file's value, in order; a regular file has them all, a directory the first three.
FILE_WORDS: Final = ("kind", "mode", "owner", "size", "content")
PACKAGE_PREFIX: Final = "package:"


def changed_fields(name: str, returned: str, control: str) -> list[str]:
    """Return the properties a name differs in, for a name both sides have: the words of a file
    (kind, mode, owner, size, content), `version` for a package, and for the rest the fields of
    its value (`differing_fields`)."""
    if name.startswith(PACKAGE_PREFIX):
        return ["version"]
    if not name.startswith("file:"):
        return differing_fields(returned, control)
    one, other = returned.split(), control.split()
    if not one or not other or "link" in (one[0], other[0]):
        return ["value"]
    one += [""] * (len(FILE_WORDS) - len(one))
    other += [""] * (len(FILE_WORDS) - len(other))
    found = [word for word, a, b in zip(FILE_WORDS, one, other, strict=False) if a != b]
    return found or ["value"]


def parse_apply(step: str, output: str, returncode: int, seconds: float) -> Apply:
    """Read the recap, the changed task names and the tail out of one run's output."""
    recaps = RECAP.findall(output)
    ok, changed, unreachable, failed = (int(x) for x in recaps[-1]) if recaps else (0, 0, 0, 0)
    task = ""
    names: list[str] = []
    for line in output.splitlines():
        found = TASK_LINE.match(line)
        if found:
            task = found.group(1)
        elif CHANGED_LINE.match(line):
            names.append(task)
    return Apply(
        step,
        seconds,
        returncode,
        ok,
        changed,
        failed,
        names,
        "\n".join(output.splitlines()[-25:]),
        recap=bool(recaps),
        unreachable=unreachable,
        rescued=guard.rescued_count(output),
    )


def sh(argv: Sequence[str], cwd: Path, env: Mapping[str, str], limit: int = 600) -> tuple[int, str]:
    """Run a command to completion; return its status and combined output."""
    try:
        done = subprocess.run(  # noqa: S603 - argv is built here from constants and checked values
            list(argv),
            cwd=cwd,
            env=dict(env),
            capture_output=True,
            check=False,
            stdin=subprocess.DEVNULL,
            timeout=limit,
        )
    except subprocess.TimeoutExpired as error:
        return 124, f"timed out after {limit}s: {argv[0]} {error}"
    return done.returncode, done.stdout.decode("utf-8", "replace") + done.stderr.decode(
        "utf-8", "replace"
    )


@dataclass(frozen=True)
class Quiet:
    """What was done to bring one container quiet.

    `timers` are the timers stopped for the capture, each with its active state before it was
    stopped (never the sub-state, which depends on timing). They are started again after the
    capture, and `record` puts them in it, so a timer that was running is never read as one that
    was not. `containers` are the restart count and start time of each nested container once it was
    quiet, to be read again after the probe.
    """

    timers: tuple[tuple[str, str], ...] = ()
    containers: tuple[tuple[str, str], ...] = ()

    def record(self) -> State:
        """Return one `quiesce:timer:NAME` entry for each timer that was running."""
        return {f"{QUIET_RECORD}{unit}": f"was {active}" for unit, active in self.timers}


class Engine:
    """The few docker commands the round trip needs, against the local engine only."""

    def __init__(
        self,
        env: Mapping[str, str],
        image: str,
        run_id: str,
        capabilities: Sequence[str] = (),
        nested_docker: bool = False,
        address: str = CONTAINER_ADDRESS,
    ) -> None:
        self.env = env
        self.capabilities = [f"--cap-add={c}" for c in capabilities if CAPABILITY.fullmatch(c)]
        self.nested_docker = nested_docker
        self.address = address
        self.image = image
        self.run_id = run_id
        self.network = f"hostrt-{run_id}"
        self.root: Path | None = None
        self.root_read = False

    def docker(self, *argv: str, limit: int = 120) -> tuple[int, str]:
        """Run one docker command."""
        return sh(["docker", *argv], Path.cwd(), self.env, limit)

    def refuse_if_busy(self) -> None:
        """Refuse when another round trip's container exists: one container at a time."""
        code, out = self.docker("ps", "-aq", "--filter", f"label={LABEL}")
        if code != 0 or out.strip():
            raise RoundTripError(
                f"a round-trip container exists or docker is not answering: {out.strip()[:200]}"
            )

    def create_network(self) -> None:
        """Make the one network both containers use."""
        code, out = self.docker(
            "network",
            "create",
            "--subnet",
            NETWORK_SUBNET,
            "--label",
            f"{LABEL}={self.run_id}",
            self.network,
        )
        if code != 0:
            message = f"network create failed: {out.strip()[:300]}"
            kind = guard.docker_failure(guard.STAGE_NETWORK, out)
            raise InfrastructureError(kind, message) if kind else RoundTripError(message)

    def pull(self) -> guard.Pull:
        """Fetch the pinned image before anything is started, and say what it cost.

        A digest already on this machine is not pulled again: the pin names the exact image, so a
        pull could only fail for want of a network (an offline re-run on a laptop). The pull is
        `docker pull` of the digest the tool's own checkout pins, so a failure here has no playbook
        in it: only the runner's Docker, its network and the registry. What it prints is read by
        `guard.docker_failure`; anything it does not know is a plain refusal.
        """
        shown = ("image", "inspect", "--format", "{{.Size}}", self.image)
        code, size = self.docker(*shown, limit=60)
        if code == 0:
            return guard.Pull(0.0, guard.image_size(size), True)
        started = time.monotonic()
        code, out = self.docker("pull", "--quiet", self.image, limit=PULL_SECONDS)
        seconds = time.monotonic() - started
        if code != 0:
            message = f"the image pull failed: {out.strip()[:300]}"
            kind = guard.docker_failure(guard.STAGE_PULL, out)
            raise InfrastructureError(kind, message) if kind else RoundTripError(message)
        _, size = self.docker(*shown, limit=60)
        return guard.Pull(seconds, guard.image_size(size), False)

    def package_files(self, name: str, packages: Sequence[str]) -> frozenset[str] | None:
        """Return the paths dpkg says the container holds of each package (`name:arch`), or None
        when any of them cannot be listed: nothing is then said of what a package owns."""
        found: set[str] = set()
        for package in packages:
            code, out = self.docker("exec", name, "dpkg", "-L", package, limit=60)
            if code != 0:
                return None
            found.update(line for line in out.splitlines() if line.startswith("/"))
        return frozenset(found)

    def data_root(self) -> Path | None:
        """Return the directory this machine's Docker keeps its data in, when it is a directory
        here (it is not on a laptop, where the engine runs in a virtual machine), else None."""
        if not self.root_read:
            self.root_read = True
            code, out = self.docker("info", "--format", "{{.DockerRootDir}}", limit=30)
            text = out.strip()
            if code == 0 and guard.DOCKER_ROOT.fullmatch(text):
                self.root = Path(text)
        return self.root

    def privilege(self) -> list[str]:
        """The arguments after the common ones: the scenario's capabilities, and for a nested
        Docker daemon what NESTED_DOCKER_FLAGS and GLOBAL_SETTING_MASKS add."""
        if not self.nested_docker:
            return list(self.capabilities)
        extra = [flag for flag in self.capabilities if flag not in NESTED_DOCKER_FLAGS]
        return [*NESTED_DOCKER_FLAGS, *GLOBAL_SETTING_MASKS, *extra]

    def start(self, name: str, image: str | None = None) -> None:
        """Start a systemd container as the role tests do: no privilege, host cgroup namespace.

        `image` is a snapshot of an earlier container; by default it is the pinned image. A
        container for a nested Docker daemon also gets what `privilege` says.
        """
        code, out = self.docker(
            "run",
            "-d",
            "--name",
            name,
            "--label",
            f"{LABEL}={self.run_id}",
            "--network",
            self.network,
            "--ip",
            self.address,
            "--cgroupns=host",
            "-v",
            "/sys/fs/cgroup:/sys/fs/cgroup:rw",
            "--tmpfs",
            "/run",
            "--tmpfs",
            "/run/lock",
            *self.privilege(),
            image or self.image,
            "/lib/systemd/systemd",
        )
        if code != 0:
            raise RoundTripError(f"container start failed: {out.strip()[:300]}")
        self.settle(name)

    def pending_jobs(self, name: str) -> bool:
        """Return True while systemd in the container has a queued job, or cannot be asked."""
        code, out = self.docker("exec", name, "systemctl", "list-jobs", "--no-pager", "--no-legend")
        return code != 0 or any(
            line.split()[0].isdigit() for line in out.splitlines() if line.strip()
        )

    def settle(self, name: str) -> None:
        """Wait until systemd has finished booting and has no job queued, or refuse.

        Both sides are captured only after this, so a boot-time unit that has not run yet, or a
        job an apply queued, cannot make two equal containers differ.
        """
        deadline = time.monotonic() + READY_SECONDS
        state = ""
        while time.monotonic() < deadline:
            _, out = self.docker(
                "exec", name, "systemctl", "is-system-running", "--wait", limit=READY_SECONDS
            )
            lines = out.strip().splitlines()
            state = lines[-1] if lines else ""
            if state in SETTLED_STATES and not self.pending_jobs(name):
                return
            time.sleep(2)
        raise RoundTripError(
            f"systemd in {name} had not settled in {READY_SECONDS}s{self.unsettled(name, state)}"
        )

    def unit_listing(self, name: str, *command: str, column: int) -> str:
        """Name the units one systemctl listing prints, at most UNITS_NAMED of them.

        Only a string that is a unit name is printed, never the rest of a line; a listing that
        cannot be read says so.
        """
        code, out = self.docker("exec", name, "systemctl", *command, limit=30)
        if code != 0:
            return "unreadable"
        found: list[str] = []
        for line in out.splitlines():
            words = line.split()
            if len(words) > column and UNIT_NAME.fullmatch(words[column]):
                found.append(words[column])
        if not found:
            return "none"
        shown = ", ".join(found[:UNITS_NAMED])
        return (
            f"{shown} (and {len(found) - UNITS_NAMED} more)" if len(found) > UNITS_NAMED else shown
        )

    def unsettled(self, name: str, state: str) -> str:
        """Say why systemd had not settled: whether the container still runs, systemd's state, the
        units with a job queued and the failed ones, by name, so the reader of a `not proven`
        knows what to look at. A container that exited before systemd could be asked has no units
        to name; its status and exit code are the reason."""
        shown = state if SYSTEM_STATE.fullmatch(state) else "unreadable"
        code, out = self.docker(
            "inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", name, limit=30
        )
        found = CONTAINER_STATE.fullmatch(out.strip()) if code == 0 else None
        container = f"{found.group(1)}, exit code {found.group(2)}" if found else "unreadable"
        jobs = self.unit_listing(name, "list-jobs", "--no-pager", "--no-legend", column=1)
        failed = self.unit_listing(
            name, "--failed", "--no-pager", "--no-legend", "--plain", column=0
        )
        return f" (container: {container}; state: {shown}; pending: {jobs}; failed: {failed})"

    def units(self, name: str) -> list[tuple[str, str, str]] | None:
        """Return (unit, active, sub) of each unit systemd lists, or None if it cannot be asked."""
        code, out = self.docker(
            "exec",
            name,
            "systemctl",
            "list-units",
            "--all",
            "--plain",
            "--no-legend",
            "--no-pager",
        )
        if code != 0:
            return None
        rows: list[tuple[str, str, str]] = []
        for line in out.splitlines():
            if not line.strip():
                continue
            parts = line.split()
            if len(parts) < 4:
                return None
            rows.append((parts[0], parts[2], parts[3]))
        return rows

    def daemon_signs(self, name: str) -> list[str] | None:
        """Return what says a Docker daemon is, or has been, in the container (the probe's own
        reading), or None when it cannot be read."""
        try:
            with PROBE.open("rb") as handle:
                done = subprocess.run(  # noqa: S603
                    ["docker", "exec", "-i", name, "python3", "-", scope.SIGNS_ARGUMENT],  # noqa: S607
                    env=dict(self.env),
                    stdin=handle,
                    capture_output=True,
                    check=False,
                    timeout=SIGNS_SECONDS,
                )
            loaded: object = json.loads(done.stdout)
        except (subprocess.TimeoutExpired, OSError, ValueError):
            return None
        if done.returncode != 0 or not isinstance(loaded, list):
            return None
        return [str(sign) for sign in loaded]

    def no_daemon_answer(self, name: str, docker_mode: str, said: str) -> list[str]:
        """Say why a daemon that does not answer is waited for, or refuse at once.

        Where the scenario expects a daemon it is waited for. Otherwise one that shows no sign of
        being, or of coming up, in the container is not waited for the whole bound: the probe
        would refuse the same container, so it is refused now.
        """
        if docker_mode == scope.MODE_EXPECTED:
            return [f"the Docker daemon does not answer: {said}"]
        signs = self.daemon_signs(name)
        if signs is None:
            return [f"the Docker daemon does not answer and its signs cannot be read: {said}"]
        if signs:
            return [f"the Docker daemon does not answer yet ({'; '.join(signs)}): {said}"]
        raise CaptureError(
            f"{name} has a Docker client, no daemon answers and nothing shows one is coming: {said}"
        )

    def containers(self, name: str, docker_mode: str) -> tuple[dict[str, str], list[str]]:
        """Read the nested containers: each one's restart count and start time, and what says one
        is still coming up or going down. Running ones are left be.

        A container a unit runs once is waited for through the unit. Nothing is ever stopped here.
        """
        if docker_mode == scope.MODE_STAND_IN:
            return {}, []
        code, out = self.docker("exec", name, "docker", "ps", "-aq", "--no-trunc")
        if code == NO_PROGRAM:
            return {}, []
        if code != 0:
            return {}, self.no_daemon_answer(name, docker_mode, out.strip()[:120])
        ids = sorted({line.strip() for line in out.splitlines() if line.strip()})
        if not ids:
            return {}, []
        code, out = self.docker(
            "exec",
            name,
            "docker",
            "inspect",
            "--type",
            "container",
            "--format",
            CONTAINER_FIELDS,
            *ids,
        )
        if code != 0:
            return {}, [f"the containers cannot be inspected: {out.strip()[:120]}"]
        marks: dict[str, str] = {}
        reasons: list[str] = []
        for line in out.splitlines():
            if not line.strip():
                continue
            fields = line.strip().split("|")
            if len(fields) != 5:
                reasons.append(f"a container line cannot be read: {line[:60]!r}")
                continue
            container, status, health, restarts, started = fields
            container = container.lstrip("/")
            marks[container] = f"restarts={restarts} started={started}"
            if status in TRANSIENT_CONTAINERS:
                reasons.append(f"container {container} is {status}")
            elif health == "starting":
                reasons.append(f"container {container} is still starting")
        return marks, reasons

    def poll(self, name: str, docker_mode: str) -> tuple[list[str], dict[str, str]]:
        """Say what is on its way from one state to another (nothing when quiet), and each nested
        container's restart count and start time.

        What cannot be asked counts as busy: a container that cannot be read is never quiet.
        """
        marks, reasons = self.containers(name, docker_mode)
        if self.pending_jobs(name):
            reasons.append("systemd has a job queued")
        rows = self.units(name)
        if rows is None:
            reasons.append("systemd cannot be asked what is running")
        else:
            reasons += [
                f"unit {unit} is {active}/{sub}"
                for unit, active, sub in rows
                if active in TRANSITION_STATES
            ]
        return reasons, marks

    def busy(self, name: str, docker_mode: str) -> list[str]:
        """Say what is on its way from one state to another, or return nothing when it is quiet."""
        return self.poll(name, docker_mode)[0]

    def stop_timers(self, name: str) -> Quiet:
        """Stop every armed timer, so nothing new starts, and return what was stopped."""
        rows = self.units(name)
        if rows is None:
            raise CaptureError(f"systemd in {name} cannot be asked which timers run")
        armed = tuple(
            (unit, active)
            for unit, active, _ in rows
            if unit.endswith(".timer") and active in ARMED_STATES
        )
        quiet = Quiet(armed)
        if armed:
            code, out = self.docker("exec", name, "systemctl", "stop", *(unit for unit, _ in armed))
            if code != 0:
                with contextlib.suppress(RoundTripError):
                    self.resume(name, quiet)
                raise CaptureError(f"timers in {name} would not stop: {out.strip()[:200]}")
        return quiet

    def timer_target(self, name: str, timer: str) -> str:
        """Return the unit a timer starts, or refuse when systemd does not name one."""
        code, out = self.docker(
            "exec", name, "systemctl", "show", "--property=Unit", "--value", timer, limit=30
        )
        target = out.strip()
        if code != 0 or UNIT_NAME.fullmatch(target) is None:
            raise CaptureError(f"{name} cannot say which unit {timer} starts")
        return target

    def timer_kinds(self, name: str, timer: str) -> tuple[bool, bool]:
        """Return (set by the wall clock, set by time elapsed) for a timer, as systemd parsed it
        (`TimersCalendar`, `TimersMonotonic`: drop-ins and resets included).

        systemd need not print a property whose list is empty (a hosted run refused a timer with
        only a calendar for want of a `TimersMonotonic` line), so a kind that is not printed is not
        set. The read is proven by the `Id` systemd prints for the timer itself: without it, or on
        a non-zero exit, the timer was not read and the capture is refused.
        """
        code, out = self.docker(
            "exec",
            name,
            "systemctl",
            "show",
            "--all",
            "--property=Id",
            *(f"--property={p}" for p in TIMER_PROPERTIES),
            timer,
            limit=30,
        )
        kinds = dict.fromkeys(TIMER_PROPERTIES, False)
        read = False
        for line in out.splitlines():
            key, sign, value = line.partition("=")
            if sign and key == "Id":
                read = value.strip() == timer
            elif sign and key in kinds:
                kinds[key] = bool(value.strip())
        if code != 0 or not read:
            raise CaptureError(f"{name} cannot read what sets {timer}")
        return kinds["TimersCalendar"], kinds["TimersMonotonic"]

    def fire_timers(self, name: str, quiet: Quiet) -> None:
        """Run, to completion, the unit of every stopped timer that is set by the time elapsed.

        A timer that fires after the first capture but had not fired before it would show its
        output on a container that has been applied three times and not on the control that was
        applied once, though the two are equal hosts. Every capture on every side therefore
        starts from the same condition: each timer set by time elapsed since it was started or
        its unit last ran (`OnActiveSec=`, `OnBootSec=`, `OnUnitActiveSec=` and the like) has had
        its unit run since it was stopped, in the order of the timers' names. A timer set by the
        wall clock only (`OnCalendar=`) is not run: it does not depend on how long the container
        has run, and its unit (the package index refresh, unattended upgrades) would change the
        container itself. A timer set by both is not proven, and named: running its unit would be
        a guess that nothing but the elapsed part moves it, and leaving it would let the elapsed
        part fire on one side only. A unit that exits non-zero is state (a failed unit is
        captured by name), not an error here; one that does not finish in FIRE_SECONDS is not
        proven.
        """
        for timer, _ in sorted(quiet.timers):
            calendar, elapsed = self.timer_kinds(name, timer)
            if calendar and elapsed:
                raise CaptureError(
                    f"{timer} in {name} is set by the wall clock and by time elapsed, so its unit "
                    "cannot be run on every side without knowing it leaves the container as it was"
                )
            if not elapsed:
                continue
            target = self.timer_target(name, timer)
            code, out = self.docker("exec", name, "systemctl", "start", target, limit=FIRE_SECONDS)
            if code == TIMED_OUT:
                raise CaptureError(
                    f"{target} did not finish in {FIRE_SECONDS}s: {out.strip()[:200]}"
                )

    def quiesce(self, name: str, docker_mode: str = scope.MODE_AUTO) -> Quiet:
        """Bring the container to a defined quiet state before a capture, or refuse.

        Timers are stopped so nothing new starts (and recorded, so what ran is still named); the
        unit of each timer set by time elapsed is run once (`fire_timers`), so no side is captured
        before a timer's first run while another is captured after it; then it waits, up to
        QUIET_SECONDS, until no unit is activating, deactivating or reloading, no job is queued
        and no container is restarting, going away or still starting, on QUIET_POLLS polls in a
        row. It never stops a service or a container and never removes anything. A container that
        cannot be brought quiet in time is not proven, never read as it is.
        """
        quiet = self.stop_timers(name)
        quiet_polls = 0
        try:
            self.fire_timers(name, quiet)
            # After the firing, which has its own bound, so a unit allowed FIRE_SECONDS leaves the
            # container its whole QUIET_SECONDS to go quiet.
            deadline = time.monotonic() + QUIET_SECONDS
            while True:
                reasons, marks = self.poll(name, docker_mode)
                quiet_polls = 0 if reasons else quiet_polls + 1
                if quiet_polls >= QUIET_POLLS:
                    return replace(quiet, containers=tuple(sorted(marks.items())))
                if time.monotonic() >= deadline:
                    break
                time.sleep(QUIET_POLL_SECONDS)
        except CaptureError:
            with contextlib.suppress(RoundTripError):
                self.resume(name, quiet)
            raise
        with contextlib.suppress(RoundTripError):
            self.resume(name, quiet)
        raise CaptureError(
            f"{name} was not quiet after {QUIET_SECONDS}s: "
            f"{'; '.join(reasons) or 'it went quiet too late to be read twice'}"
        )

    def still_quiet(self, name: str, docker_mode: str, quiet: Quiet) -> None:
        """Refuse when something began to move while the container was being captured: a unit
        that is on its way, or a nested container that was started or restarted since it was
        quiet (a restart loop slower than the poll)."""
        reasons, marks = self.poll(name, docker_mode)
        if reasons:
            raise CaptureError(f"{name} was not quiet while it was captured: {'; '.join(reasons)}")
        before = dict(quiet.containers)
        moved = sorted(c for c in {*before, *marks} if before.get(c) != marks.get(c))
        if moved:
            raise CaptureError(
                f"{name} was not quiet while it was captured: container {', '.join(moved)} "
                "was started, restarted or removed after it went quiet"
            )

    def resume(self, name: str, quiet: Quiet) -> None:
        """Start again the timers that were stopped, so the container goes on as a host would."""
        if not quiet.timers:
            return
        code, out = self.docker(
            "exec", name, "systemctl", "start", *(unit for unit, _ in quiet.timers)
        )
        if code != 0:
            raise CaptureError(
                f"timers stopped in {name} would not start again: {out.strip()[:200]}"
            )

    def remove(self, name: str) -> None:
        """Remove a container and its volumes; absent is fine."""
        self.docker("rm", "-f", "-v", name)

    def commit(self, name: str, tag: str) -> None:
        """Snapshot a container as an image, so the control can start from the same state."""
        code, out = self.docker("commit", "--change", f"LABEL {LABEL}={self.run_id}", name, tag)
        if code != 0:
            raise RoundTripError(f"snapshot of {name} failed: {out.strip()[:300]}")

    def remove_image(self, tag: str) -> None:
        """Remove a snapshot image; absent is fine."""
        self.docker("rmi", "-f", tag)

    def remove_network(self) -> None:
        """Remove the run's network."""
        self.docker("network", "rm", self.network)

    def read_prepared(self, name: str, policy: Mapping[str, object]) -> State:
        """Read the container's state before its first apply, as `capture` reads it but without
        stopping its timers: only the units and compose facts are taken from it, and a capture
        that is not complete refuses only units.json, never the verdict."""
        self.settle(name)
        return self.probe(name, policy)

    def probe(self, name: str, policy: Mapping[str, object]) -> State:
        """Run the probe inside the container and return its state, or raise CaptureError."""
        try:
            with PROBE.open("rb") as handle:
                done = subprocess.run(  # noqa: S603
                    ["docker", "exec", "-i", name, "python3", "-", json.dumps(dict(policy))],  # noqa: S607
                    env=dict(self.env),
                    stdin=handle,
                    capture_output=True,
                    check=False,
                    timeout=PROBE_SECONDS,
                )
        except subprocess.TimeoutExpired as error:
            raise CaptureError(f"the probe in {name} timed out after {PROBE_SECONDS}s") from error
        except OSError as error:
            raise CaptureError(f"the probe could not run in {name}: {error}") from error
        if done.returncode != 0:
            tail = done.stderr.decode("utf-8", "replace")[-500:].strip()
            raise CaptureError(f"the probe in {name} exited {done.returncode}: {tail}")
        try:
            loaded = json.loads(done.stdout)
        except ValueError as error:
            raise CaptureError(f"the probe in {name} printed unparsable output: {error}") from error
        if not isinstance(loaded, dict) or not all(isinstance(v, str) for v in loaded.values()):
            raise CaptureError(f"the probe in {name} printed something that is not a state")
        return {str(k): str(v) for k, v in loaded.items()}

    def plant(self, name: str, operations: Sequence[Mapping[str, object]]) -> list[dict[str, str]]:
        """Plant canaries inside the container and return the reports of those whose name only the
        container knows, or raise CaptureError: a canary that was not planted proves nothing."""
        try:
            with PLANT.open("rb") as handle:
                done = subprocess.run(  # noqa: S603
                    ["docker", "exec", "-i", name, "python3", "-", json.dumps(list(operations))],  # noqa: S607
                    env=dict(self.env),
                    stdin=handle,
                    capture_output=True,
                    check=False,
                    timeout=PLANT_SECONDS,
                )
        except subprocess.TimeoutExpired as error:
            raise CaptureError(f"planting in {name} timed out after {PLANT_SECONDS}s") from error
        except OSError as error:
            raise CaptureError(f"planting could not run in {name}: {error}") from error
        if done.returncode != 0:
            tail = done.stderr.decode("utf-8", "replace")[-500:].strip()
            raise CaptureError(f"planting in {name} exited {done.returncode}: {tail}")
        try:
            loaded = json.loads(done.stdout)
        except ValueError as error:
            raise CaptureError(f"planting in {name} printed unparsable output: {error}") from error
        reports = loaded.get("reports") if isinstance(loaded, dict) else None
        if not isinstance(reports, list) or not all(
            isinstance(r, dict) and all(isinstance(v, str) for v in r.values()) for r in reports
        ):
            raise CaptureError(f"planting in {name} printed something that is not a report")
        return [{str(k): str(v) for k, v in r.items()} for r in reports]


def check_complete(state: State) -> State:
    """Return the state if it can be a whole host's, else refuse: an empty or partial capture
    compares as equal to another one and would read as clean."""
    if not state:
        raise CaptureError("the capture is empty")
    counts = Counter(name.split(":", maxsplit=1)[0] for name in state)
    short = [
        f"{kind} {counts[kind]} < {least}"
        for kind, least in MIN_ENTRIES.items()
        if counts[kind] < least
    ]
    if short:
        raise CaptureError(f"the capture is partial ({'; '.join(short)})")
    absent = [anchor for anchor in ANCHORS if anchor not in state]
    if absent:
        raise CaptureError(f"the capture lacks what every host has: {', '.join(absent)}")
    return state


def probe_policy(scenario: Scenario, names: ContainerNames | None = None) -> dict[str, object]:
    """The trees the scenario adds to the probe's own lists, how it reads Docker, and which
    container names the applied roles give (so the probe does not take one for a generated name)."""
    names = ContainerNames() if names is None else names
    return {
        "excluded_trees": [path for path, _ in scenario.excluded_trees],
        "names_only_trees": [path for path, _ in scenario.names_only_trees],
        "secret_env": [name for name, _ in scenario.secret_env],
        "docker_layer": scenario.docker_mode,
        "docker_named": sorted(names.named),
        "docker_group_generated": names.group_generated,
    }


def check_docker_layer(state: State, mode: str) -> State:
    """Return the state if its Docker layer was read, else refuse.

    A capture with no layer marker never looked at Docker; a scenario that expects a daemon and
    reads `absent` found none, and one that says there is none and reads `present` found one; a
    present layer with no network read nothing (every daemon has
    its default networks); an absent layer that holds Docker names is a capture that disagrees
    with itself. Each is `not proven`, never a host with nothing to leave behind.
    """
    layer = state.get(scope.LAYER_KEY)
    if layer not in (scope.LAYER_ABSENT, scope.LAYER_PRESENT):
        raise CaptureError(f"the capture has no Docker layer ({scope.LAYER_KEY} is {layer!r})")
    held = [name for name in state if is_docker_name(name) and name != scope.LAYER_KEY]
    if mode == scope.MODE_STAND_IN and layer != scope.LAYER_ABSENT:
        raise CaptureError("the scenario says no Docker daemon runs here and the capture read one")
    if layer == scope.LAYER_ABSENT:
        if mode == scope.MODE_EXPECTED:
            raise CaptureError("the scenario expects a Docker daemon and the capture found none")
        if held:
            raise CaptureError("the capture reads the Docker layer absent and holds Docker names")
    elif not any(name.startswith("network:") for name in held):
        raise CaptureError("the Docker layer is present and holds no network, so it was not read")
    return state


def describe_layer(returned: State, control: State) -> str:
    """Say what the Docker layer was on the two compared sides, for the result."""
    sides = {side.get(scope.LAYER_KEY, "unread") for side in (returned, control)}
    if sides == {scope.LAYER_ABSENT}:
        return "absent on both sides (no Docker daemon in the container)"
    if sides != {scope.LAYER_PRESENT}:
        return "present on one side only"
    counts = Counter(name.split(":", maxsplit=1)[0] for name in returned if is_docker_name(name))
    kinds = ("container", "image", "volume", "network", "compose")
    return "present, compared by name: " + ", ".join(f"{counts[kind]} {kind}" for kind in kinds)


def scope_report(scenario: Scenario) -> list[tuple[str, str, str]]:
    """Every tree the capture leaves out or reads in part, as (treatment, what, reason)."""
    lines = [("excluded tree", path, why) for path, why in scope.EXCLUDED_TREES]
    lines += [("excluded tree", path, why) for path, why in scenario.excluded_trees]
    lines += [("names, modes and owners only", p, why) for p, why in scope.NAMES_ONLY_TREES]
    lines += [("names, modes and owners only", p, why) for p, why in scenario.names_only_trees]
    lines += [("environment, name only", n, why) for n, why in scenario.secret_env]
    lines += [("directories only", path, why) for path, why in scope.DIRS_ONLY_TREES]
    lines += [("nothing under a directory named", n, why) for n, why in scope.EXCLUDED_DIR_NAMES]
    lines += [
        ("docker layer, compared by name and state only,", n, why) for n, why in scope.DOCKER_SCOPE
    ]
    return lines


def capture(
    engine: Engine, container: str, scenario: Scenario, names: ContainerNames | None = None
) -> State:
    """Capture the container's state, or raise. The one function the host record program replaces.

    What it returns has been checked complete; `scope_report` names what it leaves out. The
    container has finished booting and has no job queued before anything is read, then it is
    brought quiet (`Engine.quiesce`): nothing is removed or left out of the capture, the timers
    stopped for it are recorded in it, and one that cannot be made quiet is not proven.
    """
    engine.settle(container)
    quiet = engine.quiesce(container, scenario.docker_mode)
    try:
        state = engine.probe(container, probe_policy(scenario, names))
        engine.still_quiet(container, scenario.docker_mode, quiet)
    finally:
        engine.resume(container, quiet)
    state = {**check_complete(state), **quiet.record()}
    return check_docker_layer(state, scenario.docker_mode)


@dataclass
class Tree:
    """A detached checkout of the repository at one commit."""

    commit: str
    path: Path

    @property
    def ansible(self) -> Path:
        """The ansible directory of this checkout."""
        return self.path / "ansible"


@dataclass(frozen=True)
class ContainerNames:
    """The container names the applied roles give, and whether that is known.

    A name in `named` is compared by name, whatever its shape. When some role names a container in
    a way that is not read (`group_generated` False), no name is taken as one Docker generated:
    every container is compared by name.
    """

    named: frozenset[str] = frozenset()
    group_generated: bool = True


def scan_names(text: str) -> tuple[set[str], bool]:
    """Return the literal container names a file gives and whether it names any other way."""
    literal = [*SHELL_NAME.findall(text), *COMPOSE_NAME.findall(text)]
    marks = sum(text.count(mark) for mark in NAMING_MARKS)
    return set(literal), marks > len(literal)


def container_names(directories: Sequence[Path], files: Sequence[Path] = ()) -> ContainerNames:
    """Read the container names the given role and pattern directories and files give.

    Every text file under a directory is read (not documentation, tests or Molecule scenarios, and
    not a file over two megabytes, which counts as a way of naming that is not read). Symlinks are
    followed, and a directory already read under its real path is not read again, so a link that
    points at a parent ends the walk instead of repeating it.
    """
    named: set[str] = set()
    dynamic = False
    paths = list(files)
    visited: set[str] = set()
    for directory in directories:
        for current, dirs, found in os.walk(directory, followlinks=True):
            real = os.path.realpath(current)
            if real in visited:
                dirs[:] = []
                continue
            visited.add(real)
            dirs[:] = [d for d in dirs if d not in NAME_SCAN_SKIP]
            paths += [Path(current) / name for name in found if not name.endswith(".md")]
    for path in paths:
        try:
            if path.stat().st_size > NAME_SCAN_LARGEST:
                dynamic = True
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            dynamic = True
            continue
        literal, other = scan_names(text)
        named |= literal
        dynamic = dynamic or other
    return ContainerNames(frozenset(named), not dynamic)


def add_tree(repo: Path, commit: str, where: Path, env: Mapping[str, str]) -> Tree:
    """Check the commit out as a detached worktree."""
    code, out = sh(
        ["git", "-C", str(repo), "worktree", "add", "--detach", str(where), commit], repo, env
    )
    if code != 0:
        raise RoundTripError(f"cannot check out {commit}: {out.strip()[:300]}")
    return Tree(commit, where)


def drop_tree(repo: Path, tree: Tree, env: Mapping[str, str]) -> None:
    """Remove the worktree; ignore a failure to."""
    sh(["git", "-C", str(repo), "worktree", "remove", "--force", str(tree.path)], repo, env)


def playbook_of(tree: Tree, host: str) -> Path:
    """The host's playbook in a checkout."""
    return tree.ansible / "playbooks" / f"{host}.yml"


def refuse_global_settings(tree: Tree, roles: Sequence[str]) -> None:
    """Refuse a nested Docker run of a role that writes a kernel setting or a binfmt entry.

    The container's /proc/sys is writable (dockerd needs it) and the container shares the
    machine's kernel, so a setting that is not per network namespace would change the machine, not
    the container. A role that writes one is skipped in the scenario, never run in a nested one.
    """
    for role in roles:
        base = tree.ansible / "roles" / role
        for part in ("tasks", "handlers", "vars", "defaults", "files", "templates"):
            if not (base / part).is_dir():
                continue
            for path in sorted((base / part).rglob("*")):
                if path.is_file() and not path.is_symlink():
                    text = path.read_text(encoding="utf-8", errors="replace")
                    if GLOBAL_SETTING_WORDS.search(text):
                        raise RoundTripError(
                            f"role {role} ({path.relative_to(base)}) writes a kernel setting; a "
                            "nested Docker run shares the machine's kernel and refuses it: skip "
                            "the role in the scenario"
                        )


def link_roles(tree: Tree, work: Path) -> Path:
    """Make the namespaced role names the role tests' plays use, as Molecule does."""
    directory = work / f"roles-{tree.commit[:12]}"
    if not directory.exists():
        directory.mkdir()
        for role in sorted((tree.ansible / "roles").iterdir()):
            (directory / f"branchleft.{role.name}").symlink_to(role)
    return directory


def ansible_env(base: Mapping[str, str], work: Path, tools: Path) -> dict[str, str]:
    """The controller environment: caches in the run's own directory, no colour."""
    env = dict(base)
    env["PATH"] = f"{tools}{os.pathsep}{base.get('PATH', '')}"
    env["ANSIBLE_HOME"] = str(work / "ansible-home")
    env["ANSIBLE_COLLECTIONS_PATH"] = str(work / "collections")
    env["ANSIBLE_NOCOLOR"] = "1"
    env["ANSIBLE_HOST_KEY_CHECKING"] = "False"
    env["NO_COLOR"] = "1"
    env["ANSIBLE_DEPRECATION_WARNINGS"] = "False"
    env["PY_COLORS"] = "0"
    return env


def failure_callback_env(failures: Path) -> dict[str, str]:
    """The environment that makes ansible-playbook load the tool's own failure callback (never a
    plugin of the tree being run) and append what each failed task was to `failures`."""
    return {
        "ANSIBLE_CALLBACK_PLUGINS": str(CALLBACK_DIR),
        "ANSIBLE_CALLBACKS_ENABLED": CALLBACK_NAME,
        FAILURES_VARIABLE: str(failures),
    }


def interrupt_callback_env(marker: Path) -> dict[str, str]:
    """The environment that loads the interrupt callback beside the failure one, and stops the
    run after the first changed task that notifies a handler, writing the pending handlers to
    `marker`."""
    return {
        "ANSIBLE_CALLBACKS_ENABLED": f"{CALLBACK_NAME},{INTERRUPT_CALLBACK_NAME}",
        INTERRUPT_MODE_VARIABLE: INTERRUPT_NOTIFY,
        INTERRUPT_FILE_VARIABLE: str(marker),
    }


def read_pending(marker: Path) -> list[str] | None:
    """The handlers pending in the marker the interrupt callback wrote, or None when there is no
    marker or it does not read as one. Names are printed; nothing else of the file is."""
    try:
        data = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    names = data.get("pending") if isinstance(data, dict) else None
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names) or not names:
        return None
    return list(names)


def write_inventory(path: Path, host: str, container: str) -> None:
    """Write the one-host inventory: the logical host name, reached through the container."""
    path.write_text(
        json.dumps(
            {
                "all": {
                    "hosts": {
                        host: {
                            "ansible_connection": INVENTORY_CONNECTION,
                            "ansible_host": container,
                            "ansible_python_interpreter": "/usr/bin/python3",
                        }
                    }
                }
            }
        ),
        encoding="utf-8",
    )


@dataclass
class Result:
    """Everything the round trip learned."""

    host: str
    older: str
    newer: str
    roles_applied: list[str] = field(default_factory=list)
    roles_skipped: dict[str, str] = field(default_factory=dict)
    # A skipped role one commit's playbook does not have, the other's does: skipped where present.
    role_notes: list[str] = field(default_factory=list)
    stand_in_play: str = ""
    applies: list[Apply] = field(default_factory=list)
    newer_changed_tasks: list[str] = field(default_factory=list)
    newer_changed_state: int = 0
    differences: list[Difference] = field(default_factory=list)
    captures_compared: int = 0
    docker_layer: str = ""
    scope: list[tuple[str, str, str]] = field(default_factory=list)
    exclusion_rules: list[tuple[str, str]] = field(default_factory=list)
    not_proven: str = ""
    seconds: float = 0.0
    # `--interrupt notify`: the case this result is for, and the handlers pending when the newer
    # release was stopped. Empty for the plain round trip.
    interrupt: str = ""
    interrupt_pending: list[str] = field(default_factory=list)
    # The canaries planted after the real verdict, to show the comparison would have seen a
    # leftover. A run that plants them is not proven unless every one was named.
    canary_required: bool = False
    canary_outcomes: list[canary.Outcome] = field(default_factory=list)
    canary_notes: list[str] = field(default_factory=list)
    canary_failure: str = ""
    # True from the moment the real result is complete until the pass has ended, however it ended:
    # a result written in that time says the canaries are not yet read.
    canary_pending: bool = False
    # The tasks the return (the second apply of the older commit) changed.
    return_changed_tasks: list[str] = field(default_factory=list)
    # The runner's free disk and memory around each step, the floor the disk was held to (zero:
    # not watched), what pulling the image cost, and the kind of runner trouble that stopped the
    # run, if one did (see `failure_class`, the only reader of it).
    samples: list[guard.Sample] = field(default_factory=list)
    floor_mib: int = 0
    pull: guard.Pull | None = None
    infrastructure_kind: str = ""
    # Fingerprints of the harness files and of the host's scenario, so a gate can tell that two
    # results were made by the same tool on the same scenario.
    harness_hash: str = ""
    scenario_hash: str = ""
    # The packages that explain every difference because the repository moved between the two
    # containers (see host_roundtrip_world.py); when there are any the result is `not proven`.
    world_moved: list[world.Moved] = field(default_factory=list)
    # units.json: the document for the newer release as applied, or why there is none.
    unit_document: dict[str, object] | None = None
    unit_refusal: str = ""

    @property
    def failure_class(self) -> str:
        """What kind of result this is, for whoever decides what to do about it.

        `leftover` is a fact the comparison named and is never anything else. `infrastructure` is
        only ever a `not proven` result that stopped before the comparison was complete, whose
        reason is the one the runner's trouble gave: it never turns a leftover, a clean result, a
        result with differences or one the canary pass has read into an excuse, and it changes no
        verdict and no exit code. Every other `not proven` is `not proven`.
        """
        verdict = self.verdict
        if verdict == LEFTOVER:
            return guard.CLASS_LEFTOVER
        if verdict != NOT_PROVEN:
            return guard.CLASS_NONE
        if (
            self.world_moved
            and self.differences
            and self.not_proven.startswith(f"{world.REASON}: ")
            and self.captures_compared == CAPTURES_REQUIRED
        ):
            return guard.CLASS_WORLD_MOVED
        stopped_by_runner = (
            self.infrastructure_kind in guard.KINDS
            and self.not_proven.startswith(f"{self.infrastructure_kind}: ")
            and not self.differences
            and self.captures_compared < CAPTURES_REQUIRED
            and not self.canary_required
        )
        return guard.CLASS_INFRASTRUCTURE if stopped_by_runner else guard.CLASS_NOT_PROVEN

    @property
    def lowest_disk_free_mib(self) -> int | None:
        """The lowest free disk the samples read, or None if none was read."""
        found = [s.disk_free_mib for s in self.samples if s.disk_free_mib is not None]
        return min(found) if found else None

    @property
    def canaries_planted(self) -> int:
        """How many canaries were planted and judged."""
        return len(self.canary_outcomes)

    @property
    def canaries_seen(self) -> int:
        """How many of them the comparison named."""
        return sum(1 for outcome in self.canary_outcomes if outcome.seen)

    @property
    def canary_reason(self) -> str:
        """Why the canaries do not show the comparison can see a leftover, or an empty string."""
        if not self.canary_required:
            return ""
        if self.canary_failure:
            return f"canary pass: {self.canary_failure}"
        if self.canary_pending:
            return "canary pass: not finished, so nothing yet shows a leftover would be seen"
        if not self.canary_outcomes:
            return "canary pass: no canary was planted, so nothing shows a leftover would be seen"
        return "; ".join(canary.blind_reason(o) for o in self.canary_outcomes if not o.seen)

    @property
    def reason(self) -> str:
        """Why nothing is proven, or an empty string when something is (and for a leftover, which
        is a fact: what the canaries are blind to is only in `canary_reason`)."""
        if self.not_proven:
            return self.not_proven
        if self.captures_compared != CAPTURES_REQUIRED:
            return (
                f"{self.captures_compared} of {CAPTURES_REQUIRED} complete captures were compared"
            )
        if self.differences:
            return ""
        return self.canary_reason

    @property
    def real_comparison(self) -> str:
        """What the real comparison found, before the canaries are read: `leftover`, `not proven`
        or `clean`."""
        if self.not_proven or self.captures_compared != CAPTURES_REQUIRED:
            return NOT_PROVEN
        return LEFTOVER if self.differences else "clean"

    @property
    def verdict(self) -> str:
        """The result: a clean one (two kinds), `leftover` or `not proven`.

        A leftover the real comparison named stays a leftover when the canaries are blind to
        something else: what it saw is a fact, and only a clean result needs them. Every other
        reason makes the result not proven."""
        real = self.real_comparison
        if real != "clean":
            return real
        if self.canary_reason:
            return NOT_PROVEN
        if not self.newer_changed_tasks and self.newer_changed_state == 0:
            return CLEAN_NOTHING_CHANGED
        return CLEAN

    @property
    def exit_code(self) -> int:
        """The process exit code of the verdict."""
        return {
            CLEAN: EXIT_CLEAN,
            CLEAN_NOTHING_CHANGED: EXIT_CLEAN,
            LEFTOVER: EXIT_LEFTOVER,
        }.get(self.verdict, EXIT_NOT_PROVEN)


class PassDeadlineError(Exception):
    """The canary pass ran out of its time.

    Not a `RoundTripError`, on purpose: the cleanup sites suppress that class, and a one-shot
    alarm that one of them swallowed would never fire again. `canary_pass` names it a canary
    failure like the round trip's own errors.
    """


@contextlib.contextmanager
def pass_deadline(seconds: float) -> Iterator[None]:
    """Raise PassDeadlineError in whatever the body is doing once `seconds` have passed. A signal,
    not a check between steps: the body is plants, captures and waits on a daemon, any of which can
    hang, and a command run with `subprocess.run` is killed when the exception comes out of it."""

    def expired(signum: int, frame: object) -> None:
        raise PassDeadlineError(f"ran past its deadline of {seconds:g}s")

    if signal.getitimer(signal.ITIMER_REAL)[0] > 0:
        # One timer serves the process, and replacing a running one would silently cancel it.
        message = "the canary pass deadline will not start: an alarm timer is already running"
        raise RoundTripError(message)
    previous = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


class Runner:
    """Drives the containers for one host and one commit pair."""

    # Plant the canaries after the real verdict and require them all named. `round_trip`, the one
    # entry of every real run, turns it on; a runner built by hand for a test of something else
    # leaves it off.
    canaries: bool = False
    # Called with the result as soon as the real comparison is complete and before the canary pass
    # starts, so what the pass could cost (a hung daemon, a cancelled job) is already out.
    publish: Callable[[Result], None] | None = None
    # Sample the runner's disk and memory around each step, pull the image first and hold the disk
    # to the floor. `round_trip` turns it on; a runner built by hand leaves it off.
    watching: guard.Watch | None = None
    # `INTERRUPT_NOTIFY` when the newer release is stopped part way (the interrupted case); None
    # for the plain round trip. Set by `round_trip` from the option.
    interrupt: str | None = None

    def __init__(
        self,
        engine: Engine,
        scenario: Scenario,
        older: Tree,
        newer: Tree,
        work: Path,
        env: Mapping[str, str],
    ) -> None:
        self.engine, self.scenario, self.older, self.newer = engine, scenario, older, newer
        self.work, self.env = work, env
        self.inventory = work / "inventory.json"
        self.extra = work / "extra-vars.json"
        self.extra.write_text(json.dumps(dict(scenario.extra_vars)), encoding="utf-8")
        self.result = Result(scenario.host, older.commit, newer.commit)
        self.names = ContainerNames()
        self.logs = 0
        # The container's state before its first apply, for units.json; None until it is read.
        self.prepared_state: State | None = None

    def playbook(self, tree: Tree) -> Path:
        """Derive the host playbook at a commit, without the skipped roles."""
        source = tree.ansible / "playbooks" / f"{self.scenario.host}.yml"
        dest = source.with_name(f"{self.scenario.host}.roundtrip.yml")
        peer = self.newer if tree is self.older else self.older
        peer_roles = host_roles(peer.ansible / "playbooks" / f"{self.scenario.host}.yml")
        skip = set(self.scenario.skip_roles)
        kept = derive_playbook(source, dest, skip, peer_roles)
        side = "older" if tree is self.older else "newer"
        for note in absent_role_notes(side, skip, host_roles(source), peer_roles):
            if note not in self.result.role_notes:
                self.result.role_notes.append(note)
        if tree is self.older:
            self.result.roles_applied = kept
        return dest

    def skipped_role_changes(self) -> list[str]:
        """The skipped roles the commit range reaches, each as `NAME via PATH`."""
        try:
            found = skipped_reach.skipped_reach(
                self.newer.path,
                self.scenario.host,
                self.scenario.skip_roles,
                self.older.commit,
                self.newer.commit,
                self.env,
            )
        except skipped_reach.ReachError as error:
            raise RoundTripError(
                f"cannot tell what the skipped roles are reached by: {error}"
            ) from error
        return [reached.line() for reached in found]

    def play(self, step: str, tree: Tree, playbook: Path) -> Apply:
        """Run one playbook in the container and keep its log."""
        started = time.monotonic()
        argv = [
            "ansible-playbook",
            "-i",
            str(self.inventory),
            "-e",
            f"@{self.extra}",
            str(playbook),
        ]
        env = dict(self.env)
        env["ANSIBLE_ROLES_PATH"] = str(link_roles(tree, self.work))
        # What each failed task was, written by the tool's own callback (never one from the tree).
        failures = self.work / f"failures-{self.logs + 1:02d}.jsonl"
        guard.remove_record(failures, self.work)
        env.update(failure_callback_env(failures))
        stopping = self.interrupting(step)
        marker = self.work / f"interrupt-{self.logs + 1:02d}.json"
        if stopping:
            guard.remove_record(marker, self.work)
            env.update(interrupt_callback_env(marker))
        try:
            code, out = sh(argv, tree.ansible, env, APPLY_SECONDS)
            done = parse_apply(step, out, code, time.monotonic() - started)
            if stopping:
                done.stopped_pending = read_pending(marker)
            done.infrastructure = (
                guard.classify_apply(
                    guard.read_failures(failures),
                    returncode=code,
                    failed=done.failed,
                    unreachable=done.unreachable,
                    rescued=done.rescued,
                )
                or ""
            )
        finally:
            guard.remove_record(failures, self.work)
        self.logs += 1
        log = self.work / f"{self.logs:02d}-{step.replace(' ', '-')}.log"
        log.write_text(out, encoding="utf-8")
        return done

    def watch(self, label: str, floor: bool = True) -> None:
        """Take a sample of the runner's disk and memory, and with `floor` refuse when the disk is
        below the floor: before a step that writes to it, never after one. Does nothing unless
        `watching` is set. A disk that cannot be read is refused too, as a plain `not proven`:
        a run that cannot see its room does not say it has any."""
        if self.watching is None:
            return
        sample = self.watching.meter.read(label)
        self.result.samples.append(sample)
        if not floor:
            return
        if sample.disk_free_mib is None:
            raise RoundTripError("the runner's free disk space cannot be read, so room is unknown")
        if guard.below_floor(sample, self.watching.floor_mib):
            raise InfrastructureError(
                guard.KIND_DISK,
                f"{sample.disk_free_mib} MiB is free {label}, below the floor of "
                f"{self.watching.floor_mib} MiB; the step was not begun",
            )

    def pull_image(self) -> None:
        """Fetch the pinned image and record what it cost, when the runner is watched."""
        if self.watching is None:
            return
        self.result.pull = self.engine.pull()
        self.watch("after the image pull")

    def fail_step(self, what: str, done: Apply) -> None:
        """End the run for a playbook that exited non-zero: as the runner's trouble when
        `guard.classify_apply` read it so from the failed tasks, else as a plain failure."""
        message = f"{what} failed (rc={done.returncode}):\n{done.tail}"
        # What the disk holds after a failure is what tells a full runner from a playbook that
        # filled it; it is only printed, never read as a reason.
        with contextlib.suppress(Exception):
            self.watch(f"after {what} failed", floor=False)
        if done.infrastructure:
            raise InfrastructureError(done.infrastructure, message)
        raise RoundTripError(message)

    def prepare(self) -> None:
        """Run the scenario's stand-in play once, before the first apply."""
        if self.scenario.prepare is None:
            return
        self.watch("before the stand-in play")
        done = self.play("prepare", self.older, self.scenario.prepare)
        if done.returncode != 0:
            self.fail_step("the stand-in play", done)
        self.watch("after the stand-in play", floor=False)
        self.result.stand_in_play = self.scenario.prepare.name

    def interrupting(self, step: str) -> bool:
        """Whether this step is the one the interrupted case stops part way."""
        return self.interrupt == INTERRUPT_NOTIFY and step == INTERRUPT_STEP

    def apply_interrupted(self, step: str, tree: Tree) -> None:
        """Apply the newer release and stop it just after the first changed task that notifies a
        handler. The run must have stopped there, the process killed by its callback: a run that
        finished, or stopped with no pending handler, did not reach the stop point, so the result
        is not proven. A run that failed before the stop point is a failure, as any apply is."""
        self.watch(f"before {step}")
        done = self.play(step, tree, self.playbook(tree))
        self.result.applies.append(done)
        if done.stopped_pending is None or done.returncode != -signal.SIGKILL:
            if done.returncode != 0:
                self.fail_step(step, done)
            raise RoundTripError(
                f"{step} did not reach the stop point: no changed task notified a handler"
            )
        self.result.interrupt_pending = list(done.stopped_pending)
        self.watch(f"after {step}", floor=False)

    def apply(self, step: str, tree: Tree) -> None:
        """Apply the whole playbook at a commit; a failure, or a run with no recap, ends the run."""
        if self.interrupting(step):
            self.apply_interrupted(step, tree)
            return
        self.watch(f"before {step}")
        done = self.play(step, tree, self.playbook(tree))
        self.result.applies.append(done)
        if done.returncode != 0:
            self.fail_step(step, done)
        self.watch(f"after {step}", floor=False)
        if not done.recap:
            raise RoundTripError(f"{step} printed no play recap, so what it changed is unknown")

    def prepared(self, name: str, snapshot: str) -> None:
        """Make the prepared state once: boot the pinned image, run the stand-in play, snapshot.

        This container only prepares. Neither side of the comparison is it, because a container
        booted from the raw image runs systemd's first-boot units (they run when `/etc` or `/usr`
        is newer than their stamp) and a container booted from a snapshot does not, which would
        show as a difference between two equal hosts.

        A nested Docker daemon keeps what it makes (volumes, images) in volumes of the container,
        which a snapshot does not carry, so there each container prepares itself: both sides then
        boot the same way, from the raw image, and the stand-in play runs in each.
        """
        if self.scenario.nested_docker:
            return
        self.engine.start(name)
        write_inventory(self.inventory, self.scenario.host, name)
        try:
            self.prepare()
            self.engine.commit(name, snapshot)
        finally:
            self.engine.remove(name)

    def read_container_names(self) -> ContainerNames:
        """The names the applied roles of both commits give to containers."""
        directories: list[Path] = []
        for tree in (self.older, self.newer):
            source = tree.ansible / "playbooks" / f"{self.scenario.host}.yml"
            kept = [r for r in host_roles(source) if r not in self.scenario.skip_roles]
            directories += [tree.ansible / "roles" / role for role in kept]
            directories.append(tree.ansible / "patterns")
        prepare = [self.scenario.prepare] if self.scenario.prepare is not None else []
        return container_names(directories, prepare)

    def container(
        self,
        name: str,
        steps: Sequence[tuple[str, Tree]],
        image: str,
        after: Callable[[str, list[State]], None] | None = None,
        record_prepared: bool = False,
    ) -> list[State]:
        """Start a container from the prepared snapshot, apply each step, capture after each,
        remove it. Both sides start this way, so both go through the same boot. With a nested
        Docker daemon there is no snapshot: the container boots the raw image and prepares
        itself. `after` is called once with the captures, after the last, and before the
        container is removed. `record_prepared` reads the container's state before the first
        apply, for units.json."""
        nested = bool(self.scenario.nested_docker)
        self.engine.start(name, None if nested else image)
        write_inventory(self.inventory, self.scenario.host, name)
        states: list[State] = []
        try:
            if nested:
                self.prepare()
            if record_prepared:
                self.read_prepared_units(name)
            for step, tree in steps:
                self.apply(step, tree)
                states.append(capture(self.engine, name, self.scenario, self.names))
                self.result.captures_compared += 1
            if after is not None:
                after(name, states)
        finally:
            self.engine.remove(name)
        return states

    def read_prepared_units(self, name: str) -> None:
        """Read the container's state before its first apply, the baseline units.json compares
        with. A failure here refuses units.json only: the verdict does not use this state."""
        try:
            policy = probe_policy(self.scenario, self.names)
            self.prepared_state = self.engine.read_prepared(name, policy)
        except Exception:  # noqa: BLE001 - units.json is refused, nothing else is
            # The reason is fixed words: the error can carry a unit or container name from the
            # container, and the log is public.
            self.result.unit_refusal = REFUSED_BEFORE_FIRST_APPLY

    def record_units(self, newer: State) -> None:
        """Make the units.json document for the newer release as applied, or say why not."""
        if self.interrupt is not None:
            # The newer release was stopped part way: its state is not the release's, so no
            # document describes the release.
            self.result.unit_refusal = (
                "the newer release was stopped part way, so no units were read"
            )
            return
        if self.prepared_state is None:
            if not self.result.unit_refusal:
                self.result.unit_refusal = REFUSED_BEFORE_FIRST_APPLY
            return
        try:
            self.result.unit_document = units_document(self.result, self.prepared_state, newer)
        except RoundTripError:
            self.result.unit_refusal = REFUSED_UNREADABLE_UNITS

    def canary_reading(self, last: State) -> canary.Reading:
        """What the comparison reads in this run, for planning the canaries."""
        patterns = tuple(pattern for pattern, _ in self.result.exclusion_rules)
        generated = canary.GENERATED_CONTAINER
        return canary.Reading(
            policy=scope.make_policy(probe_policy(self.scenario, self.names)),
            patterns=patterns,
            matches=lambda pattern, name: pattern_regex(pattern).fullmatch(name) is not None,
            docker=last.get(scope.LAYER_KEY) == scope.LAYER_PRESENT,
            grouped=self.names.group_generated and generated not in self.names.named,
        )

    def plant_and_compare(self, name: str, last: State) -> None:
        """Plant every canary in a container after its last real capture, capture again, and
        compare with the same function and rules as the real comparison: against the capture
        before them for what is new; for a file in a Docker volume, against the capture that has
        the volume empty; and for each change of something already planted (a file's content,
        mode and owner, a package's version, a unit's states, a Docker object's configuration),
        against the capture before the change, which must name the property that changed. The
        real comparison is already made and never sees a canary: this container is removed
        straight after."""
        rules = self.result.exclusion_rules
        plan = canary.build(self.canary_reading(last))
        self.result.canary_notes = list(plan.notes)
        canaries = plan.with_reports(self.engine.plant(name, plan.first))
        already = canary.present(canaries, last)
        if already:
            raise RoundTripError(f"canary names already in the capture: {', '.join(already)}")
        before = last
        outcomes: list[canary.Outcome] = []
        phases: list[tuple[int, Sequence[Mapping[str, object]]]] = [(canary.PHASE_FIRST, ())]
        if plan.later:
            phases.append((canary.PHASE_VOLUME, plan.later))
        if plan.change:
            phases.append((canary.PHASE_CHANGE, plan.change))
        for phase, operations in phases:
            if operations:
                self.engine.plant(name, operations)
            now = capture(self.engine, name, self.scenario, self.names)
            left, changed = named_differences(now, before, rules)
            outcomes += canary.judge(canaries, phase, left, changed)
            before = now
        self.result.canary_outcomes = outcomes

    def canary_pass(self, name: str, states: list[State]) -> None:
        """Plant the canaries and read whether they were named. This runs only after the real
        verdict and its differences are made and published, it has CANARY_PASS_SECONDS in all, and
        whatever goes wrong in it, of any kind, is a canary failure: a result that is clean turns
        not proven naming it, and a leftover the real comparison named stays one."""
        if not self.canaries:
            return
        self.result.canary_required = True
        self.result.canary_pending = True
        if self.publish is not None:
            # Never part of the result: a failure to say it early costs nothing but the early
            # saying, and the result is said again when the run ends.
            with contextlib.suppress(Exception):
                self.publish(self.result)
        try:
            with pass_deadline(CANARY_PASS_SECONDS):
                self.plant_and_compare(name, states[-1])
        except Exception as error:  # noqa: BLE001 - nothing the pass does may cost the real result
            text = str(error)
            self.result.canary_failure = (
                text
                if isinstance(error, RoundTripError | PassDeadlineError | canary.CanaryError)
                else f"unexpected {type(error).__name__}: {text}"
            )
        finally:
            self.result.canary_pending = False

    def package_world(self, first: State, container: str | None) -> None:
        """Say, when the repository moved between the two containers, that nothing is proven.

        Only when every difference is a package that the returned container still holds as its
        first apply left it and the control holds at another version, with that package's own
        files (`host_roundtrip_world`). The differences stay in the result, the result is
        `not proven` (red, exit 3) and never clean, and any doubt, or a control that cannot be
        asked, leaves the leftover as it is.
        """
        pairs = [(d.name, d.returned, d.control) for d in self.result.differences]
        if container is None or not pairs:
            return

        def files_of(packages: Sequence[str]) -> frozenset[str] | None:
            try:
                return self.engine.package_files(container, packages)
            except Exception:  # noqa: BLE001 - a control that cannot be asked proves nothing
                return None

        moved = world.moved_world(first, pairs, files_of)
        if moved:
            self.result.world_moved = moved
            lines = "; ".join(m.line() for m in moved)
            self.result.not_proven = f"{world.REASON}: {lines}"

    def real_verdict(
        self, run: tuple[State, State, State], control: State, container: str | None = None
    ) -> None:
        """Make the real comparison: what the newer release changed, and what the returned host
        has that the control does not. `container` is the live control, asked which files a
        package that moved between the two containers owns."""
        rules = self.result.exclusion_rules
        first, second, third = run
        self.result.newer_changed_state = len(compare(second, first, rules))
        self.result.newer_changed_tasks = [
            task
            for apply in self.result.applies
            if apply.step == "newer"
            for task in apply.changed_tasks
        ]
        self.result.return_changed_tasks = [
            task
            for apply in self.result.applies
            if apply.step == "older again"
            for task in apply.changed_tasks
        ]
        self.result.differences = compare(third, control, rules)
        self.result.docker_layer = describe_layer(third, control)
        self.package_world(first, container)

    def run(self) -> Result:
        """The round trip: older, newer, older again; then the control with only the older."""
        started = time.monotonic()
        name = f"hostrt-{self.engine.run_id}"
        snapshot = f"{name}-prepared"
        rules = self.scenario.excludes + DEFAULT_EXCLUDES
        try:
            self.result.roles_skipped = dict(self.scenario.skip_roles)
            self.result.interrupt = self.interrupt or ""
            self.result.scope = scope_report(self.scenario)
            self.result.exclusion_rules = list(rules)
            self.playbook(self.older)
            changed = self.skipped_role_changes()
            if changed:
                self.result.not_proven = "; ".join(
                    f"release changes skipped role {c}" for c in changed
                )
                return self.finish(started)
            self.names = self.read_container_names()
            if self.watching is not None:
                self.result.floor_mib = self.watching.floor_mib
            self.watch("at the start")
            self.pull_image()
            self.engine.create_network()
            self.prepared(name, snapshot)
            first, second, third = self.container(
                name,
                [("older", self.older), ("newer", self.newer), ("older again", self.older)],
                snapshot,
                record_prepared=True,
            )
            self.record_units(second)

            def after_control(where: str, captured: list[State]) -> None:
                # The real verdict is complete before the first canary is planted; the control
                # is the container for them because nothing else is waiting for it.
                self.real_verdict((first, second, third), captured[-1], where)
                self.canary_pass(where, captured)

            self.container(name, [("control older", self.older)], snapshot, after=after_control)
        except InfrastructureError as error:
            self.result.not_proven = str(error)
            self.result.infrastructure_kind = error.kind
        except RoundTripError as error:
            self.result.not_proven = str(error)
        except Exception as error:  # noqa: BLE001 - whatever stopped the run, nothing is proven
            self.result.not_proven = f"unexpected {type(error).__name__}: {error}"
        return self.finish(started)

    def finish(self, started: float) -> Result:
        """Remove what the run made on the engine and stamp the time."""
        self.engine.remove_image(f"hostrt-{self.engine.run_id}-prepared")
        self.engine.remove_network()
        if self.result.unit_document is None and not self.result.unit_refusal:
            self.result.unit_refusal = "the newer release was not captured, so no units were read"
        with contextlib.suppress(Exception):
            self.watch("at the end", floor=False)
        self.result.seconds = time.monotonic() - started
        return self.result


def runner_lines(result: Result) -> list[str]:
    """What the runner was like and what kind of result this is: the disk and memory samples, the
    floor, the image pull, the failure class and the fingerprints. Numbers and fixed words only."""
    lines = [sample.line() for sample in result.samples]
    if result.floor_mib:
        lowest = result.lowest_disk_free_mib
        lines.append(
            f"runner disk floor: {result.floor_mib} MiB free is needed before each step; "
            f"lowest free seen: {'unreadable' if lowest is None else f'{lowest} MiB'}"
        )
    if result.pull is not None:
        lines.append(result.pull.line())
    kind = result.infrastructure_kind if result.failure_class == guard.CLASS_INFRASTRUCTURE else ""
    lines.append(f"failure class: {result.failure_class}" + (f" ({kind})" if kind else ""))
    if result.harness_hash:
        lines.append(f"harness {result.harness_hash[:12]}, scenario {result.scenario_hash[:12]}")
    return lines


def render(result: Result) -> str:
    """The printed result: verdict, differences by name, what was exercised, and the limits."""
    lines = [
        f"{SUBJECT_LABEL} {result.host} (container): "
        f"{result.older[:8]} -> {result.newer[:8]} -> {result.older[:8]}"
    ]
    lines.append(f"result: {result.verdict}")
    if result.verdict == NOT_PROVEN:
        lines.append(f"not proven: {result.reason}")
    said = result.reason if result.verdict == NOT_PROVEN else ""
    if result.canary_reason and result.canary_reason != said:
        # Said whenever the pass ran, though an earlier reason already made the result what it
        # is, or a leftover was named: a canary the comparison missed is not to be hidden.
        lines.append(f"not proven (canaries): {result.canary_reason}")
    lines += [d.line() for d in result.differences]
    for apply in result.applies:
        lines.append(
            f"apply {apply.step}: {apply.seconds:.0f}s ok={apply.ok} "
            f"changed={apply.changed} failed={apply.failed}"
        )
    lines.append(f"captures compared: {result.captures_compared} of {CAPTURES_REQUIRED}")
    if result.canary_required:
        lines.append(
            f"canaries planted: {result.canaries_planted}, seen: {result.canaries_seen}"
            + (f" (canary pass failed: {result.canary_failure})" if result.canary_failure else "")
        )
        lines += [f"canary note: {note}" for note in result.canary_notes]
    lines += runner_lines(result)
    lines.append(f"docker layer: {result.docker_layer or 'not read'}")
    lines.append(f"state names the newer release changed: {result.newer_changed_state}")
    lines.append(f"tasks the newer release changed: {len(result.newer_changed_tasks)}")
    lines += [f"  changed by the newer release: {task}" for task in result.newer_changed_tasks]
    if result.interrupt:
        # What the stop left behind: the newer release's changes are in the container, and these
        # handlers are the ones it had queued and never ran. Whether a service runs the old file
        # or the new one is not in the captures; see the README.
        lines.append(
            f"interrupted ({result.interrupt}) after a changed task, before handlers: "
            f"pending, not run: {', '.join(result.interrupt_pending) or 'none'}"
        )
    lines.append(f"roles applied: {', '.join(result.roles_applied)}")
    lines.append(f"roles skipped: {', '.join(result.roles_skipped) or 'none'}")
    lines += [
        f"not proven (skipped role) {role}: {why}" for role, why in result.roles_skipped.items()
    ]
    lines += [f"role note: {note}" for note in result.role_notes]
    if result.stand_in_play:
        lines.append(f"stand-in play (not proven, see the file): {result.stand_in_play}")
    lines += [f"capture leaves out, {kind} {what}: {why}" for kind, what, why in result.scope]
    lines += [f"state excluded by rule {pattern}: {why}" for pattern, why in result.exclusion_rules]
    lines += [f"not proven (container cannot): {item}" for item in CANNOT_PROVE]
    lines.append(f"total: {result.seconds:.0f}s")
    return "\n".join(lines)


def render_real(result: Result) -> str:
    """What is printed when the real comparison is complete and the canary pass is still to run:
    what the comparison found and each difference by name. It has no `result:` line, which is the
    final one's; it is said so that a pass that never ends costs nothing of this."""
    lines = [
        f"{SUBJECT_LABEL} {result.host} (container): "
        f"{result.older[:8]} -> {result.newer[:8]} -> {result.older[:8]}",
        f"real comparison: {result.real_comparison} "
        "(final only when the canary pass has read the canaries; its result follows)",
    ]
    if result.real_comparison == NOT_PROVEN:
        lines.append(f"not proven: {result.reason}")
    lines += [d.line() for d in result.differences]
    lines.append(f"captures compared: {result.captures_compared} of {CAPTURES_REQUIRED}")
    return "\n".join(lines)


def write_whole(out: Path, name: str, text: str) -> None:
    """Write `text` as `out/name`, creating `out`, replacing an earlier file in one step."""
    out.mkdir(parents=True, exist_ok=True)
    # The text goes to a file of its own in the same directory and replaces the old file in one
    # step, so a job cancelled while writing leaves the earlier file or this one, whole.
    handle, temporary = tempfile.mkstemp(dir=out, prefix=f".{name}-", suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
        # mkstemp makes the file private; the file is read by the job that uploads it.
        Path(temporary).chmod(RESULT_FILE_MODE)
        os.replace(temporary, out / name)
    except BaseException:
        with contextlib.suppress(OSError):
            Path(temporary).unlink()
        raise


def write_result(result: Result, out: Path | None) -> None:
    """Write result.json, and units.json beside it, in `out`, if one was asked for."""
    if out is not None:
        write_whole(out, "result.json", result_json(result))
        write_units(result, out)


def tokens(value: str) -> dict[str, str]:
    """The `key=value` words of a probe value, by key."""
    return dict(part.split("=", 1) for part in value.split() if "=" in part)


def unit_triples(state: State) -> dict[str, tuple[str, str, str]]:
    """Each unit as (enabled state, load, active state), by name.

    A timer the quiet record says was active is read as active: the probe reads it while it is
    stopped for the capture. A unit whose value does not name its enabled state cannot be read,
    and that refuses the whole document.
    """
    found: dict[str, tuple[str, str, str]] = {}
    for key, value in state.items():
        if not key.startswith(UNIT_KEY):
            continue
        name = key[len(UNIT_KEY) :]
        fields = tokens(value)
        if "enabled-state" not in fields:
            raise RoundTripError(f"unit {name} could not be read: {value!r}")
        active = fields.get("active", NOT_LISTED).split("/", 1)[0]
        recorded = state.get(f"{QUIET_RECORD}{name}")
        if recorded is not None:
            active = recorded.removeprefix("was ").split("/", 1)[0]
        found[name] = (fields["enabled-state"], fields.get("load", NOT_LISTED), active)
    return found


def compose_projects(state: State) -> dict[str, str]:
    """Each compose project's probe value, by project name."""
    return {
        key[len(COMPOSE_PROJECT_KEY) :]: value
        for key, value in state.items()
        if key.startswith(COMPOSE_PROJECT_KEY)
    }


def compose_containers(state: State) -> dict[str, dict[str, str]]:
    """Each container that a compose project runs, with its project, service, state and health."""
    found: dict[str, dict[str, str]] = {}
    for key, value in state.items():
        if not key.startswith(CONTAINER_KEY):
            continue
        fields = tokens(value)
        project = fields.get("project", NOT_LISTED)
        if project == NOT_LISTED:
            continue
        for word in ("service", "state", "health"):
            if word not in fields:
                raise RoundTripError(f"container {key} could not be read: no {word}")
        found[key[len(CONTAINER_KEY) :]] = {
            "project": project,
            "service": fields["service"],
            "state": fields["state"],
            "health": fields["health"],
        }
    return found


def services_of(value: str) -> list[str]:
    """The service names in a compose project's probe value, sorted."""
    services = tokens(value).get("services", NOT_LISTED)
    return [] if services == NOT_LISTED else sorted(services.split(","))


def units_document(result: Result, before: State, after: State) -> dict[str, object]:
    """What the newer release left that the container did not have before its first apply, or had
    in another state: units, compose projects and compose containers, sorted, with the roles
    skipped and both commits. Nothing in it is a time or an address."""
    prepared_units = unit_triples(before)
    units = [
        {"unit": name, "enabled": triple[0], "load": triple[1], "active": triple[2]}
        for name, triple in sorted(unit_triples(after).items())
        if prepared_units.get(name) != triple
    ]
    prepared_projects = compose_projects(before)
    projects = [
        {"project": project, "services": services_of(value)}
        for project, value in sorted(compose_projects(after).items())
        if prepared_projects.get(project) != value
    ]
    prepared_containers = compose_containers(before)
    containers = [
        {"container": name, **fields}
        for name, fields in sorted(compose_containers(after).items())
        if prepared_containers.get(name) != fields
    ]
    return {
        "host": result.host,
        "older": result.older,
        "newer": result.newer,
        "roles_skipped": dict(sorted(result.roles_skipped.items())),
        "units": units,
        "compose_projects": projects,
        "compose_containers": containers,
    }


def write_units(result: Result, out: Path) -> None:
    """Write units.json in `out`, or refuse it on stderr and leave no earlier copy of it."""
    if result.unit_document is None:
        out.mkdir(parents=True, exist_ok=True)
        (out / UNITS_FILE).unlink(missing_ok=True)
        reason = result.unit_refusal or "no units were read"
        print(f"units.json refused: {reason}", file=sys.stderr)
        return
    write_whole(out, UNITS_FILE, json.dumps(result.unit_document, indent=2, sort_keys=True) + "\n")


def result_json(result: Result) -> str:
    """The result as JSON, for a release record to carry."""
    return json.dumps(
        {
            "schema": guard.SCHEMA,
            "subject": SUBJECT,
            "host": result.host,
            "older": result.older,
            "newer": result.newer,
            "verdict": result.verdict,
            "reason": result.reason,
            "failure_class": result.failure_class,
            "infrastructure": (
                result.infrastructure_kind
                if result.failure_class == guard.CLASS_INFRASTRUCTURE
                else ""
            ),
            "world_moved": [
                {"package": m.package, "returned": m.returned, "control": m.control}
                for m in result.world_moved
            ],
            "resources": {
                "floor_mib": result.floor_mib,
                "lowest_disk_free_mib": result.lowest_disk_free_mib,
                "samples": [
                    {
                        "label": s.label,
                        "disk_free_mib": s.disk_free_mib,
                        "memory_available_mib": s.memory_available_mib,
                    }
                    for s in result.samples
                ],
            },
            "image_pull": (
                None
                if result.pull is None
                else {
                    "seconds": round(result.pull.seconds, 1),
                    "size_bytes": result.pull.size_bytes,
                    "was_present": result.pull.was_present,
                }
            ),
            "harness_hash": result.harness_hash,
            "scenario_hash": result.scenario_hash,
            "return_changed_tasks": result.return_changed_tasks,
            "differences": [d.line() for d in result.differences],
            "captures_compared": result.captures_compared,
            "canaries": {
                "required": result.canary_required,
                "pending": result.canary_pending,
                "planted": result.canaries_planted,
                "seen": result.canaries_seen,
                "failure": result.canary_failure,
                "reason": result.canary_reason,
                "notes": result.canary_notes,
                "blind": [
                    {"boundary": o.canary.boundary, "name": o.canary.name}
                    for o in result.canary_outcomes
                    if not o.seen
                ],
                "boundaries": [
                    {"boundary": o.canary.boundary, "name": o.canary.name, "seen": o.seen}
                    for o in result.canary_outcomes
                ],
            },
            "docker_layer": result.docker_layer or "not read",
            "stand_in_play": result.stand_in_play,
            "interrupt": result.interrupt,
            "interrupt_pending": result.interrupt_pending,
            "roles_applied": result.roles_applied,
            "roles_skipped": result.roles_skipped,
            "role_notes": result.role_notes,
            "newer_changed_tasks": result.newer_changed_tasks,
            "newer_changed_state": result.newer_changed_state,
            "capture_scope": [
                {"treatment": kind, "what": what, "reason": why} for kind, what, why in result.scope
            ],
            "exclusion_rules": [
                {"pattern": pattern, "reason": why} for pattern, why in result.exclusion_rules
            ],
            "cannot_prove": list(CANNOT_PROVE),
            "seconds": round(result.seconds),
            "applies": [
                {
                    "step": a.step,
                    "seconds": round(a.seconds),
                    "changed": a.changed,
                    "tasks": a.changed_tasks,
                }
                for a in result.applies
            ],
        },
        indent=2,
        sort_keys=True,
    )


def resolve(repo: Path, commit: str, env: Mapping[str, str]) -> str:
    """Return the full id of a commit, or refuse."""
    if COMMIT_NAME.fullmatch(commit) is None:
        raise RoundTripError(f"{commit!r} is not a commit id")
    code, out = sh(
        ["git", "-C", str(repo), "rev-parse", "--verify", f"{commit}^{{commit}}"], repo, env
    )
    if code != 0:
        raise RoundTripError(f"{commit} is not a commit of {repo.name}")
    return out.strip()


def watched_places(engine: Engine, work: Path) -> list[Path]:
    """The places whose free space the run holds to the floor: its work directory, and Docker's
    data directory where this machine has one."""
    places = [work]
    root = engine.data_root()
    try:
        if root is not None and root.exists():
            places.append(root)
    except OSError:
        pass
    return places


def round_trip(
    args: argparse.Namespace,
    env: Mapping[str, str],
    work: Path,
    tools: Path | None,
    runner: type[Runner],
    publish: Callable[[Result], None] | None = None,
) -> Result:
    """Check both commits out, run the round trip, and remove the checkouts. `publish` is called
    with the result when the real comparison is complete, before the canary pass. The runner's
    disk is held to `args.min_free_mib` (never below the default, which is also what anything
    that is not a whole number gets) and sampled around each step."""
    asked = getattr(args, "min_free_mib", None)
    floor_mib = asked if isinstance(asked, int) and not isinstance(asked, bool) else None
    floor_mib = guard.DEFAULT_FLOOR_MIB if floor_mib is None else floor_mib
    if floor_mib < guard.DEFAULT_FLOOR_MIB:
        raise RoundTripError(f"the disk floor cannot be lower than {guard.DEFAULT_FLOOR_MIB} MiB")
    scenario = load_scenario(args.host)
    repo = args.repo.resolve()
    older_id, newer_id = resolve(repo, args.older, env), resolve(repo, args.newer, env)
    engine = Engine(
        env,
        pinned_image(),
        uuid.uuid4().hex[:10],
        list(scenario.capabilities),
        nested_docker=bool(scenario.nested_docker),
        address=scenario.address,
    )
    engine.refuse_if_busy()
    run_env = ansible_env(env, work, tools if tools is not None else Path(sys.executable).parent)
    trees: list[Tree] = []
    try:
        trees = [
            add_tree(repo, older_id, work / "older", env),
            add_tree(repo, newer_id, work / "newer", env),
        ]
        if scenario.nested_docker:
            for tree in trees:
                kept = [
                    r
                    for r in host_roles(playbook_of(tree, scenario.host))
                    if r not in scenario.skip_roles
                ]
                refuse_global_settings(tree, kept)
        driver = runner(engine, scenario, trees[0], trees[1], work, run_env)
        driver.canaries = True
        driver.interrupt = getattr(args, "interrupt", None)
        driver.publish = publish
        driver.watching = guard.Watch(guard.Meter(lambda: watched_places(engine, work)), floor_mib)
        driver.result.harness_hash = guard.fingerprint(guard.harness_files(TOOLS_DIR), TOOLS_DIR)
        driver.result.scenario_hash = guard.fingerprint(
            guard.scenario_files(SCENARIO_DIR, scenario.host), SCENARIO_DIR
        )
        return driver.run()
    finally:
        for tree in trees:
            drop_tree(repo, tree, env)


def guarded(call: Callable[[], int]) -> int:
    """Run the tool; anything that escapes it is `not proven`, never a leftover or a pass."""
    try:
        return call()
    except Exception as error:  # noqa: BLE001
        print(f"result: {NOT_PROVEN}")
        print(f"not proven: unexpected {type(error).__name__}: {error}")
        return EXIT_NOT_PROVEN


def execute(
    argv: Sequence[str],
    base_env: Mapping[str, str] | None,
    tools: Path | None,
    runner: type[Runner],
) -> int:
    """Parse the arguments, run the round trip and print the result."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", maxsplit=1)[0])
    parser.add_argument("--host", required=True)
    parser.add_argument("--older", required=True, help="the commit the host is returned to")
    parser.add_argument("--newer", required=True, help="the commit the release applies")
    parser.add_argument("--repo", type=Path, default=REPO_ROOT)
    parser.add_argument("--out", type=Path, help="where the logs and result.json go")
    parser.add_argument(
        "--interrupt",
        choices=[INTERRUPT_NOTIFY],
        help="the interrupted case: stop the newer release just after the first changed task that "
        "notifies a handler, before any handler runs, then apply the older again and compare it "
        "with the clean older as the plain round trip does",
    )
    parser.add_argument(
        "--min-free-mib",
        type=int,
        default=guard.DEFAULT_FLOOR_MIB,
        help="stop as `not proven: disk` below this much free disk before a step; the default is "
        "the lowest allowed, so it can be raised and never lowered",
    )
    args = parser.parse_args(list(argv))
    if args.min_free_mib < guard.DEFAULT_FLOOR_MIB:
        print(f"refused: --min-free-mib is below {guard.DEFAULT_FLOOR_MIB}, the lowest allowed")
        return EXIT_REFUSED
    env = dict(os.environ if base_env is None else base_env)
    host_url = env.get("DOCKER_HOST", "")
    if host_url and not host_url.startswith("unix://"):
        print("refused: DOCKER_HOST is not a local socket")
        return EXIT_REFUSED
    work = Path(tempfile.mkdtemp(prefix="host-roundtrip-"))

    def publish(result: Result) -> None:
        # The result as it stands before the canary pass, which a clean one does not yet pass.
        print(render_real(result), flush=True)
        write_result(result, args.out)

    try:
        result = round_trip(args, env, work, tools, runner, publish)
    except RoundTripError as error:
        print(f"refused: {error}")
        return EXIT_REFUSED
    finally:
        if args.out is not None:
            args.out.mkdir(parents=True, exist_ok=True)
            for log in work.glob("*.log"):
                shutil.copy(log, args.out / log.name)
        shutil.rmtree(work, ignore_errors=True)
    print(render(result), flush=True)
    write_result(result, args.out)
    return result.exit_code


def main(
    argv: Sequence[str],
    base_env: Mapping[str, str] | None = None,
    tools: Path | None = None,
    runner: type[Runner] = Runner,
) -> int:
    """Run the round trip; exit 0 clean, 1 leftover, 2 refused, 3 not proven."""
    return guarded(lambda: execute(argv, base_env, tools, runner))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
