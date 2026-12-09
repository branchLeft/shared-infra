# ruff: noqa: TRY003, DOC501
"""The canaries of a round trip: what is planted after the return, and whether it was named.

A clean result is worth something only if the comparison would have seen a leftover. After the
last real capture the harness plants, in the container that was returned, one known canary for
each boundary the comparison claims to read: a file in a compared tree, a path just beside each
exclusion, a new name in each names-only tree, a directory under each directories-only tree, a unit,
an armed timer, a directory, an account and a group, a package, and (where the capture reads Docker)
an image tag, a container, a container with a name Docker would generate, a volume and a file in
it, a network and a compose project. It captures again and compares with the same function and the
same rules as the real comparison; every canary must be named, else the result is `not proven`,
naming the boundary it is blind to.

This module only plans and judges; `host_roundtrip_plant.py` makes the canaries inside the
container. The real comparison never sees a canary: they are made after its last capture, in the
container that is then removed.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

import host_roundtrip_plant as plant
import host_roundtrip_probe as scope

# Every canary's name begins with this, so a reader of a capture can tell it from role state.
MARK: Final = "hostrt-canary"
RULE_FILE: Final = "file:"
WILDCARDS: Final = "*?"
COMPARED_FILE: Final = f"/etc/{MARK}-file"
COMPARED_DIR: Final = f"/opt/{MARK}-dir"
NAMED_DIRECTORY: Final = f"/opt/{MARK}-dirname"
UNIT_SERVICE: Final = f"{MARK}.service"
TIMER_NAME: Final = f"{MARK}-armed"
ACCOUNT: Final = MARK
PACKAGE: Final = MARK
IMAGE_TAG: Final = f"{MARK}:canary"
CONTAINER: Final = MARK
GENERATED_CONTAINER: Final = MARK.replace("-", "_")
GENERATED_PREFIX: Final = f"container:unnamed image={IMAGE_TAG} command="
VOLUME: Final = MARK
VOLUME_FILE: Final = f"{MARK}-file"
NETWORK: Final = MARK
COMPOSE_LABEL: Final = f"{scope.COMPOSE_PROJECT}={MARK}"
UNIT_TEXT: Final = (
    "[Unit]\nDescription=hostrt-canary\n\n[Service]\nType=oneshot\nExecStart=/bin/true\n"
)
TIMER_TEXT: Final = "[Unit]\nDescription=hostrt-canary\n\n[Timer]\nOnActiveSec=1d\n"
QUIET_RECORD: Final = "quiesce:timer:"
PHASE_FIRST: Final = 1
PHASE_VOLUME: Final = 2

Operation = dict[str, object]


class CanaryError(Exception):
    """A canary cannot be planned or planted; the message says which boundary and why."""


@dataclass(frozen=True)
class Canary:
    """One thing planted, and how the comparison must name it.

    `expect` is `left` (a name the control does not have) or `changed` (a name both sides have,
    with a field that differs: `field`, or any when empty). `prefix` says `name` is the start of
    the name, for an object whose name is made from what it holds.
    """

    boundary: str
    name: str
    expect: str = plant.EXPECT_LEFT
    prefix: bool = False
    field: str = ""
    phase: int = PHASE_FIRST


@dataclass(frozen=True)
class Outcome:
    """A canary and whether the comparison named it."""

    canary: Canary
    seen: bool


@dataclass(frozen=True)
class Reading:
    """What the comparison reads and leaves out in this run."""

    policy: scope.Policy
    patterns: tuple[str, ...]
    matches: Callable[[str, str], bool]
    # A Docker layer was read, so Docker objects can be planted and must be named.
    docker: bool = False
    # A container with a generated name is compared as a group by image and command; otherwise
    # by its name.
    grouped: bool = True


@dataclass(frozen=True)
class Plan:
    """What to plant, and what each canary must read as."""

    first: tuple[Operation, ...]
    later: tuple[Operation, ...]
    canaries: tuple[Canary, ...]
    names_only: tuple[str, ...]
    notes: tuple[str, ...]

    def with_reports(self, reports: Sequence[Mapping[str, str]]) -> tuple[Canary, ...]:
        """Return every canary of the first phase and the ones only the container could name (a
        names-only tree), or refuse when the container did not report one."""
        by_tree = {report.get("tree", ""): report for report in reports}
        found: list[Canary] = []
        for tree in self.names_only:
            report = by_tree.get(tree)
            if report is None or not report.get("name") or not report.get("expect"):
                raise CanaryError(f"no canary was reported for the names-only tree {tree}")
            kind = "mode of the file" if report["expect"] == plant.EXPECT_CHANGED else "new file in"
            found.append(
                Canary(f"{kind} names-only tree {tree}", report["name"], expect=report["expect"])
            )
        return (*self.canaries, *found)


def file_name(path: str) -> str:
    """Return the state name of a path."""
    return f"{RULE_FILE}{path}"


def split_wildcard(base: str) -> tuple[str, bool]:
    """Return the part of a name before its first wildcard, and whether it has none."""
    cuts = [base.index(c) for c in WILDCARDS if c in base]
    return (base[: min(cuts)], False) if cuts else (base, True)


def beside_rule(pattern: str, reading: Reading) -> str:
    """Return a path in the directory of an exclusion rule that the rule does not match, named as
    near to the excluded one as it can be: a name made by extending an exact one, or by cutting a
    wildcard rule's fixed start short."""
    if not pattern.startswith(RULE_FILE):
        raise CanaryError(f"exclusion rule {pattern}: no canary can be planted beside this kind")
    directory, base = os.path.split(pattern[len(RULE_FILE) :])
    if not directory or any(c in directory for c in WILDCARDS):
        raise CanaryError(f"exclusion rule {pattern}: its directory is not one path")
    literal, exact = split_wildcard(base)
    candidates = [f"{base}.{MARK}"] if exact else []
    if len(literal) > 1:
        candidates.append(f"{literal[:-1]}-{MARK}")
    for candidate in candidates:
        path = f"{directory}/{candidate}"
        if not reading.matches(pattern, file_name(path)):
            return path
    raise CanaryError(f"exclusion rule {pattern}: no neighbour of it can be told from it")


def shape(path: str, reading: Reading) -> str:
    """Return `dir` where the capture lists only directories, else `file`: what is seen there."""
    return "dir" if scope.treatment(path, reading.policy) == "dirs" else "file"


def operation(kind: str, **fields: object) -> Operation:
    """Return one operation of the planting script."""
    return {"op": kind, **fields}


def beside_each(reading: Reading) -> tuple[list[Operation], list[Canary], list[str]]:
    """Plan a path just beside every exclusion. Beside an exclusion rule is a name in the same
    directory that the rule does not match. Beside an excluded tree is a new directory with the
    tree's name and a suffix, and one entry in it: a walk that leaves out what starts with the
    tree's name would leave that entry out, though it lists the directory."""
    operations: list[Operation] = []
    canaries: list[Canary] = []
    notes: list[str] = []
    targets = [(f"exclusion rule {p}", beside_rule(p, reading), "") for p in reading.patterns]
    targets += [
        (f"excluded tree {tree}", f"{tree}-{MARK}/{MARK}-inner", "in a directory ")
        for tree in reading.policy.excluded
    ]
    for what, path, where in targets:
        if scope.hidden(path, reading.policy):
            notes.append(f"no canary beside {what}: its neighbour is inside another excluded tree")
            continue
        kind = shape(path, reading)
        operations.append(operation(kind, path=path))
        canaries.append(Canary(f"{kind} {where}beside {what}", file_name(path)))
    return operations, canaries, notes


def in_trees(reading: Reading) -> tuple[list[Operation], list[Canary], list[str], list[str]]:
    """Plan a new directory under each directories-only tree and a new name in each names-only
    tree (what is planted there is decided in the container, which reports it)."""
    operations: list[Operation] = []
    canaries: list[Canary] = []
    notes: list[str] = []
    trees: list[str] = []
    for tree in reading.policy.dirs_only:
        path = f"{tree}/{MARK}-dir"
        operations.append(operation("dir", path=path))
        canaries.append(
            Canary(f"new directory under directories-only tree {tree}", file_name(path))
        )
    for tree in reading.policy.names_only:
        if scope.hidden(f"{tree}/{plant.NAMES_ONLY_CHILD}", reading.policy):
            notes.append(f"no canary in names-only tree {tree}: it is inside an excluded tree")
            continue
        operations.append(operation("names_only", tree=tree))
        trees.append(tree)
    return operations, canaries, notes, trees


def on_the_host(reading: Reading) -> tuple[list[Operation], list[Canary]]:
    """Plan the canaries that are not paths beside something: a file, a directory, a directory
    kept for its name, a unit, an armed timer, an account and a group, and a package."""
    operations = [
        operation("file", path=COMPARED_FILE),
        operation("dir", path=COMPARED_DIR),
        operation("group", name=ACCOUNT),
        operation("user", name=ACCOUNT, group=ACCOUNT),
        operation("unit", name=UNIT_SERVICE, text=UNIT_TEXT),
        operation("unit", name=f"{TIMER_NAME}.service", text=UNIT_TEXT),
        operation("unit", name=f"{TIMER_NAME}.timer", text=TIMER_TEXT),
        operation("start", unit=f"{TIMER_NAME}.timer"),
        operation("package", name=PACKAGE),
    ]
    canaries = [
        Canary("file in a compared tree", file_name(COMPARED_FILE)),
        Canary("directory", file_name(COMPARED_DIR)),
        Canary("systemd unit", f"unit:{UNIT_SERVICE}"),
        Canary("armed timer", f"{QUIET_RECORD}{TIMER_NAME}.timer"),
        Canary("account", f"user:{ACCOUNT}"),
        Canary("group", f"group:{ACCOUNT}"),
        Canary("package", f"package:{PACKAGE}:all"),
    ]
    for index, name in enumerate(reading.policy.excluded_names):
        path = f"{NAMED_DIRECTORY}-{index}/{name}"
        operations.append(operation("dir", path=path))
        canaries.append(
            Canary(f"directory named {name}, which keeps its own entry", file_name(path))
        )
    return operations, canaries


def docker_objects(reading: Reading) -> tuple[list[Operation], list[Canary]]:
    """Plan the Docker canaries: an image tag, a container in a compose project, a container with
    a name Docker would give, a volume and a network; the volume's file is the second phase."""
    operations = [
        operation("docker_image", tag=IMAGE_TAG),
        operation("docker_container", name=CONTAINER, image=IMAGE_TAG, labels=[COMPOSE_LABEL]),
        operation("docker_container", name=GENERATED_CONTAINER, image=IMAGE_TAG, labels=[]),
        operation("docker_volume", name=VOLUME),
        operation("docker_network", name=NETWORK),
    ]
    generated = (
        Canary("docker container with a generated name", GENERATED_PREFIX, prefix=True)
        if reading.grouped
        else Canary("docker container with a generated name", f"container:{GENERATED_CONTAINER}")
    )
    canaries = [
        Canary("docker image tag", f"image:{IMAGE_TAG}"),
        Canary("docker container", f"container:{CONTAINER}"),
        generated,
        Canary("docker compose project", f"compose:{MARK}"),
        Canary("docker volume", f"volume:{VOLUME}"),
        Canary("docker network", f"network:{NETWORK}"),
    ]
    return operations, canaries


def build(reading: Reading) -> Plan:
    """Plan every canary the run's comparison reads, or refuse when one cannot be planned."""
    operations, canaries = on_the_host(reading)
    more, nearby, notes = beside_each(reading)
    trees_ops, tree_canaries, tree_notes, names_only = in_trees(reading)
    operations += [*more, *trees_ops]
    canaries += [*nearby, *tree_canaries]
    later: list[Operation] = []
    if reading.docker:
        docker_ops, docker_canaries = docker_objects(reading)
        operations += docker_ops
        canaries += docker_canaries
        later.append(operation("volume_file", volume=VOLUME, name=VOLUME_FILE))
        canaries.append(
            Canary(
                "file in a docker volume",
                f"volume:{VOLUME}",
                plant.EXPECT_CHANGED,
                field="listing",
                phase=PHASE_VOLUME,
            )
        )
    else:
        notes.append("no docker canary: the capture reads no Docker layer here")
    paths = [str(op["path"]) for op in operations if op["op"] in ("file", "dir")]
    clash = sorted({path for path in paths if paths.count(path) > 1})
    if clash:
        raise CanaryError(f"two canaries want the path {clash[0]}")
    return Plan(
        tuple(operations), tuple(later), tuple(canaries), tuple(names_only), (*notes, *tree_notes)
    )


def present(canaries: Sequence[Canary], state: Mapping[str, str]) -> list[str]:
    """Name each canary that is already in a capture taken before it was planted: a name a role
    made would read as seen without the comparison having seen anything."""
    return sorted(
        c.name
        for c in canaries
        if c.expect == plant.EXPECT_LEFT
        and any(key.startswith(c.name) if c.prefix else key == c.name for key in state)
    )


def named(canary: Canary, left: Collection[str], changed: Mapping[str, Sequence[str]]) -> bool:
    """Return True when the comparison named the canary the way it must be."""
    if canary.expect == plant.EXPECT_CHANGED:
        fields = changed.get(canary.name)
        return fields is not None and (not canary.field or canary.field in fields)
    if canary.prefix:
        return any(name.startswith(canary.name) for name in left)
    return canary.name in left


def judge(
    canaries: Sequence[Canary],
    phase: int,
    left: Collection[str],
    changed: Mapping[str, Sequence[str]],
) -> list[Outcome]:
    """Say, for each canary of a phase, whether the comparison named it: `left` is the names it
    printed as left behind, `changed` the names that differ with the fields that do."""
    return [Outcome(c, named(c, left, changed)) for c in canaries if c.phase == phase]


def blind_reason(outcome: Outcome) -> str:
    """Say what the comparison is blind to, for the result."""
    canary = outcome.canary
    return f"blind to {canary.boundary}: {canary.name} was planted and not named"
