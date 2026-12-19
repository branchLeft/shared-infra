# ruff: noqa: TRY003, DOC501
"""The canaries of a round trip: what is planted after the real verdict, and whether it was named.

A clean result is worth something only if the comparison would have seen a leftover. After the
real verdict is made the harness plants, in the control container, one known canary for
each boundary the comparison claims to read: a file in a compared tree, a path just beside each
exclusion, a new name in each names-only tree, a directory under each directories-only tree, a unit,
an armed timer, a directory, an account and a group, a package, and (where the capture reads Docker)
an image tag, a container, a container with a name Docker would generate, a volume and a file in
it, a network and a compose project. It captures again and compares with the same function and the
same rules as the real comparison; every canary must be named, else the result is `not proven`,
naming the boundary it is blind to.

A second step changes what the first planted (a file's content, mode and owner, a package's
version, a unit's states, Docker objects' configuration) and the comparison must name the property
that changed, else the result is `not proven`, blind to change of it. Beside each exclusion rule and
excluded tree the plan also puts the names a wider rule would swallow; the review of the rule list
remains the control for a rule written too wide (see the README section on canaries).

This module only plans and judges; `host_roundtrip_plant.py` makes the canaries inside the
container, after the real verdict is made, so the real comparison never sees one.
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
PHASE_CHANGE: Final = 3
# What the second step changes: files, units, a package, and the Docker objects of a layer.
CONTENT_PATH: Final = f"/etc/{MARK}-content"
MODE_PATH: Final = f"/etc/{MARK}-mode"
OWNER_PATH: Final = f"/etc/{MARK}-owner"
ENABLED_UNIT: Final = f"{MARK}-enabled.service"
RUNNING_UNIT: Final = f"{MARK}-running.service"
INSTALL_TEXT: Final = (
    "[Unit]\nDescription=hostrt-canary\n\n[Service]\nType=oneshot\nExecStart=/bin/true\n\n"
    "[Install]\nWantedBy=multi-user.target\n"
)
RUNNING_TEXT: Final = (
    "[Unit]\nDescription=hostrt-canary\n\n[Service]\nType=simple\nExecStart=/bin/sleep 86400\n"
)
MODE_AFTER: Final = "0600"
OWNER_AFTER: Final = 1
PACKAGE_AFTER: Final = "2"
ENV_CONTAINER: Final = f"{MARK}-env"
COMMAND_CONTAINER: Final = f"{MARK}-command"
RETAG_IMAGE: Final = f"{MARK}:retag"
OPTION_NETWORK: Final = f"{MARK}-option"
INTERNAL_NETWORK: Final = f"{MARK}-internal"
LABEL_VOLUME: Final = f"{MARK}-label"
OTHER_LABEL_VOLUME: Final = f"{MARK}-other-label"
# A network option the daemon takes in a container without the bridge netfilter module: the
# addresses of a bridge, not what inter-container rules would need.
OPTION_BEFORE: Final = "com.docker.network.driver.mtu=1400"
OPTION_AFTER: Final = "com.docker.network.driver.mtu=1300"
LABEL_BEFORE: Final = f"{scope.COMPOSE_PROJECT}={MARK}-before"
LABEL_AFTER: Final = f"{scope.COMPOSE_PROJECT}={MARK}-after"
# A label that is not the compose project's: what a role that labels a volume of its own would set.
OTHER_LABEL_BEFORE: Final = f"{MARK}.owner={MARK}-before"
OTHER_LABEL_AFTER: Final = f"{MARK}.owner={MARK}-after"
ENV_BEFORE: Final = "HOSTRT_CANARY=before"
ENV_AFTER: Final = "HOSTRT_CANARY=after"
COMMAND_BEFORE: Final = (plant.DOCKER_COMMAND, "before")
COMMAND_AFTER: Final = (plant.DOCKER_COMMAND, "after")
IMAGE_AFTER: Final = "changed"
# How a rule's neighbours are told apart in the boundary a result names.
LONGER: Final = "one character longer"
SIBLING: Final = "a sibling with the same start"
DOTTED: Final = "a suffix after a dot"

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
    # What changes what the first step planted, after the capture that follows `later`.
    change: tuple[Operation, ...] = ()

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


def neighbours_of_rule(pattern: str, reading: Reading) -> list[tuple[str, str]]:
    """Return, as (kind, path), the paths in the directory of an exclusion rule that the rule does
    not match and that a rule written wider would: the nearest first. Of an exact rule they are
    its name with a suffix after a dot, with one character added, and a sibling that shares all
    but its last character; of a wildcard rule the same made from its fixed start cut by one
    character, so that they fall just outside it. The kind of the first is left empty."""
    if not pattern.startswith(RULE_FILE):
        raise CanaryError(f"exclusion rule {pattern}: no canary can be planted beside this kind")
    directory, base = os.path.split(pattern[len(RULE_FILE) :])
    if not directory or any(c in directory for c in WILDCARDS):
        raise CanaryError(f"exclusion rule {pattern}: its directory is not one path")
    literal, exact = split_wildcard(base)
    stem = base if exact else literal[:-1]
    candidates = [
        (DOTTED, f"{stem}.{MARK}"),
        (LONGER, f"{stem}x"),
        (SIBLING, f"{base[:-1] if exact else stem}-{MARK}"),
    ]
    if not exact:
        candidates.reverse()
    found: list[tuple[str, str]] = []
    for kind, candidate in candidates:
        path = f"{directory}/{candidate}"
        if stem and candidate[0] != "-" and not reading.matches(pattern, file_name(path)):
            found.append(("" if not found else kind, path))
    if not found:
        raise CanaryError(f"exclusion rule {pattern}: no neighbour of it can be told from it")
    return found


def beside_rule(pattern: str, reading: Reading) -> str:
    """Return the nearest path in the directory of an exclusion rule that the rule does not
    match."""
    return neighbours_of_rule(pattern, reading)[0][1]


def shape(path: str, reading: Reading) -> str:
    """Return `dir` where the capture lists only directories, else `file`: what is seen there."""
    return "dir" if scope.treatment(path, reading.policy) == "dirs" else "file"


def operation(kind: str, **fields: object) -> Operation:
    """Return one operation of the planting script."""
    return {"op": kind, **fields}


def beside_each(reading: Reading) -> tuple[list[Operation], list[Canary], list[str]]:
    """Plan a path just beside every exclusion. Beside an exclusion rule is a name in the same
    directory that the rule does not match, and the nearest names a rule written wider would
    swallow (`neighbours_of_rule`). Beside an excluded tree is a new directory with the tree's
    name and a suffix, with one character added, with a suffix after a dot, and a sibling that
    shares its start, each with one entry in it: a walk that leaves out what starts with the
    tree's name would leave that entry out, though it lists the directory."""
    operations: list[Operation] = []
    canaries: list[Canary] = []
    notes: list[str] = []
    targets = [
        (f"exclusion rule {p}", path, "", f" ({kind})" if kind else "")
        for p in reading.patterns
        for kind, path in neighbours_of_rule(p, reading)
    ]
    for tree in reading.policy.excluded:
        variants = [("", f"{tree}-{MARK}"), (LONGER, f"{tree}x"), (DOTTED, f"{tree}.{MARK}")]
        if len(tree) > 1:
            variants.append((SIBLING, f"{tree[:-1]}-{MARK}"))
        targets += [
            (
                f"excluded tree {tree}",
                f"{base}/{MARK}-inner",
                "in a directory ",
                f" ({kind})" if kind else "",
            )
            for kind, base in variants
        ]
    planned: set[str] = set()
    for what, path, where, how in targets:
        if path in planned:
            continue  # two rules of one directory can share a neighbour: it is planted once
        planned.add(path)
        if scope.hidden(path, reading.policy):
            notes.append(f"no canary beside {what}: its neighbour is inside another excluded tree")
            continue
        kind = shape(path, reading)
        operations.append(operation(kind, path=path))
        canaries.append(Canary(f"{kind} {where}beside {what}{how}", file_name(path)))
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


def changing(what: str, name: str, field: str, supports: str = "") -> tuple[Canary, Canary | None]:
    """Return the canary that a change must be named as (a changed name, differing in `field`),
    and, when `supports` says what is planted for it, the canary of the planted thing itself,
    which is checked before the change so that a name a role already had cannot pass as new."""
    change = Canary(
        f"change of {what}", name, plant.EXPECT_CHANGED, field=field, phase=PHASE_CHANGE
    )
    planted = Canary(f"{supports} for the change of {what}", name) if supports else None
    return change, planted


def changes_on_the_host() -> tuple[list[Operation], list[Operation], list[Canary]]:
    """Plan what is planted to be changed, the changes, and what each change must read as: a
    file's content at the same size, its mode and its owner; a package at a higher version; a
    unit's enabled state; the active state of a service that is not a timer."""
    planted = [
        operation("file", path=CONTENT_PATH),
        operation("file", path=MODE_PATH),
        operation("file", path=OWNER_PATH),
        operation("unit", name=ENABLED_UNIT, text=INSTALL_TEXT),
        operation("unit", name=RUNNING_UNIT, text=RUNNING_TEXT),
    ]
    changes = [
        operation("rewrite", path=CONTENT_PATH),
        operation("chmod", path=MODE_PATH, mode=MODE_AFTER),
        operation("chown", path=OWNER_PATH, uid=OWNER_AFTER, gid=OWNER_AFTER),
        operation("package", name=PACKAGE, version=PACKAGE_AFTER),
        operation("enable", unit=ENABLED_UNIT),
        operation("start", unit=RUNNING_UNIT),
    ]
    rows = [
        changing("file content", file_name(CONTENT_PATH), "content", "file"),
        changing("file mode", file_name(MODE_PATH), "mode", "file"),
        changing("file owner", file_name(OWNER_PATH), "owner", "file"),
        changing("package version", f"package:{PACKAGE}:all", "version"),
        changing("unit enabled state", f"unit:{ENABLED_UNIT}", "enabled-state", "unit"),
        changing("active state of a service", f"unit:{RUNNING_UNIT}", "active", "unit"),
    ]
    return planted, changes, with_supports(rows)


def with_supports(rows: Sequence[tuple[Canary, Canary | None]]) -> list[Canary]:
    """Return the canaries of a list of changes: each planted thing, then each change."""
    return [row[1] for row in rows if row[1] is not None] + [row[0] for row in rows]


def changes_in_docker() -> tuple[list[Operation], list[Operation], list[Canary]]:
    """Plan the Docker objects to be changed, the changes, and what each must read as: a
    container's configuration (its environment, its command), the id of an image under the same
    tag, a network's options and its internal flag, and a volume's label (the compose project's and
    another). An object of Docker
    cannot be edited, so each change makes it again under the same name."""
    base = {"image": IMAGE_TAG, "labels": []}
    planted = [
        operation("docker_image", tag=RETAG_IMAGE),
        operation("docker_container", name=ENV_CONTAINER, env=[ENV_BEFORE], **base),
        operation("docker_container", name=COMMAND_CONTAINER, command=list(COMMAND_BEFORE), **base),
        operation("docker_network", name=OPTION_NETWORK, options=[OPTION_BEFORE]),
        operation("docker_network", name=INTERNAL_NETWORK),
        operation("docker_volume", name=LABEL_VOLUME, labels=[LABEL_BEFORE]),
        operation("docker_volume", name=OTHER_LABEL_VOLUME, labels=[OTHER_LABEL_BEFORE]),
    ]
    changes = [
        operation("docker_image", tag=RETAG_IMAGE, content=IMAGE_AFTER),
        operation("docker_container", name=ENV_CONTAINER, env=[ENV_AFTER], replace=True, **base),
        operation(
            "docker_container",
            name=COMMAND_CONTAINER,
            command=list(COMMAND_AFTER),
            replace=True,
            **base,
        ),
        operation("docker_network", name=OPTION_NETWORK, options=[OPTION_AFTER], replace=True),
        operation("docker_network", name=INTERNAL_NETWORK, internal=True, replace=True),
        operation("docker_volume", name=LABEL_VOLUME, labels=[LABEL_AFTER], replace=True),
        operation(
            "docker_volume", name=OTHER_LABEL_VOLUME, labels=[OTHER_LABEL_AFTER], replace=True
        ),
    ]
    rows = [
        changing("image id under one tag", f"image:{RETAG_IMAGE}", "id", "docker image"),
        changing(
            "container environment", f"container:{ENV_CONTAINER}", "config", "docker container"
        ),
        changing(
            "container command", f"container:{COMMAND_CONTAINER}", "config", "docker container"
        ),
        changing("network option", f"network:{OPTION_NETWORK}", "config", "docker network"),
        changing(
            "network internal flag", f"network:{INTERNAL_NETWORK}", "internal", "docker network"
        ),
        changing("volume label", f"volume:{LABEL_VOLUME}", "project", "docker volume"),
        changing(
            "volume label other than the compose project",
            f"volume:{OTHER_LABEL_VOLUME}",
            "label_hash",
            "docker volume",
        ),
    ]
    return planted, changes, with_supports(rows)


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
    planted, change, changed = changes_on_the_host()
    operations += planted
    canaries += changed
    if reading.docker:
        docker_ops, docker_canaries = docker_objects(reading)
        planted, more_change, changed = changes_in_docker()
        operations += [*docker_ops, *planted]
        canaries += [*docker_canaries, *changed]
        change += more_change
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
        tuple(operations),
        tuple(later),
        tuple(canaries),
        tuple(names_only),
        (*notes, *tree_notes),
        tuple(change),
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
    if canary.phase == PHASE_CHANGE:
        return (
            f"blind to {canary.boundary}: {canary.name} was changed and not named as differing "
            f"in {canary.field}"
        )
    return f"blind to {canary.boundary}: {canary.name} was planted and not named"
