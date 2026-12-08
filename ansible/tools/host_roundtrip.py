# ruff: noqa: TRY003, DOC501
"""Whole-host container round trip: is a commit pair returnable on one host?

Builds a container from the role tests' pinned Debian 13 systemd image, applies the host's whole
playbook at the older commit, at the newer, and at the older again, and compares the container
with a second one that only ever had the older commit. Prints `clean`, or each difference by name,
and lists what the container cannot prove. Containers on this machine only, one at a time.
The rules, the scenario files and the limits are in ansible/tools/README.md.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from ruamel.yaml import YAML

TOOLS_DIR: Final = Path(__file__).resolve().parent
ANSIBLE_DIR: Final = TOOLS_DIR.parent
REPO_ROOT: Final = ANSIBLE_DIR.parent
SCENARIO_DIR: Final = TOOLS_DIR / "host_roundtrip_scenarios"
PROBE: Final = TOOLS_DIR / "host_roundtrip_probe.py"
IMAGE_SOURCE: Final = "roles/host_baseline/molecule/default/molecule.yml"
IMAGE_PATTERN: Final = re.compile(r"^[a-z0-9./_-]+(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}\Z")
CAPABILITY: Final = re.compile(r"[A-Z][A-Z_]+\Z")
ADDRESS: Final = re.compile(r"10\.20\.1\.(?:[2-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-4])\Z")
HOST_NAME: Final = re.compile(r"[a-z][a-z0-9]*\Z")
COMMIT_NAME: Final = re.compile(r"[0-9a-f]{7,40}\Z")
LABEL: Final = "branchleft.host-roundtrip"
# The network the containers sit on: the estate's private prefix, so a role that binds it
# finds an address there. A scenario names the host's own address (its row of the address plan),
# and both containers hold the same one; a role that refuses the gateway's address, or that binds
# the host's own, then sees the host it is on.
NETWORK_SUBNET: Final = "10.20.1.0/24"
CONTAINER_ADDRESS: Final = "10.20.1.250"
INVENTORY_CONNECTION: Final = "community.docker.docker"
READY_SECONDS: Final = 120
APPLY_SECONDS: Final = 1800
RECAP: Final = re.compile(
    r"^\S+\s*:\s+ok=(\d+)\s+changed=(\d+)\s+unreachable=(\d+)\s+failed=(\d+)", re.MULTILINE
)
CHANGED_LINE: Final = re.compile(r"^changed: \[")
TASK_LINE: Final = re.compile(r"^(?:TASK|RUNNING HANDLER) \[(.*?)\]")

# What no container can prove, printed with every result.
CANNOT_PROVE: Final = (
    "firewall rules (no network admin in the container; a stand-in or a skip, never the kernel)",
    "kernel settings (sysctl)",
    "mounts and disks (the container's own mounts)",
    "the Docker daemon, images, running containers and compose stacks",
    "data in volumes, databases and the host's own files outside the captured trees",
    "package installation against a changed mirror (the mirror is today's)",
)
PARTIAL_REASON: Final = "not applied: a partial scenario applies only the roles it names"
DOCKER_LIMIT: Final = CANNOT_PROVE[3]
NESTED_DOCKER_LIMIT: Final = (
    "the host's own Docker: the nested daemon holds today's public images and the volumes its "
    "run made, never the host's images, registry logins, volume data or running load"
)
# Per-container throwaway state, never role state: path glob and the reason it is excluded.
DEFAULT_EXCLUDES: Final = (
    ("file:/etc/machine-id", "machine id, made per container"),
    ("file:/etc/hostname", "written by Docker per container"),
    ("file:/etc/hosts", "written by Docker per container"),
    ("file:/etc/resolv.conf", "written by Docker per container"),
    ("file:/etc/mtab", "link into /proc"),
    ("file:/etc/ssh/ssh_host_*", "host keys, made per container"),
    ("file:/etc/ssl/certs/*", "certificate links the image rebuilds"),
    ("file:*/__pycache__*", "compiled files carry their source's time"),
    ("file:/root/.ansible*", "the controller's scratch"),
    ("file:/root/.cache*", "caches"),
    ("file:/etc/ld.so.cache", "rebuilt by ldconfig"),
    ("file:/root/.local/state/gh/*", "an id the image's own client makes on first use"),
    ("file:/etc/.pwd.lock", "lock file"),
    ("file:/etc/*-", "backup copies the account tools write"),
)

# What a container needs to run its own dockerd under systemd, without `--privileged`.
# MEASURED, and the reason for the masks below: a privileged container's systemd wrote the Docker
# VM's own binfmt table on stop, which on Apple silicon holds the handler that runs x86-64
# programs, and every x86-64 image on the machine stopped running until the entry was registered
# again. dockerd also has to write one network setting under /proc/sys for every container it
# starts (it turns IPv6 off on the container's interface), so /proc/sys is writable here. A write to
# a setting that is not per network namespace reaches the VM itself, so the units that write one
# are masked, and `refuse_global_settings` refuses a scenario whose roles write any.
NESTED_DOCKER_FLAGS: Final = (
    "--cap-add=SYS_ADMIN",
    "--cap-add=NET_ADMIN",
    "--cap-add=NET_RAW",
    "--cap-add=MKNOD",
    "--cap-add=SYS_RESOURCE",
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
# These units are masked: a unit that is a link to /dev/null does not start, so systemd in the
# container never touches the machine's table of interpreters or its kernel settings.
BINFMT_UNITS: Final = (
    "proc-sys-fs-binfmt_misc.automount",
    "proc-sys-fs-binfmt_misc.mount",
    "systemd-binfmt.service",
    "systemd-sysctl.service",
)
BINFMT_MASKS: Final = tuple(
    arg for unit in BINFMT_UNITS for arg in ("-v", f"/dev/null:/etc/systemd/system/{unit}")
)
GLOBAL_SETTING_WORDS: Final = re.compile(r"\bsysctl\b|/proc/sys/|binfmt", re.IGNORECASE)

State = dict[str, str]


class RoundTripError(Exception):
    """The round trip could not run; the message says why."""


@dataclass(frozen=True)
class Scenario:
    """What one host needs to converge in a container, every item with its reason."""

    host: str
    skip_roles: Mapping[str, str]
    capabilities: Mapping[str, str]
    prepare: Path | None
    extra_vars: Mapping[str, str]
    excludes: tuple[tuple[str, str], ...]
    nested_docker: str = ""
    preroll: Mapping[str, str] = field(default_factory=dict)
    address: str = ""
    prepare_after: Path | None = None
    only_roles: Mapping[str, str] = field(default_factory=dict)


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


@dataclass(frozen=True)
class Difference:
    """One name on which the returned container and the control disagree."""

    name: str
    returned: str | None
    control: str | None

    def line(self) -> str:
        """Render for the result."""
        if self.control is None:
            return f"left behind: {self.name} = {self.returned}"
        if self.returned is None:
            return f"missing after return: {self.name} (control has {self.control})"
        return f"differs: {self.name}: returned {self.returned} / control {self.control}"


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
    unknown = set(doc) - {
        "host",
        "skip_roles",
        "capabilities",
        "extra_vars",
        "excludes",
        "nested_docker",
        "preroll",
        "address",
        "only_roles",
    }
    if unknown or doc.get("host") != host:
        raise RoundTripError(f"{path.name}: unknown key or wrong host: {sorted(unknown)}")
    variables = mapping(doc.get("extra_vars") or {}, "extra_vars")
    excludes = reasons(doc.get("excludes"), "excludes")
    prepare = directory / f"{host}.prepare.yml"
    prepare_after = directory / f"{host}.after.prepare.yml"
    nested = doc.get("nested_docker", "")
    if not isinstance(nested, str) or ("nested_docker" in doc and not nested.strip()):
        raise RoundTripError("nested_docker: has no reason")
    address = str(doc.get("address", CONTAINER_ADDRESS))
    if not ADDRESS.fullmatch(address):
        raise RoundTripError(f"address: {address!r} is not an address of {NETWORK_SUBNET}")
    return Scenario(
        host=host,
        address=address,
        skip_roles=reasons(doc.get("skip_roles"), "skip_roles"),
        capabilities=reasons(doc.get("capabilities"), "capabilities"),
        prepare=prepare if prepare.is_file() else None,
        prepare_after=prepare_after if prepare_after.is_file() else None,
        extra_vars={k: str(v) for k, v in variables.items()},
        excludes=tuple(excludes.items()),
        nested_docker=nested,
        preroll=reasons(doc.get("preroll"), "preroll"),
        only_roles=reasons(doc.get("only_roles"), "only_roles"),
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


def derive_playbook(source: Path, dest: Path, skip: Collection[str]) -> list[str]:
    """Write the playbook without the skipped roles beside the original; return the kept roles."""
    yaml = YAML()
    yaml.width = 4096
    play = yaml.load(source.read_text(encoding="utf-8"))
    names = [entry_name(e) for e in role_entries(play[0])]
    absent = sorted(set(skip) - set(names))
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


def keep(name: str, excludes: Sequence[tuple[str, str]]) -> bool:
    """Return True when a state name is role state, False when a rule excludes it."""
    return not any(fnmatch.fnmatchcase(name, pattern) for pattern, _ in excludes)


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


def parse_apply(step: str, output: str, returncode: int, seconds: float) -> Apply:
    """Read the recap, the changed task names and the tail out of one run's output."""
    recaps = RECAP.findall(output)
    ok, changed, _, failed = (int(x) for x in recaps[-1]) if recaps else (0, 0, 0, 0)
    task = ""
    names: list[str] = []
    for line in output.splitlines():
        found = TASK_LINE.match(line)
        if found:
            task = found.group(1)
        elif CHANGED_LINE.match(line):
            names.append(task)
    return Apply(
        step, seconds, returncode, ok, changed, failed, names, "\n".join(output.splitlines()[-25:])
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
        self.keep_on_failure = False
        self.address = address
        self.image = image
        self.run_id = run_id
        self.network = f"hostrt-{run_id}"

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
            raise RoundTripError(f"network create failed: {out.strip()[:300]}")

    def start(self, name: str) -> None:
        """Start a systemd container as the role tests do: no privilege, host cgroup namespace.

        With a nested Docker daemon the container gets the capabilities in NESTED_DOCKER_FLAGS and
        holds its own /var/lib/docker and /var/lib/containerd on volumes of their own (the
        daemon's overlay snapshots cannot sit on the container's own overlay layer: measured, the
        first container start fails with an overlay mount error); `rm -v` takes the volumes with
        the container.
        """
        privilege = [*NESTED_DOCKER_FLAGS, *BINFMT_MASKS] if self.nested_docker else []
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
            *privilege,
            *self.capabilities,
            self.image,
            "/lib/systemd/systemd",
        )
        if code != 0:
            raise RoundTripError(f"container start failed: {out.strip()[:300]}")
        deadline = time.monotonic() + READY_SECONDS
        while time.monotonic() < deadline:
            code, out = self.docker("exec", name, "systemctl", "is-system-running")
            if out.strip() in {"running", "degraded"}:
                return
            time.sleep(2)
        raise RoundTripError(f"systemd in {name} was not up in {READY_SECONDS}s")

    def remove(self, name: str) -> None:
        """Remove a container and its volumes; absent is fine."""
        self.docker("rm", "-f", "-v", name)

    def remove_network(self) -> None:
        """Remove the run's network."""
        self.docker("network", "rm", self.network)

    def probe(self, name: str) -> State:
        """Run the probe inside the container and return its state."""
        with PROBE.open("rb") as handle:
            done = subprocess.run(  # noqa: S603
                ["docker", "exec", "-i", name, "python3", "-"],  # noqa: S607
                env=dict(self.env),
                stdin=handle,
                capture_output=True,
                check=False,
                timeout=600,
            )
        if done.returncode != 0:
            raise RoundTripError(f"probe failed: {done.stderr.decode('utf-8', 'replace')[-500:]}")
        loaded = json.loads(done.stdout)
        if not isinstance(loaded, dict) or not all(isinstance(v, str) for v in loaded.values()):
            raise RoundTripError("probe printed something that is not a state")
        return {str(k): str(v) for k, v in loaded.items()}


# What the nested daemon holds, as the names a rollback must leave alone or put back. Ids, creation
# times and sizes are the daemon's own and are not read.
DOCKER_QUERIES: Final = (
    (
        "docker-container",
        ("ps", "-a", "--no-trunc", "--format", "{{.Names}} {{.Image}} {{.State}}"),
    ),
    ("docker-image", ("images", "--no-trunc", "--format", "{{.Repository}}:{{.Tag}} {{.ID}}")),
    ("docker-volume", ("volume", "ls", "--format", "{{.Name}} {{.Driver}}")),
    ("docker-network", ("network", "ls", "--format", "{{.Name}} {{.Driver}} {{.Scope}}")),
)


def docker_state(engine: Engine, container: str) -> State:
    """Read the containers, images, volumes and networks of the container's own Docker daemon."""
    found: State = {}
    for kind, argv in DOCKER_QUERIES:
        code, out = engine.docker("exec", container, "docker", *argv)
        if code != 0:
            raise RoundTripError(f"the nested Docker daemon did not answer `docker {argv[0]}`")
        for line in out.splitlines():
            name, _, value = line.partition(" ")
            if name:
                found[f"{kind}:{name}"] = value or "present"
    return found


def capture(engine: Engine, container: str) -> State:
    """Capture the container's state. The one function the host record program replaces."""
    state = engine.probe(container)
    if engine.nested_docker:
        state.update(docker_state(engine, container))
    return state


@dataclass
class Tree:
    """A detached checkout of the repository at one commit."""

    commit: str
    path: Path

    @property
    def ansible(self) -> Path:
        """The ansible directory of this checkout."""
        return self.path / "ansible"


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


def refuse_global_settings(tree: Tree, roles: Sequence[str]) -> None:
    """Refuse a nested-Docker run of a role that writes a kernel setting or a binfmt entry.

    The container's /proc/sys is writable (dockerd needs it) and the container shares the Docker
    VM's kernel, so a setting that is not per network namespace would change the machine, not the
    container. The roles that write one are skipped or left out of the scenario, never run.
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
                            "nested Docker run shares the Docker VM's kernel and refuses it: "
                            "skip the role or leave it out of the scenario"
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
    not_proven: dict[str, str] = field(default_factory=dict)
    prepare: str = ""
    applies: list[Apply] = field(default_factory=list)
    newer_changed_names: int = 0
    differences: list[Difference] = field(default_factory=list)
    could_not_run: str = ""
    seconds: float = 0.0
    partial: bool = False
    nested_docker: str = ""
    prerolled: list[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        """`clean`, `leftover` or `could not run`."""
        if self.could_not_run:
            return "could not run"
        return "clean" if not self.differences else "leftover"


class Runner:
    """Drives the containers for one host and one commit pair."""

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
        self.result = Result(
            scenario.host,
            older.commit,
            newer.commit,
            nested_docker=scenario.nested_docker,
            partial=bool(scenario.only_roles),
        )
        self.logs = 0

    def playbook(self, tree: Tree) -> Path:
        """Derive the host playbook at a commit, without the skipped roles."""
        source = tree.ansible / "playbooks" / f"{self.scenario.host}.yml"
        dest = source.with_name(f"{self.scenario.host}.roundtrip.yml")
        skip = set(self.scenario.skip_roles)
        if self.scenario.only_roles:
            skip |= set(host_roles(source)) - set(self.scenario.only_roles)
        kept = derive_playbook(source, dest, skip)
        if tree is self.older:
            self.result.roles_applied = kept
            self.result.not_proven = {
                role: self.scenario.skip_roles.get(role, PARTIAL_REASON) for role in sorted(skip)
            }
        return dest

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
        code, out = sh(argv, tree.ansible, env, APPLY_SECONDS)
        done = parse_apply(step, out, code, time.monotonic() - started)
        self.logs += 1
        log = self.work / f"{self.logs:02d}-{step.replace(' ', '-')}.log"
        log.write_text(out, encoding="utf-8")
        return done

    def prepare(self) -> None:
        """Run the scenario's stand-in play and its pre-roll once, before the first apply."""
        if self.scenario.prepare is not None:
            done = self.play("prepare", self.older, self.scenario.prepare)
            if done.returncode != 0:
                raise RoundTripError(f"the stand-in play failed:\n{done.tail}")
            self.result.prepare = self.scenario.prepare.name
        if self.scenario.preroll:
            self.apply_preroll()
        if self.scenario.prepare_after is not None:
            done = self.play("prepare after", self.older, self.scenario.prepare_after)
            if done.returncode != 0:
                raise RoundTripError(f"the stand-in play after the pre-roll failed:\n{done.tail}")
            self.result.prepare += f", {self.scenario.prepare_after.name}"

    def apply_preroll(self) -> None:
        """Apply the roles an earlier delivery put on the host first, as the host's history did.

        Some roles rely on what another role of the same host delivered in an earlier run (a
        compose template unit, say). They are applied alone from the older commit, the real
        roles and no stand-in, before the first apply of the whole playbook.
        """
        source = self.older.ansible / "playbooks" / f"{self.scenario.host}.yml"
        dest = source.with_name(f"{self.scenario.host}.preroll.yml")
        names = host_roles(source)
        derive_playbook(source, dest, set(names) - set(self.scenario.preroll))
        done = self.play("preroll", self.older, dest)
        if done.returncode != 0:
            raise RoundTripError(f"the pre-roll failed (rc={done.returncode}):\n{done.tail}")
        self.result.prerolled = list(self.scenario.preroll)

    def apply(self, step: str, tree: Tree) -> None:
        """Apply the whole playbook at a commit; a failure ends the run."""
        done = self.play(step, tree, self.playbook(tree))
        self.result.applies.append(done)
        if done.returncode != 0:
            raise RoundTripError(f"{step} failed (rc={done.returncode}):\n{done.tail}")

    def container(self, name: str, steps: Sequence[tuple[str, Tree]]) -> list[State]:
        """Start a container, prepare it, apply each step, capture after each, remove it."""
        self.engine.start(name)
        write_inventory(self.inventory, self.scenario.host, name)
        states: list[State] = []
        failed = False
        try:
            self.prepare()
            for step, tree in steps:
                self.apply(step, tree)
                states.append(capture(self.engine, name))
        except RoundTripError:
            failed = True
            raise
        finally:
            if failed and self.engine.keep_on_failure:
                print(
                    f"kept container {name} for inspection; remove it with docker rm -f -v {name}"
                )
            else:
                self.engine.remove(name)
        return states

    def run(self) -> Result:
        """The round trip: older, newer, older again; then the control with only the older."""
        started = time.monotonic()
        name = f"hostrt-{self.engine.run_id}"
        try:
            self.playbook(self.older)
            if self.scenario.nested_docker:
                refuse_global_settings(self.older, self.result.roles_applied)
                refuse_global_settings(self.newer, self.result.roles_applied)
            self.engine.create_network()
            first, second, third = self.container(
                name, [("older", self.older), ("newer", self.newer), ("older again", self.older)]
            )
            self.result.newer_changed_names = len(
                compare(second, first, self.scenario.excludes + DEFAULT_EXCLUDES)
            )
            (control,) = self.container(name, [("control older", self.older)])
            self.result.differences = compare(
                third, control, self.scenario.excludes + DEFAULT_EXCLUDES
            )
        except RoundTripError as error:
            self.result.could_not_run = str(error)
        finally:
            self.engine.remove_network()
        self.result.seconds = time.monotonic() - started
        return self.result


def cannot_prove(nested_docker: str) -> tuple[str, ...]:
    """The limits of one result: a nested daemon proves the stacks, not the host's own images."""
    if not nested_docker:
        return CANNOT_PROVE
    return tuple(NESTED_DOCKER_LIMIT if item == DOCKER_LIMIT else item for item in CANNOT_PROVE)


def render(result: Result) -> str:
    """The printed result: verdict, differences by name, and what the container cannot prove."""
    lines = [f"host {result.host}: {result.older[:8]} -> {result.newer[:8]} -> {result.older[:8]}"]
    lines.append(f"result: {result.verdict}")
    if result.partial:
        lines.append(
            "PARTIAL: only some of the host's roles were applied; this says nothing about the host"
        )
    if result.could_not_run:
        lines.append(f"could not run: {result.could_not_run}")
    lines += [d.line() for d in result.differences]
    for apply in result.applies:
        lines.append(
            f"apply {apply.step}: {apply.seconds:.0f}s ok={apply.ok} "
            f"changed={apply.changed} failed={apply.failed}"
        )
    lines.append(f"state the newer commit changed (names): {result.newer_changed_names}")
    lines.append(f"roles applied: {', '.join(result.roles_applied)}")
    lines += [f"not proven (skipped role) {role}: {why}" for role, why in result.not_proven.items()]
    if result.prepare:
        lines.append(f"stand-in play (not proven, see the file): {result.prepare}")
    if result.prerolled:
        lines.append(f"applied first, as the host's history did: {', '.join(result.prerolled)}")
    if result.nested_docker:
        lines.append(f"nested Docker daemon (its own dockerd): {result.nested_docker}")
    lines += [
        f"not proven (container cannot): {item}" for item in cannot_prove(result.nested_docker)
    ]
    lines.append(f"total: {result.seconds:.0f}s")
    return "\n".join(lines)


def result_json(result: Result) -> str:
    """The result as JSON, for a release record to carry."""
    return json.dumps(
        {
            "host": result.host,
            "older": result.older,
            "newer": result.newer,
            "verdict": result.verdict,
            "partial": result.partial,
            "differences": [d.line() for d in result.differences],
            "could_not_run": result.could_not_run,
            "not_proven_roles": result.not_proven,
            "cannot_prove": list(cannot_prove(result.nested_docker)),
            "nested_docker": result.nested_docker,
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


def main(
    argv: Sequence[str],
    base_env: Mapping[str, str] | None = None,
    tools: Path | None = None,
    runner: type[Runner] = Runner,
) -> int:
    """Run the round trip; exit 0 clean, 1 leftover, 2 refused, 3 could not run."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", maxsplit=1)[0])
    parser.add_argument("--host", required=True)
    parser.add_argument("--older", required=True, help="the commit the host is returned to")
    parser.add_argument("--newer", required=True, help="the commit the release applies")
    parser.add_argument("--repo", type=Path, default=REPO_ROOT)
    parser.add_argument("--out", type=Path, help="where the logs and result.json go")
    parser.add_argument(
        "--keep-on-failure",
        action="store_true",
        help="leave the container of a failed run up, to look inside it",
    )
    args = parser.parse_args(list(argv))
    env = dict(os.environ if base_env is None else base_env)
    host_url = env.get("DOCKER_HOST", "")
    if host_url and not host_url.startswith("unix://"):
        print("refused: DOCKER_HOST is not a local socket")
        return 2
    work = Path(tempfile.mkdtemp(prefix="host-roundtrip-"))
    trees: list[Tree] = []
    try:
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
        engine.keep_on_failure = args.keep_on_failure
        engine.refuse_if_busy()
        run_env = ansible_env(
            env, work, tools if tools is not None else Path(sys.executable).parent
        )
        trees = [
            add_tree(repo, older_id, work / "older", env),
            add_tree(repo, newer_id, work / "newer", env),
        ]
        result = runner(engine, scenario, trees[0], trees[1], work, run_env).run()
    except RoundTripError as error:
        print(f"refused: {error}")
        return 2
    finally:
        for tree in trees:
            drop_tree(args.repo.resolve(), tree, env)
        if args.out is None:
            keep_logs = None
        else:
            args.out.mkdir(parents=True, exist_ok=True)
            keep_logs = args.out
        if keep_logs is not None:
            for log in work.glob("*.log"):
                shutil.copy(log, keep_logs / log.name)
    print(render(result))
    if args.out is not None:
        (args.out / "result.json").write_text(result_json(result), encoding="utf-8")
    shutil.rmtree(work, ignore_errors=True)
    return {"clean": 0, "leftover": 1}.get(result.verdict, 3)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
