#!/usr/bin/env python3
"""Starts and stops one demo colour's drain sidecar, from that colour's unit.

Run as root by ExecStartPost (`start`), by ExecStop and ExecStopPost (`stop`
and then `stop-ghost`); runs alone. See demo_sidecar.md. Exit 0 on success, 1 on failure.
"""

from __future__ import annotations

import argparse
import os
import re
import stat
import subprocess
import sys
from typing import Callable, Mapping, Sequence

# Duplicated from `health_router.py`, `render_slot_sudoers.py` and
# `drain_flag_dir.py`, because this file runs alone on the host.
# `test_demo_sidecar.py` fails if any copy drifts.
SLOT_NAMES: tuple[str, ...] = tuple(str(n) for n in range(7))
COLOURS: tuple[str, ...] = ("a", "b")
ROUTER_UID = 30008
SOCKET_ROOT = "/var/lib/branchleft/demo-router"
SOCKET_NAME = "health.sock"
SOCKET_DIR_MODE = 0o700
FLAG_DIR = "/var/lib/branchleft-broker/drain-flags"
FLAG_FILE = "{slot}-{colour}.drain"

# Mirrors render-core's GHOST_CONTAINER_PORT, which the sidecar probes over
# the loopback it shares with Ghost.
GHOST_CONTAINER_PORT = 2368

DOCKER = "/usr/bin/docker"
IMAGE_VARIABLE = "DEMO_SIDECAR_IMAGE"
IMAGE_PATTERN = re.compile(r"\A[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}\Z")
CONTAINER_ID_PATTERN = re.compile(r"\A[0-9a-f]{12,64}\Z")

# The sidecar exits non-zero once nothing has answered on Ghost's address for
# this long, and `--restart on-failure` starts it again, joining Ghost's
# current network namespace. Read by services/drain-sidecar/src/config.ts;
# `test_demo_sidecar.py` fails if the name drifts.
EXIT_AFTER_VARIABLE = "EXIT_AFTER_GHOST_UNREACHABLE_MS"
EXIT_AFTER_GHOST_UNREACHABLE_MS = 15000

CONTAINER_SOCKET_DIR = "/run/sidecar"
CONTAINER_FLAG_DIR = "/run/drain"
PIDS_LIMIT = "64"
MEMORY_LIMIT = "128m"
COMMAND_TIMEOUT_SECONDS = 60
# The stop call has its own 75 s limit and passes no `-t`: the container's
# own 60 s grace period applies.
STOP_TIMEOUT_SECONDS = 75

COMPOSE_PROJECT_LABEL = "com.docker.compose.project"
COMPOSE_SERVICE_LABEL = "com.docker.compose.service"

Runner = Callable[..., "subprocess.CompletedProcess[str]"]


class SidecarError(Exception):
    """Anything that stops a sidecar from being started the way it was
    approved to be. Never masked: a colour without its sidecar is a colour
    the router answers 503 for, which is the safe state, so refusing loudly
    costs nothing."""


def container_name(slot: str, colour: str) -> str:
    _check_names(slot, colour)
    return f"demo-{slot}-{colour}-sidecar"


def _check_names(slot: str, colour: str) -> None:
    if slot not in SLOT_NAMES or colour not in COLOURS:
        raise SidecarError(f"unknown slot or colour: {slot!r} {colour!r}")


def validate_image(value: str | None) -> str:
    """The pinned reference, or a refusal. Only `name@sha256:<64 hex>` is
    accepted: a tag can be moved after it was approved, a digest cannot."""
    if not value or not IMAGE_PATTERN.match(value):
        raise SidecarError(
            f"{IMAGE_VARIABLE} must be a repository pinned by digest (name@sha256:<64 hex>)"
        )
    return value


def _require_dir(path: str, owner_uid: int) -> None:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise SidecarError(f"{path} cannot be inspected ({exc.strerror})") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise SidecarError(f"{path} is not a directory")
    if st.st_uid != owner_uid:
        raise SidecarError(f"{path} is owned by uid {st.st_uid}, expected {owner_uid}")
    if stat.S_IMODE(st.st_mode) != SOCKET_DIR_MODE:
        raise SidecarError(f"{path} has mode {oct(stat.S_IMODE(st.st_mode))}, expected 0o700")


def verify_colour_dir(root: str, slot: str, colour: str, owner_uid: int) -> str:
    """The colour's socket directory, once it and the slot directory above it
    are both known to be router-owned 0700 and not symlinks."""
    _check_names(slot, colour)
    _require_dir(os.path.join(root, slot), owner_uid)
    path = os.path.join(root, slot, colour)
    _require_dir(path, owner_uid)
    return path


def run_arguments(
    slot: str,
    colour: str,
    *,
    ghost_id: str,
    image: str,
    colour_dir: str,
    flag_dir: str = FLAG_DIR,
    owner_uid: int = ROUTER_UID,
    docker: str = DOCKER,
) -> list[str]:
    """The whole `docker run`, as an argument list that never meets a shell.
    The only socket directory mounted is this colour's own subdirectory."""
    return [
        docker, "run", "-d",
        "--name", container_name(slot, colour),
        "--network", f"container:{ghost_id}",
        "--user", f"{owner_uid}:{owner_uid}",
        "--restart", "on-failure",
        "--pull", "never",
        "--read-only",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true",
        "--pids-limit", PIDS_LIMIT,
        "--memory", MEMORY_LIMIT,
        "--mount", f"type=bind,src={colour_dir},dst={CONTAINER_SOCKET_DIR}",
        "--mount", f"type=bind,src={flag_dir},dst={CONTAINER_FLAG_DIR},readonly",
        "-e", f"SOCKET_PATH={CONTAINER_SOCKET_DIR}/{SOCKET_NAME}",
        "-e", f"DRAIN_FLAG_PATH={CONTAINER_FLAG_DIR}/{FLAG_FILE.format(slot=slot, colour=colour)}",
        "-e", f"GHOST_HEALTH_URL=http://127.0.0.1:{GHOST_CONTAINER_PORT}/",
        "-e", f"{EXIT_AFTER_VARIABLE}={EXIT_AFTER_GHOST_UNREACHABLE_MS}",
        image,
    ]  # fmt: skip


def _run(
    run: Runner, argv: Sequence[str], *, timeout: int = COMMAND_TIMEOUT_SECONDS, **kwargs: object
) -> "subprocess.CompletedProcess[str]":
    try:
        return run(list(argv), capture_output=True, text=True, timeout=timeout, **kwargs)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SidecarError(f"{argv[0]} {' '.join(argv[1:3])}: {exc}") from exc


def compose_projects(slot: str) -> tuple[str, ...]:
    """The Compose project names a slot's Ghost can run under: a demo slot's
    is `demo-<slot>`, slot 0's is `slot-0`."""
    return (f"demo-{slot}", f"slot-{slot}")


def _ghost_ids(
    slot: str, colour: str, *, run: Runner, docker: str, every_state: bool
) -> list[str]:
    """The ids of this colour's Ghost containers, found by their Compose
    labels in either of the slot's projects. Running ones only unless
    `every_state`."""
    _check_names(slot, colour)
    ids: list[str] = []
    for project in compose_projects(slot):
        result = _run(
            run,
            [
                docker, "ps", "-aq" if every_state else "-q", "--no-trunc",
                "--filter", f"label={COMPOSE_PROJECT_LABEL}={project}",
                "--filter", f"label={COMPOSE_SERVICE_LABEL}=ghost-{colour}",
            ],
        )  # fmt: skip
        if result.returncode != 0:
            raise SidecarError(
                f"docker ps for ghost-{colour} of slot {slot} failed: {result.stderr.strip()}"
            )
        ids.extend(result.stdout.split())
    return ids


def ghost_container_id(slot: str, colour: str, *, run: Runner, docker: str = DOCKER) -> str:
    """The running container of this slot's Ghost for this colour, found by
    its Compose labels. Exactly one running container, or a refusal."""
    ids = _ghost_ids(slot, colour, run=run, docker=docker, every_state=False)
    if len(ids) != 1 or not CONTAINER_ID_PATTERN.match(ids[0]):
        raise SidecarError(f"ghost-{colour} of slot {slot} is not a single running container")
    return ids[0]


def stop_ghost(
    slot: str, colour: str, *, run: Runner = subprocess.run, docker: str = DOCKER
) -> None:
    """Stops this colour's Ghost containers, found by their Compose labels,
    whatever state they are in. None found is success. Every id is checked
    before any is stopped."""
    ids = _ghost_ids(slot, colour, run=run, docker=docker, every_state=True)
    for container in ids:
        if not CONTAINER_ID_PATTERN.match(container):
            raise SidecarError(f"ghost-{colour} of slot {slot} has an id that is not hex")
    for container in ids:
        result = _run(run, [docker, "stop", container], timeout=STOP_TIMEOUT_SECONDS)
        if result.returncode != 0:
            raise SidecarError(f"docker stop {container} failed: {result.stderr.strip()}")


def remove(slot: str, colour: str, *, run: Runner, docker: str = DOCKER) -> None:
    """Removes the sidecar container, running or not. Absent is success."""
    name = container_name(slot, colour)
    result = _run(run, [docker, "rm", "-f", name])
    if result.returncode == 0:
        return
    still_there = _run(run, [docker, "container", "inspect", name])
    if still_there.returncode == 0:
        raise SidecarError(f"could not remove container {name}: {result.stderr.strip()}")


def start(
    slot: str,
    colour: str,
    *,
    env: Mapping[str, str],
    run: Runner = subprocess.run,
    root: str = SOCKET_ROOT,
    owner_uid: int = ROUTER_UID,
    flag_dir: str = FLAG_DIR,
    docker: str = DOCKER,
) -> None:
    """Refuses before creating anything when the image is not a digest pin or
    the socket directories are not router-owned 0700. Once a container may
    exist, any failure removes it before raising, so a failed start leaves
    nothing running; the unit's ExecStopPost removes it again regardless."""
    image = validate_image(env.get(IMAGE_VARIABLE))
    colour_dir = verify_colour_dir(root, slot, colour, owner_uid)
    ghost_id = ghost_container_id(slot, colour, run=run, docker=docker)
    remove(slot, colour, run=run, docker=docker)
    try:
        result = _run(
            run,
            run_arguments(
                slot, colour, ghost_id=ghost_id, image=image, colour_dir=colour_dir,
                flag_dir=flag_dir, owner_uid=owner_uid, docker=docker,
            ),
        )  # fmt: skip
        if result.returncode != 0:
            raise SidecarError(f"docker run failed: {result.stderr.strip()}")
    except BaseException:
        try:
            remove(slot, colour, run=run, docker=docker)
        except SidecarError:
            pass
        raise


def stop(slot: str, colour: str, *, run: Runner = subprocess.run, docker: str = DOCKER) -> None:
    remove(slot, colour, run=run, docker=docker)


def main(argv: list[str] | None = None, *, env: Mapping[str, str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("verb", choices=("start", "stop", "stop-ghost"))
    parser.add_argument("slot")
    parser.add_argument("colour")
    parser.add_argument("--socket-root", default=SOCKET_ROOT)
    parser.add_argument("--owner-uid", type=int, default=ROUTER_UID)
    parser.add_argument("--flag-dir", default=FLAG_DIR)
    parser.add_argument("--docker", default=DOCKER)
    args = parser.parse_args(argv)
    try:
        if args.verb == "start":
            start(
                args.slot, args.colour, env=os.environ if env is None else env,
                root=args.socket_root, owner_uid=args.owner_uid,
                flag_dir=args.flag_dir, docker=args.docker,
            )  # fmt: skip
        elif args.verb == "stop":
            stop(args.slot, args.colour, docker=args.docker)
        else:
            stop_ghost(args.slot, args.colour, docker=args.docker)
    except SidecarError as exc:
        print(f"demo_sidecar: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
