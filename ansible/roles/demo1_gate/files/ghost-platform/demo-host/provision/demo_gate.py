#!/usr/bin/env python3
"""Runs the demo gate in the foreground, from its unit's ExecStart.

Usage: demo_gate.py run    (as root, by branchleft-demo-gate.service)

Checks the pinned image and the signing key, then replaces itself with
`docker run`, so systemd supervises the gate's own client. Runs alone on the
host, installed at /usr/local/lib/branchleft/demo_gate.py. See demo_gate.md.
Exit 1, starting nothing, when a check refuses.
"""

from __future__ import annotations

import argparse
import grp
import os
import re
import stat
import sys
from typing import Callable, Mapping, Sequence

# The gate's image: the name the slot wrapper tags a loaded gate with, the
# root-owned file that pins its digest and the variable in it. Duplicated from
# `branchleft_slot.py` (`GATE_IMAGE_*`), because this file runs alone;
# `test_branchleft_slot.py`'s `GateImagePinDriftGuardTests` fails if they drift.
GATE_IMAGE_NAME = "branchleft/demo-gate"
IMAGE_ENV_PATH = "/etc/branchleft/demo-gate.image.env"
IMAGE_VARIABLE = "DEMO_GATE_IMAGE"
IMAGE_PATTERN = re.compile(rf"\A{re.escape(GATE_IMAGE_NAME)}@sha256:[0-9a-f]{{64}}\Z")

DOCKER = "/usr/bin/docker"
CONTAINER_NAME = "branchleft-demo-gate"

# The image's own `USER 1000:1000` (services/demo-gate/Dockerfile).
GATE_UID = 1000
# The broker's group: the slots file and the lease records are `broker:broker`
# 0640, so the gate reads them as a member of this group and nothing more.
BROKER_GROUP = "broker"

# Where the gate listens and whom it trusts to forward the visitor's address:
# the demo edge, on the same loopback address. Held to render_demo_site.py's
# render_gate_environment by test_demo_gate.py.
LISTEN_HOST = "127.0.0.1"
PORT = 8080
TRUSTED_PROXIES = "127.0.0.1"

# The cookie-signing key. Its source is the owner's decision; nothing here
# makes, fetches or places it. Without it the gate does not start.
SIGNING_KEY_DIR = "/etc/branchleft/demo-gate"
SIGNING_KEY_FILE = f"{SIGNING_KEY_DIR}/signing.key"
SIGNING_KEY_MODE = 0o400
# services/demo-gate/src/cookie.ts MIN_KEY_BYTES.
MIN_KEY_BYTES = 32

# Held to state-dirs.golden.json by test_demo_gate.py.
SLOTS_DIR = "/var/lib/branchleft/broker-slots"
SLOTS_FILE = f"{SLOTS_DIR}/slots.json"
LEASE_DIR = "/var/lib/branchleft-broker/lease"
TRAFFIC_COUNTER_DIR = "/var/lib/branchleft/demo-gate/traffic"

PIDS_LIMIT = "128"
# Three argon2id derivations in flight (the gate's own cap), each up to what
# a slot's hash asks, plus Node itself.
MEMORY_LIMIT = "1g"

Lstat = Callable[[str], os.stat_result]


class GateError(Exception):
    """Anything that stops the gate from starting the way it was approved to.
    Never masked: with no gate the edge answers every demo request with an
    error, the safe state."""


def validate_image(value: str | None) -> str:
    """The pinned reference, or a refusal. Only the gate's own name pinned by
    digest is accepted: a tag can be moved, and any other name is not the
    gate. The value checked is the one systemd put in the environment, which
    is the one `docker run` is given."""
    if not value or not IMAGE_PATTERN.match(value):
        raise GateError(f"{IMAGE_VARIABLE} must be {GATE_IMAGE_NAME}@sha256:<64 lowercase hex>")
    return value


def _lstat(path: str, lstat: Lstat) -> os.stat_result:
    try:
        return lstat(path)
    except OSError as exc:
        raise GateError(f"{path} cannot be inspected ({exc.strerror})") from exc


def verify_signing_key(lstat: Lstat = os.lstat) -> None:
    """The key file is a regular file (not a symlink), owned by the gate's uid,
    mode exactly 0400, at least MIN_KEY_BYTES long, in a root-owned directory
    no one else can write. Its content is never read here."""
    parent = _lstat(SIGNING_KEY_DIR, lstat)
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o022:
        raise GateError(f"{SIGNING_KEY_DIR} must be a root-owned directory writable only by root")
    key = _lstat(SIGNING_KEY_FILE, lstat)
    if not stat.S_ISREG(key.st_mode):
        raise GateError(f"{SIGNING_KEY_FILE} is not a regular file")
    if key.st_uid != GATE_UID:
        raise GateError(f"{SIGNING_KEY_FILE} is owned by uid {key.st_uid}, expected {GATE_UID}")
    if stat.S_IMODE(key.st_mode) != SIGNING_KEY_MODE:
        raise GateError(
            f"{SIGNING_KEY_FILE} has mode {oct(stat.S_IMODE(key.st_mode))}, expected 0o400"
        )
    if key.st_size < MIN_KEY_BYTES:
        raise GateError(f"{SIGNING_KEY_FILE} holds fewer than {MIN_KEY_BYTES} bytes")


def verify_traffic_counter_dir(lstat: Lstat = os.lstat) -> None:
    """The counter directory the broker's pre-stop check reads: a directory
    (not a symlink) owned by the gate's uid that no one else can write."""
    info = _lstat(TRAFFIC_COUNTER_DIR, lstat)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != GATE_UID or info.st_mode & 0o022:
        raise GateError(
            f"{TRAFFIC_COUNTER_DIR} must be a directory owned by uid {GATE_UID}, "
            "writable by no one else"
        )


def broker_gid(lookup: Callable[[str], grp.struct_group] = grp.getgrnam) -> int:
    try:
        return lookup(BROKER_GROUP).gr_gid
    except KeyError as exc:
        raise GateError(f"group {BROKER_GROUP!r} does not exist on this host") from exc


def run_arguments(*, image: str, group: int, docker: str = DOCKER) -> list[str]:
    """The whole `docker run`, as an argument list that never meets a shell.
    Foreground and `--rm`: systemd supervises the client, and the container
    goes with it. Mounted: the slots directory and the lease directory
    read-only, the counter directory read-write, the key file read-only;
    nothing else of the host."""
    return [
        docker, "run", "--rm",
        "--name", CONTAINER_NAME,
        "--pull", "never",
        "--network", "host",
        "--user", f"{GATE_UID}:{GATE_UID}",
        "--group-add", str(group),
        "--read-only",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true",
        "--pids-limit", PIDS_LIMIT,
        "--memory", MEMORY_LIMIT,
        "--mount", f"type=bind,src={SLOTS_DIR},dst={SLOTS_DIR},readonly",
        "--mount", f"type=bind,src={LEASE_DIR},dst={LEASE_DIR},readonly",
        "--mount", f"type=bind,src={TRAFFIC_COUNTER_DIR},dst={TRAFFIC_COUNTER_DIR}",
        "--mount", f"type=bind,src={SIGNING_KEY_FILE},dst={SIGNING_KEY_FILE},readonly",
        "-e", f"LISTEN_HOST={LISTEN_HOST}",
        "-e", f"PORT={PORT}",
        "-e", f"GATE_TRUSTED_PROXIES={TRUSTED_PROXIES}",
        "-e", f"GATE_SIGNING_KEY_FILE={SIGNING_KEY_FILE}",
        "-e", f"GATE_SLOTS_FILE={SLOTS_FILE}",
        "-e", f"GATE_LEASE_DIR={LEASE_DIR}",
        "-e", f"GATE_TRAFFIC_COUNTER_DIR={TRAFFIC_COUNTER_DIR}",
        image,
    ]  # fmt: skip


def checked_arguments(
    environ: Mapping[str, str],
    *,
    lstat: Lstat = os.lstat,
    lookup: Callable[[str], grp.struct_group] = grp.getgrnam,
) -> list[str]:
    """Every check, then the argument list. Raises GateError on the first refusal."""
    image = validate_image(environ.get(IMAGE_VARIABLE))
    verify_signing_key(lstat)
    verify_traffic_counter_dir(lstat)
    return run_arguments(image=image, group=broker_gid(lookup))


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    execv: Callable[[str, list[str]], object] = os.execv,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("run",))
    parser.parse_args(argv)
    env = os.environ if environ is None else environ
    try:
        arguments = checked_arguments(env)
    except GateError as exc:
        print(f"demo_gate: refused: {exc}", file=sys.stderr)
        return 1
    execv(arguments[0], arguments)
    return 0  # only reached when execv is a test stand-in


if __name__ == "__main__":
    raise SystemExit(main())
