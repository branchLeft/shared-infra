#!/usr/bin/env python3
"""The forced-command wrapper `render_slot_sudoers.py` enumerates.

Installed at `/usr/local/sbin/branchleft-slot`, invoked only through the
sudoers rules that file generates. See branchleft_slot.md for why this
wrapper exists alongside sudoers' own enumeration, exactly what it does
and never does per invocation, and precisely what the `load` verb pins.
"""

from __future__ import annotations

import base64
import binascii
import errno
import fcntl
import os
import pwd
import re
import secrets
import select
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Protocol, Sequence, Union, cast

import yaml  # PyYAML: the host's Python must provide it, or the wrapper refuses to start

# Mirrors `render_slot_sudoers.SLOT_NAMES` -- duplicated rather than
# imported, because this file is installed alone at
# `/usr/local/sbin/branchleft-slot` and must run with nothing else from this
# repo present on the host. `test_branchleft_slot.py`'s
# `test_slot_names_matches_the_sudoers_generators_table` is the drift guard
# that keeps the two copies equal; a table that draws them apart there fails
# a test here rather than the boundary and the wrapper silently disagreeing
# about what a legal slot is.
SLOT_NAMES: tuple[str, ...] = tuple(str(n) for n in range(7))
COLOURS: tuple[str, ...] = ("a", "b")
VERBS: tuple[str, ...] = ("start", "stop")
RESET = "reset"

# A read-only verb: `services/broker/src/app.ts`'s `attemptStopOldColour`
# needs to know whether an email or batch is still "submitting" before it
# will ever stop a colour (LLD-4 §U5), without a second privileged read
# path of the broker's own. Enumerated with the same `<slot> <colour>
# <verb>` shape as `start`/`stop` even though the query itself is
# colour-blind (`_data_directory`'s own doc comment: the colour pair
# shares one SQLite file) -- colour is accepted only so this verb's own
# argument shape matches every other enumerated invocation's. Kept
# separate from `VERBS`, never merged into it, so `main` can tell a
# privileged verb from a read-only one without inspecting strings.
READ_VERBS: tuple[str, ...] = ("email-batches",)

# Mirrors `render_slot_sudoers.BROKER_USER`/`IMAGE_STAGING_DIR`/
# `IMAGE_STAGING_FILENAME` -- duplicated for the same reason `SLOT_NAMES`
# above is: this file runs alone on the host, with nothing else from this
# repo present. `SlotNamesDriftGuardTests` in `test_branchleft_slot.py`
# guards this pair the same way it guards the slot table.
BROKER_USER = "broker"
LOAD = "load"
IMAGE_STAGING_DIR = "/var/lib/branchleft-broker/image-tmp"
IMAGE_STAGING_FILENAME = "image.tar"
IMAGE_LOAD_PATH = f"{IMAGE_STAGING_DIR}/{IMAGE_STAGING_FILENAME}"

# Root-side bounds `RealSlotOps.load_image` enforces itself, whether or not
# the broker's own `BROKER_IMAGE_MAX_BYTES` and wrapper timeout caught
# anything: a compromised broker skips its checks, so this process cannot
# rely on them. The byte figure duplicates `services/broker/src/config.ts`,
# not imported, like every literal here. It is checked against `st_size` at
# `fstat`, and `load_image` copies no more than that, so a file that grows
# later is cut off. The timeout is generous, not tuned to one measured run.
# `timeout` enforces it outside this process, so it holds if this process is
# killed. Reasons: branchleft_slot.md.
IMAGE_LOAD_MAX_BYTES = 4 * 1024 * 1024 * 1024
IMAGE_LOAD_TIMEOUT_SECONDS = 300
IMAGE_LOAD_CHUNK_BYTES = 1024 * 1024
# Statuses `timeout --signal=KILL` leaves behind on expiry: its own 124, the
# shell's 128+9 when the group kill takes `timeout` down too, and the
# negative signal number `Popen` reports for that same death.
_IMAGE_LOAD_TIMEOUT_STATUSES = frozenset({124, 137, -9})
_IMAGE_LOAD_COMMAND = ["docker", "load"]
# `docker load` prints one short line per image, so this bounds what is read
# back and passed through; docker blocks (and the timeout kills it) well
# before a larger answer could reach this process.
IMAGE_LOAD_OUTPUT_MAX_BYTES = 65536
IMAGE_INSPECT_TIMEOUT_SECONDS = 60

# The name a pushed slot image is given on the host. Mirrors `SLOT_IMAGE_REF`
# in `services/broker/src/controlPlaneSlotImagePush.ts`, the name the pushed
# digest is pinned under (`name@sha256:<digest>`), duplicated like every
# literal here. `docker save <digest>` leaves the loaded image unnamed, and a
# `name@digest` reference does not resolve for an unnamed image, so `load`
# tags it. Reasons: branchleft_slot.md#loaded-image-is-tagged-by-its-id.
SLOT_IMAGE_NAME = "ghcr.io/branchleft/ghost-tenant"
_LOADED_ID_LINE = re.compile(r"Loaded image ID: (sha256:[0-9a-f]{64})")

# The drain sidecar's name, and the host file that pins its digest. The colour
# unit reads `DEMO_SIDECAR_IMAGE=<name>@sha256:<digest>` from that file and
# starts the sidecar with `--pull never`, so the reference must resolve
# locally. The name is the host's own label for the image: demo1 reaches no
# registry, and shared-infra's role names none (it is the repository path of
# the broker's `SIDECAR_IMAGE_REF` without the registry host). `load` tags a loaded image under the sidecar's name when, and only
# when, its id is the digest that root-owned file pins; every other image is
# tagged under `SLOT_IMAGE_NAME` as before. Duplicated like every literal here
# (`SidecarImageNameDriftGuardTests` pins the name to
# `controlPlaneSidecarPush.ts`, and the file's path and variable to
# `render_colour_units.py` and `demo_sidecar.py`). Reasons:
# branchleft_slot.md#a-loaded-image-is-tagged-by-the-reference-the-host-pins.
SIDECAR_IMAGE_NAME = "branchleft/drain-sidecar"
SIDECAR_IMAGE_ENV_PATH = "/etc/branchleft/demo-sidecar.image.env"
SIDECAR_IMAGE_VARIABLE = "DEMO_SIDECAR_IMAGE"
# Owner of the pin file the wrapper trusts: root, the account this runs as.
SIDECAR_IMAGE_ENV_OWNER_UID = 0
_SIDECAR_IMAGE_ENV_READ_BYTES = 4096
_SIDECAR_PIN_LINE = re.compile(
    rf"{SIDECAR_IMAGE_VARIABLE}={re.escape(SIDECAR_IMAGE_NAME)}@(sha256:[0-9a-f]{{64}})"
)

# The demo gate's name, and the host file that pins its digest, on the
# sidecar's pattern exactly: the gate's unit reads
# `DEMO_GATE_IMAGE=<name>@sha256:<digest>` from that file and runs the gate
# with `--pull never`, so `load` tags a loaded image under the gate's name
# when, and only when, its id is the digest that root-owned file pins. The
# name is the broker's `GATE_IMAGE_REF` without the registry host, the bare
# form `GATE_IMAGE_HOST_NAME` prints. Duplicated like every literal here
# (`GateImagePinDriftGuardTests` pins the name and variable to
# `controlPlaneGatePush.ts`, and all three to `demo_gate.py`). Reasons:
# branchleft_slot.md#a-loaded-image-is-tagged-by-the-reference-the-host-pins.
GATE_IMAGE_NAME = "branchleft/demo-gate"
GATE_IMAGE_ENV_PATH = "/etc/branchleft/demo-gate.image.env"
GATE_IMAGE_VARIABLE = "DEMO_GATE_IMAGE"
_GATE_PIN_LINE = re.compile(
    rf"{GATE_IMAGE_VARIABLE}={re.escape(GATE_IMAGE_NAME)}@(sha256:[0-9a-f]{{64}})"
)

# The front door's image (the demo edge's Caddy), on the gate's pattern exactly:
# its unit reads `DEMO_EDGE_IMAGE=<name>@sha256:<digest>` from that file and
# runs with `--pull never`. A digest that another name's pin also holds is
# refused here, so two pins never share one. The name is the host's own label,
# as the gate's is. Duplicated like every literal here.
EDGE_IMAGE_NAME = "branchleft/demo-edge"
EDGE_IMAGE_ENV_PATH = "/etc/branchleft/demo-edge.image.env"
EDGE_IMAGE_VARIABLE = "DEMO_EDGE_IMAGE"
_EDGE_PIN_LINE = re.compile(
    rf"{EDGE_IMAGE_VARIABLE}={re.escape(EDGE_IMAGE_NAME)}@(sha256:[0-9a-f]{{64}})"
)

# The mail spool's image (`ghcr.io/branchleft/mailgun-shim`), the name the
# signed spool push pins it under (`SPOOL_IMAGE_REF` in
# `services/broker/src/controlPlaneSpoolImagePush.ts`, which a test reads to
# keep the two equal). The spool runs the one image its Compose file pins, by
# digest, with `pull_policy: never`, from the image pin file the shared Compose
# unit loads. `load` gives a loaded image the spool's name when, and only when,
# its id is the digest the root-owned Compose file pins, then points the pin
# file at that reference and restarts the spool's unit on it. The digest is the
# signed commit's, never the broker's. Reasons:
# branchleft_slot.md#a-loaded-spool-image-is-named-pinned-and-started.
SPOOL_IMAGE_NAME = "ghcr.io/branchleft/mailgun-shim"
SPOOL_COMPOSE_PATH = "/opt/branchleft/mail-spool/compose.yml"
SPOOL_IMAGE_ENV_PATH = "/etc/branchleft/mail-spool.image.env"
SPOOL_UNIT = "branchleft-compose@mail-spool.service"
# The longest the spool's unit may take to restart, inside the broker's own
# 300 s wrapper timeout with room for the load before it.
SPOOL_RESTART_TIMEOUT_SECONDS = 120
_SPOOL_COMPOSE_READ_BYTES = 65536
_SPOOL_IMAGE_LINE = re.compile(r"^[ \t]*image:[ \t]*(.*?)[ \t]*$", re.MULTILINE)
_QUOTED = re.compile(r"""(['"])(.*)\1""")
# `name`, then nothing or a plain Docker tag, then `@sha256:<64 lowercase hex>`.
_SPOOL_IMAGE_REFERENCE = re.compile(
    rf"{re.escape(SPOOL_IMAGE_NAME)}(?::[A-Za-z0-9_][A-Za-z0-9_.-]{{0,127}})?@(sha256:[0-9a-f]{{64}})"
)

# Where a slot's own management state lives, and the systemd unit name
# shape LLD-2 §02 names directly ("systemctl start|stop the corresponding
# unit"). The *contents* of that unit -- what it runs to bring one colour of
# one slot's Compose stack up -- belong to the generic `branchleft-compose@`
# template `branchLeft/shared-infra`'s `hetzner/README.md` documents; this
# module only ever names an instance of it, never defines it.
SLOT_DIR = "/opt/branchleft/demo-{slot}"
ETC_DIR = "/etc/branchleft"
LOCK_DIR = "/run/branchleft"
UNIT_TEMPLATE = "branchleft-compose@demo-{slot}-{colour}"

# Docker's own default local-volume-driver layout -- read directly off the
# filesystem, never through the Docker socket or CLI (this module "never
# touches the Docker socket", per its own module docstring: holding it is
# root with no gradation). Assumes the demo host's Docker daemon uses its
# built-in "local" driver with no custom `data-root`; a host build that
# changes either would need to update this constant to match.
DOCKER_VOLUME_ROOT = Path("/var/lib/docker/volumes")

# Mirrors `services/broker/src/config.ts`'s own `BROKER_UID_BASE` default.
# Duplicated rather than imported -- this file is installed alone at
# `/usr/local/sbin/branchleft-slot` and must run with nothing else from
# this repo present on the host (the same reason `SLOT_NAMES` above is
# duplicated, not imported, from `render_slot_sudoers.py`) -- and covered
# by this module's own test asserting the two stay equal.
UID_BASE = 30001

# The slot occupant's mail identity. The host, not the broker, mints it: the
# first `start` of a slot that has no occupancy record mints a random occupancy
# id (the shim's lease id shape, a 26-character Crockford ULID), registers the
# slot's mail-spool credential for that id, and records the id root-owned 0600
# in `OCCUPANCY_DIR`, a root-only directory under the host's state root. Later
# `start`s keep it; `reset` purges that occupancy's spool batches and
# credential and deletes the record. The broker never names a lease to this
# wrapper. Reasons and the order of steps: branchleft_slot.md#the-occupancy-record.
OCCUPANCY_DIR = "/var/lib/branchleft/demo-occupancy"
# The account that must own the record, its directory and the key file: root,
# the account this runs as. Tests set it to their own uid.
OCCUPANCY_OWNER_UID = 0
OCCUPANCY_FILE_MODE = 0o600
OCCUPANCY_DIR_MODE = 0o700
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
# What the shim accepts as a lease id (`isLeaseId` in services/mailgun-shim).
_OCCUPANCY_ID = re.compile(r"[0-9A-HJKMNP-TV-Z]{26}")
_OCCUPANCY_RECORD_READ_BYTES = 64
# The domain every demo slot sends as, with the slot's credential domain under it:
# `slot-<uid>.<DEMO_MAIL_DOMAIN>`, the value render-core puts in `compose.yml` as
# `bulkEmail__mailgun__domain`. Duplicated like every literal here: it is the
# broker's `BROKER_DEMO_MAIL_DOMAIN` (shared-infra's broker env template), and
# `start` refuses a slot whose compose file names another one, so a drift is a
# refusal and never a silent 401 on every send.
DEMO_MAIL_DOMAIN = "trypublicpress.co.uk"
# The compose file's own environment file, which holds the spool's drain token,
# so `docker compose` can read the file at all. Never the slot's key.
SPOOL_ENV_PATH = "/etc/branchleft/mail-spool.env"
SPOOL_SERVICE = "mail-spool"
# The key the slot's Ghost reads, in the slot's own colour env file.
MAIL_KEY_VARIABLE = "GHOST_BULK_EMAIL_API_KEY"
# What `register` prints as the key: 32 random bytes, base64url without padding.
_MAIL_KEY = re.compile(r"[A-Za-z0-9_-]{43}")
_MAIL_ENV_READ_BYTES = 4096
# One shim CLI call. The broker's wrapper timeout is 30 s by default, and `start`
# also spends up to 15 s on volume creates, so a call gets 6 s: a healthy spool
# answers in well under one.
_SPOOL_CLI_TIMEOUT_SECONDS = 6
_COMPOSE_MAIL_DOMAIN = re.compile(
    r"^[ \t]+bulkEmail__mailgun__domain:[ \t]*(['\"]?)([^'\"\s]+)\1[ \t]*$", re.MULTILINE
)
_COMPOSE_MAIL_FROM = re.compile(
    r"^[ \t]+mail__from:[ \t]*(['\"]?)([^'\"\s]+)\1[ \t]*$", re.MULTILINE
)


class EmailBatchCheckError(RuntimeError):
    """Raised for anything that stops the `email-batches` count from being
    trustworthy. `main` turns every one of these into a refusal -- never a
    guessed count."""


class RefusedOccupancy(ValueError):
    """Raised when the occupancy record, its directory or a key file is not what
    this root process will trust (wrong owner or mode, a link, not a regular
    file, malformed), when a compose file's mail identity is not the demo's own,
    or when a key file the occupancy needs is missing. `main` turns it into a
    nonzero exit; nothing is started or purged on the refused path. The message
    never carries a key."""


class MailSpoolFailed(RuntimeError):
    """Raised when a shim CLI call run inside the spool container fails, times
    out, or answers with something that is not a key. The message names the
    command and the exit status, never what the command printed: `register`
    prints the key."""


def _slot_uid(slot: str) -> int:
    """The slot's own uid, which is also its gid: the compose file runs the
    slot's Ghost as `user: "<uid>:<uid>"`, and the email-batches read drops to
    the same pair. `slot` is one of `SLOT_NAMES` by the time this is called."""
    return UID_BASE + int(slot)


def _data_directory(slot: str) -> Path:
    """The one, slot-derived path to the colour pair's shared SQLite data
    volume -- never a caller-supplied path, and colour-blind on purpose.
    See branchleft_slot.md#_data_directory for the mirrored constant this
    depends on and why one file is shared across both colours.
    """
    return DOCKER_VOLUME_ROOT / _data_volume_name(slot) / "_data"


def _data_volume_name(slot: str) -> str:
    return f"ghost-demo-{_slot_uid(slot)}-data"


# The slug in `ghost-<slug>-content` arrives with each lease, so `reset` reads
# it from the slot's `compose.yml`, not from the slot. The grammar mirrors
# `render-core/src/brand.ts`, duplicated for the same installed-alone reason as
# `UID_BASE`; `ContentVolumeNameTests` is its drift guard. Reasons and the
# residual risk: branchleft_slot.md#content-volume-emptying.
_SLUG_PATTERN = r"[a-z](?:[a-z0-9-]*[a-z0-9])?"
_MAX_SLUG_LENGTH = 63
_CONTENT_VOLUME_KEY = re.compile(rf"  (['\"]?)ghost-({_SLUG_PATTERN})-content\1:[ \t]*")
_COMPOSE_MAX_BYTES = 1024 * 1024
# `remove_volume_contents` stops here rather than recursing to a
# `RecursionError`; no Ghost content tree is anywhere near it.
_MAX_VOLUME_DEPTH = 64


class RefusedVolume(ValueError):
    """Raised when a volume's contents must not be emptied: its directory is
    a symlink or not a directory, a mount point sits inside it, it nests past
    `_MAX_VOLUME_DEPTH`, or the slot's `compose.yml` names two content volumes.
    `main` turns it into a nonzero exit; nothing is removed on the refused path.
    """


def _is_claim_name(name: str) -> bool:
    return name.startswith(CLAIM_PREFIX) and name.endswith(CLAIM_SUFFIX)


class RefusedQuarantine(RefusedVolume):
    """Raised when a content volume's upload quarantine holds a refusal record
    or a sealed-item claim, or cannot be read well enough to rule them out. `reset` refuses, and nothing
    in the slot is changed beyond the unit stops that come before the check."""


_QUARANTINE_HELD = "refused: the slot's upload quarantine holds a refusal record or a sealed-item claim; nothing was emptied"
_QUARANTINE_UNREADABLE = "refused: the slot's upload quarantine cannot be read; nothing was emptied"


def _content_volume_name(compose_text: str) -> str | None:
    """The one content volume the rendered `compose.yml` declares, or None.

    Reads only the top-level `volumes:` block (column-0 `volumes:` up to the
    next column-0 line) for two-space-indented keys, and keeps a key only if
    it is exactly `ghost-<slug>-content` with a legal slug. Anything else --
    the `-data` and `-adapters` volumes, a name holding `/` or `..`, an
    over-long slug -- is not a candidate. Two distinct candidates are
    ambiguous and raise `RefusedVolume` rather than pick one. The text is
    written by the broker, so it is input to a root process.
    """
    names: set[str] = set()
    in_volumes = False
    for line in compose_text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if not line[0].isspace():
            in_volumes = line.rstrip() == "volumes:"
            continue
        if not in_volumes:
            continue
        match = _CONTENT_VOLUME_KEY.fullmatch(line)
        if match and len(match.group(2)) <= _MAX_SLUG_LENGTH:
            names.add(f"ghost-{match.group(2)}-content")
    if len(names) > 1:
        raise RefusedVolume(
            f"refused: the slot's compose.yml declares {len(names)} content volumes "
            f"({', '.join(sorted(names))}); will not guess which one to empty"
        )
    return next(iter(names), None)


def _content_directory(name: str) -> Path:
    """The content volume's data directory, a direct child of
    `DOCKER_VOLUME_ROOT` by construction: `name` has passed
    `_content_volume_name`'s anchored pattern, which has no path separator."""
    return DOCKER_VOLUME_ROOT / name / "_data"


# The upload scanner's quarantine, inside the content volume's `_data`, which
# Ghost mounts as its content directory. A refusal record there keeps the
# refused bytes as evidence, so a reset refuses rather than wipe them.
QUARANTINE_DIR = "quarantine"
# The scanner's temporary file for a record is named after the record, so a
# crash can leave only a name holding this suffix: match on "contains".
REFUSED_SUFFIX = ".refused.json"
# The scanner takes a sealed match's number by creating `sealed-item-<n>.claim`
# before it writes the record, so a crash between the two leaves only the claim.
CLAIM_PREFIX = "sealed-item-"
CLAIM_SUFFIX = ".claim"
_ADAPTERS_VOLUME_KEY = re.compile(rf"  (['\"]?)ghost-({_SLUG_PATTERN})-adapters\1:[ \t]*")
# The broker gives one wrapper call `BROKER_WRAPPER_TIMEOUT_MS` (default 30 s,
# `services/broker/src/config.ts`) and kills it on expiry. `start` spends that
# on up to `_MAX_SLOT_VOLUMES` creates in a row and then `systemctl start`, so
# the creates get 5 s each: 15 s at worst, half the default, and the other half
# is left for the unit. A create on a healthy daemon takes well under a second.
# `test_branchleft_slot.py`'s `VolumeCreateTimeoutBudgetTests` pins the value.
_VOLUME_CREATE_TIMEOUT_SECONDS = 5
_MAX_SLOT_VOLUMES = 3
# What of docker's stderr rides in the error message: one line, printable ASCII,
# cut here. Reasons: branchleft_slot.md#start-creates-the-slots-volumes.
_DOCKER_STDERR_MAX_CHARS = 300


class VolumeCreateFailed(RuntimeError):
    """Raised when `docker volume create` fails or times out. The message is
    one line and carries docker's own stderr, so the broker's log says why."""


def _stderr_one_line(raw: bytes | str | None) -> str:
    """A child's stderr as one log-safe line: whitespace runs (newlines
    included) collapsed to one space, anything outside printable ASCII written
    as `?`, cut at `_DOCKER_STDERR_MAX_CHARS`. Empty when there was none."""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else (raw or "")
    flat = re.sub(r"[^\x20-\x7e]", "?", " ".join(text.split()))
    if len(flat) > _DOCKER_STDERR_MAX_CHARS:
        return flat[:_DOCKER_STDERR_MAX_CHARS] + "..."
    return flat


def _volume_create_failure(name: str, what: str, stderr: bytes | str | None) -> VolumeCreateFailed:
    reason = _stderr_one_line(stderr)
    suffix = f": {reason}" if reason else ""
    return VolumeCreateFailed(f"docker volume create {name} {what}{suffix}")


def _slot_volume_names(slot: str, compose_text: str) -> list[str]:
    """The external volumes `start` creates for `slot`, sorted, from the
    rendered `compose.yml`: this slot's own data volume, and the one content
    and one adapters volume with a legal slug. Read from the top-level
    `volumes:` block only. Any other key -- another slot's data volume, the
    mail spool, a name holding `/` or `..` -- is never named, and two distinct
    content or two distinct adapters volumes raise `RefusedVolume` rather than
    pick one. The text is written by the broker, so it is input to a root
    process that runs `docker volume create` on every name returned.
    Reasons: branchleft_slot.md#start-creates-the-slots-volumes.
    """
    data_key = _data_volume_name(slot)
    data_keys = (f"  {data_key}:", f"  '{data_key}':", f'  "{data_key}":')
    content: set[str] = set()
    adapters: set[str] = set()
    data: set[str] = set()
    in_volumes = False
    for line in compose_text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if not line[0].isspace():
            in_volumes = line.rstrip() == "volumes:"
            continue
        if not in_volumes:
            continue
        if line.rstrip() in data_keys:
            data.add(data_key)
            continue
        for pattern, found, kind in (
            (_CONTENT_VOLUME_KEY, content, "content"),
            (_ADAPTERS_VOLUME_KEY, adapters, "adapters"),
        ):
            match = pattern.fullmatch(line)
            if match and len(match.group(2)) <= _MAX_SLUG_LENGTH:
                found.add(f"ghost-{match.group(2)}-{kind}")
    for found, kind in ((content, "content"), (adapters, "adapters")):
        if len(found) > 1:
            raise RefusedVolume(
                f"refused: the slot's compose.yml declares {len(found)} {kind} volumes "
                f"({', '.join(sorted(found))}); will not guess which one to create"
            )
    return sorted(content | adapters | data)


def _empty_directory_by_fd(dir_fd: int, dev: int, depth: int) -> None:
    """Removes everything inside the directory open as `dir_fd`, never
    following a link. Every name is resolved relative to a directory
    descriptor, so a path component swapped for a symlink after the listing
    is met with `O_NOFOLLOW` rather than followed. A tenant's container
    writes into these volumes, so that race is the one to expect.
    """
    if depth > _MAX_VOLUME_DEPTH:
        raise RefusedVolume(f"refused: volume nests deeper than {_MAX_VOLUME_DEPTH} directories")
    with os.scandir(dir_fd) as scan:
        entries = [(entry.name, entry.is_dir(follow_symlinks=False)) for entry in scan]
    for name, is_dir in entries:
        if is_dir:
            try:
                child_fd = os.open(
                    name, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=dir_fd
                )
            except FileNotFoundError:
                continue
            except OSError as exc:
                if exc.errno not in (errno.ELOOP, errno.ENOTDIR):
                    raise
                # Swapped for a link or file since the listing: remove it as one.
                os.unlink(name, dir_fd=dir_fd)
                continue
            try:
                if os.fstat(child_fd).st_dev != dev:
                    raise RefusedVolume(
                        "refused: a mount point sits inside the volume; will not cross it"
                    )
                _empty_directory_by_fd(child_fd, dev, depth + 1)
            finally:
                os.close(child_fd)
            os.rmdir(name, dir_fd=dir_fd)
        else:
            try:
                os.unlink(name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass


# The one query this module ever runs for `email-batches`, a literal
# string -- `slot` selects which SQLite file to open, never anything
# interpolated into the SQL text itself.
_SUBMITTING_COUNT_QUERY = "SELECT COUNT(*) FROM email_batches WHERE status = 'submitting'"

# The wall-clock bound `count_submitting_email_batches` enforces on its own
# privileged child (see `_read_submitting_count_as_uid`) -- a hard kill from
# the still-root parent, not a hope that `O_NONBLOCK` alone rules out every
# way an open() or a query could wedge.
_READ_TIMEOUT_SECONDS = 5.0


def _validated_db_path(slot: str) -> Path:
    """Selects the slot's one candidate `*.db` name -- by name only, never
    resolved and never opened here. A symlink or a FIFO matching the
    pattern is still exactly one candidate at this point; the security
    checks happen once it is actually opened (`_open_slot_db_no_follow`),
    never here, so this function alone cannot be the thing that decides a
    malicious entry is safe.
    """
    data_dir = _data_directory(slot)
    if not data_dir.is_dir():
        raise EmailBatchCheckError(f'slot "{slot}"\'s data directory does not exist: {data_dir}')

    candidates = sorted(data_dir.glob("*.db"))
    if len(candidates) != 1:
        raise EmailBatchCheckError(
            f'slot "{slot}"\'s data directory has {len(candidates)} "*.db" files '
            f"(expected exactly one): {data_dir}"
        )
    return candidates[0]


def _open_slot_db_no_follow(path: Path, expected_uid: int) -> int:
    """Opens `path` read-only, refusing anything but a plain regular file
    owned by `expected_uid` -- and never the file a second lookup might
    resolve to. A first-open pre-screen only, not a binding guarantee for
    the sqlite open that follows; the privilege drop is what actually
    holds the boundary. See
    branchleft_slot.md#_open_slot_db_no_follow for the full reasoning.

    Returns an open fd the caller owns and must close.
    """
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise EmailBatchCheckError(f"failed to open {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise EmailBatchCheckError(
                f"{path} is not a regular file -- refusing to read it (st_mode={oct(st.st_mode)})"
            )
        if st.st_uid != expected_uid:
            raise EmailBatchCheckError(
                f"{path} is owned by uid {st.st_uid}, expected the slot's own uid {expected_uid} "
                "-- refusing to read a file the slot does not own"
            )
    except EmailBatchCheckError:
        os.close(fd)
        raise
    return fd


def _count_submitting_from_fd(fd: int, path_for_errors: Path) -> int:
    """Runs `_SUBMITTING_COUNT_QUERY` via `fd`'s own `/dev/fd/<n>` path --
    not a guarantee that sqlite reads exactly the descriptor
    `_open_slot_db_no_follow` already validated, since sqlite's own unix
    VFS canonicalises that path back to a name and reopens it. See
    branchleft_slot.md#_count_submitting_from_fd for why a rename raced
    against this call can still change what sqlite reads.
    """
    uri = f"file:/dev/fd/{fd}?mode=ro"
    try:
        connection = sqlite3.connect(uri, uri=True, timeout=5)
    except (sqlite3.Error, OSError, ValueError) as exc:
        raise EmailBatchCheckError(f"failed to open {path_for_errors} read-only: {exc}") from exc
    try:
        row = connection.execute(_SUBMITTING_COUNT_QUERY).fetchone()
    except sqlite3.Error as exc:
        raise EmailBatchCheckError(
            f"the submitting-count query failed against {path_for_errors}: {exc}"
        ) from exc
    finally:
        connection.close()

    if row is None or len(row) != 1 or not isinstance(row[0], int) or row[0] < 0:
        raise EmailBatchCheckError(f"the submitting-count query returned an unexpected row: {row!r}")
    return row[0]


def _read_submitting_count(slot: str, expected_uid: int) -> int:
    """The core, privilege-agnostic check: select the one candidate path by
    name, open it refusing anything but a regular file owned by
    `expected_uid`, then run the one fixed count query. Safe to call
    directly only when the caller already runs as `expected_uid`; see
    branchleft_slot.md#_read_submitting_count for why the privilege-dropped
    caller is what actually keeps a race confined to the slot's own rights.
    """
    path = _validated_db_path(slot)
    fd = _open_slot_db_no_follow(path, expected_uid)
    try:
        return _count_submitting_from_fd(fd, path)
    finally:
        os.close(fd)


def _read_submitting_count_as_uid(slot: str, uid: int) -> int:
    """Runs `_read_submitting_count` in a forked child that has dropped to
    `uid`/`gid` before touching anything the tenant's container wrote --
    the binding control, not `_open_slot_db_no_follow`'s own checks. The
    still-privileged parent enforces `_READ_TIMEOUT_SECONDS` and verifies
    the child's reported uid before trusting its count. See
    branchleft_slot.md#_read_submitting_count_as_uid for the full
    reasoning.
    """
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read_fd)
        try:
            os.setgroups([])
            os.setgid(uid)
            os.setuid(uid)
            count = _read_submitting_count(slot, uid)
            os.write(write_fd, f"OK {count} {os.getuid()}".encode())
        except Exception as exc:  # noqa: BLE001 -- reported to the parent, never raised here
            os.write(write_fd, f"ERR {exc}".encode())
        finally:
            os.close(write_fd)
        os._exit(0)

    os.close(write_fd)
    timed_out = False
    chunks: list[bytes] = []
    deadline = time.monotonic() + _READ_TIMEOUT_SECONDS
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            ready, _, _ = select.select([read_fd], [], [], remaining)
            if not ready:
                continue
            chunk = os.read(read_fd, 4096)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        os.close(read_fd)
        if timed_out:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        os.waitpid(pid, 0)

    if timed_out:
        raise EmailBatchCheckError(
            f'slot "{slot}"\'s privileged read timed out after {_READ_TIMEOUT_SECONDS}s'
        )

    result = b"".join(chunks).decode(errors="replace")
    if result.startswith("OK "):
        try:
            count_text, reported_uid_text = result[3:].rsplit(" ", 1)
            count, reported_uid = int(count_text), int(reported_uid_text)
        except ValueError as exc:
            raise EmailBatchCheckError(f"child reported malformed success output: {result!r}") from exc
        if reported_uid != uid:
            raise EmailBatchCheckError(
                f'slot "{slot}"\'s privileged child reported running as uid {reported_uid}, '
                f"expected {uid} -- refusing to trust a count read at the wrong privilege"
            )
        return count

    message = result[4:] if result.startswith("ERR ") else result
    raise EmailBatchCheckError(f'slot "{slot}"\'s privileged read failed: {message}')


def count_submitting_email_batches(slot: str) -> int:
    """`_read_submitting_count`, run as the slot's own uid/gid
    (`UID_BASE + int(slot)`) rather than as root whenever this process
    started as root (production, via sudo) -- see
    `_read_submitting_count_as_uid`'s own doc comment for the fork, the
    privilege drop and the uid the parent verifies back. Runs directly,
    with no fork, when this process is not already root: there is no
    privilege to drop, and every test in this module exercises this
    branch, since a test process is never root.
    """
    uid = UID_BASE + int(slot)
    if os.getuid() != 0:
        return _read_submitting_count(slot, uid)
    return _read_submitting_count_as_uid(slot, uid)


# Duplicated from `demo_sidecar.py` (this file runs alone); a test fails if
# either copy drifts.
COMPOSE_PROJECT_LABEL = "com.docker.compose.project"
_CONTAINER_ID = re.compile(r"[0-9a-f]{12,64}")
_GHOST_LIST_TIMEOUT_SECONDS = 60
# Over the containers' own 60 s grace period.
_GHOST_STOP_TIMEOUT_SECONDS = 75


class GhostStillRunning(RuntimeError):
    """A reset found a container of the slot it could not show was stopped."""


def _slot_compose_projects(slot: str) -> tuple[str, ...]:
    """The Compose project names a slot's containers can run under."""
    return (f"demo-{slot}", f"slot-{slot}")


class InvalidInvocation(ValueError):
    """Raised for anything that is not exactly one of the enumerated shapes.

    Every message names what was refused and why, but never re-describes
    the input as anything other than exactly the argv it was -- there is no
    step in this module that would let a message imply a split or a join
    happened, because none ever does.
    """


class RefusedImage(ValueError):
    """Raised by `RealSlotOps.load_image` when the file at `IMAGE_LOAD_PATH`
    fails its root-side verification at the moment this process opens it, or
    when what `docker load` made of it is not one unnamed image whose own id
    can be tagged -- a distinct failure from `InvalidInvocation`, which is
    about argv shape and never looks at the filesystem. `parse_invocation`
    accepting `load` says only that the *argument* was the one legal literal;
    this is what says the *file* behind it, right now, was not what `load`
    may load.
    """


@dataclass(frozen=True)
class ResetInvocation:
    slot: str


@dataclass(frozen=True)
class ColourInvocation:
    slot: str
    colour: str
    verb: str


@dataclass(frozen=True)
class LoadInvocation:
    """No fields: unlike every other invocation, `load`'s one legal argument
    is a single unchanging literal (`IMAGE_LOAD_PATH`), not a value that
    varies across calls -- there is nothing here for a field to carry.
    """


Invocation = Union[ResetInvocation, ColourInvocation, LoadInvocation]


def parse_invocation(argv: Sequence[str]) -> Invocation:
    """The one function that decides whether argv is legal.

    Checks length first, then membership of each element in its own closed
    set, always -- never `.split()`, `.join()` or any string formatting on
    argv before comparing it. See branchleft_slot.md#parse_invocation for
    why that absence is the property under test, and how the `load` verb's
    single-literal argument gets the identical scrutiny.
    """
    if len(argv) == 2:
        first, second = argv
        if first == LOAD:
            if second == IMAGE_LOAD_PATH:
                return LoadInvocation()
            raise InvalidInvocation(
                f"refused: {list(argv)!r} is not the exact two-argument load form "
                f"({LOAD!r} {IMAGE_LOAD_PATH!r})"
            )
        if first in SLOT_NAMES and second == RESET:
            return ResetInvocation(slot=first)
        raise InvalidInvocation(
            f"refused: {list(argv)!r} is not the exact two-argument reset form "
            f"(<enumerated slot> {RESET!r}) or the exact two-argument load form "
            f"({LOAD!r} {IMAGE_LOAD_PATH!r})"
        )
    if len(argv) == 3:
        slot, colour, verb = argv
        if slot in SLOT_NAMES and colour in COLOURS and verb in (*VERBS, *READ_VERBS):
            return ColourInvocation(slot=slot, colour=colour, verb=verb)
        allowed_verbs = (*VERBS, *READ_VERBS)
        raise InvalidInvocation(
            f"refused: {list(argv)!r} is not an enumerated colour invocation "
            f"(<enumerated slot> {{{'|'.join(COLOURS)}}} {{{'|'.join(allowed_verbs)}}})"
        )
    raise InvalidInvocation(
        f"refused: expected exactly 2 or 3 arguments, got {len(argv)}: {list(argv)!r} -- "
        "a single argument holding a space is not two arguments, however sudo counted it"
    )


class SlotOps(Protocol):
    def systemctl(self, action: str, unit: str) -> None: ...
    def unit_is_stopped(self, unit: str) -> bool: ...
    def stop_slot_ghosts(self, slot: str) -> None: ...
    def ensure_slot_volumes(self, slot_dir: str, slot: str) -> None: ...
    def read_slot_file(self, slot_dir: str, name: str) -> str | None: ...
    def write_run_copy(self, slot: str, compose_text: str, image_line: str) -> str: ...
    def read_content_volume_name(self, slot_dir: str) -> str | None: ...
    def refuse_if_evidence_held(self, volume_dir: str) -> None: ...
    def remove_volume_contents(self, volume_dir: str) -> None: ...
    def remove_dir_contents(self, path: str) -> None: ...
    def remove_file_if_present(self, path: str) -> None: ...
    def recreate_empty_dir(self, path: str) -> None: ...
    def load_image(self, path: str) -> None: ...
    def read_occupancy(self, slot: str) -> str | None: ...
    def write_occupancy(self, slot: str, occupancy_id: str) -> None: ...
    def delete_occupancy(self, slot: str) -> None: ...
    def mail_local_part(self, slot_dir: str, slot: str) -> str | None: ...
    def register_mail_credential(
        self, slot: str, occupancy_id: str, local_part: str | None
    ) -> str: ...
    def mail_env_present(self, slot: str, colour: str) -> bool: ...
    def write_mail_env(self, slot: str, colour: str, key: str) -> None: ...
    def purge_occupancy_mail(self, slot: str, occupancy_id: str) -> None: ...


def _stream_checked_bytes_into_docker_load(fd: int, expected_bytes: int) -> bytes:
    """Runs `docker load` under `timeout` in its own session and feeds it
    the first `expected_bytes` bytes of `fd`, then reports how it ended and
    returns what it printed (at most `IMAGE_LOAD_OUTPUT_MAX_BYTES`).

    Raises:
        RuntimeError: `fd` ended early, or docker exited 0 before reading it all.
        subprocess.TimeoutExpired: docker ran out `IMAGE_LOAD_TIMEOUT_SECONDS`.
        subprocess.CalledProcessError: docker exited non-zero.
        OSError: reading `fd` or starting the process failed.
    """
    timeout_seconds = IMAGE_LOAD_TIMEOUT_SECONDS
    started = time.monotonic()
    proc = subprocess.Popen(
        ["timeout", "--signal=KILL", str(timeout_seconds), *_IMAGE_LOAD_COMMAND],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        start_new_session=True,
    )
    stdin = cast(IO[bytes], proc.stdin)
    stdout = cast(IO[bytes], proc.stdout)
    try:
        pipe_broke = _write_checked_bytes(proc, stdin.fileno(), fd, expected_bytes)
        if not pipe_broke:
            stdin.close()
        returncode = proc.wait()
    except BaseException:
        if proc.returncode is None:
            _kill_process_group_and_reap(proc)
        stdout.close()
        raise
    finally:
        stdin.close()
    try:
        if returncode == 0 and pipe_broke:
            raise RuntimeError("docker load exited 0 without reading the whole archive")
        _raise_for_docker_exit(returncode, time.monotonic() - started, timeout_seconds)
        return stdout.read(IMAGE_LOAD_OUTPUT_MAX_BYTES)
    finally:
        stdout.close()


def _loaded_image_id(printed: bytes) -> str:
    """The one id `docker load` reported, or `RefusedImage`. An image saved by
    its digest loads unnamed and is reported as exactly one `Loaded image ID:`
    line; a named image, several images, or anything else is not what the
    signed push sends and is never tagged.
    """
    try:
        lines = [line.strip() for line in printed.decode("utf-8").splitlines() if line.strip()]
    except UnicodeDecodeError as exc:
        raise RefusedImage("refused: docker load printed something that is not text") from exc
    matches = [_LOADED_ID_LINE.fullmatch(line) for line in lines]
    if len(lines) != 1 or matches[0] is None:
        raise RefusedImage(
            f"refused: docker load did not report exactly one unnamed image id "
            f"({len(lines)} lines, first {lines[0][:80]!r})"
            if lines
            else "refused: docker load did not report an image id"
        )
    return matches[0].group(1)


def _read_root_owned_text(path: str, limit: int) -> str | None:
    """The text of the host file at `path`, or None when it cannot be believed.

    Opened `O_NOFOLLOW | O_NONBLOCK`, `fstat`ed on the open descriptor, and only
    a regular file owned by `SIDECAR_IMAGE_ENV_OWNER_UID` (root) and writable by
    neither group nor others is believed. At most `limit` bytes are read; a
    longer file, a file that is not UTF-8, or any error answers None. The
    callers, the sidecar's and the gate's pin files and the spool's Compose
    file, are all written by the host's own root-run roles, never by the broker.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != SIDECAR_IMAGE_ENV_OWNER_UID
            or info.st_mode & 0o022
        ):
            return None
        data = os.read(fd, limit + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    if len(data) > limit:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _pinned_sidecar_id(path: str) -> str | None:
    """The digest the host pins for the drain sidecar, or None.

    Reads `path` (always `SIDECAR_IMAGE_ENV_PATH`) with `_read_root_owned_text`,
    at most `_SIDECAR_IMAGE_ENV_READ_BYTES` of it. Its
    one line must be exactly `DEMO_SIDECAR_IMAGE=SIDECAR_IMAGE_NAME@sha256:<64
    lowercase hex>`. A missing file, or any other shape, answers None: the
    image is then tagged as a slot image, as it was before this pin existed,
    and the colour unit refuses to start without a resolvable sidecar.
    """
    text = _read_root_owned_text(path, _SIDECAR_IMAGE_ENV_READ_BYTES)
    if text is None:
        return None
    match = _SIDECAR_PIN_LINE.fullmatch(text.removesuffix("\n"))
    return match.group(1) if match else None


def _pinned_gate_id(path: str) -> str | None:
    """The digest the host pins for the demo gate, or None.

    The sidecar's rules exactly (`_pinned_sidecar_id`), for `path` (always
    `GATE_IMAGE_ENV_PATH`): a root-owned regular file, writable by neither
    group nor others, whose one line is exactly
    `DEMO_GATE_IMAGE=GATE_IMAGE_NAME@sha256:<64 lowercase hex>`. Anything
    else answers None, and the image is not named after the gate.
    """
    text = _read_root_owned_text(path, _SIDECAR_IMAGE_ENV_READ_BYTES)
    if text is None:
        return None
    match = _GATE_PIN_LINE.fullmatch(text.removesuffix("\n"))
    return match.group(1) if match else None


def _pinned_edge_id(path: str, taken: frozenset[str]) -> str | None:
    """The digest the host pins for the front door, or None.

    The gate's rules exactly (`_pinned_gate_id`), for `path` (always
    `EDGE_IMAGE_ENV_PATH`): its one line must be exactly
    `DEMO_EDGE_IMAGE=EDGE_IMAGE_NAME@sha256:<64 lowercase hex>`. A digest in
    `taken`, the digest another pin file names, is refused: answers None.
    """
    text = _read_root_owned_text(path, _SIDECAR_IMAGE_ENV_READ_BYTES)
    if text is None:
        return None
    match = _EDGE_PIN_LINE.fullmatch(text.removesuffix("\n"))
    if match is None or match.group(1) in taken:
        return None
    return match.group(1)


def _pinned_digests_of_other_names() -> frozenset[str]:
    """The digests the sidecar, the gate and the spool pin, as the other names see them."""
    spool = _pinned_spool_image(SPOOL_COMPOSE_PATH)
    digests: set[str | None] = {
        _pinned_sidecar_id(SIDECAR_IMAGE_ENV_PATH),
        _pinned_gate_id(GATE_IMAGE_ENV_PATH),
        spool.digest if spool is not None else None,
    }
    return frozenset(digest for digest in digests if digest is not None)


@dataclass(frozen=True)
class PinnedSpoolImage:
    """The one image the spool's Compose file names: `reference` as written
    (`name[:tag]@sha256:<digest>`, quotes removed) and its `digest`."""

    reference: str
    digest: str


def _pinned_spool_image(path: str) -> PinnedSpoolImage | None:
    """The image the host's spool Compose file pins, or None.

    Reads `path` (always `SPOOL_COMPOSE_PATH`) with `_read_root_owned_text`. The
    file must hold exactly one `image:` line and it must be `SPOOL_IMAGE_NAME`,
    optionally with a plain tag, by a sha256 digest. Anything else, a missing
    file included, answers None, and a loaded image is then not the spool's.
    """
    text = _read_root_owned_text(path, _SPOOL_COMPOSE_READ_BYTES)
    if text is None:
        return None
    lines = _SPOOL_IMAGE_LINE.findall(text)
    if len(lines) != 1:
        return None
    quoted = _QUOTED.fullmatch(lines[0])
    reference = quoted.group(2) if quoted else lines[0]
    match = _SPOOL_IMAGE_REFERENCE.fullmatch(reference)
    return PinnedSpoolImage(reference, match.group(1)) if match else None


def _name_for_loaded_image(image_id: str) -> str:
    """The name a loaded image is given: the sidecar's when its id is the
    digest the host pins for the sidecar, the gate's when its id is the digest
    the host pins for the gate, the spool's when its id is the digest the
    host's spool Compose file pins, the front door's when its id is the digest
    the host pins for the front door, the slot image's otherwise."""
    if _pinned_sidecar_id(SIDECAR_IMAGE_ENV_PATH) == image_id:
        return SIDECAR_IMAGE_NAME
    if _pinned_gate_id(GATE_IMAGE_ENV_PATH) == image_id:
        return GATE_IMAGE_NAME
    spool = _pinned_spool_image(SPOOL_COMPOSE_PATH)
    if spool is not None and spool.digest == image_id:
        return SPOOL_IMAGE_NAME
    if _pinned_edge_id(EDGE_IMAGE_ENV_PATH, _pinned_digests_of_other_names()) == image_id:
        return EDGE_IMAGE_NAME
    return SLOT_IMAGE_NAME


def _tag_loaded_image(image_id: str) -> str:
    """Gives the image `image_id` the name `_name_for_loaded_image` chooses
    (`SIDECAR_IMAGE_NAME` for the pinned sidecar, `GATE_IMAGE_NAME` for the
    pinned gate, `SPOOL_IMAGE_NAME` for the pinned spool, `SLOT_IMAGE_NAME`
    otherwise),
    as a tag of its own digest, so `<name>@<image_id>` resolves, and returns
    that tag. Only an image whose own id, as the engine reports it now, IS
    `image_id` is tagged. A tag per digest, never a shared one, so a later
    load cannot take the name away from an image an earlier one left running.
    The tag is local: no registry is contacted.

    Raises:
        RefusedImage: the engine's own id for it is another value.
        subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError:
            the engine could not answer or tag.
    """
    shown = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", image_id],
        check=True,
        capture_output=True,
        text=True,
        timeout=IMAGE_INSPECT_TIMEOUT_SECONDS,
    ).stdout.strip()
    if shown != image_id:
        raise RefusedImage(f"refused: the image loaded as {image_id} reports its own id as {shown[:80]!r}")
    tag = f"{_name_for_loaded_image(image_id)}:{image_id.replace(':', '-')}"
    subprocess.run(
        ["docker", "tag", image_id, tag],
        check=True,
        timeout=IMAGE_INSPECT_TIMEOUT_SECONDS,
    )
    return tag


class SpoolRestartFailed(RuntimeError):
    """The spool's unit did not come back on the image its Compose file pins.
    The pin file has been put back as it was."""


def _write_spool_pin(line: str) -> None:
    """Writes `line` as the whole of `SPOOL_IMAGE_ENV_PATH`, atomically: a new
    file made exclusively beside it (root, `0600`, as the role creates it),
    flushed, then renamed over it. A reader sees the old file or the new one."""
    temporary = f"{SPOOL_IMAGE_ENV_PATH}.new"
    try:
        os.unlink(temporary)
    except FileNotFoundError:
        pass
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        _write_all(fd, line.encode("ascii"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporary, SPOOL_IMAGE_ENV_PATH)


def _read_spool_pin() -> str | None:
    try:
        with open(SPOOL_IMAGE_ENV_PATH, "r", encoding="ascii") as handle:
            return handle.read()
    except FileNotFoundError:
        return None


def _restore_spool_pin(previous: str | None) -> None:
    if previous is None:
        try:
            os.unlink(SPOOL_IMAGE_ENV_PATH)
        except FileNotFoundError:
            pass
    else:
        _write_spool_pin(previous)


def _adopt_pinned_spool_image(image_id: str) -> None:
    """Puts the spool on the image just loaded and tagged under its name.

    Checks first that the reference the Compose file pins resolves, by
    `docker image inspect`, to an image whose own id is `image_id`: a classic
    image store, or any other mismatch, stops here with the pin file untouched.
    Then writes `IMAGE=<reference>` to `SPOOL_IMAGE_ENV_PATH` and restarts
    `SPOOL_UNIT`, which Compose answers by recreating the container on the new
    image (the override takes the image from that file, and never pulls). If
    the restart fails the pin file is put back as it was and `SpoolRestartFailed`
    is raised, as `branchleft-deploy` does for the stacks it owns.

    Raises:
        RefusedImage: the pinned reference does not resolve to the loaded image.
        SpoolRestartFailed: the unit did not restart.
        subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError:
            the engine could not answer.
    """
    pinned = _pinned_spool_image(SPOOL_COMPOSE_PATH)
    if pinned is None or pinned.digest != image_id:
        raise RefusedImage(
            f"refused: the spool's Compose file no longer pins the loaded image {image_id[:19]}"
        )
    shown = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", pinned.reference],
        check=False,
        capture_output=True,
        text=True,
        timeout=IMAGE_INSPECT_TIMEOUT_SECONDS,
    )
    if shown.returncode != 0 or shown.stdout.strip() != image_id:
        raise RefusedImage(
            f"refused: {pinned.reference} does not resolve to the loaded image {image_id[:19]}; "
            "the spool's pin file was not changed"
        )
    previous = _read_spool_pin()
    _write_spool_pin(f"IMAGE={pinned.reference}\n")
    try:
        subprocess.run(
            ["systemctl", "restart", SPOOL_UNIT],
            check=True,
            timeout=SPOOL_RESTART_TIMEOUT_SECONDS,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
        _restore_spool_pin(previous)
        raise SpoolRestartFailed(
            f"{SPOOL_UNIT} did not restart on {pinned.reference} ({exc}); "
            f"{SPOOL_IMAGE_ENV_PATH} was put back as it was"
        ) from exc


def _write_checked_bytes(
    proc: subprocess.Popen[bytes], stdin_fd: int, fd: int, expected_bytes: int
) -> bool:
    """Writes `expected_bytes` bytes of `fd`, read from offset 0, to the
    stdin of `proc` (`stdin_fd`). Returns whether docker closed the pipe first. A file
    that ends early kills docker's group before stdin is closed, so docker
    never sees a clean end-of-file for a truncated archive.

    Raises:
        RuntimeError: `fd` ended before `expected_bytes` bytes were read.
        OSError: reading `fd` failed.
    """
    offset = 0
    while offset < expected_bytes:
        chunk = os.pread(fd, min(IMAGE_LOAD_CHUNK_BYTES, expected_bytes - offset), offset)
        if not chunk:
            _kill_process_group_and_reap(proc)
            raise RuntimeError(
                f"image file ended after {offset} of {expected_bytes} expected bytes"
            )
        try:
            _write_all(stdin_fd, chunk)
        except BrokenPipeError:
            return True
        offset += len(chunk)
    return False


def _write_all(descriptor: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(descriptor, view) :]


def _kill_process_group_and_reap(proc: subprocess.Popen[bytes]) -> None:
    os.killpg(proc.pid, signal.SIGKILL)
    proc.wait()


def _raise_for_docker_exit(returncode: int, elapsed_seconds: float, timeout_seconds: int) -> None:
    """A timeout status alone is not proof of a timeout -- docker can exit
    124 itself -- so it counts only once the deadline had nearly passed.

    Raises:
        subprocess.TimeoutExpired: a timeout status after the deadline.
        subprocess.CalledProcessError: any other non-zero status.
    """
    if returncode == 0:
        return
    if returncode in _IMAGE_LOAD_TIMEOUT_STATUSES and elapsed_seconds >= timeout_seconds - 1:
        raise subprocess.TimeoutExpired(_IMAGE_LOAD_COMMAND, timeout_seconds)
    raise subprocess.CalledProcessError(returncode, _IMAGE_LOAD_COMMAND)


def _mint_occupancy_id() -> str:
    """A random occupancy id in the shim's lease id shape: 26 Crockford
    characters, the first at most 7 so it is also a valid ULID."""
    return secrets.choice(_CROCKFORD[:8]) + "".join(secrets.choice(_CROCKFORD) for _ in range(25))


def _mail_credential_domain(slot: str) -> str:
    """The slot's credential domain, `slot-<uid>.<DEMO_MAIL_DOMAIN>`: the user
    name and Mailgun domain render-core gives the slot's Ghost, and the key of
    the slot's one row in the spool."""
    return f"slot-{_slot_uid(slot)}.{DEMO_MAIL_DOMAIN}"


def _slot_local_part(slot: str) -> str:
    """The only From local part a slot may send as: its own folder name,
    `demo-<slot>`, which is the `localPart` the broker's demo descriptor gives
    the slot. At the bare demo domain, any other local part (postmaster@,
    abuse@, another slot's name) would be a From on the domain itself."""
    return f"demo-{slot}"


def _mail_local_part(compose_text: str, slot: str) -> str | None:
    """The From local part the slot's `compose.yml` sends as, or None when it
    names none. The text is written by the broker, so it is input to a root
    process: the credential domain it names must be the slot's own, and the
    From address must be the slot's own local part (`_slot_local_part`) at
    `DEMO_MAIL_DOMAIN`, or this raises `RefusedOccupancy` rather than register
    anything. Two different values for either (the file renders both colours)
    are refused too."""
    expected = _mail_credential_domain(slot)
    domains = {match.group(2) for match in _COMPOSE_MAIL_DOMAIN.finditer(compose_text)}
    if ("bulkEmail__mailgun__domain:" in compose_text) != bool(domains):
        raise RefusedOccupancy("refused: the slot's compose.yml names its mail credential domain in a form this wrapper does not read")
    if domains and domains != {expected}:
        raise RefusedOccupancy(
            f"refused: the slot's compose.yml names the mail credential domain "
            f"{sorted(domains)!r}, not {expected!r}"
        )
    senders = {match.group(2) for match in _COMPOSE_MAIL_FROM.finditer(compose_text)}
    if ("mail__from:" in compose_text) != bool(senders):
        raise RefusedOccupancy("refused: the slot's compose.yml names its mail From address in a form this wrapper does not read")
    if not senders:
        return None
    if len(senders) > 1:
        raise RefusedOccupancy("refused: the slot's compose.yml names more than one mail From address")
    local, _, domain = next(iter(senders)).partition("@")
    if domain != DEMO_MAIL_DOMAIN or local != _slot_local_part(slot):
        raise RefusedOccupancy(
            f"refused: the slot's compose.yml sends mail as an address that is not "
            f"the slot's own local part {_slot_local_part(slot)!r} at {DEMO_MAIL_DOMAIN!r}"
        )
    return local


def _require_private_file(info: os.stat_result, what: str) -> None:
    """Raises `RefusedOccupancy` unless `info` (an `fstat` of the open file) is a
    regular file with one link, owned by `OCCUPANCY_OWNER_UID`, mode exactly
    `OCCUPANCY_FILE_MODE`. Read on the descriptor, so a swap after the open
    changes nothing this process believes."""
    if not stat.S_ISREG(info.st_mode):
        raise RefusedOccupancy(f"refused: {what} is not a regular file")
    if info.st_uid != OCCUPANCY_OWNER_UID:
        raise RefusedOccupancy(
            f"refused: {what} is owned by uid {info.st_uid}, not uid {OCCUPANCY_OWNER_UID}"
        )
    if stat.S_IMODE(info.st_mode) != OCCUPANCY_FILE_MODE:
        raise RefusedOccupancy(
            f"refused: {what} has mode {stat.S_IMODE(info.st_mode):04o}, not {OCCUPANCY_FILE_MODE:04o}"
        )
    if info.st_nlink != 1:
        raise RefusedOccupancy(f"refused: {what} has {info.st_nlink} links")


def _open_private_file(directory_fd: int | None, path: str, what: str) -> int | None:
    """Opens `path` (a name under `directory_fd`, or a full path when that is
    None) read-only, `O_NOFOLLOW | O_NONBLOCK`, and returns the descriptor
    after `_require_private_file` accepts it. None when there is no such file.
    A link is refused, never followed."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise RefusedOccupancy(f"refused: {what} is a link") from exc
        raise
    try:
        _require_private_file(os.fstat(fd), what)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_occupancy_dir(create: bool) -> int | None:
    """`OCCUPANCY_DIR` opened `O_NOFOLLOW | O_DIRECTORY`, or None when it does not
    exist (and `create` is false). It must be owned by `OCCUPANCY_OWNER_UID` and
    writable by neither group nor others, or `RefusedOccupancy`."""
    if create:
        os.makedirs(OCCUPANCY_DIR, mode=OCCUPANCY_DIR_MODE, exist_ok=True)
    try:
        fd = os.open(OCCUPANCY_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise RefusedOccupancy(f"refused: {OCCUPANCY_DIR} is a link or not a directory") from exc
        raise
    info = os.fstat(fd)
    if info.st_uid != OCCUPANCY_OWNER_UID or info.st_mode & 0o022:
        os.close(fd)
        raise RefusedOccupancy(
            f"refused: {OCCUPANCY_DIR} must be owned by uid {OCCUPANCY_OWNER_UID} "
            "and writable by no one else"
        )
    return fd


def _spool_cli_argv(*args: str) -> list[str]:
    """The argv that runs the shim's own CLI inside the running spool container:
    every element a literal or a validated value, never a key and never a shell
    string. The compose file is the root-owned one `SPOOL_COMPOSE_PATH` names,
    with its own environment file so the drain token it requires resolves."""
    return [
        "docker", "compose", "-f", SPOOL_COMPOSE_PATH, "--env-file", SPOOL_ENV_PATH,
        "exec", "-T", SPOOL_SERVICE, "node", "dist/cli.js", *args,
    ]


def _run_spool_cli(*args: str) -> subprocess.CompletedProcess[str]:
    """Runs one shim CLI call and returns it, output captured and never echoed.
    A non-zero exit or a timeout raises `MailSpoolFailed` naming the shim
    command (`args[0]`) and the status only: what it printed may be a key."""
    command = args[0]
    try:
        done = subprocess.run(
            _spool_cli_argv(*args),
            check=False,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=_SPOOL_CLI_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        raise MailSpoolFailed(
            f"the spool's {command} timed out after {_SPOOL_CLI_TIMEOUT_SECONDS}s"
        ) from None
    except OSError as exc:
        raise MailSpoolFailed(f"the spool's {command} could not run: {exc.strerror}") from None
    if done.returncode != 0:
        raise MailSpoolFailed(f"the spool's {command} exited {done.returncode}")
    return done


class RealSlotOps:
    """The only implementation this module ships with real effects. Every
    method is a thin, explicit-argv wrapper -- `subprocess.run` is never
    given `shell=True`, so there is no second shell anywhere in this
    process to reintroduce the join/split problem `parse_invocation` exists
    to avoid.
    """

    def systemctl(self, action: str, unit: str) -> None:
        subprocess.run(["systemctl", action, unit], check=True)

    def unit_is_stopped(self, unit: str) -> bool:
        """True when systemd has no such unit loaded, or it is inactive.
        Reads two fixed properties with `systemctl show`; a property that
        does not come back is never taken as stopped.
        """
        shown = subprocess.run(
            ["systemctl", "show", "-p", "LoadState", "-p", "ActiveState", unit],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        properties = dict(line.split("=", 1) for line in shown.splitlines() if "=" in line)
        return (
            properties.get("LoadState") == "not-found"
            or properties.get("ActiveState") == "inactive"
        )

    def stop_slot_ghosts(self, slot: str) -> None:
        """Stops any container of the slot's Compose projects that is still
        running, then refuses unless none is left (`GhostStillRunning`). A
        stopped colour unit is not taken as proof that its containers stopped."""
        for container in self._running_slot_containers(slot):
            subprocess.run(
                ["docker", "stop", container],
                check=True,
                capture_output=True,
                timeout=_GHOST_STOP_TIMEOUT_SECONDS,
            )
        if self._running_slot_containers(slot):
            raise GhostStillRunning(f"refused: slot {slot} still has a running container")

    @staticmethod
    def _running_slot_containers(slot: str) -> list[str]:
        """The ids of the running containers of the slot's Compose projects. A
        listing that fails raises, and so does anything listed that is not an id:
        neither is read as "nothing running"."""
        ids: list[str] = []
        for project in _slot_compose_projects(slot):
            listed = subprocess.run(
                [
                    "docker", "ps", "-q", "--no-trunc",
                    "--filter", f"label={COMPOSE_PROJECT_LABEL}={project}",
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=_GHOST_LIST_TIMEOUT_SECONDS,
            ).stdout.split()
            if not all(_CONTAINER_ID.fullmatch(each) for each in listed):
                raise GhostStillRunning(f"refused: slot {slot}'s containers could not be listed")
            ids.extend(listed)
        return ids

    def load_image(self, path: str) -> None:
        """Opens `path` (always `IMAGE_LOAD_PATH`) with `O_NOFOLLOW` and
        `O_NONBLOCK`, `fstat`s it to require a regular, size-bounded file
        owned by the broker, then copies exactly the `st_size` bytes read
        at that `fstat` into `docker load`'s stdin; growth after it is
        ignored, a shrink fails. `docker load` runs in its own process
        group under `timeout`, so `IMAGE_LOAD_TIMEOUT_SECONDS` holds even if
        the wrapper is killed. Raises `RefusedImage` (failed pre-load check),
        `RuntimeError`, `subprocess.TimeoutExpired`, `CalledProcessError`,
        `OSError`; reasons: branchleft_slot.md#realslotopsload_image.
        """
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as exc:
            raise RefusedImage(f"refused: cannot open {path!r}: {exc}") from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise RefusedImage(f"refused: {path!r} is not a regular file")
            if info.st_size > IMAGE_LOAD_MAX_BYTES:
                raise RefusedImage(
                    f"refused: {path!r} is {info.st_size} bytes, over the "
                    f"{IMAGE_LOAD_MAX_BYTES}-byte limit this wrapper enforces on its own"
                )
            try:
                broker_uid = pwd.getpwnam(BROKER_USER).pw_uid
            except KeyError as exc:
                raise RefusedImage(
                    f"refused: broker account {BROKER_USER!r} does not exist on this host"
                ) from exc
            if info.st_uid != broker_uid:
                raise RefusedImage(
                    f"refused: {path!r} is owned by uid {info.st_uid}, not the "
                    f"{BROKER_USER!r} account (uid {broker_uid})"
                )
            printed = _stream_checked_bytes_into_docker_load(fd, info.st_size)
        finally:
            os.close(fd)
        # What docker printed goes to the caller as it always did: the broker
        # reads the `Loaded image ID:` line from it.
        sys.stdout.write(printed.decode("utf-8", errors="replace"))
        sys.stdout.flush()
        image_id = _loaded_image_id(printed)
        tag = _tag_loaded_image(image_id)
        if tag.startswith(f"{SPOOL_IMAGE_NAME}:"):
            _adopt_pinned_spool_image(image_id)

    def read_occupancy(self, slot: str) -> str | None:
        """The slot's occupancy id from its record, or None when there is no
        record. The directory and the record are opened `O_NOFOLLOW`; the record
        must be a regular file owned by `OCCUPANCY_OWNER_UID`, mode exactly
        `OCCUPANCY_FILE_MODE`, one link, holding one well-formed id. Anything
        else raises `RefusedOccupancy` and nothing is started or purged.
        Reasons: branchleft_slot.md#the-occupancy-record."""
        dir_fd = _open_occupancy_dir(create=False)
        if dir_fd is None:
            return None
        try:
            fd = _open_private_file(dir_fd, slot, f"the occupancy record of slot {slot}")
            if fd is None:
                return None
            try:
                data = os.read(fd, _OCCUPANCY_RECORD_READ_BYTES + 1)
            finally:
                os.close(fd)
        finally:
            os.close(dir_fd)
        text = data.decode("ascii", errors="replace").removesuffix("\n")
        if len(data) > _OCCUPANCY_RECORD_READ_BYTES or _OCCUPANCY_ID.fullmatch(text) is None:
            raise RefusedOccupancy(f"refused: the occupancy record of slot {slot} is not an occupancy id")
        return text

    def write_occupancy(self, slot: str, occupancy_id: str) -> None:
        """Creates the slot's record, exclusively (an existing record is never
        replaced), root-owned `OCCUPANCY_FILE_MODE`, flushed. Creates
        `OCCUPANCY_DIR` `OCCUPANCY_DIR_MODE` when there is none."""
        dir_fd = _open_occupancy_dir(create=True)
        if dir_fd is None:
            raise RefusedOccupancy(f"refused: {OCCUPANCY_DIR} could not be created")
        try:
            fd = os.open(
                slot,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                OCCUPANCY_FILE_MODE,
                dir_fd=dir_fd,
            )
            try:
                os.fchmod(fd, OCCUPANCY_FILE_MODE)
                _write_all(fd, f"{occupancy_id}\n".encode("ascii"))
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            os.close(dir_fd)

    def delete_occupancy(self, slot: str) -> None:
        """Removes the slot's record; no record is not an error."""
        dir_fd = _open_occupancy_dir(create=False)
        if dir_fd is None:
            return
        try:
            try:
                os.unlink(slot, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
        finally:
            os.close(dir_fd)

    def mail_local_part(self, slot_dir: str, slot: str) -> str | None:
        """The From local part the slot's `compose.yml` sends as (`_mail_local_part`),
        None for no compose file or none named. Raises `RefusedOccupancy`."""
        text = self._read_compose_text(slot_dir)
        return None if text is None else _mail_local_part(text, slot)

    def register_mail_credential(
        self, slot: str, occupancy_id: str, local_part: str | None
    ) -> str:
        """Registers the slot's credential in the spool for `occupancy_id` and
        returns the key the shim printed, which exists nowhere else: `register
        --rotate` replaces any row left by an earlier occupancy, `--lease`
        stamps every batch the credential enqueues with the id, and
        `--sender-local-part` binds the From address when the compose file
        names one. The shim's output is captured, parsed and dropped; the key is
        never in argv, never printed, never in a message. Raises
        `MailSpoolFailed`."""
        argv = [
            "register", _mail_credential_domain(slot),
            "--sender-domain", DEMO_MAIL_DOMAIN,
            "--lease", occupancy_id,
            "--rotate",
        ]
        if local_part is not None:
            argv += ["--sender-local-part", local_part]
        printed = _run_spool_cli(*argv).stdout.split()
        key = printed[-1] if printed else ""
        if _MAIL_KEY.fullmatch(key) is None:
            raise MailSpoolFailed("the spool's register did not print a key")
        return key

    def mail_env_present(self, slot: str, colour: str) -> bool:
        """Whether the colour's env file exists. It must be a regular file owned
        by `OCCUPANCY_OWNER_UID`, mode exactly `OCCUPANCY_FILE_MODE`, one link,
        holding a `MAIL_KEY_VARIABLE=` line, or `RefusedOccupancy`: a file that
        exists but is not the wrapper's own is never taken as the key."""
        path = os.path.join(ETC_DIR, f"demo-{slot}-{colour}.env")
        fd = _open_private_file(None, path, f"the mail key file of slot {slot} colour {colour}")
        if fd is None:
            return False
        try:
            text = os.read(fd, _MAIL_ENV_READ_BYTES).decode("utf-8", errors="replace")
        finally:
            os.close(fd)
        if not any(line.startswith(f"{MAIL_KEY_VARIABLE}=") for line in text.splitlines()):
            raise RefusedOccupancy(
                f"refused: the mail key file of slot {slot} colour {colour} holds no {MAIL_KEY_VARIABLE}"
            )
        return True

    def write_mail_env(self, slot: str, colour: str, key: str) -> None:
        """Writes the colour's whole env file, `MAIL_KEY_VARIABLE=<key>`: a new
        file made exclusively beside it at `OCCUPANCY_FILE_MODE`, flushed, then
        renamed over it, so a reader sees the old file or the new one and a link
        planted at the name is replaced, not followed. This is how the key
        reaches the colour unit's `EnvironmentFile=`, and the only place it is
        written."""
        path = os.path.join(ETC_DIR, f"demo-{slot}-{colour}.env")
        temporary = f"{path}.new"
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        fd = os.open(
            temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, OCCUPANCY_FILE_MODE
        )
        try:
            os.fchmod(fd, OCCUPANCY_FILE_MODE)
            _write_all(fd, f"{MAIL_KEY_VARIABLE}={key}\n".encode("ascii"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temporary, path)

    def purge_occupancy_mail(self, slot: str, occupancy_id: str) -> None:
        """Deletes the occupancy's unsent mail (`purge-lease <id>`), then the
        slot's credential row (`remove`), both inside the spool container. The
        purge is by the occupancy's id and the remove by the slot's own
        credential domain, so no other slot's mail or row is named. Idempotent: a
        row already gone is skipped (`list` is read first), so a retry after a
        failure part-way finishes the job. Raises `MailSpoolFailed`."""
        _run_spool_cli("purge-lease", occupancy_id)
        domain = _mail_credential_domain(slot)
        listed = _run_spool_cli("list").stdout.splitlines()
        if any(line.startswith(f"{domain} (") for line in listed):
            _run_spool_cli("remove", domain, "--confirm", domain)

    def write_run_copy(self, slot: str, compose_text: str, image_line: str) -> str:
        """Writes root's checked copy of the slot's two files into `run_dir(slot)`
        and returns that directory. The directory must be owned by this
        process's effective user with no group or other bits, so a broker-made
        or linked directory refuses. Files are written through a fresh
        `O_EXCL` name (which refuses a symlink at that name too) and renamed into place."""
        directory = run_dir(slot)
        os.makedirs(RUN_ROOT, mode=0o700, exist_ok=True)
        os.makedirs(directory, mode=0o700, exist_ok=True)
        # os.lstat, not stat: a symlink planted at the name reports its own
        # mode (0o777 on Linux), which has group and other bits, so it refuses here.
        info = os.lstat(directory)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise RefusedSlotFile("refused: the run directory is not a root-only directory")
        for name, text in (("compose.yml", compose_text), ("image.env", image_line + "\n")):
            _write_root_only_file(os.path.join(directory, name), text)
        return directory

    def read_slot_file(self, slot_dir: str, name: str) -> str | None:
        """`<slot_dir>/<name>` as text, read exactly as `_read_compose_text`
        reads `compose.yml`: None for a missing, linked, non-regular or
        over-bound file. Input to `check_slot_files`, never trusted as is."""
        return self._read_slot_text(slot_dir, name)

    @staticmethod
    def _read_compose_text(slot_dir: str) -> str | None:
        """`<slot_dir>/compose.yml` as text, or None when there is nothing to
        read: no file, a link or other non-regular file, or one over
        `_COMPOSE_MAX_BYTES`. Opened `O_NOFOLLOW | O_NONBLOCK`, so a planted
        link or FIFO is skipped rather than followed or waited on.
        """
        return RealSlotOps._read_slot_text(slot_dir, "compose.yml")

    @staticmethod
    def _read_slot_text(slot_dir: str, name: str) -> str | None:
        """`<slot_dir>/<name>` as text; the bounds and open flags are those of
        `_read_compose_text`, which is this for `compose.yml`."""
        path = os.path.join(slot_dir, name)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            return None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > _COMPOSE_MAX_BYTES:
                return None
            data = os.read(fd, _COMPOSE_MAX_BYTES + 1)
        finally:
            os.close(fd)
        if len(data) > _COMPOSE_MAX_BYTES:
            return None
        return data.decode("utf-8", errors="replace")

    def read_content_volume_name(self, slot_dir: str) -> str | None:
        """The slot's content volume name from `<slot_dir>/compose.yml`, or
        None when there is nothing to read (see `_read_compose_text`) or no
        content volume in it. Raises `RefusedVolume` for an ambiguous file.
        Reasons: branchleft_slot.md#content-volume-emptying.
        """
        text = self._read_compose_text(slot_dir)
        return None if text is None else _content_volume_name(text)

    def ensure_slot_volumes(self, slot_dir: str, slot: str) -> None:
        """Creates each external volume `<slot_dir>/compose.yml` declares for
        `slot` (`_slot_volume_names`) with `docker volume create <name>`, which
        exits zero and changes nothing for a volume that already exists. No
        compose file to read creates nothing. Then makes the slot's data
        volume directory owned by the slot's own uid:gid (`_own_data_directory`);
        content is writable as docker leaves it and adapters is mounted
        read-only, so neither is touched. Raises `RefusedVolume` for an
        ambiguous file, `VolumeCreateFailed` (one-line message with docker's
        stderr) when a create fails or runs past
        `_VOLUME_CREATE_TIMEOUT_SECONDS`, and `OSError` when docker cannot
        run, so the unit is never started on a missing volume. Reasons:
        branchleft_slot.md#start-creates-the-slots-volumes.
        """
        text = self._read_compose_text(slot_dir)
        if text is None:
            return
        names = _slot_volume_names(slot, text)
        for name in names:
            try:
                subprocess.run(
                    ["docker", "volume", "create", name],
                    check=True,
                    capture_output=True,
                    timeout=_VOLUME_CREATE_TIMEOUT_SECONDS,
                )
            except subprocess.CalledProcessError as exc:
                raise _volume_create_failure(
                    name, f"exited {exc.returncode}", exc.stderr
                ) from exc
            except subprocess.TimeoutExpired as exc:
                raise _volume_create_failure(
                    name, f"timed out after {_VOLUME_CREATE_TIMEOUT_SECONDS}s", exc.stderr
                ) from exc
        # A fresh volume's directory is root-owned 0755, and the slot's Ghost
        # (uid:uid, no capabilities) cannot create its SQLite file in it.
        data_name = _data_volume_name(slot)
        if data_name in names:
            self._own_data_directory(data_name, _slot_uid(slot))

    @classmethod
    def _own_data_directory(cls, volume_name: str, uid: int) -> None:
        """Makes `DOCKER_VOLUME_ROOT/<volume_name>/_data` owned by `uid:uid`,
        and does nothing when it already is, so a repeat `start` changes no
        state. Each directory is opened `O_NOFOLLOW | O_DIRECTORY` relative to
        the one before and the owner is set on the open descriptor, so a path
        swapped for a link afterwards is not followed. Raises `RefusedVolume`
        for a link or non-directory, `VolumeCreateFailed` when the directory
        is not there, `OSError` when the chown itself fails. Only the
        directory itself, never what is inside it. Reasons:
        branchleft_slot.md#start-creates-the-slots-volumes.
        """
        shown = f"{DOCKER_VOLUME_ROOT}/{volume_name}/_data"
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
        missing = VolumeCreateFailed(f"docker volume create {volume_name} left no {shown} to own")
        try:
            root_fd = os.open(DOCKER_VOLUME_ROOT, os.O_RDONLY | os.O_DIRECTORY)
        except FileNotFoundError:
            raise missing from None
        try:
            volume_fd = cls._open_volume_child(volume_name, flags, root_fd, shown)
            if volume_fd is None:
                raise missing
            try:
                data_fd = cls._open_volume_child("_data", flags, volume_fd, shown)
                if data_fd is None:
                    raise missing
                try:
                    info = os.fstat(data_fd)
                    if (info.st_uid, info.st_gid) != (uid, uid):
                        os.fchown(data_fd, uid, uid)
                finally:
                    os.close(data_fd)
            finally:
                os.close(volume_fd)
        finally:
            os.close(root_fd)

    def remove_volume_contents(self, volume_dir: str) -> None:
        """Empties `volume_dir`, which must be exactly
        `DOCKER_VOLUME_ROOT/<name>/_data`, without removing it and without
        following a link. The volume directory and `_data` are each opened
        `O_NOFOLLOW | O_DIRECTORY` relative to the one before, so neither can
        be a symlink or a mount-crossing path; a missing one means the volume
        was never created and is skipped. Raises `RefusedVolume` for a link,
        a non-directory or a path that is not a direct child of the root.
        Reasons: branchleft_slot.md#content-volume-emptying.
        """
        data_fd = self._open_volume_data(volume_dir)
        if data_fd is None:
            return
        try:
            _empty_directory_by_fd(data_fd, os.fstat(data_fd).st_dev, 0)
        finally:
            os.close(data_fd)

    def refuse_if_evidence_held(self, volume_dir: str) -> None:
        """Refuses when `<volume_dir>/quarantine` holds an entry whose name
        contains `REFUSED_SUFFIX`: the upload scanner's refusal record, whose
        refused bytes a reset must not wipe. A sealed-item claim counts too: it
        is written before its record. Only names are listed; no record is opened
        or parsed. A missing volume, `_data` or quarantine passes.
        A link, a non-directory, or any failure to open or list refuses, since
        an unreadable quarantine is not an empty one. Raises `RefusedQuarantine`.
        Reasons: branchleft_slot.md#content-volume-emptying.
        """
        try:
            data_fd = self._open_volume_data(volume_dir)
            if data_fd is None:
                return
            try:
                quarantine_fd = self._open_volume_child(
                    QUARANTINE_DIR, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, data_fd, volume_dir
                )
                if quarantine_fd is None:
                    return
                try:
                    names = os.listdir(quarantine_fd)
                finally:
                    os.close(quarantine_fd)
            finally:
                os.close(data_fd)
        except OSError as exc:
            raise RefusedQuarantine(_QUARANTINE_UNREADABLE) from exc
        if any(REFUSED_SUFFIX in name or _is_claim_name(name) for name in names):
            raise RefusedQuarantine(_QUARANTINE_HELD)

    @classmethod
    def _open_volume_data(cls, volume_dir: str) -> int | None:
        """The descriptor of `volume_dir`'s `_data` directory, or None when the
        volume or its `_data` does not exist. `volume_dir` must be exactly
        `DOCKER_VOLUME_ROOT/<name>/_data`; the volume directory and `_data` are
        each opened `O_NOFOLLOW | O_DIRECTORY` relative to the one before, so
        neither can be a link. Raises `RefusedVolume` for a link, a
        non-directory or a path of any other shape. The caller closes the
        returned descriptor.
        """
        target = Path(volume_dir)
        if (
            target.name != "_data"
            or target.parent.parent != DOCKER_VOLUME_ROOT
            or target.parent.name in ("", ".", "..")
        ):
            raise RefusedVolume(
                f"refused: {volume_dir!r} is not <volume root>/<name>/_data"
            )
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
        try:
            root_fd = os.open(DOCKER_VOLUME_ROOT, os.O_RDONLY | os.O_DIRECTORY)
        except FileNotFoundError:
            return None
        try:
            volume_fd = cls._open_volume_child(target.parent.name, flags, root_fd, volume_dir)
            if volume_fd is None:
                return None
            try:
                return cls._open_volume_child("_data", flags, volume_fd, volume_dir)
            finally:
                os.close(volume_fd)
        finally:
            os.close(root_fd)

    @staticmethod
    def _open_volume_child(name: str, flags: int, parent_fd: int, shown: str) -> int | None:
        try:
            return os.open(name, flags, dir_fd=parent_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise RefusedVolume(
                    f"refused: {name!r} under {shown!r} is a link or not a directory"
                ) from exc
            raise

    def remove_dir_contents(self, path: str) -> None:
        if not os.path.isdir(path):
            return
        for name in os.listdir(path):
            target = os.path.join(path, name)
            if os.path.islink(target) or os.path.isfile(target):
                os.remove(target)
            else:
                shutil.rmtree(target)

    def remove_file_if_present(self, path: str) -> None:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass

    def recreate_empty_dir(self, path: str) -> None:
        os.makedirs(path, exist_ok=True)


# --- The broker's slot files, checked by root --------------------------------
#
# The broker can write the slot directory, so `compose.yml` and `image.env`
# there are untrusted input to this root process. `check_slot_compose` accepts
# only the one shape render-core writes for the slot, field for field, and
# `check_slot_image` only `IMAGE=<digest>`. Anything else raises
# `RefusedSlotFile`. Root then writes its own copy of what it checked (see
# `render_run_copy`), and the unit runs from that copy.

TENANT_IMAGE_REPOSITORY = "ghcr.io/branchleft/ghost-tenant"
RUN_ROOT = "/run/branchleft/slots"
_ALLOWED_ENV_IMAGE = re.compile(
    rf"IMAGE=({re.escape(TENANT_IMAGE_REPOSITORY)}@sha256:[0-9a-f]{{64}})\n?"
)
_HOST_URL = re.compile(r"https://[a-z0-9][a-z0-9.-]{0,252}")


class RefusedSlotFile(ValueError):
    """A broker-written slot file is not the shape root accepts. Names what
    was refused, never the file's contents."""


class _StrictSlotLoader(yaml.SafeLoader):
    """A safe loader that refuses what the rendered shape never contains:
    aliases, merge keys, and duplicate keys (which YAML would otherwise
    resolve silently by taking the last one)."""

    def compose_node(self, parent, index):  # type: ignore[no-untyped-def]
        if self.check_event(yaml.AliasEvent):
            raise RefusedSlotFile("refused: the slot's compose.yml uses a YAML alias")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):  # type: ignore[no-untyped-def]
        if isinstance(node, yaml.MappingNode):
            seen: set[object] = set()
            for key_node, _ in node.value:
                # A merge key (`<<`) needs no check here: SafeLoader cannot
                # construct its tag, so this call raises a ConstructorError, which
                # _parse_slot_compose turns into a refusal.
                key = self.construct_object(key_node, deep=True)
                try:
                    duplicate = key in seen
                    seen.add(key)
                except TypeError as exc:
                    raise RefusedSlotFile("refused: the slot's compose.yml has an unhashable key") from exc
                if duplicate:
                    raise RefusedSlotFile(f"refused: the slot's compose.yml repeats the key {key!r}")
        return super().construct_mapping(node, deep)


def _parse_slot_compose(text: str) -> object:
    try:
        return yaml.load(text, Loader=_StrictSlotLoader)  # noqa: S506 -- strict SafeLoader subclass
    except RefusedSlotFile:
        raise
    except yaml.YAMLError as exc:
        raise RefusedSlotFile("refused: the slot's compose.yml is not YAML this wrapper reads") from exc


def _render_core_0_13_keys(slug: str) -> dict[str, object]:
    """The five environment keys render-core 0.13.0 adds to every demo, with
    the values it writes: both code-injection overrides empty, the demo's own
    slug, and Gravatar and the welcome email off. Accepted only as a whole set
    beside the pre-0.13 shape, so the old and new slot files both start."""
    return {
        "hostSettings__settingsOverrides__codeinjection_head": "",
        "hostSettings__settingsOverrides__codeinjection_foot": "",
        "BRANCHLEFT_DEMO_SLUG": slug,
        "privacy__useGravatar": False,
        "sendWelcomeEmail": False,
    }


# The sign-up pop-up keys render-core 0.15.0 adds to every demo: the approved
# trial line, and a checkbox that is never required. The line must equal
# render-core's `DEMO_SIGN_UP_TERMS_HTML`; the broker's golden files pin both.
_DEMO_SIGN_UP_KEYS: dict[str, object] = {
    "hostSettings__settingsOverrides__portal_signup_terms_html": (
        "Only you can log in to your trial site. It sends email to your address and no other, "
        "so nobody else can sign up or log in. The site sits behind a passphrase, and anyone "
        "you give that to can still read it."
    ),
    "hostSettings__settingsOverrides__portal_signup_checkbox_required": False,
}


# render-core 0.11.0 writes only the Gravatar key of the 0.13.0 set.
_GRAVATAR_ONLY = ("privacy__useGravatar",)
_ALL_NEW_KEYS = tuple(_render_core_0_13_keys(""))
# The 0.15.0 set: the 0.13.0 keys and the sign-up keys, only all together.
_ALL_0_15_KEYS = _ALL_NEW_KEYS + tuple(_DEMO_SIGN_UP_KEYS)
# The one images-only verdict key render-core 0.16.0 writes for a demo whose
# descriptor names `trusted-pictures` (environment.ts verdictEnvironment). It is
# accepted only beside the 0.15.0 set, and only with this exact value.
_TRUSTED_PICTURES_KEY = "storage__images__verdictSource"
_TRUSTED_PICTURES_VALUE = "trusted-pictures"

# The four keys render-core writes when a demo's `breakGlass` is `enabled`
# (`breakGlassEnvironment`, environment.ts). Accepted only as a whole set, beside
# the 0.13.0 keys, and only with the values checked below.
_BREAK_GLASS_KEYS = (
    "adapters__sso__active",
    "adapters__sso__BreakGlassSSO__publicKey",
    "adapters__sso__BreakGlassSSO__tenant",
    "adapters__sso__BreakGlassSSO__supportIdentity",
)
_BREAK_GLASS_ACTIVE = "BreakGlassSSO"
# base64 SPKI DER of an Ed25519 public key: a 12-byte fixed prefix, then 32 bytes.
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_ED25519_SPKI_LENGTH = len(_ED25519_SPKI_PREFIX) + 32
_MAX_EMAIL_LENGTH = 254
# Characters refused anywhere in a support identity: shell- or env-unsafe ones
# (compose would interpolate `$`) and YAML or quoting specials. Apostrophe is
# not here: render-core accepts it in an owner address, so it is accepted.
_EMAIL_UNSAFE_CHARS = frozenset("$`\"\\;&|<>(){}[]*?!#~")


def _is_support_email(value: str) -> bool:
    """Matches what render-core's `validateEmailAddress` accepts: exactly one
    `@`, a dot in the domain, at most 254 characters, no whitespace or control
    characters, and none of `_EMAIL_UNSAFE_CHARS`."""
    if len(value) > _MAX_EMAIL_LENGTH or value.count("@") != 1:
        return False
    local, domain = value.split("@")
    if not local or "." not in domain or any(not label for label in domain.split(".")):
        return False
    return not any(
        ch.isspace() or unicodedata.category(ch).startswith("C") or ch in _EMAIL_UNSAFE_CHARS
        for ch in value
    )


def _expected_compose(
    slot: str,
    url: str,
    content_slug: str,
    *,
    capped: bool = True,
    added: tuple[str, ...] = (),
    break_glass: tuple[str, str, str] | None = None,
    trusted_pictures: bool = False,
) -> dict[str, object]:
    """The document render-core writes for demo `slot`, with the two per-lease
    values (`url`, the content slug) passed in. Every other field is derived
    from the slot exactly as render-core derives it. `capped=False` is the
    estate with no member or staff cap: `hostLimitsEnvironment` then writes
    neither key, so both are absent. `added` names the keys of
    `_render_core_0_13_keys` and `_DEMO_SIGN_UP_KEYS` to include. No other
    shape is accepted."""
    uid = _slot_uid(slot)
    name = f"demo-{slot}"
    data_dir = f"/data/{name}"
    mail_domain = _mail_credential_domain(slot)
    mail_from = f"{_slot_local_part(slot)}@{DEMO_MAIL_DOMAIN}"
    mail_net = f"branchleft-mail-{uid}"
    data_vol = _data_volume_name(slot)
    content_vol = f"ghost-{content_slug}-content"
    adapters_vol = f"ghost-{content_slug}-adapters"
    pass_ref = f"${{GHOST_BULK_EMAIL_API_KEY:?set GHOST_BULK_EMAIL_API_KEY in {ETC_DIR}/{name}.env}}"
    environment: dict[str, object] = {
        "url": url,
        "database__client": "sqlite3",
        "database__connection__filename": f"{data_dir}/ghost.db",
        "storage__images__adapter": "ScanningStorageAdapter",
        "storage__images__wraps": "LocalImagesStorage",
        "storage__images__quarantinePath": "/var/lib/ghost/content/quarantine",
        "storage__media__adapter": "ScanningStorageAdapter",
        "storage__media__wraps": "LocalMediaStorage",
        "storage__media__quarantinePath": "/var/lib/ghost/content/quarantine",
        "storage__files__adapter": "ScanningStorageAdapter",
        "storage__files__wraps": "LocalFilesStorage",
        "storage__files__quarantinePath": "/var/lib/ghost/content/quarantine",
        "BRANCHLEFT_ALLOW_LOCAL_STORAGE": True,
        "mail__transport": "SMTP",
        "mail__options__host": "mail-spool",
        "mail__options__port": 2525,
        "mail__options__secure": False,
        "mail__options__auth__user": mail_domain,
        "mail__options__connectionTimeout": 5000,
        "mail__options__greetingTimeout": 5000,
        "mail__options__socketTimeout": 10000,
        "mail__from": mail_from,
        "bulkEmail__mailgun__baseUrl": "http://mail-spool:8080",
        "bulkEmail__mailgun__domain": mail_domain,
        "security__allowWebhookInternalIPs": False,
        "hostSettings__limits__limitSocialWeb__disabled": True,
        "hostSettings__limits__limitStripeConnect__disabled": True,
        "theme__uploadLimits__compressedBytes": 33554432,
        "theme__uploadLimits__entryUncompressedBytes": 33554432,
        "theme__uploadLimits__totalUncompressedBytes": 67108864,
        "privacy__useUpdateCheck": False,
        "logging__transports": '["stdout"]',
        "mail__options__auth__pass": pass_ref,
        "bulkEmail__mailgun__apiKey": pass_ref,
    }

    new_keys = {**_render_core_0_13_keys(name), **_DEMO_SIGN_UP_KEYS}
    environment.update({key: new_keys[key] for key in added})
    if trusted_pictures:
        environment[_TRUSTED_PICTURES_KEY] = _TRUSTED_PICTURES_VALUE
    if break_glass is not None:
        environment.update(zip(_BREAK_GLASS_KEYS, (_BREAK_GLASS_ACTIVE, *break_glass)))
    if capped:
        environment["hostSettings__limits__members__max"] = 50
        environment["hostSettings__limits__staff__max"] = 1

    def service(colour_index: int) -> dict[str, object]:
        port = 9300 + 2 * int(slot) + colour_index
        return {
            "image": "${IMAGE}",
            "restart": "unless-stopped",
            "stop_grace_period": "60s",
            "user": f"{uid}:{uid}",
            "init": True,
            "read_only": True,
            "tmpfs": ["/tmp:rw,noexec,nosuid,nodev,size=128m"],
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "pids_limit": 256,
            "mem_limit": "640m",
            "memswap_limit": "640m",
            "cpus": "1.0",
            "cpu_shares": 512,
            "ulimits": {"nofile": {"soft": 4096, "hard": 4096}},
            "logging": {"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}},
            "ports": [f"127.0.0.1:{port}:2368"],
            "environment": dict(environment),
            "networks": ["default", mail_net],
            "volumes": [
                f"{content_vol}:/var/lib/ghost/content",
                f"{adapters_vol}:/var/lib/ghost/content/adapters:ro",
                f"{data_vol}:{data_dir}",
            ],
            "healthcheck": {
                "test": ["CMD", "wget", "-q", "-O", "/dev/null", "--header",
                         "X-Forwarded-Proto: https", "http://127.0.0.1:2368/"],
                "interval": "30s",
                "timeout": "5s",
                "retries": 3,
                "start_period": "60s",
            },
        }

    return {
        "name": name,
        "services": {"ghost-a": service(0), "ghost-b": service(1)},
        "networks": {mail_net: {"name": mail_net, "external": True}},
        "volumes": {
            content_vol: {"external": True},
            adapters_vol: {"external": True},
            data_vol: {"external": True},
        },
    }


SLOT_ZERO = "0"


def _expected_slot_zero_compose(
    url: str,
    content_slug: str,
    *,
    added: tuple[str, ...] = (),
    break_glass: tuple[str, str, str] | None = None,
    trusted_pictures: bool = False,
) -> dict[str, object]:
    """The one document render-core writes for the owner's first lease
    (`renderSlot0Descriptor`): mail is off, so there is no mail-spool network,
    no credential and no mail transport. The stack is named `slot-0`, its
    database lives under `/data/slot-0`, and its `mail__from` is the slot's own
    folder name `demo-0`. Pinned by slot-files.golden/slot-0."""
    uid = _slot_uid(SLOT_ZERO)
    name = "slot-0"
    data_dir = f"/data/{name}"
    data_vol = _data_volume_name(SLOT_ZERO)
    content_vol = f"ghost-{content_slug}-content"
    adapters_vol = f"ghost-{content_slug}-adapters"
    environment: dict[str, object] = {
        "url": url,
        "database__client": "sqlite3",
        "database__connection__filename": f"{data_dir}/ghost.db",
        "storage__images__adapter": "ScanningStorageAdapter",
        "storage__images__wraps": "LocalImagesStorage",
        "storage__images__quarantinePath": "/var/lib/ghost/content/quarantine",
        "storage__media__adapter": "ScanningStorageAdapter",
        "storage__media__wraps": "LocalMediaStorage",
        "storage__media__quarantinePath": "/var/lib/ghost/content/quarantine",
        "storage__files__adapter": "ScanningStorageAdapter",
        "storage__files__wraps": "LocalFilesStorage",
        "storage__files__quarantinePath": "/var/lib/ghost/content/quarantine",
        "BRANCHLEFT_ALLOW_LOCAL_STORAGE": True,
        "mail__from": f"demo-{SLOT_ZERO}@{DEMO_MAIL_DOMAIN}",
        "security__allowWebhookInternalIPs": False,
        "hostSettings__limits__limitSocialWeb__disabled": True,
        "hostSettings__limits__limitStripeConnect__disabled": True,
        "theme__uploadLimits__compressedBytes": 33554432,
        "theme__uploadLimits__entryUncompressedBytes": 33554432,
        "theme__uploadLimits__totalUncompressedBytes": 67108864,
        "privacy__useUpdateCheck": False,
        "logging__transports": '["stdout"]',
    }
    new_keys = {**_render_core_0_13_keys(name), **_DEMO_SIGN_UP_KEYS}
    environment.update({key: new_keys[key] for key in added})
    if trusted_pictures:
        environment[_TRUSTED_PICTURES_KEY] = _TRUSTED_PICTURES_VALUE
    if break_glass is not None:
        environment.update(zip(_BREAK_GLASS_KEYS, (_BREAK_GLASS_ACTIVE, *break_glass)))

    def service(colour_index: int) -> dict[str, object]:
        port = 9300 + 2 * int(SLOT_ZERO) + colour_index
        return {
            "image": "${IMAGE}",
            "restart": "unless-stopped",
            "stop_grace_period": "60s",
            "user": f"{uid}:{uid}",
            "init": True,
            "read_only": True,
            "tmpfs": ["/tmp:rw,noexec,nosuid,nodev,size=128m"],
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "pids_limit": 256,
            "mem_limit": "640m",
            "memswap_limit": "640m",
            "cpus": "1.0",
            "cpu_shares": 512,
            "ulimits": {"nofile": {"soft": 4096, "hard": 4096}},
            "logging": {"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}},
            "ports": [f"127.0.0.1:{port}:2368"],
            "environment": dict(environment),
            "volumes": [
                f"{content_vol}:/var/lib/ghost/content",
                f"{adapters_vol}:/var/lib/ghost/content/adapters:ro",
                f"{data_vol}:{data_dir}",
            ],
            "healthcheck": {
                "test": ["CMD", "wget", "-q", "-O", "/dev/null", "--header",
                         "X-Forwarded-Proto: https", "http://127.0.0.1:2368/"],
                "interval": "30s",
                "timeout": "5s",
                "retries": 3,
                "start_period": "60s",
            },
        }

    return {
        "name": name,
        "services": {"ghost-a": service(0), "ghost-b": service(1)},
        "volumes": {
            content_vol: {"external": True},
            adapters_vol: {"external": True},
            data_vol: {"external": True},
        },
    }


def _is_ed25519_public_key(text: str) -> bool:
    """True only for the canonical base64 of an Ed25519 SPKI DER public key.
    Never echoes `text`."""
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return False
    return (
        len(raw) == _ED25519_SPKI_LENGTH
        and raw[: len(_ED25519_SPKI_PREFIX)] == _ED25519_SPKI_PREFIX
        and base64.b64encode(raw).decode("ascii") == text
    )


def _break_glass_from_doc(env: object, slug: str) -> tuple[str, str, str] | None:
    """The break-glass values `ghost-a` carries, checked, or None when it
    carries none of the four keys. Part of the set, a wrong `active`, or a value
    that fails its check refuses. Returns (publicKey, tenant, supportIdentity).
    Never echoes a value."""
    if not isinstance(env, dict):
        raise RefusedSlotFile("refused: the slot's compose.yml has no environment block")
    present = [key for key in _BREAK_GLASS_KEYS if key in env]
    if not present:
        return None
    if len(present) != len(_BREAK_GLASS_KEYS) or env[_BREAK_GLASS_KEYS[0]] != _BREAK_GLASS_ACTIVE:
        raise RefusedSlotFile("refused: the slot's compose.yml sets part of the break-glass keys")
    public_key, tenant, support = (env[key] for key in _BREAK_GLASS_KEYS[1:])
    if not isinstance(public_key, str) or not _is_ed25519_public_key(public_key):
        raise RefusedSlotFile("refused: the slot's break-glass public key is not an Ed25519 public key")
    if tenant != slug:
        raise RefusedSlotFile("refused: the slot's break-glass tenant is not the demo's own slug")
    if not isinstance(support, str) or not _is_support_email(support):
        raise RefusedSlotFile("refused: the slot's break-glass support identity is not an email address")
    return public_key, tenant, support


def check_slot_compose(text: str, slot: str) -> str:
    """Checks the broker's `compose.yml` for `slot` and returns root's own
    serialisation of it. Raises `RefusedSlotFile` for any other shape."""
    if slot not in SLOT_NAMES:
        raise RefusedSlotFile(f"refused: unknown slot {slot!r}")
    if len(text.encode("utf-8", errors="replace")) > _COMPOSE_MAX_BYTES:
        raise RefusedSlotFile("refused: the slot's compose.yml is over the size bound")
    doc = _parse_slot_compose(text)
    if not isinstance(doc, dict):
        raise RefusedSlotFile("refused: the slot's compose.yml is not a mapping")
    services = doc.get("services")
    if not isinstance(services, dict) or not isinstance(services.get("ghost-a"), dict):
        raise RefusedSlotFile("refused: the slot's compose.yml has no ghost-a service")
    env = services["ghost-a"].get("environment")
    url = env.get("url") if isinstance(env, dict) else None
    if not isinstance(url, str) or not _HOST_URL.fullmatch(url):
        raise RefusedSlotFile("refused: the slot's compose.yml names a url that is not a bare https host")
    volumes = doc.get("volumes")
    if not isinstance(volumes, dict):
        raise RefusedSlotFile("refused: the slot's compose.yml has no volumes block")
    slugs = {
        m.group(1)
        for key in volumes
        if isinstance(key, str) and (m := re.fullmatch(rf"ghost-({_SLUG_PATTERN})-content", key))
        and len(m.group(1)) <= _MAX_SLUG_LENGTH
    }
    if len(slugs) != 1:
        raise RefusedSlotFile("refused: the slot's compose.yml does not name exactly one content volume")
    slug = next(iter(slugs))
    # The shapes per slot: the pre-0.11 document, the one render-core 0.11.0
    # writes with Gravatar off, the one 0.13.0 writes with exactly the five
    # new keys, and the one 0.15.0 writes with the two sign-up keys beside them.
    # With the demo's `breakGlass` enabled, the 0.13.0 or 0.15.0 document also
    # carries the four break-glass keys. Their values are checked here, then the
    # document must equal the one render-core would write with exactly them.
    # Nothing else is widened.
    break_glass = _break_glass_from_doc(services["ghost-a"].get("environment"), slug)
    shapes: tuple[tuple[str, ...], ...] = (
        ((), _GRAVATAR_ONLY, _ALL_NEW_KEYS, _ALL_0_15_KEYS)
        if break_glass is None
        else (_ALL_NEW_KEYS, _ALL_0_15_KEYS)
    )
    accepted: list[dict[str, object]] = []
    for added in shapes:
        # The images-only verdict key is written only beside the 0.15.0 set.
        pictures_options = (False, True) if added == _ALL_0_15_KEYS else (False,)
        for pictures in pictures_options:
            for capped in (True, False):
                accepted.append(
                    _expected_compose(
                        slot, url, slug, capped=capped, added=added,
                        break_glass=break_glass, trusted_pictures=pictures,
                    )
                )
            if slot == SLOT_ZERO:
                accepted.append(
                    _expected_slot_zero_compose(
                        url, slug, added=added, break_glass=break_glass, trusted_pictures=pictures,
                    )
                )
    for expected in accepted:
        if doc == expected:
            return yaml.safe_dump(expected, default_flow_style=False, sort_keys=True)
    raise RefusedSlotFile(
        f"refused: the slot's compose.yml is not the shape render-core writes for demo-{slot}"
    )


def check_slot_image(text: str) -> str:
    """Checks the broker's `image.env` and returns the one line root copies:
    `IMAGE=<tenant image>@sha256:<digest>`. Nothing else in the file counts."""
    match = _ALLOWED_ENV_IMAGE.fullmatch(text)
    if match is None:
        raise RefusedSlotFile("refused: the slot's image.env is not exactly IMAGE=<digest>")
    return f"IMAGE={match.group(1)}"


def check_slot_files(slot: str, compose_text: str | None, image_text: str | None) -> tuple[str, str]:
    """Both broker-written files for `slot`, checked. Returns root's own
    `(compose, image)` text to copy: the checked compose document and the one
    `IMAGE=` line. A file that could not be read (`None`) refuses, as does any
    shape `check_slot_compose` or `check_slot_image` does not accept."""
    if compose_text is None:
        raise RefusedSlotFile("refused: the slot has no readable compose.yml")
    if image_text is None:
        raise RefusedSlotFile("refused: the slot has no readable image.env")
    return check_slot_compose(compose_text, slot), check_slot_image(image_text)


def run_dir(slot: str) -> str:
    """Where root keeps its own checked copy of `slot`'s two files, and where
    the slot's colour unit runs from. Root-only (`write_run_copy`)."""
    return os.path.join(RUN_ROOT, f"demo-{slot}")


def _write_root_only_file(path: str, text: str) -> None:
    tmp = os.path.join(os.path.dirname(path), f".new-{secrets.token_hex(8)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except BaseException:
        if os.path.lexists(tmp):
            os.remove(tmp)
        raise


def _lock_path(slot: str) -> str:
    return os.path.join(LOCK_DIR, f"branchleft-slot-{slot}.lock")


def _acquire_slot_lock(slot: str):
    """An exclusive `flock` on a per-slot file, held for the whole of
    `perform` -- LLD-2 §02: "take an exclusive flock on the slot so two
    reconciles cannot interleave." One file per slot rather than one for
    the whole host, so two different slots' invocations never wait on each
    other for no reason.
    """
    os.makedirs(LOCK_DIR, exist_ok=True)
    # 0600, set explicitly: the broker runs as another user in this same mount namespace, and a
    # world-readable lock file would let it open the file and take flock on it, blocking
    # start, stop and reset for the slot. fchmod also corrects a file left with a wider mode.
    fd = os.open(_lock_path(slot), os.O_RDWR | os.O_CREAT, 0o600)
    os.fchmod(fd, 0o600)
    handle = os.fdopen(fd, "w")
    fcntl.flock(handle, fcntl.LOCK_EX)
    return handle


def _stop_colour_for_reset(ops: SlotOps, unit: str) -> None:
    """Stops one colour unit for a reset. `systemctl stop` exits non-zero on
    a unit that was never installed, which would abort the reset before
    anything is emptied; a unit that is not loaded, or already inactive, is
    as stopped as the reset needs it. Any other stop failure still raises.
    """
    try:
        ops.systemctl("stop", unit)
    except subprocess.CalledProcessError:
        if ops.unit_is_stopped(unit):
            return
        raise


def _provision_occupancy(ops: SlotOps, slot: str, colour: str, copy_dir: str) -> None:
    """What a colour's `start` does about the slot's occupant, before the unit
    starts. A slot with no record is a new occupant: mint an id, record it, register
    the spool credential for it and write the key into both colours' env files,
    so a later start of the other colour finds it. A slot with a record keeps its
    id and mints nothing. The one exception is a record with no key file for
    either colour, which only a first `start` that failed part-way leaves (no
    unit ever started, so no Ghost holds a key): its credential is registered
    again under the same id. A record with one colour's key file and not the
    other's is refused, as is a bad record or key file. See
    branchleft_slot.md#the-occupancy-record."""
    occupancy = ops.read_occupancy(slot)
    if occupancy is None:
        # Read before anything is written, so a compose file that is not the
        # demo's own leaves no record behind.
        local_part = ops.mail_local_part(copy_dir, slot)
        occupancy = _mint_occupancy_id()
        ops.write_occupancy(slot, occupancy)
        fresh = True
    else:
        present = {each: ops.mail_env_present(slot, each) for each in COLOURS}
        fresh = not any(present.values())
        if not fresh and not present[colour]:
            raise RefusedOccupancy(
                f"refused: slot {slot} has an occupancy but no mail key file for colour {colour}; "
                "reset the slot"
            )
        local_part = ops.mail_local_part(copy_dir, slot) if fresh else None
    if fresh:
        key = ops.register_mail_credential(slot, occupancy, local_part)
        for each in COLOURS:
            ops.write_mail_env(slot, each, key)


def perform(invocation: Invocation, ops: SlotOps) -> None:
    if isinstance(invocation, LoadInvocation):
        # Not slot-scoped, so it never takes `_acquire_slot_lock` -- there is
        # no slot name to lock on, and the image being loaded is shared
        # across every slot, not owned by one of them.
        ops.load_image(IMAGE_LOAD_PATH)
        return

    lock = _acquire_slot_lock(invocation.slot)
    try:
        if isinstance(invocation, ColourInvocation):
            unit = UNIT_TEMPLATE.format(slot=invocation.slot, colour=invocation.colour)
            if invocation.verb == "start":
                # The broker's files are input to root: both must pass their
                # checks before anything else in `start` runs. A refusal here
                # leaves the slot, its volumes and the unit untouched.
                slot_dir = SLOT_DIR.format(slot=invocation.slot)
                compose_copy, image_copy = check_slot_files(
                    invocation.slot,
                    ops.read_slot_file(slot_dir, "compose.yml"),
                    ops.read_slot_file(slot_dir, "image.env"),
                )
                # From here on root works only from its own copy, never the
                # broker's files.
                copy_dir = ops.write_run_copy(invocation.slot, compose_copy, image_copy)
                # The slot's `compose.yml` declares its volumes `external: true`,
                # so `docker compose up` fails on one that does not exist yet.
                # Created here, before the unit starts, and a no-op once they
                # exist. See branchleft_slot.md#start-creates-the-slots-volumes.
                ops.ensure_slot_volumes(copy_dir, invocation.slot)
                _provision_occupancy(ops, invocation.slot, invocation.colour, copy_dir)
            ops.systemctl(invocation.verb, unit)
            return

        # Reset is slot-level: stop both colours regardless of which one (if
        # either) is actually running, because a reset that left one colour
        # up would hand the next lease a live Ghost belonging to the last
        # one (LLD-2 §01b, §02).
        for colour in COLOURS:
            unit = UNIT_TEMPLATE.format(slot=invocation.slot, colour=colour)
            _stop_colour_for_reset(ops, unit)
        # Before anything is read or wiped: no container of this slot may be left
        # running, whatever the units reported.
        ops.stop_slot_ghosts(invocation.slot)

        # The tenant's Ghost data lives in two Docker volumes outside the slot
        # directory. The content volume's name is only on disk in that
        # directory's `compose.yml`, so it is read first, and an ambiguous file
        # refuses before anything is wiped. Contents only; the adapters volume is
        # never named. See branchleft_slot.md#content-volume-emptying.
        slot_dir = SLOT_DIR.format(slot=invocation.slot)
        content_volume = ops.read_content_volume_name(slot_dir)
        # A refusal record in the content volume's quarantine keeps the refused
        # bytes as evidence. Checked after both stops and before any change on
        # disk, so an upload refused just now cannot be wiped in the gap.
        if content_volume is not None:
            ops.refuse_if_evidence_held(str(_content_directory(content_volume)))
        # The occupant's mail goes before anything is wiped, and only now that
        # both colours are stopped: a running Ghost could queue more under it.
        # A bad record refuses here, with the slot untouched. The credential and
        # the batches go first, the record after: a retry still finds it.
        occupancy = ops.read_occupancy(invocation.slot)
        if occupancy is not None:
            ops.purge_occupancy_mail(invocation.slot, occupancy)
            ops.delete_occupancy(invocation.slot)
        ops.remove_volume_contents(str(_data_directory(invocation.slot)))
        if content_volume is not None:
            ops.remove_volume_contents(str(_content_directory(content_volume)))
        ops.remove_dir_contents(slot_dir)
        for colour in COLOURS:
            ops.remove_file_if_present(
                os.path.join(ETC_DIR, f"demo-{invocation.slot}-{colour}.env")
            )
        ops.recreate_empty_dir(slot_dir)
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    try:
        invocation = parse_invocation(args)
    except InvalidInvocation as exc:
        print(f"branchleft-slot: {exc}", file=sys.stderr)
        return 1

    # Read-only verbs never reach `perform`/`RealSlotOps` at all -- there is
    # no privileged side effect to take the per-slot flock around, and
    # `SlotOps.systemctl` has no meaning for a verb that is not `start` or
    # `stop`.
    if isinstance(invocation, ColourInvocation) and invocation.verb in READ_VERBS:
        try:
            count = count_submitting_email_batches(invocation.slot)
        except EmailBatchCheckError as exc:
            print(f"branchleft-slot: {exc}", file=sys.stderr)
            return 1
        print(count)
        return 0

    try:
        perform(invocation, RealSlotOps())
    except Exception as exc:  # noqa: BLE001 -- this is the process boundary; report and exit non-zero
        print(f"branchleft-slot: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
