#!/usr/bin/python3
"""The read-only look at one host: the closed list of checks, and the program that runs one.

An agent never opens a connection to a host. It dispatches the workflow `host-look.yml`, which
sends one word, the name of a check, as the forced command of a look key. This file is the one
home of what a check is, and it is both ends of the route:

- on a host it is the forced command (`sudo /usr/local/sbin/host-look`, request in
  `SSH_ORIGINAL_COMMAND`): it runs the fixed steps of the named check and prints only the named
  fields the check's schema allows;
- in the workflow, `host_look_client.py` imports `HOSTS`, `CHECKS` and `filter_output` from here.

A check is a fixed tuple of steps of five typed kinds; nothing the caller sends is part of one. No
shell is used, and before a check runs every step is held to the read-only rules below.

The job log is world-readable (the repository is public), so a check prints only `name: value`
fields (counts, booleans, closed words, UTC times, digests), never a name, id, address, path or
error text. See `ansible/tools/README.md`, "What it prints".
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess  # noqa: S404 (the one place a command is started, argument list only)
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

# The hosts a look may be asked of. mx1 (live mail) and edge1 (transit only) are never here, and a
# test holds both out; edget is the second hop and is not looked at either.
HOSTS: Final[tuple[str, ...]] = ("app1", "appt1", "db1", "dbt1", "demo1", "ops1")
NEVER_HOSTS: Final[tuple[str, ...]] = ("mx1", "edge1", "edget")

PROGRAM_PATH: Final = "/usr/local/sbin/host-look"
PATH_ENV: Final = "/usr/sbin:/usr/bin:/sbin:/bin"
# What the host holds for this route, written by the `host_look` role: its own account, never the
# pipeline account, the one grant (this program and no argument: the empty `""` allows no argument)
# and the look key's options. A test holds the role's copies of them to these.
LOOK_USER: Final = "ansible-look"
SUDOERS_LINES: Final[tuple[str, ...]] = (
    f'Defaults!{PROGRAM_PATH} env_keep += "SSH_ORIGINAL_COMMAND"',
    f'{LOOK_USER} ALL=(root) NOPASSWD: {PROGRAM_PATH} ""',
)
KEY_OPTIONS: Final = f'restrict,command="sudo {PROGRAM_PATH}"'

# One step, one second budget; the whole look has its own.
STEP_SECONDS: Final = 20
TOTAL_SECONDS: Final = 90
OUTPUT_LIMIT: Final = 65536
FILE_LIMIT: Final = 8 * 1024 * 1024

CHECK_NAME: Final = re.compile(r"[a-z][a-z0-9-]{0,31}\Z")
UNIT_NAME: Final = re.compile(r"[a-z][a-z0-9_.-]{0,62}\.(service|timer|path|socket)\Z")
IDENT_NAME: Final = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
CONTAINER_NAME: Final = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}\Z")
# A named volume's name and a volume's destination in its container, as the inspect format prints.
VOLUME_NAME: Final = r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}"
VOLUME_DEST: Final = r"/[A-Za-z0-9_./-]{0,255}"

# The units a look may name. A unit a host does not have prints "inactive" or "no entries".
UNITS: Final[tuple[str, ...]] = (
    "docker.service",
    "ssh.service",
    "branchleft-broker.service",
    "branchleft-firewall.service",
    "node-exporter.service",
    "ring-controller.service",
    "ring-controller.timer",
    "provisioning-controller.service",
    "provisioning-controller.timer",
    "provisioning-controller.path",
    "provisioning-controller-relay.service",
    "provisioning-controller-relay.path",
)
# Syslog identifiers the two tenant entry points write under (not lines of any unit).
IDENTS: Final[tuple[str, ...]] = ("branchleft-tenant-entry", "branchleft-tenant-db-entry")

# Delivered files whose digest may be read: programs, unit files and compose files, never anything
# that holds a secret (a digest of a short secret can be guessed).
# Each path has the field name its digest is printed under (`sha256_<name>`). An agent compares a
# digest with `git show <commit>:<path in the repo> | shasum -a 256` of the commit that was applied
# or hand-delivered, so a file that a role renders from a template is not listed here: its digest
# equals no file on main.
DIGEST_FIELDS: Final[Mapping[str, str]] = {
    "/usr/local/sbin/pull-trigger": "pull_trigger",
    "/usr/local/sbin/host-look": "host_look",
    "/etc/pull-trigger/config.json": "pull_trigger_config",
    "/etc/sudoers.d/ansible-ci": "sudoers_ansible_ci",
    "/etc/sudoers.d/ansible-look": "sudoers_ansible_look",
    "/etc/systemd/system/branchleft-broker.service": "unit_file_broker",
    "/etc/systemd/system/provisioning-controller.service": "unit_file_provisioning_controller",
    "/etc/systemd/system/ring-controller.service": "unit_file_ring_controller",
    # db1: ghost-platform `db/provision/`, staged by `db1_backup_timers` (its pinned programs) or by
    # hand (anything else in the directory). `absent` where nothing put the file.
    "/opt/branchleft/db/provision/bounded_snapshot.py": "db_bounded_snapshot",
    "/opt/branchleft/db/provision/dump_nightly.py": "db_dump_nightly",
    "/opt/branchleft/db/provision/rewrite_media_links.py": "db_rewrite_media_links",
    # app1: the website repository's `deploy/compose.yml`, copied by `website_app1`.
    "/opt/branchleft/website/compose.yml": "website_compose",
}
DIGEST_PATHS: Final[tuple[str, ...]] = tuple(DIGEST_FIELDS)
# The export code the export_bundler role ships to app1 and demo1: the bundler's package.json, its
# COMMIT, its compiled files under dist/ and the export entry program (demo1 only, where the
# controller key is seeded; absent elsewhere). Printed by the files-sha256 check under
# `sha256_<name>`. A test holds this table equal to the role's own list less `EXPORT_NOT_DIGESTED`
# (test_host_look.py). Each path is held to `assert_digest_path` like every other digest path.
EXPORT_DIGEST_FIELDS: Final[Mapping[str, str]] = {
    "/root/export-bundler/package.json": "export_bundler_package_json",
    "/root/export-bundler/COMMIT": "export_bundler_commit",
    "/usr/local/sbin/branchleft-export-entry": "export_entry_program",
    "/root/export-bundler/dist/ageEncryption.js": "export_bundler_age_encryption",
    "/root/export-bundler/dist/archive.js": "export_bundler_archive",
    "/root/export-bundler/dist/auditLog.js": "export_bundler_audit_log",
    "/root/export-bundler/dist/bundleReader.js": "export_bundler_bundle_reader",
    "/root/export-bundler/dist/cleanup.js": "export_bundler_cleanup",
    "/root/export-bundler/dist/cli.js": "export_bundler_cli",
    "/root/export-bundler/dist/colourIsolation.js": "export_bundler_colour_isolation",
    "/root/export-bundler/dist/containerRunner.js": "export_bundler_container_runner",
    "/root/export-bundler/dist/drainFlag.js": "export_bundler_drain_flag",
    "/root/export-bundler/dist/drainFlagStore.js": "export_bundler_drain_flag_store",
    "/root/export-bundler/dist/drainGate.js": "export_bundler_drain_gate",
    "/root/export-bundler/dist/entryNames.js": "export_bundler_entry_names",
    "/root/export-bundler/dist/envFile.js": "export_bundler_env_file",
    "/root/export-bundler/dist/exportRunner.js": "export_bundler_export_runner",
    "/root/export-bundler/dist/extensions.js": "export_bundler_extensions",
    "/root/export-bundler/dist/ghostExportClient.js": "export_bundler_ghost_export_client",
    "/root/export-bundler/dist/ghostProbe.js": "export_bundler_ghost_probe",
    "/root/export-bundler/dist/manifest.js": "export_bundler_manifest",
    "/root/export-bundler/dist/mediaManifest.js": "export_bundler_media_manifest",
    "/root/export-bundler/dist/mediaSource.js": "export_bundler_media_source",
    "/root/export-bundler/dist/mediaTree.js": "export_bundler_media_tree",
    "/root/export-bundler/dist/promotionImport.js": "export_bundler_promotion_import",
    "/root/export-bundler/dist/promotionRewrite.js": "export_bundler_promotion_rewrite",
    "/root/export-bundler/dist/scratchDatabase.js": "export_bundler_scratch_database",
    "/root/export-bundler/dist/supportAccountProbe.js": "export_bundler_support_account_probe",
    "/root/export-bundler/dist/supportGrant.js": "export_bundler_support_grant",
    "/root/export-bundler/dist/tenantConfig.js": "export_bundler_tenant_config",
}
EXPORT_DIGEST_PATHS: Final[tuple[str, ...]] = tuple(EXPORT_DIGEST_FIELDS)
# The one file the role ships that is not digested: its name trips `SECRET_FILE_NAME` (`token`), and
# the guard is neither widened nor exempted for it. The bundler's COMMIT and the other compiled
# files still show which release runs. A test holds this file out of the table and the guard
# refusing it.
EXPORT_NOT_DIGESTED: Final[frozenset[str]] = frozenset(
    {"/root/export-bundler/dist/operatorToken.js"}
)
_ALL_DIGEST_FIELDS: Final[Mapping[str, str]] = {**DIGEST_FIELDS, **EXPORT_DIGEST_FIELDS}
# Named JSON documents this program may read, for their mode, owner and a few fixed facts. The
# demo register lists each demo's tenant id, so only a SHA-256 of that id is ever printed; the
# pending-request store is counted by state. Neither is printed raw.
DEMO_REGISTER_PATH: Final = "/etc/branchleft/control-plane/provisioning/demos/demos.json"
PENDING_STORE_PATH: Final = "/var/lib/branchleft/control-plane/provisioning/state.json"
DOCUMENT_PATHS: Final[tuple[str, ...]] = (DEMO_REGISTER_PATH, PENDING_STORE_PATH)
# The only directories a digested file may sit in, and the file names never digested whatever the
# directory: a credential, an environment file, a key. `assert_read_only` holds every digest step to
# both, so a path added to `DIGEST_FIELDS` by mistake stops the program and no check runs.
DIGEST_DIRECTORIES: Final[frozenset[str]] = frozenset(
    {
        "/usr/local/sbin",
        "/etc/pull-trigger",
        "/etc/sudoers.d",
        "/etc/systemd/system",
        "/opt/branchleft/db/provision",
        "/opt/branchleft/website",
        # The export_bundler role's two fixed directories (`EXPORT_DIGEST_FIELDS`). Not a tree: the
        # state directory next to them, and any other path under /root, stay refused.
        "/root/export-bundler",
        "/root/export-bundler/dist",
    }
)
SECRET_FILE_NAME: Final = re.compile(
    r"secret|passw|token|credential|private|\.env\Z|\.pem\Z|\.key\Z|\Aid_|authorized_keys",
    re.IGNORECASE,
)
# Directories whose entries may be counted (the count, kinds, modes and owners; never a name or any
# content). Never `break-glass`, which is not here and which a listing of the top level shows only
# as a count.
LIST_DIRECTORIES: Final[tuple[str, ...]] = (
    "/etc/branchleft",
    "/etc/branchleft/secrets",
    "/etc/branchleft/control-plane",
)
# The only files whose lines may be read, and how many of the last lines. Their content is fixed
# fields written by the pull program, never a secret; even so, only named fields of it are printed.
TAIL_PATHS: Final[Mapping[str, int]] = {
    "/var/lib/pull-trigger/last-applied": 1,
    "/var/log/pull-trigger/pull-trigger.log": 5,
}

# The only `docker inspect --format` texts. None reads `.Config.Env`, a label, a container name or
# an image name: the image is its id (a digest). Of the mounts it reads only a volume's name and its
# destination in the container, never a source path, driver or option.
INSPECT_FORMAT: Final = (
    "id={{.Image}} state={{.State.Status}} "
    "health={{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} "
    "restarts={{.RestartCount}} started={{.State.StartedAt}}"
    '{{range .Mounts}}{{if eq .Type "volume"}} volume={{.Name}} dest={{.Destination}}{{end}}{{end}}'
)
INSPECT_FORMATS: Final[frozenset[str]] = frozenset({INSPECT_FORMAT})
PS_FORMAT: Final = "{{.Names}}\t{{.Image}}\t{{.Status}}"
IMAGE_FORMAT: Final = "{{.Repository}}:{{.Tag}}\t{{.Digest}}\t{{.ID}}"
FORMATS: Final[frozenset[str]] = frozenset({INSPECT_FORMAT, PS_FORMAT, IMAGE_FORMAT})


@dataclass(frozen=True)
class Run:
    """One command, an argument list. The first word is an absolute path."""

    argv: tuple[str, ...]


@dataclass(frozen=True)
class EachContainer:
    """`docker inspect --format F NAME` for each running container name that `docker ps` lists."""

    format: str


@dataclass(frozen=True)
class Tail:
    """The last lines of one named file, read by this program and not by a command."""

    path: str


@dataclass(frozen=True)
class Digest:
    """The SHA-256 of one named file, or the word `absent`."""

    path: str


@dataclass(frozen=True)
class Names:
    """The kinds, modes and owners of one named directory's entries; never a name or content."""

    directory: str


@dataclass(frozen=True)
class Document:
    """One named JSON document: its mode, owner and group, and its text, read but never printed."""

    path: str


Step = Run | EachContainer | Tail | Digest | Names | Document

SYSTEMCTL: Final = "/usr/bin/systemctl"
DOCKER: Final = "/usr/bin/docker"
JOURNALCTL: Final = "/usr/bin/journalctl"
SS: Final = "/usr/bin/ss"


SHOW_PROPERTY_FLAG: Final = (
    "--property=LoadState,ActiveState,SubState,UnitFileState,Result,NRestarts,ActiveEnterTimestamp"
)


def _show(unit: str) -> tuple[str, ...]:
    return (SYSTEMCTL, "show", "--no-pager", "--timestamp=utc", SHOW_PROPERTY_FLAG, unit)


def _journal_unit(unit: str, lines: int) -> Run:
    return Run((JOURNALCTL, "-u", unit, "-n", str(lines), "--no-pager", "-o", "short-iso"))


def _journal_ident(ident: str, lines: int) -> Run:
    return Run((JOURNALCTL, "-t", ident, "-n", str(lines), "--no-pager", "-o", "short-iso"))


CHECKS: Final[Mapping[str, tuple[Step, ...]]] = {
    # The delivery look: the floor (the commit last applied), the last runs, and the digests that
    # say which files the delivery put there.
    "delivery": (
        Tail("/var/lib/pull-trigger/last-applied"),
        Tail("/var/log/pull-trigger/pull-trigger.log"),
        *(Digest(path) for path in DIGEST_PATHS),
    ),
    # `systemctl is-active` of every named unit, the failed units, and the timers.
    "units": (
        Run((SYSTEMCTL, "is-active", *UNITS)),
        Run((SYSTEMCTL, "list-units", "--failed", "--no-legend", "--no-pager", "--plain")),
        Run((SYSTEMCTL, "list-timers", "--all", "--no-legend", "--no-pager")),
    ),
    # `systemctl show` of the named properties of every named unit (the journal checks count lines).
    "unit-status": tuple(Run(_show(unit)) for unit in UNITS),
    "containers": (Run((DOCKER, "ps", "--format", PS_FORMAT)),),
    # Image, image id, state and health of each running container.
    "container-health": (EachContainer(INSPECT_FORMAT),),
    "image-digests": (
        Run((DOCKER, "image", "ls", "--digests", "--no-trunc", "--format", IMAGE_FORMAT)),
    ),
    "files-sha256": (
        *(Digest(path) for path in (*DIGEST_PATHS, *EXPORT_DIGEST_PATHS)),
        *(Document(path) for path in DOCUMENT_PATHS),
    ),
    "etc-branchleft": tuple(Names(directory) for directory in LIST_DIRECTORIES),
    "listeners": (Run((SS, "-H", "-l", "-t", "-n")),),
    # `journalctl -u UNIT -n N` of the units whose lines the Town 1 evidence is read from.
    "journal-docker": (_journal_unit("docker.service", 200),),
    "journal-ssh": (_journal_unit("ssh.service", 200),),
    "journal-broker": (_journal_unit("branchleft-broker.service", 200),),
    "journal-ring": (_journal_unit("ring-controller.service", 200),),
    # The provisioning controller's first pass, as each host shows it: on ops1 the controller's own
    # unit and its relay; on app-t1 and db-t1 the two entry points' lines and sshd's. Bounded; a
    # host without a part prints no entries for it.
    "controller-pass": (
        _journal_unit("provisioning-controller.service", 200),
        _journal_unit("provisioning-controller-relay.service", 100),
        _journal_ident("branchleft-tenant-entry", 200),
        _journal_ident("branchleft-tenant-db-entry", 200),
        _journal_unit("ssh.service", 100),
    ),
}

# --- the read-only rules, held against every step before it runs -----------------------------

_FORBIDDEN_WORDS: Final[frozenset[str]] = frozenset(
    {
        "restart", "stop", "start", "reload", "enable", "disable", "mask", "unmask",
        "edit", "daemon-reload", "daemon-reexec", "isolate", "reboot", "poweroff", "halt",
        "exec", "run", "rm", "rmi", "cp", "create", "build", "pull", "push", "prune", "load",
        "save", "tag", "commit", "update", "rename", "pause", "unpause", "kill", "attach",
        "login", "logout", "up", "down", "compose", "swarm", "volume", "network", "system",
        "set-property", "set-environment", "import-environment", "reset-failed",
    }
)  # fmt: skip
_FORBIDDEN_FLAG_PREFIXES: Final[tuple[str, ...]] = (
    "--vacuum", "--rotate", "--flush", "--sync", "--setup-keys", "--follow", "--user-unit",
    "--output-fields", "--force", "--now", "--reload", "--root", "--file", "--directory", "-f",
)  # fmt: skip
_SYSTEMCTL_VERBS: Final[frozenset[str]] = frozenset(
    {"is-active", "show", "list-units", "list-timers"}
)
_SYSTEMCTL_FLAGS: Final[frozenset[str]] = frozenset(
    {
        "--failed",
        "--no-legend",
        "--no-pager",
        "--plain",
        "--all",
        "--timestamp=utc",
        SHOW_PROPERTY_FLAG,
    }
)
_JOURNAL_FLAGS: Final[frozenset[str]] = frozenset({"--no-pager", "-o", "short-iso"})
JOURNAL_MAX_LINES: Final = 500


class NotReadOnly(Exception):  # noqa: N818 (a refusal, named for what it says)
    """A step is not one of the read-only shapes. The program stops and runs nothing."""


def _word_ok(word: str) -> bool:
    return word not in _FORBIDDEN_WORDS and not word.startswith(_FORBIDDEN_FLAG_PREFIXES)


def assert_read_only(step: Step) -> None:
    """Refuse a step that is not exactly one of the read-only shapes.

    Raises:
        NotReadOnly: for any command that could write, any unlisted file or directory, any format
            that could print a secret, and any unit or name outside the closed lists.
    """
    if isinstance(step, Tail):
        if step.path not in TAIL_PATHS:
            raise NotReadOnly("tail-path-not-allowed")
    elif isinstance(step, Digest):
        if step.path not in (*DIGEST_PATHS, *EXPORT_DIGEST_PATHS):
            raise NotReadOnly("digest-path-not-allowed")
        assert_digest_path(step.path)
    elif isinstance(step, Names):
        if step.directory not in LIST_DIRECTORIES:
            raise NotReadOnly("directory-not-allowed")
    elif isinstance(step, Document):
        if step.path not in DOCUMENT_PATHS:
            raise NotReadOnly("document-path-not-allowed")
    elif isinstance(step, EachContainer):
        if step.format not in INSPECT_FORMATS:
            raise NotReadOnly("inspect-format-not-allowed")
    else:
        _assert_command(step.argv)


def _assert_command(argv: Sequence[str]) -> None:
    if not argv or not argv[0].startswith("/"):
        raise NotReadOnly("a-command-starts-with-an-absolute-path")
    for word in argv[1:]:
        if not _word_ok(word):
            raise NotReadOnly("word-not-allowed")
    program, args = argv[0], argv[1:]
    if program == SYSTEMCTL:
        _assert_systemctl(args)
    elif program == DOCKER:
        _assert_docker(args)
    elif program == JOURNALCTL:
        _assert_journalctl(args)
    elif program == SS:
        if tuple(args) != ("-H", "-l", "-t", "-n"):
            raise NotReadOnly("ss-takes-its-one-fixed-argument-list")
    else:
        raise NotReadOnly("program-not-allowed")


def _assert_systemctl(args: Sequence[str]) -> None:
    if not args or args[0] not in _SYSTEMCTL_VERBS:
        raise NotReadOnly("systemctl-verb-not-allowed")
    for word in args[1:]:
        if word not in _SYSTEMCTL_FLAGS and not UNIT_NAME.fullmatch(word):
            raise NotReadOnly("systemctl-argument-not-allowed")
        if UNIT_NAME.fullmatch(word) and word not in UNITS:
            raise NotReadOnly("unit-not-on-the-list")


def _assert_docker(args: Sequence[str]) -> None:
    if tuple(args[:1]) == ("ps",):
        if tuple(args) != ("ps", "--format", PS_FORMAT):
            raise NotReadOnly("docker-ps-takes-its-one-fixed-argument-list")
    elif tuple(args[:2]) == ("image", "ls"):
        if tuple(args) != ("image", "ls", "--digests", "--no-trunc", "--format", IMAGE_FORMAT):
            raise NotReadOnly("docker-image-ls-takes-its-one-fixed-argument-list")
    else:
        raise NotReadOnly("docker-verb-not-allowed")


def _assert_journalctl(args: Sequence[str]) -> None:
    if len(args) < 4 or args[0] not in ("-u", "-t") or args[2] != "-n":
        raise NotReadOnly("journalctl-takes-u-unit-or-t-ident-then-n-n")
    selector, name, count = args[0], args[1], args[3]
    if selector == "-u" and (not UNIT_NAME.fullmatch(name) or name not in UNITS):
        raise NotReadOnly("unit-not-on-the-list")
    if selector == "-t" and (not IDENT_NAME.fullmatch(name) or name not in IDENTS):
        raise NotReadOnly("identifier-not-on-the-list")
    if not count.isdigit() or not 1 <= int(count) <= JOURNAL_MAX_LINES:
        raise NotReadOnly("the-line-count-is-a-number-from-1-to-500")
    for word in args[4:]:
        if word not in _JOURNAL_FLAGS:
            raise NotReadOnly("journalctl-flag-not-allowed")


def assert_digest_path(path: str) -> None:
    """Refuse a digest path outside the listed directories or named like a secret.

    Raises:
        NotReadOnly: for a path that is not an absolute file name directly in a listed directory.
    """
    directory, _, name = path.rpartition("/")
    if directory not in DIGEST_DIRECTORIES or not name or name in (".", ".."):
        raise NotReadOnly("digest-path-outside-the-listed-directories")
    if SECRET_FILE_NAME.search(name):
        raise NotReadOnly("digest-path-named-like-a-secret")


def validate_table() -> None:
    """Hold every step of every check to the read-only rules (a test and the program call it).

    Raises:
        NotReadOnly: for the first step that is not read-only.
    """
    for name, steps in CHECKS.items():
        if not CHECK_NAME.fullmatch(name):
            raise NotReadOnly("check-name-not-allowed")
        for step in steps:
            assert_read_only(step)


# --- the request -------------------------------------------------------------------------------


def parse_request(text: str | None) -> str | None:
    """Return the check name a request names, or None when it is not exactly one known check."""
    if text is None or not CHECK_NAME.fullmatch(text) or text not in CHECKS:
        return None
    return text


# --- the fields a check may print ----------------------------------------------------------------
#
# The only way a check prints anything is `Out.put(name, value)`, and `put` checks both against the
# check's schema: the name must be one the check declares, and the value must be of the declared
# type. Anything else is counted in `fields_rejected` and never printed.

MAX_ITEMS: Final = 60  # the most indexed items (containers, images, runs) a check prints
MAX_RUNS: Final = 20

_INT: Final = re.compile(r"\d{1,9}")
_BOOL: Final = re.compile(r"true|false")
_TS: Final = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z|none")
_SHA256: Final = re.compile(
    r"sha256:[0-9a-f]{64}|[0-9a-f]{64}|absent|not-regular|too-large|unreadable|none"
)
_COMMIT: Final = re.compile(r"[0-9a-f]{40}|absent|unreadable|malformed|none")
_INT_OR_NONE: Final = re.compile(r"\d{1,9}|none")
_KEY: Final = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_INDEX: Final = re.compile(r"_\d{1,3}(?=_|\Z)")


def _enum(*words: str) -> re.Pattern[str]:
    return re.compile("|".join(re.escape(word) for word in words))


UNIT_ACTIVE: Final = ("active", "inactive", "failed", "activating", "deactivating", "reloading")
UNIT_LOAD: Final = ("loaded", "not-found", "masked", "error", "bad-setting")
UNIT_SUB: Final = (
    "running", "exited", "dead", "failed", "waiting", "start", "start-pre", "start-post", "stop",
    "stop-sigterm", "stop-sigkill", "auto-restart", "listening", "elapsed", "active",
)  # fmt: skip
UNIT_ENABLED: Final = (
    "enabled", "enabled-runtime", "disabled", "static", "indirect", "generated", "transient",
    "masked", "alias", "linked", "none",
)  # fmt: skip
UNIT_RESULT: Final = (
    "success", "exit-code", "signal", "core-dump", "timeout", "watchdog", "start-limit-hit",
    "resources", "oom-kill", "protocol", "none",
)  # fmt: skip
CONTAINER_STATE: Final = (
    "created", "running", "paused", "restarting", "removing", "exited", "dead",
)  # fmt: skip
CONTAINER_HEALTH: Final = ("healthy", "unhealthy", "starting", "none")
LOG_MODE: Final = ("apply", "check", "step")
LOG_VERDICT: Final = (
    "unchanged", "applied", "would-change", "refused", "busy", "failed", "timed-out", "error",
)  # fmt: skip
LOG_REASON: Final = (
    "ok", "refused", "bad-request", "step-mode-only", "step-not-allowed", "confirm-mismatch",
    "busy", "not-on-main", "rollback", "mode-mismatch", "no-floor", "bad-bundle", "unsigned",
    "bad-signature", "signer-not-allowed", "playbook-not-allowed", "config-invalid",
    "state-unsafe", "tool-missing", "git-failed", "io-error", "interrupted", "timed-out",
    "playbook-failed", "no-recap", "internal-error",
)  # fmt: skip
RUN_STATUS: Final = ("complete", "stopped")
# The verbs of the app host's entry point (`STEPS` in branchleft_tenant_entry.py) and the three
# results a request line ends in. A line of any other verb or result is not counted.
ENTRY_VERBS: Final = ("status", "claim", "secrets", "stack", "enable", "key", "owner", "restack")
ENTRY_RESULTS: Final = ("done", "failed", "refused")
STOP_REASON: Final = ("step-failed", "input-changed", "none")
# The plan steps of the provisioning controller (`STEP_IDS` and `DEPARTURE_STEP_IDS` in its
# `plan.ts`): the only step names a look prints. A run's stopped step is a key of the form
# `TENANT/STEP`; only the part after the slash, and only when it is one of these, leaves the host.
CONTROLLER_STEPS: Final = (
    "confirm-register-assignment", "escrow-stack-passphrase", "create-database",
    "mint-media-credential", "mint-state-credential", "render-host-secrets",
    "render-compose-file", "register-host-keys", "create-app-host-slot", "push-first-commit",
    "publish-mail-dns", "first-deploy", "create-owner-account", "publish-hostnames",
    "enrol-backups", "take-final-export", "withdraw-hostnames", "remove-app-host-slot",
    "withdraw-mail-dns", "revoke-media-credential", "revoke-state-credential", "erase-media",
    "purge-media-cache", "drop-database", "erase-backup-identity", "close-portal-organisation",
)  # fmt: skip
# Why a step failed, as a word. A `step-failed` event's reason is `NAME: message`; the first match
# of these, in this order, names it, and the message itself is never printed. The patterns are
# the controller's own fixed phrases (`fileTenantEntryInputs.ts`, `generatedSecrets.ts`,
# `tenantEntryHost.ts`, `dbEntryHost.ts`, `sshEntryTransport.ts`).
STEP_FAILURE_WORDS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("input_file_unopenable", re.compile(r"cannot be trusted: it cannot be opened")),
    ("input_file_untrusted", re.compile(r"cannot be trusted:")),
    ("no_entry_for_slot", re.compile(r"has no entry for slot")),
    ("no_database_credential", re.compile(r"no database credential is held")),
    ("claim_not_whole", re.compile(r"claim for .* is not whole")),
    ("status_unreadable", re.compile(r"answered status with nothing")),
    ("entry_refused", re.compile(r"tenant entry refused")),
    ("entry_busy_or_failed", re.compile(r"tenant entry \w+ (is busy|failed)")),
    ("db_host_refused", re.compile(r"db host refused")),
    ("db_host_failed", re.compile(r"db host create-tenant-db")),
    ("ssh_transport", re.compile(r"^SshTransport(Refused)?Error:")),
)
DIR_STATE: Final = ("present", "absent", "unreadable")
OTHER: Final = "other"

Schema = Mapping[str, re.Pattern[str]]


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text)


def _unit_keys(suffix: str) -> list[str]:
    return [f"unit_{_slug(unit)}_{suffix}" for unit in UNITS]


def _schema(*groups: Mapping[str, re.Pattern[str]]) -> Schema:
    merged: dict[str, re.Pattern[str]] = {
        "fields_rejected": _INT,
        "check_format_error": _BOOL,
    }
    for group in groups:
        merged.update(group)
    return merged


def _journal_schema(prefix: str, *, ssh: bool = False) -> dict[str, re.Pattern[str]]:
    keys = {
        f"{prefix}_entries": _INT,
        f"{prefix}_entries_error": _INT,
        f"{prefix}_entries_timeout": _INT,
        f"{prefix}_entries_denied": _INT,
        f"{prefix}_first_entry": _TS,
        f"{prefix}_last_entry": _TS,
        f"{prefix}_exit": _INT,
    }
    if ssh:
        keys[f"{prefix}_accepted"] = _INT
        keys[f"{prefix}_failed"] = _INT
    return keys


def _dir_schema(prefix: str) -> dict[str, re.Pattern[str]]:
    return {
        f"{prefix}_state": _enum(*DIR_STATE),
        f"{prefix}_files": _INT,
        f"{prefix}_dirs": _INT,
        f"{prefix}_links": _INT,
        f"{prefix}_root_only": _BOOL,
    }


_DIGEST_SCHEMA: Final = {f"sha256_{name}": _SHA256 for name in DIGEST_FIELDS.values()}
_EXPORT_DIGEST_SCHEMA: Final = {f"sha256_{name}": _SHA256 for name in EXPORT_DIGEST_FIELDS.values()}
# What a document's read says: the codes `Files.document` returns, by word.
DOC_STATUS: Final = ("ok", "absent", "unreadable", "not-regular", "too-large")
_DOC_STATUS: Final = dict(enumerate(DOC_STATUS))
PROMOTION_STATES: Final = ("pending", "approved")
_MODE: Final = re.compile(r"[0-7]{4}")
_DOCUMENT_SCHEMA: Final = {
    "demo_register_status": _enum(*DOC_STATUS),
    "demo_register_parse": _enum("ok", "unreadable"),
    "demo_register_mode": _MODE,
    "demo_register_owner_uid": _INT,
    "demo_register_owner_gid": _INT,
    "demo_register_entries": _INT,
    "demo_register_#_tenant_sha256": _SHA256,
    "pending_store_status": _enum(*DOC_STATUS),
    "pending_store_parse": _enum("ok", "unreadable"),
    "pending_requests_total": _INT,
    **{f"pending_requests_{state}": _INT for state in PROMOTION_STATES},
    "pending_requests_other": _INT,
}
_CONTROLLER_STEP_SLUGS: Final = tuple(_slug(step) for step in CONTROLLER_STEPS)
_CONTROLLER_FAILURE_WORDS: Final = (*(word for word, _ in STEP_FAILURE_WORDS), OTHER)
_CONTROLLER_ERRORS: Final[Mapping[str, str]] = {
    "ApprovalRequiredError": "approval_required",
    "ApprovalScopeError": "approval_scope",
    "RunConfigError": "run_config",
    "TrustedFileError": "trusted_file",
    "SshEntryStartupError": "ssh_entry_startup",
}

SCHEMAS: Final[Mapping[str, Schema]] = {
    "delivery": _schema(
        {
            "last_applied_commit": _COMMIT,
            "runs_logged": _INT,
            "run_#_verdict": _enum(*LOG_VERDICT, OTHER),
            "run_#_exit": _INT,
            "run_#_reason": _enum(*LOG_REASON, OTHER),
            "run_#_mode": _enum(*LOG_MODE),
            "run_#_commit": _COMMIT,
            "run_#_changed": _INT_OR_NONE,
            "run_#_started": _TS,
            "run_#_finished": _TS,
        },
        _DIGEST_SCHEMA,
    ),
    "units": _schema(
        {key: _enum(*UNIT_ACTIVE, "unknown") for key in _unit_keys("active")},
        {
            "failed_units": _INT,
            "failed_units_exit": _INT,
            "timers_listed": _INT,
            "timers_exit": _INT,
        },
    ),
    "unit-status": _schema(
        {key: _enum(*UNIT_LOAD, "unknown") for key in _unit_keys("load")},
        {key: _enum(*UNIT_ACTIVE, "unknown") for key in _unit_keys("active")},
        {key: _enum(*UNIT_SUB, OTHER) for key in _unit_keys("sub")},
        {key: _enum(*UNIT_ENABLED, OTHER) for key in _unit_keys("enabled")},
        {key: _enum(*UNIT_RESULT, OTHER) for key in _unit_keys("result")},
        {key: _INT_OR_NONE for key in _unit_keys("restarts")},
        {key: _TS for key in _unit_keys("since")},
        {key: _INT for key in _unit_keys("exit")},
    ),
    "containers": _schema(
        {
            "containers_listed": _INT,
            "containers_up": _INT,
            "containers_unhealthy": _INT,
            "containers_restarting": _INT,
            "containers_exit": _INT,
        }
    ),
    "container-health": _schema(
        {
            "containers_inspected": _INT,
            "containers_skipped": _INT,
            "containers_omitted": _INT,
            "containers_unhealthy": _INT,
            "containers_exit": _INT,
            "container_#_state": _enum(*CONTAINER_STATE, OTHER),
            "container_#_health": _enum(*CONTAINER_HEALTH, OTHER),
            "container_#_restarts": _INT,
            "container_#_started": _TS,
            "container_#_image_id": _SHA256,
            "container_#_volumes": _INT,
            "container_#_volume_#_name": re.compile(VOLUME_NAME),
            "container_#_volume_#_dest": re.compile(VOLUME_DEST),
        }
    ),
    "image-digests": _schema(
        {
            "images_listed": _INT,
            "images_omitted": _INT,
            "images_exit": _INT,
            "image_#_digest": _SHA256,
            "image_#_id": _SHA256,
        }
    ),
    "files-sha256": _schema(_DIGEST_SCHEMA, _EXPORT_DIGEST_SCHEMA, _DOCUMENT_SCHEMA),
    "etc-branchleft": _schema(
        _dir_schema("etc_branchleft"), _dir_schema("secrets_dir"), _dir_schema("control_plane")
    ),
    "listeners": _schema(
        {
            "tcp_listeners": _INT,
            "tcp_listeners_loopback": _INT,
            "tcp_listeners_wildcard": _INT,
            "tcp_listeners_other": _INT,
            "listeners_exit": _INT,
        }
    ),
    "journal-docker": _schema(_journal_schema("journal_docker")),
    "journal-ssh": _schema(_journal_schema("journal_ssh", ssh=True)),
    "journal-broker": _schema(_journal_schema("journal_broker")),
    "journal-ring": _schema(_journal_schema("journal_ring")),
    "controller-pass": _schema(
        _journal_schema("journal_controller"),
        _journal_schema("journal_relay"),
        _journal_schema("journal_entry"),
        _journal_schema("journal_db_entry"),
        _journal_schema("journal_ssh", ssh=True),
        {
            "controller_runs": _INT,
            "controller_runs_complete": _INT,
            "controller_runs_stopped": _INT,
            "controller_errors": _INT,
            "controller_errors_other": _INT,
            **{f"controller_errors_{name}": _INT for name in _CONTROLLER_ERRORS.values()},
            "controller_run_#_status": _enum(*RUN_STATUS),
            "controller_run_#_ran": _INT,
            "controller_run_#_skipped": _INT,
            "controller_run_#_not_applicable": _INT,
            "controller_run_#_report_failures": _INT,
            "controller_run_#_stop_reason": _enum(*STOP_REASON),
            "controller_run_#_stopped_step": _enum(*CONTROLLER_STEPS, "none", OTHER),
            # The `step-failed` events in the journal: by step and by why, as counts.
            **{f"controller_step_failed_{slug}": _INT for slug in _CONTROLLER_STEP_SLUGS},
            "controller_step_failed_other": _INT,
            **{f"controller_step_failed_why_{word}": _INT for word in _CONTROLLER_FAILURE_WORDS},
            # The results the two entry points and the approvals relay logged, as counts.
            **{
                f"entry_verb_{verb}_{result}": _INT
                for verb in ENTRY_VERBS
                for result in ENTRY_RESULTS
            },
            "db_entry_created": _INT,
            "db_entry_created_undelivered": _INT,
            "db_entry_refused": _INT,
            "relay_runs_added": _INT,
            "relay_approvals_added": _INT,
            "relay_runs_unchanged": _INT,
            "relay_runs_refused": _INT,
        },
    ),
}

HEADER: Final = re.compile(r"host-look check=[a-z][a-z0-9-]{0,31}\Z")
REFUSAL: Final = re.compile(
    r"host-look (refused|error) reason=(arguments|not-root|bad-request|not-read-only)\Z"
)


def field_ok(schema: Schema, name: str, value: str) -> bool:
    """Say whether `name: value` is a field the schema allows, with a value of its type."""
    if not _KEY.fullmatch(name):
        return False
    pattern = schema.get(_INDEX.sub("_#", name))
    return pattern is not None and pattern.fullmatch(value) is not None


class Out:
    """The lines a check prints. A name or value outside the schema is counted, never printed."""

    def __init__(self, schema: Schema) -> None:
        """Start an empty output for one check's schema."""
        self._schema = schema
        self._lines: list[str] = []
        self.rejected = 0

    def put(self, name: str, value: object) -> None:
        """Add `name: value` when the schema allows it."""
        text = str(value).lower() if isinstance(value, bool) else str(value)
        if field_ok(self._schema, name, text):
            self._lines.append(f"{name}: {text}\n")
        else:
            self.rejected += 1

    def text(self) -> str:
        """Return the lines, with the count of what was refused."""
        tail = [f"fields_rejected: {self.rejected}\n"] if self.rejected else []
        return "".join([*self._lines, *tail])


def filter_output(check: str, text: str) -> tuple[str, int]:
    """Keep only the lines a host's answer to `check` may hold. Return (text, lines dropped).

    A line is kept when it is the program's header, one of its fixed refusal lines, or a field of
    the check's schema with a value of its type. Anything else, whatever it says, is dropped and
    only counted: this is the second guard, in front of the world-readable job log.
    """
    schema = SCHEMAS.get(check, {})
    kept: list[str] = []
    dropped = 0
    for line in text.splitlines():
        name, separator, value = line.partition(": ")
        if (
            HEADER.fullmatch(line)
            or REFUSAL.fullmatch(line)
            or (separator and field_ok(schema, name, value))
        ):
            kept.append(line + "\n")
        elif line.strip():
            dropped += 1
    return "".join(kept), dropped


# --- running a check ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Raw:
    """What a step returned on the host: an exit code and lines that are read, never printed."""

    code: int
    lines: tuple[str, ...] = ()
    skipped: int = 0


Runner = Callable[[Sequence[str], int], tuple[int, str]]


def run_command(argv: Sequence[str], timeout: int) -> tuple[int, str]:
    """Start one argument list, no shell, no input, a fixed environment, and return its output."""
    try:
        done = subprocess.run(  # noqa: S603 (argv is a checked, fixed list)
            list(argv),
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env={"PATH": PATH_ENV, "LANG": "C", "SYSTEMD_PAGER": "", "SYSTEMD_COLORS": "0"},
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return 124, ""
    except OSError:
        return 127, ""
    return done.returncode, done.stdout.decode("utf-8", errors="replace")


class Files:
    """The three file-reading step kinds, on the real filesystem. A test supplies another."""

    def tail(self, path: str) -> Raw:
        """The last lines of one allowed file. Code 1 is absent, 2 is unreadable."""
        lines = TAIL_PATHS[path]
        try:
            with open(path, "rb") as handle:  # noqa: PTH123
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                handle.seek(max(0, size - 16384))
                data = handle.read().decode("utf-8", errors="replace")
        except FileNotFoundError:
            return Raw(1)
        except OSError:
            return Raw(2)
        return Raw(0, tuple(data.splitlines()[-lines:]))

    def digest(self, path: str) -> Raw:
        """The SHA-256 of one allowed file, or one state word, as the only line."""
        target = Path(path)
        try:
            if target.is_symlink() or not target.is_file():
                return Raw(0, ("absent" if not target.exists() else "not-regular",))
            if target.stat().st_size > FILE_LIMIT:
                return Raw(0, ("too-large",))
            return Raw(0, (hashlib.sha256(target.read_bytes()).hexdigest(),))
        except OSError:
            return Raw(0, ("unreadable",))

    def names(self, directory: str) -> Raw:
        """One line per entry of one allowed directory: kind, mode, uid, gid. Never the name."""
        try:
            entries = list(os.scandir(directory))
        except FileNotFoundError:
            return Raw(1)
        except OSError:
            return Raw(2)
        out = []
        for entry in entries:
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if entry.is_symlink():
                kind = "link"
            elif entry.is_dir(follow_symlinks=False):
                kind = "dir"
            else:
                kind = "file"
            out.append(f"{kind} {info.st_mode & 0o7777:04o} {info.st_uid} {info.st_gid}")
        return Raw(0, tuple(out))

    def document(self, path: str) -> Raw:
        """The mode and owner of one allowed document, then its text. Codes: 1 absent, 2 unreadable,
        3 not a regular file (a link counts as one), 4 too large. The text is never printed."""
        target = Path(path)
        try:
            info = target.lstat()
        except FileNotFoundError:
            return Raw(1)
        except OSError:
            return Raw(2)
        if (info.st_mode & 0o170000) != 0o100000:
            return Raw(3)
        if info.st_size > FILE_LIMIT:
            return Raw(4)
        try:
            text = target.read_bytes().decode("utf-8", errors="replace")
        except OSError:
            return Raw(2)
        return Raw(0, (f"{info.st_mode & 0o7777:04o} {info.st_uid} {info.st_gid}", text))


def _each_container(fmt: str, runner: Runner) -> Raw:
    code, listing = runner((DOCKER, "ps", "--format", "{{.Names}}"), STEP_SECONDS)
    if code != 0:
        return Raw(code)
    out: list[str] = []
    skipped = 0
    for name in (line.strip() for line in listing.splitlines() if line.strip()):
        if not CONTAINER_NAME.fullmatch(name):
            skipped += 1
            continue
        _, text = runner((DOCKER, "inspect", "--format", fmt, name), STEP_SECONDS)
        out.append(text.strip())
    return Raw(0, tuple(out), skipped)


def run_step(step: Step, runner: Runner, files: Files) -> Raw:
    """Run one step that has passed `assert_read_only`, and return what it read."""
    assert_read_only(step)
    if isinstance(step, Run):
        code, text = runner(step.argv, STEP_SECONDS)
        return Raw(code, tuple(text.splitlines()))
    if isinstance(step, EachContainer):
        return _each_container(step.format, runner)
    if isinstance(step, Tail):
        return files.tail(step.path)
    if isinstance(step, Digest):
        return files.digest(step.path)
    if isinstance(step, Document):
        return files.document(step.path)
    return files.names(step.directory)


# --- the formatters: raw output in, allowed fields out ---------------------------------------

Formatter = Callable[[Out, Sequence[Raw]], None]

_JOURNAL_LINE: Final = re.compile(
    r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})([+-]\d{2}:?\d{2}|Z)\s+(.*)\Z"
)
_ERROR_CLASS: Final = re.compile(r"(?i)\b(error|fatal|panic|exception|failed|failure)\b")
_TIMEOUT_CLASS: Final = re.compile(r"(?i)time[ds]?[ -]?out")
_DENIED_CLASS: Final = re.compile(r"(?i)\b(denied|refused|unauthori[sz]ed|forbidden)\b")
_SSH_ACCEPTED: Final = re.compile(r"\bAccepted \w+ for\b")
_SSH_FAILED: Final = re.compile(
    r"\b(Failed \w+ for|Invalid user|authentication failure|maximum authentication attempts)"
)
_SYSTEMD_STAMP: Final = re.compile(r"\w{3} (\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}) (?:UTC|GMT)\Z")
_RFC3339: Final = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?Z\Z")
_INSPECT_LINE: Final = re.compile(
    r"id=(sha256:[0-9a-f]{64}) state=([a-z]+) health=([a-z]+) restarts=(\d+) started=(\S+)"
    rf"((?: volume={VOLUME_NAME} dest={VOLUME_DEST})*)\Z"
)
_VOLUME: Final = re.compile(rf" volume=({VOLUME_NAME}) dest=({VOLUME_DEST})")
_SHA_ID: Final = re.compile(r"sha256:[0-9a-f]{64}\Z")
_COMMIT_ID: Final = re.compile(r"[0-9a-f]{40}\Z")
_LOG_FIELD: Final = re.compile(r"(\w+)=(\S+)")


def _pick(value: str, allowed: Sequence[str], fallback: str) -> str:
    return value if value in allowed else fallback


def _stamp(date: str, time: str) -> str:
    return f"{date}T{time}Z"


def _exit(out: Out, name: str, raw: Raw) -> None:
    if raw.code != 0:
        out.put(name, raw.code)


def _journal_time(match: re.Match[str]) -> datetime | None:
    try:
        moment = datetime.strptime(f"{match[1]}{match[2]}", "%Y-%m-%dT%H:%M:%S%z")
    except ValueError:
        return None
    return moment.astimezone(UTC)


def _journal_entries(raw: Raw) -> list[tuple[datetime, str]]:
    entries = []
    for line in raw.lines:
        match = _JOURNAL_LINE.match(line)
        moment = _journal_time(match) if match else None
        if match and moment:
            entries.append((moment, match[3]))
    return entries


def _journal(out: Out, prefix: str, raw: Raw, *, ssh: bool = False) -> None:
    entries = _journal_entries(raw)
    _exit(out, f"{prefix}_exit", raw)
    out.put(f"{prefix}_entries", len(entries))
    for name, pattern in (
        ("error", _ERROR_CLASS),
        ("timeout", _TIMEOUT_CLASS),
        ("denied", _DENIED_CLASS),
    ):
        out.put(f"{prefix}_entries_{name}", sum(1 for _, text in entries if pattern.search(text)))
    first = entries[0][0].strftime("%Y-%m-%dT%H:%M:%SZ") if entries else "none"
    last = entries[-1][0].strftime("%Y-%m-%dT%H:%M:%SZ") if entries else "none"
    out.put(f"{prefix}_first_entry", first)
    out.put(f"{prefix}_last_entry", last)
    if ssh:
        out.put(f"{prefix}_accepted", sum(1 for _, text in entries if _SSH_ACCEPTED.search(text)))
        out.put(f"{prefix}_failed", sum(1 for _, text in entries if _SSH_FAILED.search(text)))


def _digest_value(raw: Raw) -> str:
    value = raw.lines[0] if raw.lines else "unreadable"
    return value if _SHA256.fullmatch(value) else "unreadable"


def _put_digests(out: Out, results: Sequence[Raw], paths: Sequence[str]) -> None:
    for path, raw in zip(paths, results, strict=True):
        out.put(f"sha256_{_ALL_DIGEST_FIELDS[path]}", _digest_value(raw))


def _commit(raw: Raw) -> str:
    if raw.code == 1:
        return "absent"
    if raw.code != 0:
        return "unreadable"
    last = next((line.strip() for line in reversed(raw.lines) if line.strip()), "")
    return last if _COMMIT_ID.fullmatch(last) else "malformed"


def _dash(value: str) -> str:
    return "none" if value == "-" else value


def fmt_delivery(out: Out, results: Sequence[Raw]) -> None:
    """The floor, the last runs as named fields, and the digests of the delivered files."""
    floor, log, *digests = results
    out.put("last_applied_commit", _commit(floor))
    runs = [dict(_LOG_FIELD.findall(line)) for line in log.lines if line.strip()]
    out.put("runs_logged", len(runs))
    for index, run in enumerate(runs[-MAX_RUNS:], start=1):
        for name in (
            "verdict",
            "exit",
            "reason",
            "mode",
            "commit",
            "changed",
            "started",
            "finished",
        ):
            if name not in run:
                continue
            value = _dash(run[name])
            if name == "verdict":
                value = _pick(value, LOG_VERDICT, OTHER)
            elif name == "reason":
                value = _pick(value, LOG_REASON, OTHER)
            out.put(f"run_{index}_{name}", value)
    _put_digests(out, digests, DIGEST_PATHS)


def fmt_units(out: Out, results: Sequence[Raw]) -> None:
    """Each named unit's active state, the count of failed units and of timers."""
    active, failed, timers = results
    states = [line.strip() for line in active.lines if line.strip()]
    for index, unit in enumerate(UNITS):
        state = states[index] if len(states) == len(UNITS) else "unknown"
        out.put(f"unit_{_slug(unit)}_active", _pick(state, UNIT_ACTIVE, "unknown"))
    _exit(out, "failed_units_exit", failed)
    if failed.code == 0:
        out.put("failed_units", sum(1 for line in failed.lines if line.strip()))
    _exit(out, "timers_exit", timers)
    if timers.code == 0:
        out.put(
            "timers_listed",
            sum(1 for line in timers.lines if any(w.endswith(".timer") for w in line.split())),
        )


def _properties(raw: Raw) -> dict[str, str]:
    return dict(line.partition("=")[::2] for line in raw.lines if "=" in line)


def fmt_unit_status(out: Out, results: Sequence[Raw]) -> None:
    """Load, active and sub state, enablement, result, restarts and start time of each unit."""
    for unit, raw in zip(UNITS, results, strict=True):
        slug = _slug(unit)
        _exit(out, f"unit_{slug}_exit", raw)
        props = _properties(raw)
        stamp = _SYSTEMD_STAMP.fullmatch(props.get("ActiveEnterTimestamp", ""))
        restarts = props.get("NRestarts", "")
        out.put(f"unit_{slug}_load", _pick(props.get("LoadState", ""), UNIT_LOAD, "unknown"))
        out.put(f"unit_{slug}_active", _pick(props.get("ActiveState", ""), UNIT_ACTIVE, "unknown"))
        out.put(f"unit_{slug}_sub", _pick(props.get("SubState", ""), UNIT_SUB, OTHER))
        enabled = props.get("UnitFileState", "") or "none"
        out.put(f"unit_{slug}_enabled", _pick(enabled, UNIT_ENABLED, OTHER))
        result = props.get("Result", "") or "none"
        out.put(f"unit_{slug}_result", _pick(result, UNIT_RESULT, OTHER))
        out.put(f"unit_{slug}_restarts", restarts if restarts.isdigit() else "none")
        out.put(f"unit_{slug}_since", _stamp(stamp[1], stamp[2]) if stamp else "none")


def fmt_containers(out: Out, results: Sequence[Raw]) -> None:
    """How many containers are listed, up, unhealthy and restarting: never a name or an image."""
    (listing,) = results
    _exit(out, "containers_exit", listing)
    if listing.code != 0:
        return
    statuses = [line.split("\t")[-1] for line in listing.lines if line.strip()]
    out.put("containers_listed", len(statuses))
    out.put("containers_up", sum(1 for status in statuses if status.startswith("Up")))
    out.put("containers_unhealthy", sum(1 for status in statuses if "(unhealthy)" in status))
    out.put(
        "containers_restarting", sum(1 for status in statuses if status.startswith("Restarting"))
    )


def fmt_container_health(out: Out, results: Sequence[Raw]) -> None:
    """Per container, by position: image id, state, health, restart count, start time, and its
    named volumes (name and destination in the container)."""
    (inspected,) = results
    _exit(out, "containers_exit", inspected)
    if inspected.code != 0:
        return
    parsed = [_INSPECT_LINE.fullmatch(line) for line in inspected.lines]
    good = [match for match in parsed if match]
    out.put("containers_inspected", len(good))
    out.put("containers_skipped", inspected.skipped + len(parsed) - len(good))
    out.put("containers_omitted", max(0, len(good) - MAX_ITEMS))
    unhealthy = 0
    for index, match in enumerate(good, start=1):
        image_id, state, health, restarts, started, mounts = match.groups()
        stamp = _RFC3339.fullmatch(started)
        volumes = _VOLUME.findall(mounts)
        unhealthy += health == "unhealthy"
        if index <= MAX_ITEMS:
            out.put(f"container_{index}_image_id", image_id)
            out.put(f"container_{index}_state", _pick(state, CONTAINER_STATE, OTHER))
            out.put(f"container_{index}_health", _pick(health, CONTAINER_HEALTH, OTHER))
            out.put(f"container_{index}_restarts", restarts)
            out.put(f"container_{index}_started", f"{stamp[1]}Z" if stamp else "none")
            out.put(f"container_{index}_volumes", len(volumes))
            for number, (name, dest) in enumerate(volumes, start=1):
                out.put(f"container_{index}_volume_{number}_name", name)
                out.put(f"container_{index}_volume_{number}_dest", dest)
    out.put("containers_unhealthy", unhealthy)


def fmt_image_digests(out: Out, results: Sequence[Raw]) -> None:
    """Per image, by position: its digest and its id. Never a repository or tag."""
    (listing,) = results
    _exit(out, "images_exit", listing)
    if listing.code != 0:
        return
    rows = [line.split("\t") for line in listing.lines if line.strip()]
    out.put("images_listed", len(rows))
    out.put("images_omitted", max(0, len(rows) - MAX_ITEMS))
    for index, row in enumerate(rows[:MAX_ITEMS], start=1):
        digest = row[1] if len(row) > 1 and _SHA_ID.fullmatch(row[1]) else "none"
        image_id = row[2] if len(row) > 2 and _SHA_ID.fullmatch(row[2]) else "none"
        out.put(f"image_{index}_digest", digest)
        out.put(f"image_{index}_id", image_id)


def _demo_register(out: Out, raw: Raw) -> None:
    """The demo register's mode and owner, its entry count, and a SHA-256 of each tenant id."""
    out.put("demo_register_status", _DOC_STATUS.get(raw.code, "unreadable"))
    if raw.code != 0:
        return
    mode, uid, gid = raw.lines[0].split()
    out.put("demo_register_mode", mode)
    out.put("demo_register_owner_uid", uid)
    out.put("demo_register_owner_gid", gid)
    try:
        entries = json.loads(raw.lines[1])["demos"]
        ids = [str(entry["tenantId"]) for entry in entries]
    except (ValueError, KeyError, TypeError, IndexError):
        out.put("demo_register_parse", "unreadable")
        return
    out.put("demo_register_parse", "ok")
    out.put("demo_register_entries", len(ids))
    for index, tenant in enumerate(ids[:MAX_ITEMS], start=1):
        out.put(f"demo_register_{index}_tenant_sha256", hashlib.sha256(tenant.encode()).hexdigest())


def _pending_store(out: Out, raw: Raw) -> None:
    """The pending-request store's requests, counted by state. No id, tenant or content."""
    out.put("pending_store_status", _DOC_STATUS.get(raw.code, "unreadable"))
    if raw.code != 0:
        return
    try:
        states = [str(request["state"]) for request in json.loads(raw.lines[1])["requests"]]
    except (ValueError, KeyError, TypeError, IndexError):
        out.put("pending_store_parse", "unreadable")
        return
    out.put("pending_store_parse", "ok")
    out.put("pending_requests_total", len(states))
    for state in PROMOTION_STATES:
        out.put(f"pending_requests_{state}", states.count(state))
    out.put("pending_requests_other", sum(1 for s in states if s not in PROMOTION_STATES))


def fmt_files_sha256(out: Out, results: Sequence[Raw]) -> None:
    """The digest of each delivered file and each export-bundler file, under a fixed field name;
    then the two documents."""
    digest_paths = (*DIGEST_PATHS, *EXPORT_DIGEST_PATHS)
    digests, (demo, pending) = results[: len(digest_paths)], results[len(digest_paths) :]
    _put_digests(out, digests, digest_paths)
    _demo_register(out, demo)
    _pending_store(out, pending)


def _directory(out: Out, prefix: str, raw: Raw) -> None:
    out.put(f"{prefix}_state", {0: "present", 1: "absent"}.get(raw.code, "unreadable"))
    if raw.code != 0:
        return
    rows = [line.split() for line in raw.lines]
    for kind, name in (("file", "files"), ("dir", "dirs"), ("link", "links")):
        out.put(f"{prefix}_{name}", sum(1 for row in rows if row[0] == kind))
    root_only = all(row[2] == "0" and int(row[1], 8) & 0o077 == 0 for row in rows)
    out.put(f"{prefix}_root_only", root_only)


def fmt_etc_branchleft(out: Out, results: Sequence[Raw]) -> None:
    """The count of entries in three directories and whether they are root-only. No names."""
    for prefix, raw in zip(
        ("etc_branchleft", "secrets_dir", "control_plane"), results, strict=True
    ):
        _directory(out, prefix, raw)


def _address_class(local: str) -> str:
    host = local.rpartition(":")[0].strip("[]").partition("%")[0]
    if host.startswith("127.") or host == "::1":
        return "loopback"
    if host in ("*", "0.0.0.0", "::", ""):  # noqa: S104 (a word read from `ss`, nothing is bound)
        return "wildcard"
    return "other"


def fmt_listeners(out: Out, results: Sequence[Raw]) -> None:
    """The count of listening TCP sockets by kind of address. Never an address or a port."""
    (sockets,) = results
    _exit(out, "listeners_exit", sockets)
    if sockets.code != 0:
        return
    classes = [_address_class(line.split()[3]) for line in sockets.lines if len(line.split()) >= 4]
    out.put("tcp_listeners", len(classes))
    for kind in ("loopback", "wildcard", "other"):
        out.put(f"tcp_listeners_{kind}", classes.count(kind))


def _journal_formatter(prefix: str, *, ssh: bool = False) -> Formatter:
    def fmt(out: Out, results: Sequence[Raw]) -> None:
        _journal(out, prefix, results[0], ssh=ssh)

    return fmt


def _controller_records(raw: Raw) -> list[dict[str, object]]:
    records: list[dict[str, object]] = []
    for _, text in _journal_entries(raw):
        start = text.find("{")
        if start < 0:
            continue
        try:
            record = json.loads(text[start:])
        except ValueError:
            continue
        if isinstance(record, dict):
            records.append(record)
    return records


def _count(value: object) -> int:
    return len(value) if isinstance(value, list) else 0


def _step_of(key: object) -> str:
    """The plan step a `TENANT/STEP` key names, if it is one of the known steps, else `other`."""
    step = str(key).rpartition("/")[2]
    return step if step in CONTROLLER_STEPS else OTHER


def _stopped_step(stopped: object) -> str:
    if not isinstance(stopped, dict):
        return "none"
    return _step_of(stopped.get("key"))


def _failure_word(reason: object) -> str:
    text = str(reason)
    return next((word for word, pattern in STEP_FAILURE_WORDS if pattern.search(text)), OTHER)


def _step_failures(out: Out, records: Sequence[dict[str, object]]) -> None:
    """Count the controller's `step-failed` events by step and by why. Never a key or a reason."""
    failed = [record for record in records if record.get("type") == "step-failed"]
    steps = [_step_of(record.get("key")) for record in failed]
    for step in CONTROLLER_STEPS:
        out.put(f"controller_step_failed_{_slug(step)}", steps.count(step))
    out.put("controller_step_failed_other", steps.count(OTHER))
    words = [_failure_word(record.get("reason")) for record in failed]
    for word in _CONTROLLER_FAILURE_WORDS:
        out.put(f"controller_step_failed_why_{word}", words.count(word))


def _controller(out: Out, raw: Raw) -> None:
    records = _controller_records(raw)
    runs = [record for record in records if record.get("status") in RUN_STATUS]
    errors = [record for record in records if "error" in record and "status" not in record]
    out.put("controller_runs", len(runs))
    for status in RUN_STATUS:
        out.put(f"controller_runs_{status}", sum(1 for run in runs if run["status"] == status))
    for index, run in enumerate(runs[-MAX_RUNS:], start=1):
        stopped = run.get("stoppedAt")
        reason = stopped.get("reason") if isinstance(stopped, dict) else None
        failures = run.get("reportFailures")
        out.put(f"controller_run_{index}_status", run["status"])
        out.put(f"controller_run_{index}_ran", _count(run.get("ran")))
        out.put(f"controller_run_{index}_skipped", _count(run.get("skipped")))
        out.put(f"controller_run_{index}_not_applicable", _count(run.get("notApplicable")))
        out.put(
            f"controller_run_{index}_report_failures",
            failures if isinstance(failures, int) and not isinstance(failures, bool) else 0,
        )
        out.put(f"controller_run_{index}_stop_reason", _pick(str(reason), STOP_REASON, "none"))
        out.put(f"controller_run_{index}_stopped_step", _stopped_step(stopped))
    _step_failures(out, records)
    out.put("controller_errors", len(errors))
    kinds = [_CONTROLLER_ERRORS.get(str(error["error"]), OTHER) for error in errors]
    for kind in (*_CONTROLLER_ERRORS.values(), OTHER):
        out.put(f"controller_errors_{kind}", kinds.count(kind))


_ENTRY_RESULT: Final = re.compile(
    r"\bverb=(" + "|".join(ENTRY_VERBS) + r") slug=\S+ result=(" + "|".join(ENTRY_RESULTS) + r")\b"
)
_DB_ENTRY_RESULT: Final = re.compile(r"\]: (created-undelivered|created|refused)(?: |\Z)")
_RELAY_ADDED: Final = re.compile(r"\brelay: (\d{1,9}) new approval\(s\) added")
_RELAY_UNCHANGED: Final = re.compile(r"\brelay: ledger up to date")
_RELAY_REFUSED: Final = re.compile(r"\brelay refused:")


def _entry_results(out: Out, raw: Raw) -> None:
    """Count the app host entry point's result lines by verb and result: never a slug."""
    counts = dict.fromkeys(((verb, result) for verb in ENTRY_VERBS for result in ENTRY_RESULTS), 0)
    for _, text in _journal_entries(raw):
        match = _ENTRY_RESULT.search(text)
        if match:
            counts[(match[1], match[2])] += 1
    for (verb, result), count in counts.items():
        out.put(f"entry_verb_{verb}_{result}", count)


def _db_entry_results(out: Out, raw: Raw) -> None:
    """Count the database host entry point's outcomes: never a database name or a reason."""
    words = [m[1] for _, text in _journal_entries(raw) if (m := _DB_ENTRY_RESULT.search(text))]
    out.put("db_entry_created", words.count("created"))
    out.put("db_entry_created_undelivered", words.count("created-undelivered"))
    out.put("db_entry_refused", words.count("refused"))


def _relay_results(out: Out, raw: Raw) -> None:
    """Count the approvals relay's runs: those that added approvals, changed nothing, refused."""
    texts = [text for _, text in _journal_entries(raw)]
    added = [int(m[1]) for text in texts if (m := _RELAY_ADDED.search(text))]
    out.put("relay_runs_added", sum(1 for number in added if number > 0))
    out.put("relay_approvals_added", sum(added))
    out.put("relay_runs_unchanged", sum(1 for text in texts if _RELAY_UNCHANGED.search(text)))
    out.put("relay_runs_refused", sum(1 for text in texts if _RELAY_REFUSED.search(text)))


def fmt_controller_pass(out: Out, results: Sequence[Raw]) -> None:
    """The controller's runs by position and the counts of each journal that shows its pass."""
    unit, relay, entry, db_entry, ssh = results
    _controller(out, unit)
    _relay_results(out, relay)
    _entry_results(out, entry)
    _db_entry_results(out, db_entry)
    _journal(out, "journal_controller", unit)
    _journal(out, "journal_relay", relay)
    _journal(out, "journal_entry", entry)
    _journal(out, "journal_db_entry", db_entry)
    _journal(out, "journal_ssh", ssh, ssh=True)


FORMATTERS: Final[Mapping[str, Formatter]] = {
    "delivery": fmt_delivery,
    "units": fmt_units,
    "unit-status": fmt_unit_status,
    "containers": fmt_containers,
    "container-health": fmt_container_health,
    "image-digests": fmt_image_digests,
    "files-sha256": fmt_files_sha256,
    "etc-branchleft": fmt_etc_branchleft,
    "listeners": fmt_listeners,
    "journal-docker": _journal_formatter("journal_docker"),
    "journal-ssh": _journal_formatter("journal_ssh", ssh=True),
    "journal-broker": _journal_formatter("journal_broker"),
    "journal-ring": _journal_formatter("journal_ring"),
    "controller-pass": fmt_controller_pass,
}


def run_check(name: str, runner: Runner = run_command, files: Files | None = None) -> str:
    """Run the named check and return its allowed fields, bounded.

    Raises:
        NotReadOnly: when a step of the check is not read-only, before anything runs.
        KeyError: when the name is not a check.
    """
    steps = CHECKS[name]
    for step in steps:
        assert_read_only(step)
    results = [run_step(step, runner, files or Files()) for step in steps]
    out = Out(SCHEMAS[name])
    try:
        FORMATTERS[name](out, results)
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        out = Out(SCHEMAS[name])
        out.put("check_format_error", True)
    return out.text()[:OUTPUT_LIMIT]


def serve(
    environment: Mapping[str, str],
    argv: Sequence[str],
    runner: Runner = run_command,
    files: Files | None = None,
) -> tuple[int, str]:
    """The forced command: the request is `SSH_ORIGINAL_COMMAND`, a check name, and no argument."""
    if len(argv) != 0:
        return 20, "host-look refused reason=arguments\n"
    if os.geteuid() != 0 and runner is run_command:
        return 20, "host-look refused reason=not-root\n"
    name = parse_request(environment.get("SSH_ORIGINAL_COMMAND"))
    if name is None:
        return 20, "host-look refused reason=bad-request\n"
    try:
        validate_table()
        text = run_check(name, runner, files)
    except NotReadOnly:
        return 40, "host-look error reason=not-read-only\n"
    return 0, f"host-look check={name}\n{text}"


def main() -> int:
    """Entry point of the forced command."""
    code, text = serve(os.environ, sys.argv[1:])
    sys.stdout.write(text)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
