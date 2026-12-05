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
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import subprocess  # noqa: S404 (the one place a command is started, argument list only)
import sys
import time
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
UNIT_NAME: Final = re.compile(r"[a-z][a-z0-9_.@-]{0,62}\.(service|timer|path|socket)\Z")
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
    # demo1: the egress program's unit and the dead-man timer that puts its last confirmed table
    # back (a transient unit: `inactive` means no apply is waiting to be confirmed).
    "branchleft-demo-egress.service",
    "branchleft-demo-egress-revert.timer",
    # Private-only hosts: the host-egress reconciler (default route and resolver) and its timer.
    "branchleft-host-egress.service",
    "branchleft-host-egress.timer",
)
BROKER_UNIT: Final = "branchleft-broker.service"
# Syslog identifiers the two tenant entry points write under (not lines of any unit).
IDENTS: Final[tuple[str, ...]] = ("branchleft-tenant-entry", "branchleft-tenant-db-entry")

# demo1's seven slots (0 to 6) each own two named Docker volumes: the Ghost data volume
# `ghost-demo-<uid>-data` (the slot's uid is 30001 plus its number) and the content volume
# `ghost-slot-<n>-content`. These fixed names are the only volume names the look prints, and only as
# present or absent: a volume of any other name is counted and never named. The volume list is the
# one `docker volume` command, in the one exact shape below.
DEMO_SLOT_NUMBERS: Final[tuple[str, ...]] = tuple(str(number) for number in range(7))
DEMO_UID_BASE: Final = 30001
VOLUME_ROOT_DIR: Final = "/var/lib/docker/volumes"
SLOT_VOLUME_NAMES: Final[Mapping[str, str]] = {
    **{
        f"slot_{number}_data": f"ghost-demo-{DEMO_UID_BASE + int(number)}-data"
        for number in DEMO_SLOT_NUMBERS
    },
    **{f"slot_{number}_content": f"ghost-slot-{number}-content" for number in DEMO_SLOT_NUMBERS},
}
# The data of each such volume, whose entries are counted by kind (never named, never opened).
SLOT_VOLUME_DIRECTORIES: Final[tuple[str, ...]] = tuple(
    f"{VOLUME_ROOT_DIR}/{name}/_data" for name in SLOT_VOLUME_NAMES.values()
)

# The files that pin the image a demo service runs, one `KEY=name@sha256:digest` line each. Only the
# digest is read out of the line; the name is the host's own label for the image and is never kept.
CONTROL_PLANE_PIN_PATH: Final = "/etc/branchleft/control-plane.image.env"
PIN_FILES: Final[Mapping[str, tuple[str, str]]] = {
    "/etc/branchleft/mail-spool.image.env": ("mail_spool", "IMAGE"),
    "/etc/branchleft/demo-sidecar.image.env": ("sidecar", "DEMO_SIDECAR_IMAGE"),
    # ops1: the pin the deploy wrapper wrote for the portal stack from the owner's pin
    # (`control_plane_app_image`): the one image the portal, console and provisioning API run.
    CONTROL_PLANE_PIN_PATH: ("control_plane", "IMAGE"),
}
# The portal stack's standing containers, by service, as Compose names them (the project name, the
# service and the replica number). Only these names are ever looked up; a running container of any
# other name is counted and never named. The migration is a one-off run with no standing container,
# so it has none here. The portal, the console and the provisioning API run the pinned image;
# zitadel's own image is pinned in the stack's compose file, not in the owner's inputs.
PORTAL_STACK_CONTAINERS: Final[Mapping[str, str]] = {
    "portal": "control-plane-portal-1",
    "console": "control-plane-console-1",
    "provisioning": "control-plane-provisioning-1",
    "zitadel": "control-plane-zitadel-1",
}
PORTAL_STACK_PINNED: Final[tuple[str, ...]] = ("portal", "console", "provisioning")
# The only docker client configuration looked at, by `lstat` alone: whether it exists and how many
# bytes it is. It holds registry credentials when a login was made, so it is never opened. root runs
# every docker command.
REGISTRY_CONFIG_PATHS: Final[tuple[str, ...]] = ("/root/.docker/config.json",)
PIN_FILE_LIMIT: Final = 4096

# demo1's pinned programs sit in the release directory the `current` link points at. Only this one
# exact directory is listed, never `current` itself, its siblings or the release directories.
DEMO_RELEASE_DIRECTORY: Final = "/opt/branchleft/demo-host/current/demo-host/provision"

# demo1's fixed slots: each slot's two colour units (templated) and its health router (templated).
# The health port of a slot and the upstream value its router is asked with are the demo host's
# fixed formulas (`health_router.py`: `slot_app_port`, `HEALTH_PORT_BASE`), written out here and
# pinned by a test. Only a loopback GET of the router is made; nothing is started or changed.
SLOT_NAMES: Final[tuple[str, ...]] = tuple(str(number) for number in range(7))
COLOURS: Final[tuple[str, ...]] = ("a", "b")
SLOT_COLOUR_UNITS: Final[tuple[str, ...]] = tuple(
    f"branchleft-compose@demo-{slot}-{colour}.service" for slot in SLOT_NAMES for colour in COLOURS
)
SLOT_ROUTER_UNITS: Final[tuple[str, ...]] = tuple(
    f"branchleft-health-router@{slot}.service" for slot in SLOT_NAMES
)
SLOT_UNITS: Final[tuple[str, ...]] = (*SLOT_COLOUR_UNITS, *SLOT_ROUTER_UNITS)
ALL_UNITS: Final[tuple[str, ...]] = (*UNITS, *SLOT_UNITS)
EDGE_ADDR: Final = "127.0.0.1"
SLOT_APP_PORT_BASE: Final = 9300
SLOT_HEALTH_PORT_BASE: Final = 10100
COLOUR_HEADER: Final = "X-Colour-Upstream"
HEALTH_URI: Final = "/healthz"
PROBE_SECONDS: Final = 2


def slot_app_port(slot: str, colour: str) -> int:
    """The colour's app port: two per slot, the `b` colour the odd one (the demo host's formula)."""
    return SLOT_APP_PORT_BASE + int(slot) * 2 + (1 if colour == "b" else 0)


def slot_health_port(slot: str) -> int:
    """The slot's one health port (the demo host's formula)."""
    return SLOT_HEALTH_PORT_BASE + int(slot)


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
    # db1: the binlog extractor, pinned with the nightly dump in `db1_backup_timers`.
    "/opt/branchleft/db/provision/extract_tenant_binlog.py": "db_extract_tenant_binlog",
    # demo1: the slot wrapper `demo1_build` installs (the one program sudo runs for the broker), and
    # two programs of the release `current` points at: the go-live gate and the site renderer.
    "/usr/local/sbin/branchleft-slot": "demo_slot_wrapper",
    "/opt/branchleft/demo-host/current/demo-host/provision/demo_go_live.py": "demo_go_live",
    "/opt/branchleft/demo-host/current/demo-host/provision/render_demo_site.py": "demo_render_site",
    # demo1: the pinned files the signed push carries. Each is a byte copy of a file whose sha256
    # the role holds as a pin (`demo1_build_release_files`, `demo1_egress_spool_files`), so the
    # digest read here is compared with that pin. The release files are read through the
    # `current` link of the release directory.
    "/usr/local/lib/branchleft/demo_sidecar.py": "demo_sidecar",
    "/usr/local/lib/branchleft/health_router.py": "demo_health_router",
    "/usr/local/sbin/branchleft-demo-egress": "demo_egress_script",
    "/etc/systemd/system/branchleft-demo-egress.service": "unit_file_demo_egress",
    "/opt/branchleft/mail-spool/compose.yml": "mail_spool_compose",
    f"{DEMO_RELEASE_DIRECTORY}/demo_uid_claims.py": "demo_release_uid_claims",
    f"{DEMO_RELEASE_DIRECTORY}/health_router.py": "demo_release_health_router",
    f"{DEMO_RELEASE_DIRECTORY}/render_colour_units.py": "demo_release_render_colour_units",
    f"{DEMO_RELEASE_DIRECTORY}/render_demo_edge.py": "demo_release_render_demo_edge",
    f"{DEMO_RELEASE_DIRECTORY}/render_router_unit.py": "demo_release_render_router_unit",
    f"{DEMO_RELEASE_DIRECTORY}/render_slot_sudoers.py": "demo_release_render_slot_sudoers",
    f"{DEMO_RELEASE_DIRECTORY}/branchleft_slot.py": "demo_release_slot_wrapper",
    f"{DEMO_RELEASE_DIRECTORY}/demo_sidecar.py": "demo_release_sidecar",
    # demo1: the slot sudoers grant (`render_slot_sudoers.py`) and the health router's template unit
    # (`render_router_unit.py`): both are rendered files a delivery puts in place.
    "/etc/sudoers.d/branchleft-slot": "sudoers_branchleft_slot",
    "/etc/systemd/system/branchleft-health-router@.service": "unit_file_health_router",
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
        # The demo host's release directory, by its `current` link: one exact directory.
        DEMO_RELEASE_DIRECTORY,
        "/usr/local/sbin",
        "/etc/pull-trigger",
        "/etc/sudoers.d",
        "/etc/systemd/system",
        "/opt/branchleft/db/provision",
        "/opt/branchleft/website",
        "/opt/branchleft/mail-spool",
        "/usr/local/lib/branchleft",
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
    # The slot wrapper's lock directory (the broker unit makes it): counted, with its modes.
    "/run/branchleft",
)
# The only files whose lines may be read, and how many of the last lines. Their content is fixed
# fields written by the pull program, never a secret; even so, only named fields of it are printed.
TAIL_PATHS: Final[Mapping[str, int]] = {
    "/var/lib/pull-trigger/last-applied": 1,
    "/var/log/pull-trigger/pull-trigger.log": 5,
}
# The named reads: a fixed list of files whose text this program reads and prints only as counts,
# booleans and closed words (never a line, an id, an address or a path). A read is a name; its files
# are fixed here, one exact path each, never a directory and never a pattern. `assert_fact_path`
# holds every one to a clean absolute path with no component named like a secret
# (`SECRET_FILE_NAME`), so a file is added by naming its exact path here; the guard is not widened.
# A test pins this table to an explicit list.
FACT_FILES: Final[Mapping[str, tuple[str, ...]]] = {
    # ops1, in this order: the provisioning controller's register, the API's demo register, and the
    # API's state (its promotion requests). Read for tenant ids and request counts, never printed.
    "tenant-ids": (
        "/etc/branchleft/provisioning-controller/register.json",
        "/etc/branchleft/control-plane/provisioning/demos/demos.json",
        "/var/lib/branchleft/control-plane/provisioning/state.json",
    ),
    # demo1: the staged candidate of the demo edge's one combined site file, read for how many site
    # blocks it has and what it routes for ActivityPub, WebFinger and NodeInfo.
    "demo-edge": ("/var/lib/branchleft/demo-candidates/Caddyfile",),
    # Every host: the resolver file (a link to the resolver stub is followed, read only)
    # and the kernel's route tables.
    "resolver": ("/etc/resolv.conf",),
    "routes": ("/proc/net/route", "/proc/net/ipv6_route"),
    # The owner, group and mode of three paths, by `lstat`: never read. In this order: the website's
    # failure counter volume directory, the counter file in it (app1), and the slot wrapper's lock
    # directory (demo1).
    "owners": (
        "/var/lib/docker/volumes/website_contact-metrics/_data",
        "/var/lib/docker/volumes/website_contact-metrics/_data/contact-send-failures.count",
        "/run/branchleft",
    ),
}
FOLLOWED_FACTS: Final[frozenset[str]] = frozenset({"resolver"})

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
# The one text a fixed-name inspect asks for: the reference the container was started from, of which
# only the `sha256:` digest after the `@` is ever kept (never the name before it).
CONFIG_IMAGE_FORMAT: Final = "{{.Config.Image}}"
CONFIG_IMAGE_FORMATS: Final[frozenset[str]] = frozenset({CONFIG_IMAGE_FORMAT})
PS_FORMAT: Final = "{{.Names}}\t{{.Image}}\t{{.Status}}"
IMAGE_FORMAT: Final = "{{.Repository}}:{{.Tag}}\t{{.Digest}}\t{{.ID}}"
# The one label an image inspect may read: the commit an image was built from. The text is a name of
# one key, not a range: `.Config.Env`, the other labels and the history are never read.
REVISION_LABEL: Final = "org.opencontainers.image.revision"
IMAGE_REVISION_FORMAT: Final = '{{index .Config.Labels "' + REVISION_LABEL + '"}}'
IMAGE_REVISION_FORMATS: Final[frozenset[str]] = frozenset({IMAGE_REVISION_FORMAT})
VERSION_FORMAT: Final = "{{.Server.Version}}"
FORMATS: Final[frozenset[str]] = frozenset(
    {INSPECT_FORMAT, PS_FORMAT, IMAGE_FORMAT, IMAGE_REVISION_FORMAT, VERSION_FORMAT}
)


# --- the database queries ----------------------------------------------------------------------
#
# A query is run by the database's own client inside the database's own container, as
# `docker exec NAME sh -c SCRIPT look SQL`. The script is fixed text that takes the database's
# credential from the container's own environment (it is never on this host, never in an argument
# and never printed) and opens the session read-only; the SQL is a fixed text passed as the one
# positional argument. Both are held to the rules below before anything runs, and the rows that
# come back are read by a formatter that prints only counts, words and UTC times.
PORTAL_DB_CONTAINER: Final = "control-plane-db-1"
TENANT_DB_CONTAINER: Final = "dbt1-mysql-1"
QUERY_CONTAINERS: Final[frozenset[str]] = frozenset({PORTAL_DB_CONTAINER, TENANT_DB_CONTAINER})
# The portal tables a look counts, each with the column that dates its newest row. Never a row.
PORTAL_TABLES: Final[Mapping[str, str]] = {
    "tenant_register": "created_at",
    "health_reading": "observed_at",
    "demo_state_event": "recorded_at",
    "hostname_register": "allocated_at",
}
POSTGRES_SCRIPT: Final = (
    'PGPASSWORD="$POSTGRES_PASSWORD" '
    'PGOPTIONS="-c default_transaction_read_only=on -c statement_timeout=5000" '
    "exec psql --username=postgres --dbname=portal --no-password --no-psqlrc "
    "--tuples-only --no-align --field-separator=' ' --command=\"$1\""
)
MYSQL_SCRIPT: Final = (
    'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql --protocol=socket '
    "--socket=/var/run/mysqld/mysqld.sock --user=root --batch --skip-column-names "
    '--init-command="SET SESSION TRANSACTION READ ONLY" --execute="$1"'
)
# What makes each script read-only, which the guard requires to be in the script it is given.
SCRIPT_READ_ONLY_MARK: Final[Mapping[str, str]] = {
    POSTGRES_SCRIPT: "default_transaction_read_only=on",
    MYSQL_SCRIPT: "SET SESSION TRANSACTION READ ONLY",
}
THEME_SETTING_KEY: Final = "active_theme"
# A tenant database is any schema other than the server's own that has a `settings` table with a
# `key` column; its theme is the `value` of the row whose key is `active_theme`.
MYSQL_SYSTEM_SCHEMAS: Final = "'mysql', 'sys', 'information_schema', 'performance_schema'"
# A word that could write, change or lock anything. None may appear in a query's text.
SQL_WRITE_WORDS: Final[frozenset[str]] = frozenset(
    {
        "insert", "update", "delete", "drop", "create", "alter", "grant", "revoke", "truncate",
        "replace", "rename", "call", "load", "into", "outfile", "dumpfile", "deallocate", "lock",
        "unlock", "flush", "kill", "shutdown", "copy", "do", "handler", "use", "vacuum", "analyze",
        "reindex", "cluster", "refresh", "listen", "notify", "import", "export", "install",
        "uninstall", "begin", "commit", "rollback", "savepoint", "start", "reset", "purge",
        "optimize", "repair", "checksum", "binlog", "change", "master", "slave", "replica",
    }
)  # fmt: skip
SQL_STATEMENT_STARTS: Final[tuple[str, ...]] = (
    "select ",
    "set session group_concat_max_len = ",
    "set @q = (select ",
    "prepare ",
    "execute ",
)


def _portal_sql() -> str:
    # The table and column names are the fixed constants of `PORTAL_TABLES`, never an input.
    parts = [
        f"select {number} as n, count(*) as total, coalesce(to_char(max({column}) "  # noqa: S608
        "at time zone 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), 'none') as newest "
        f"from portal.{table}"
        for number, (table, column) in enumerate(PORTAL_TABLES.items(), start=1)
    ]
    return " union all ".join(parts) + " order by n"


def _theme_sql() -> str:
    return (
        "SET SESSION group_concat_max_len = 1048576; "  # noqa: S608
        "SET @q = (SELECT COALESCE(GROUP_CONCAT(CONCAT('SELECT value FROM `', table_schema, "
        f"'`.settings WHERE `key` = ''{THEME_SETTING_KEY}''') SEPARATOR ' UNION ALL '), "
        "'SELECT NULL WHERE 1 = 0') FROM information_schema.columns WHERE table_name = 'settings' "
        f"AND column_name = 'key' AND table_schema NOT IN ({MYSQL_SYSTEM_SCHEMAS})); "
        "PREPARE theme FROM @q; EXECUTE theme"
    )


@dataclass(frozen=True)
class QuerySpec:
    """The container a query runs in, the client script it runs through, and its SQL text."""

    container: str
    script: str
    sql: str


QUERIES: Final[Mapping[str, QuerySpec]] = {
    "portal-counts": QuerySpec(PORTAL_DB_CONTAINER, POSTGRES_SCRIPT, _portal_sql()),
    "tenant-theme": QuerySpec(TENANT_DB_CONTAINER, MYSQL_SCRIPT, _theme_sql()),
}
# A theme word a look may print: Ghost's bundled themes. Any other theme name (one a tenant
# uploaded can name the tenant) is the word `other`, and a missing value is `none`.
BUNDLED_THEMES: Final[tuple[str, ...]] = (
    "source", "casper", "edition", "headline", "journal", "dawn", "digest", "bulletin", "edge",
    "episode", "london", "ruby", "taste", "solo", "alto", "dope", "wave",
)  # fmt: skip

# --- the holder scan ---------------------------------------------------------------------------
#
# What the demo host's holder list names, held equal to the list in the role that makes the host
# refuse an unlisted secret (a test reads that role's variables and compares). The look matches by
# file name and place only; it never opens a file, so it cannot say what a file holds. The role's
# own scan also reads content, in a plan and an apply; this look shows what the names and places
# alone find, and what the list accepts.
HOLDER_PATH_REGEXES: Final[tuple[str, ...]] = (
    r"/etc/branchleft/secrets/demo-dns-caddy-demo1-wildcard",
    r"/etc/branchleft/mail-spool\.env",
    r"/etc/branchleft/demo-[0-9]+-[ab]\.env",
    r"/var/lib/branchleft/broker-slots/admin-keys/.+",
    r"/etc/ssh/branchleft-spool-path/authorized_keys",
    r"/etc/ssh/ssh_host_[a-z0-9]+_key",
    r"/etc/ssh/branchleft-broker-tunnel/authorized_keys",
    r"/etc/branchleft/broker-verify-key\.bin",
    r"/etc/branchleft/node-exporter-tls/server\.key",
    r"/opt/branchleft/(?:mail-spool)/compose\.yml",
    r"/home/ansible-ci/\.ssh/authorized_keys",
    r"/root/\.ssh/authorized_keys",
    r"/home/ansible-look/\.ssh/authorized_keys",
    r"/etc/ssh/branchleft-export-entry/authorized_keys",
)
HOLDER_DIRECTORIES: Final[tuple[str, ...]] = (
    "/etc/branchleft/secrets",
    "/var/lib/branchleft/broker-slots/admin-keys",
)
HOLDER_NAME_CORE: Final[tuple[str, ...]] = (
    r"authorized_keys2?",
    r"id_[A-Za-z0-9_-]*[A-Za-z0-9]",
    r".*\.(key|p12|pfx|jks)",
    r".*[-_.]key\.bin",
    r"\.netrc",
)
HOLDER_SCAN_ROOTS: Final[tuple[str, ...]] = (
    "/etc", "/root", "/home", "/opt", "/srv", "/var/backups", "/var/lib",
)  # fmt: skip
HOLDER_PRUNED: Final[frozenset[str]] = frozenset(
    {"/var/lib/docker", "/var/lib/containerd", "/root/.ansible/tmp"}
)
HOLDER_INSTALLED_ROOTS: Final[tuple[str, ...]] = (
    "/opt/ansible-runtime",
    "/var/lib/pull-trigger",
    "/opt/branchleft/broker/node",
)
HOLDER_ENTRY_LIMIT: Final = 400000
HOLDER_SECONDS: Final = 40
HOLDER_VERDICTS: Final = ("accepted", "refused", "incomplete")

# --- the edge gate -----------------------------------------------------------------------------
#
# The demo edge answers every path of a slot's hostname with the gate's answer until the visitor
# holds the gate's cookie. This asks each of these paths, with a GET and no cookie, of each slot
# the staged site file names, over this host's own loopback address (the connection is pinned
# there, the hostname is only the name asked for). Only the status word of each answer is read.
DEMO_CANDIDATE_PATH: Final = "/var/lib/branchleft/demo-candidates/Caddyfile"
GATE_ADDR: Final = "127.0.0.1"
GATE_PORT: Final = 443
GATE_PATHS: Final[tuple[str, ...]] = (
    "/",
    "/ghost/",
    "/ghost/api/admin/site/",
    "/ghost/api/admin/members/upload/",
)
GATE_WORDS: Final = (
    "200", "301", "302", "401", "403", "404", "405", "502", "503",
    "other-status", "refused", "timeout", "tls-error", "error",
)  # fmt: skip
GATE_SECONDS: Final = 40
_GATE_SLOT_HOST: Final = re.compile(r"^[ \t]*@slot(\d)[ \t]+host[ \t]+(\S+)[ \t]*$", re.MULTILINE)
_GATE_HOSTNAME: Final = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,5}[a-z]{2,24}\Z")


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
class EachImage:
    """`docker image inspect --format F ID` for each image `docker image ls` lists, in its order."""

    format: str


@dataclass(frozen=True)
class Fact:
    """One named read of `FACT_FILES`: its files are fixed there; the text is never printed."""

    name: str


@dataclass(frozen=True)
class Document:
    """One named JSON document: its mode, owner and group, and its text, read but never printed."""

    path: str


@dataclass(frozen=True)
class NamedContainers:
    """`docker inspect --format F NAME` for each running container of `PORTAL_STACK_CONTAINERS`."""

    format: str


@dataclass(frozen=True)
class Pin:
    """The digest an image pin file names: one `sha256:` digest, or a word; never the image name."""

    path: str


@dataclass(frozen=True)
class RegistryConfig:
    """Whether a docker client configuration exists and its size, by `lstat`; it is never opened."""

    path: str


@dataclass(frozen=True)
class Answer:
    """One loopback GET of a demo slot's health router, for one colour: the status word only."""

    slot: str
    colour: str


@dataclass(frozen=True)
class MediaTrees:
    """The file counts of the media directories of each content volume: counts, never a name."""


@dataclass(frozen=True)
class Query:
    """One named read-only database query of `QUERIES`, run by the database client inside the
    database's own container. Its text is fixed there; what it returns is read, never printed."""

    name: str


@dataclass(frozen=True)
class HolderScan:
    """A walk of the scanned roots by file name and place only: which secret-named files the demo
    host holds, matched against the holder list. No file is opened; no path is printed."""


@dataclass(frozen=True)
class EdgeGate:
    """A GET of each path of `GATE_PATHS` at each demo slot's hostname, sent to this host's own
    loopback address, with no cookie. The status word of each answer only."""


Step = (
    Run
    | EachContainer
    | NamedContainers
    | Tail
    | Digest
    | Names
    | EachImage
    | Fact
    | Document
    | Pin
    | RegistryConfig
    | Answer
    | MediaTrees
    | Query
    | HolderScan
    | EdgeGate
)

SYSTEMCTL: Final = "/usr/bin/systemctl"
DOCKER: Final = "/usr/bin/docker"
JOURNALCTL: Final = "/usr/bin/journalctl"
SS: Final = "/usr/bin/ss"
VOLUME_LS_ARGV: Final[tuple[str, ...]] = (DOCKER, "volume", "ls", "--format", "{{.Name}}")


SHOW_PROPERTY_FLAG: Final = (
    "--property=LoadState,ActiveState,SubState,UnitFileState,Result,NRestarts,ActiveEnterTimestamp"
)
# What the broker unit's sandbox is: the paths it may write and read, as the loaded unit says. Read
# for counts and two yes-or-no facts, never printed as paths.
SANDBOX_PROPERTY_FLAG: Final = (
    "--property=ProtectSystem,ReadWritePaths,ReadOnlyPaths,NeedDaemonReload"
)


def _show(unit: str) -> tuple[str, ...]:
    return (SYSTEMCTL, "show", "--no-pager", "--timestamp=utc", SHOW_PROPERTY_FLAG, unit)


def _show_sandbox(unit: str) -> tuple[str, ...]:
    return (SYSTEMCTL, "show", "--no-pager", SANDBOX_PROPERTY_FLAG, unit)


IMAGE_LS_ARGV: Final = (DOCKER, "image", "ls", "--digests", "--no-trunc", "--format", IMAGE_FORMAT)
DOCKER_VERSION_ARGV: Final = (DOCKER, "version", "--format", VERSION_FORMAT)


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
        Fact("demo-edge"),
        MediaTrees(),
    ),
    # `systemctl is-active` of every named unit, the failed units, and the timers.
    "units": (
        Run((SYSTEMCTL, "is-active", *UNITS)),
        Run((SYSTEMCTL, "list-units", "--failed", "--no-legend", "--no-pager", "--plain")),
        Run((SYSTEMCTL, "list-timers", "--all", "--no-legend", "--no-pager")),
    ),
    # `systemctl show` of the named properties of every named unit (the journal checks count lines).
    # The slot units and the health routers, then one loopback answer of each colour's router.
    "unit-status": (
        *(Run(_show(unit)) for unit in UNITS),
        Run(_show_sandbox(BROKER_UNIT)),
        *(Run(_show(unit)) for unit in SLOT_UNITS),
        *(Answer(slot, colour) for slot in SLOT_NAMES for colour in COLOURS),
    ),
    # The containers, and the Docker server's version.
    "containers": (Run((DOCKER, "ps", "--format", PS_FORMAT)), Run(DOCKER_VERSION_ARGV)),
    # Image, image id, state and health of each running container; then the named volumes of the
    # demo slots (listed, and their entries counted by kind), the portal stack's containers and the
    # pin they were started from.
    "container-health": (
        EachContainer(INSPECT_FORMAT),
        Run(VOLUME_LS_ARGV),
        NamedContainers(CONFIG_IMAGE_FORMAT),
        Pin(CONTROL_PLANE_PIN_PATH),
        *(Names(directory) for directory in SLOT_VOLUME_DIRECTORIES),
    ),
    # The images, the digest each demo image pin names, and the registry credentials docker holds.
    "image-digests": (
        Run(IMAGE_LS_ARGV),
        EachImage(IMAGE_REVISION_FORMAT),
        *(Pin(path) for path in PIN_FILES),
        *(RegistryConfig(path) for path in REGISTRY_CONFIG_PATHS),
    ),
    "files-sha256": (
        *(Digest(path) for path in (*DIGEST_PATHS, *EXPORT_DIGEST_PATHS)),
        *(Document(path) for path in DOCUMENT_PATHS),
    ),
    "etc-branchleft": (*(Names(directory) for directory in LIST_DIRECTORIES), Fact("owners")),
    # The listening sockets, and the host's way out: its default routes and its resolver.
    "listeners": (Run((SS, "-H", "-l", "-t", "-n")), Fact("routes"), Fact("resolver")),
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
        Fact("tenant-ids"),
    ),
    # ops1: the count and the newest row's time of each named portal table. Never a row.
    "portal-db": (Query("portal-counts"),),
    # dbt1: the active theme of each tenant database, as a bundled theme's name or `other`.
    "tenant-theme": (Query("tenant-theme"),),
    # demo1: the secret-named files by name and place, and the verdict of the holder list on them.
    "secret-holders": (HolderScan(),),
    # demo1: the status each path of each slot gets from the edge with no gate cookie.
    "edge-gate": (EdgeGate(),),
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
        SANDBOX_PROPERTY_FLAG,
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
        if step.directory not in LIST_DIRECTORIES and step.directory not in SLOT_VOLUME_DIRECTORIES:
            raise NotReadOnly("directory-not-allowed")
    elif isinstance(step, Document):
        if step.path not in DOCUMENT_PATHS:
            raise NotReadOnly("document-path-not-allowed")
    elif isinstance(step, EachContainer):
        if step.format not in INSPECT_FORMATS:
            raise NotReadOnly("inspect-format-not-allowed")
    elif isinstance(step, EachImage):
        if step.format not in IMAGE_REVISION_FORMATS:
            raise NotReadOnly("image-format-not-allowed")
    elif isinstance(step, Fact):
        if step.name not in FACT_FILES:
            raise NotReadOnly("fact-not-on-the-list")
        for path in FACT_FILES[step.name]:
            assert_fact_path(path)
    elif isinstance(step, NamedContainers):
        if step.format not in CONFIG_IMAGE_FORMATS:
            raise NotReadOnly("inspect-format-not-allowed")
    elif isinstance(step, Pin):
        if step.path not in PIN_FILES:
            raise NotReadOnly("pin-path-not-allowed")
    elif isinstance(step, RegistryConfig):
        if step.path not in REGISTRY_CONFIG_PATHS:
            raise NotReadOnly("registry-config-path-not-allowed")
    elif isinstance(step, Answer):
        if step.slot not in SLOT_NAMES or step.colour not in COLOURS:
            raise NotReadOnly("answer-not-a-slot-and-colour-of-the-table")
    elif isinstance(step, MediaTrees | HolderScan | EdgeGate):
        return
    elif isinstance(step, Query):
        assert_query(step.name)
    else:
        _assert_command(step.argv)


def assert_query_sql(sql: str) -> None:
    """Refuse a query text that could write: any statement outside the four fixed starts, or any
    word of `SQL_WRITE_WORDS` anywhere in it.

    Raises:
        NotReadOnly: for an empty text, a statement that starts otherwise, or a write word.
    """
    statements = [part.strip().lower() for part in sql.split(";") if part.strip()]
    if not statements:
        raise NotReadOnly("query-is-empty")
    if any(not part.startswith(SQL_STATEMENT_STARTS) for part in statements):
        raise NotReadOnly("query-statement-not-allowed")
    if SQL_WRITE_WORDS & set(re.findall(r"[a-z_]+", sql.lower())):
        raise NotReadOnly("query-word-not-allowed")


def assert_query(name: str) -> None:
    """Hold one named query to the rules: a listed container, one of the two client scripts with
    its read-only setting in it, and a text that could not write.

    Raises:
        NotReadOnly: for a name not in `QUERIES` or any part of it outside those rules.
    """
    spec = QUERIES.get(name)
    if spec is None:
        raise NotReadOnly("query-not-on-the-list")
    if spec.container not in QUERY_CONTAINERS or not CONTAINER_NAME.fullmatch(spec.container):
        raise NotReadOnly("query-container-not-allowed")
    mark = SCRIPT_READ_ONLY_MARK.get(spec.script)
    if mark is None or mark not in spec.script:
        raise NotReadOnly("query-script-not-allowed")
    assert_query_sql(spec.sql)


def query_argv(name: str) -> tuple[str, ...]:
    """The one argument list of a named query: the client script, then the SQL as `$1`."""
    spec = QUERIES[name]
    return (DOCKER, "exec", spec.container, "sh", "-c", spec.script, "look", spec.sql)


def _assert_command(argv: Sequence[str]) -> None:
    if not argv or not argv[0].startswith("/"):
        raise NotReadOnly("a-command-starts-with-an-absolute-path")
    if tuple(argv) == VOLUME_LS_ARGV:
        # The one `docker volume` command: a listing of names, in exactly this shape. Every other
        # use of the word `volume` is still refused below.
        return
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
        if UNIT_NAME.fullmatch(word) and word not in ALL_UNITS:
            raise NotReadOnly("unit-not-on-the-list")


def _assert_docker(args: Sequence[str]) -> None:
    if tuple(args[:1]) == ("ps",):
        if tuple(args) != ("ps", "--format", PS_FORMAT):
            raise NotReadOnly("docker-ps-takes-its-one-fixed-argument-list")
    elif tuple(args[:2]) == ("image", "ls"):
        if tuple(args) != IMAGE_LS_ARGV[1:]:
            raise NotReadOnly("docker-image-ls-takes-its-one-fixed-argument-list")
    elif tuple(args[:2]) == ("image", "inspect"):
        fixed = ("image", "inspect", "--format", IMAGE_REVISION_FORMAT)
        if tuple(args[:4]) != fixed or len(args) != 5 or not _SHA_ID.fullmatch(args[4]):
            raise NotReadOnly("docker-image-inspect-takes-the-revision-format-and-one-image-id")
    elif tuple(args[:1]) == ("version",):
        if tuple(args) != DOCKER_VERSION_ARGV[1:]:
            raise NotReadOnly("docker-version-takes-its-one-fixed-argument-list")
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


def assert_fact_path(path: str) -> None:
    """Refuse a named read's path that is not a clean absolute path or is named like a secret.

    Raises:
        NotReadOnly: for a relative path, an empty, `.` or `..` component, a trailing slash, or any
            component that `SECRET_FILE_NAME` matches.
    """
    parts = path.split("/")
    if parts[0] != "" or len(parts) < 2 or any(part in ("", ".", "..") for part in parts[1:]):
        raise NotReadOnly("fact-path-is-not-a-clean-absolute-path")
    if any(SECRET_FILE_NAME.search(part) for part in parts[1:]):
        raise NotReadOnly("fact-path-named-like-a-secret")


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
_MODE_OR_NONE: Final = re.compile(r"[0-7]{4}|none")
_REVISION: Final = re.compile(r"[0-9a-f]{40}|none")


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
# The words an entry point line ends in after `reason=` (a refusal) or `step=` (a failed step): the
# literals of `refuse(...)` and `fail(...)` in the app host's entry program, which a test holds to
# that file. Any other word is `other`; the line's text is never printed.
ENTRY_REASON_WORDS: Final = (
    "bind-address", "claim-mismatch", "claim-missing", "claims", "claims-unreadable",
    "compose-not-accepted", "container-not-running", "enable", "enable-first", "field-colour",
    "field-environment", "field-length", "field-mail", "field-size", "field-template",
    "field-values", "judge-missing", "judge-refused", "judge-unsafe", "judge-yaml-missing",
    "marker", "no-free-port", "no-free-uid", "not-claimed-here", "owner", "path-outside-slot",
    "payload-keys", "payload-not-json", "payload-not-object", "payload-too-large",
    "pin-not-accepted", "program-missing", "register-unsafe", "request-shape", "restart",
    "secrets", "secrets-file", "secrets-first", "slot", "slot-exists", "slot-register",
    "slug-in-use", "slug-shape", "stack-exists", "stack-first", "timeout", "unknown-verb",
    "volumes", "write",
)  # fmt: skip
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
# A loopback answer of a slot's router: the status code it gave, or one word for why there was none.
ANSWER_WORDS: Final = ("200", "503", "404", "other-status", "refused", "timeout", "error")
# The source of each accepted ssh login, by kind of address (a count per kind; never an address).
SOURCE_CLASSES: Final = ("private", "loopback", "public", "link_local", "other")
# The owner verb's result lines of the app host's entry point, and the word that says why: the
# refusal words of its owner step (`step_owner`), `owner` for its one failure step, else other.
OWNER_RESULTS: Final = ("done", "failed", "refused", "none")
OWNER_REASONS: Final = (
    "field-colour", "field-length", "container-not-running", "owner", "none", "other"
)  # fmt: skip
# The content volumes of the demo host's slot (`ghost-<slug>-content`, a Docker local volume), and
# the directories of its data that the export carries: each counted as files, a `size` directory
# directly under `images` (the resized variants) left out. A walk stops at the entry limit.
DOCKER_VOLUME_ROOT: Final = Path("/var/lib/docker/volumes")
CONTENT_VOLUME: Final = re.compile(r"ghost-[a-z0-9-]{1,63}-content\Z")
MEDIA_DIRECTORIES: Final[tuple[str, ...]] = ("images", "media", "files")
TREE_ENTRY_LIMIT: Final = 200000
OTHER: Final = "other"
# What a named read says of a file: it was read, or one word for why it was not.
READ_STATUS: Final = ("ok", "absent", "unreadable", "not-regular", "too-large")
PARSE: Final = ("ok", "unreadable")
PATH_KIND: Final = ("file", "dir", "link", OTHER, "none")
# A default route's gateway, by kind of address: never the address.
GATEWAY_CLASS: Final = ("onlink", "private", "public", "loopback", "link-local", OTHER)
PROTECT_SYSTEM: Final = ("yes", "full", "strict", "no", OTHER)
# The controller's register entry for the test tenant keeps this slot (its `appHostSlot`).
DEMO_TENANT_SLOT: Final = "demo-tenant"
# The three paths the demo edge refuses for every slot, as the site renderer writes them.
FEDERATION_PATHS: Final = (
    "/.ghost/activitypub*",
    "/.well-known/webfinger*",
    "/.well-known/nodeinfo*",
)
MAX_ROUTES: Final = 8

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
        for kind in SOURCE_CLASSES:
            keys[f"{prefix}_accepted_from_{kind}"] = _INT
    return keys


def _dir_schema(prefix: str) -> dict[str, re.Pattern[str]]:
    return {
        f"{prefix}_state": _enum(*DIR_STATE),
        f"{prefix}_files": _INT,
        f"{prefix}_dirs": _INT,
        f"{prefix}_links": _INT,
        f"{prefix}_root_only": _BOOL,
        f"{prefix}_files_not_private": _INT,
    }


_DIGEST_SCHEMA: Final = {f"sha256_{name}": _SHA256 for name in DIGEST_FIELDS.values()}
_EXPORT_DIGEST_SCHEMA: Final = {f"sha256_{name}": _SHA256 for name in EXPORT_DIGEST_FIELDS.values()}
_OWNER_PREFIXES: Final = ("counter_volume", "counter_file", "run_branchleft_dir")
_OWNERS_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    **{f"{prefix}_state": _enum(*DIR_STATE) for prefix in _OWNER_PREFIXES},
    **{f"{prefix}_kind": _enum(*PATH_KIND) for prefix in _OWNER_PREFIXES},
    **{f"{prefix}_mode": _MODE_OR_NONE for prefix in _OWNER_PREFIXES},
    **{f"{prefix}_owner_uid": _INT_OR_NONE for prefix in _OWNER_PREFIXES},
    **{f"{prefix}_owner_gid": _INT_OR_NONE for prefix in _OWNER_PREFIXES},
}
_TENANT_IDS_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "tenant_ids_controller_status": _enum(*READ_STATUS),
    "tenant_ids_controller_parse": _enum(*PARSE),
    "tenant_ids_controller_entries": _INT,
    "tenant_ids_controller_demo_slot_entries": _INT,
    "tenant_ids_demo_status": _enum(*READ_STATUS),
    "tenant_ids_demo_parse": _enum(*PARSE),
    "tenant_ids_demo_entries": _INT,
    "tenant_ids_both": _INT,
    "tenant_ids_controller_only": _INT,
    "tenant_ids_demo_only": _INT,
    "tenant_ids_match": _BOOL,
    "request_store_status": _enum(*READ_STATUS),
    "request_store_parse": _enum(*PARSE),
    "essentials_requests_total": _INT,
    "essentials_requests_pending": _INT,
    "essentials_pending_demo_tenant": _INT,
    "essentials_pending_other_tenant": _INT,
}
_DEMO_EDGE_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "demo_edge_status": _enum(*READ_STATUS),
    "demo_edge_site_blocks": _INT,
    "demo_edge_federation_matchers": _INT,
    "demo_edge_federation_matchers_complete": _INT,
    "demo_edge_federation_refusals": _INT,
    "demo_edge_federation_other_lines": _INT,
}
_MEDIA_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "demo_content_exit": _INT,
    "demo_content_volumes": _INT,
    "demo_content_media_files": _INT,
    "demo_content_media_capped": _BOOL,
}
# Each slot's colour units and its router: load, active and sub state; a colour's health answer.
_SLOT_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    **{f"slot_#_colour_{colour}_load": _enum(*UNIT_LOAD, "unknown") for colour in COLOURS},
    **{f"slot_#_colour_{colour}_active": _enum(*UNIT_ACTIVE, "unknown") for colour in COLOURS},
    **{f"slot_#_colour_{colour}_sub": _enum(*UNIT_SUB, OTHER) for colour in COLOURS},
    **{f"slot_#_colour_{colour}_health": _enum(*ANSWER_WORDS) for colour in COLOURS},
    "slot_#_router_load": _enum(*UNIT_LOAD, "unknown"),
    "slot_#_router_active": _enum(*UNIT_ACTIVE, "unknown"),
    "slot_#_router_sub": _enum(*UNIT_SUB, OTHER),
}
_SANDBOX_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "broker_sandbox_exit": _INT,
    "broker_sandbox_protect_system": _enum(*PROTECT_SYSTEM),
    "broker_sandbox_rw_paths": _INT,
    "broker_sandbox_ro_paths": _INT,
    "broker_sandbox_rw_docker_volumes": _BOOL,
    "broker_sandbox_rw_run_branchleft": _BOOL,
    "broker_sandbox_need_daemon_reload": _BOOL,
}
_EGRESS_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "default_route_v4_status": _enum(*READ_STATUS),
    "default_route_v4_count": _INT,
    "default_route_v4_#_gateway": _enum(*GATEWAY_CLASS),
    "default_route_v4_#_metric": _INT,
    "default_route_v6_status": _enum(*READ_STATUS),
    "default_route_v6_count": _INT,
    "resolver_status": _enum(*READ_STATUS),
    "resolver_nameservers": _INT,
    "resolver_nameservers_private": _INT,
    "resolver_nameservers_loopback": _INT,
    "resolver_nameservers_public": _INT,
    "resolver_nameservers_other": _INT,
}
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
# The portal stack's fixed containers: running or not, the digest each runs, and for the three that
# run the owner's pin whether it is that digest. A digest, or `none` when the reference has none.
_STACK_DIGEST: Final = re.compile(r"sha256:[0-9a-f]{64}|none")
_PORTAL_STACK_SCHEMA: Final = {
    "portal_stack_other_containers": _INT,
    "portal_stack_pin": re.compile(
        r"sha256:[0-9a-f]{64}|absent|unreadable|not-regular|too-large|malformed"
    ),
    **{f"portal_stack_{service}_running": _BOOL for service in PORTAL_STACK_CONTAINERS},
    **{f"portal_stack_{service}_digest": _STACK_DIGEST for service in PORTAL_STACK_CONTAINERS},
    **{f"portal_stack_{service}_matches_pin": _BOOL for service in PORTAL_STACK_PINNED},
}
SLOT_VOLUME_KINDS: Final = ("data", "content")
_SLOT_VOLUME_SCHEMA: Final = {
    "volumes_exit": _INT,
    "volumes_listed": _INT,
    "volumes_other": _INT,
    **{f"slot_#_{kind}_present": _BOOL for kind in SLOT_VOLUME_KINDS},
    **{f"slot_#_{kind}_state": _enum(*DIR_STATE) for kind in SLOT_VOLUME_KINDS},
    **{
        f"slot_#_{kind}_{part}": _INT
        for kind in SLOT_VOLUME_KINDS
        for part in ("files", "dirs", "links")
    },
}
# What a pin file says: the digest it names, or one word for why it names none.
_PIN_DIGEST: Final = re.compile(
    r"sha256:[0-9a-f]{64}|absent|unreadable|not-regular|too-large|malformed"
)
_IMAGE_PIN_SCHEMA: Final = {
    **{f"image_pin_{name}_digest": _PIN_DIGEST for name, _ in PIN_FILES.values()},
    **{f"image_pin_{name}_loaded": _BOOL for name, _ in PIN_FILES.values()},
}
_REGISTRY_SCHEMA: Final = {
    "registry_config_status": _enum("present", "absent", "unreadable", "not-regular"),
    "registry_config_bytes": _INT,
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

_PORTAL_ROW: Final = re.compile(r"([1-9]) (\d{1,9}) (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z|none)")
_THEME_LINE: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}|NULL")
_THEME_WORDS: Final = (*BUNDLED_THEMES, OTHER, "none")
_PORTAL_DB_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "portal_db_exit": _INT,
    **{f"portal_db_{table}_rows": _INT for table in PORTAL_TABLES},
    **{f"portal_db_{table}_newest": _TS for table in PORTAL_TABLES},
}
_TENANT_THEME_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "tenant_theme_exit": _INT,
    "tenant_theme_rows": _INT,
    "tenant_theme_omitted": _INT,
    "tenant_theme_#_active": _enum(*_THEME_WORDS),
    **{f"tenant_theme_count_{word}": _INT for word in _THEME_WORDS},
}
_HOLDER_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "holders_found": _INT,
    "holders_listed": _INT,
    "holders_unlisted": _INT,
    "holders_unreadable_dirs": _INT,
    "holders_capped": _BOOL,
    "holders_rows": _INT,
    "holders_rows_present": _INT,
    "holder_#_files": _INT,
    "holders_verdict": _enum(*HOLDER_VERDICTS),
}
_EDGE_GATE_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "edge_gate_candidate_status": _enum(*READ_STATUS),
    "edge_gate_slots": _INT,
    "edge_gate_answers": _INT,
    "edge_gate_open": _INT,
    "edge_gate_all_unauthorised": _BOOL,
    "edge_gate_slot_#_path_#": _enum(*GATE_WORDS),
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
        _DEMO_EDGE_SCHEMA,
        _MEDIA_SCHEMA,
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
        _SANDBOX_SCHEMA,
        _SLOT_SCHEMA,
    ),
    "containers": _schema(
        {
            "containers_listed": _INT,
            "containers_up": _INT,
            "containers_unhealthy": _INT,
            "containers_restarting": _INT,
            "containers_exit": _INT,
            "docker_server_major": _INT,
            "docker_server_exit": _INT,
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
        },
        _SLOT_VOLUME_SCHEMA,
        _PORTAL_STACK_SCHEMA,
    ),
    "image-digests": _schema(
        {
            "images_listed": _INT,
            "images_omitted": _INT,
            "images_exit": _INT,
            "image_#_digest": _SHA256,
            "image_#_id": _SHA256,
            "image_#_revision": _REVISION,
            "images_revision_exit": _INT,
        },
        _IMAGE_PIN_SCHEMA,
        _REGISTRY_SCHEMA,
    ),
    "files-sha256": _schema(_DIGEST_SCHEMA, _EXPORT_DIGEST_SCHEMA, _DOCUMENT_SCHEMA),
    "etc-branchleft": _schema(
        _dir_schema("etc_branchleft"),
        _dir_schema("secrets_dir"),
        _dir_schema("control_plane"),
        _dir_schema("run_branchleft"),
        _OWNERS_SCHEMA,
    ),
    "listeners": _schema(
        {
            "tcp_listeners": _INT,
            "tcp_listeners_loopback": _INT,
            "tcp_listeners_wildcard": _INT,
            "tcp_listeners_other": _INT,
            "listeners_exit": _INT,
        },
        _EGRESS_SCHEMA,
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
            # The owner verb's result lines, one per line by position (the last 20), dated, each
            # with the fixed word that says why it failed or was refused (`none` when it was done).
            "entry_owner_lines": _INT,
            "entry_owner_#_at": _TS,
            "entry_owner_#_result": _enum(*ENTRY_RESULTS),
            "entry_owner_#_reason": _enum(*ENTRY_REASON_WORDS, "none", OTHER),
            "db_entry_created": _INT,
            "db_entry_created_undelivered": _INT,
            "db_entry_refused": _INT,
            "relay_runs_added": _INT,
            "relay_approvals_added": _INT,
            "relay_runs_unchanged": _INT,
            "relay_runs_refused": _INT,
            # The owner verb's first and last result on the app host, and the word for why.
            "entry_owner_first_result": _enum(*OWNER_RESULTS),
            "entry_owner_last_result": _enum(*OWNER_RESULTS),
            "entry_owner_last_reason": _enum(*OWNER_REASONS),
        },
        _TENANT_IDS_SCHEMA,
    ),
    "portal-db": _schema(_PORTAL_DB_SCHEMA),
    "tenant-theme": _schema(_TENANT_THEME_SCHEMA),
    "secret-holders": _schema(_HOLDER_SCHEMA),
    "edge-gate": _schema(_EDGE_GATE_SCHEMA),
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


def _read_text(path: str, *, follow: bool = False) -> tuple[str, str]:
    """The text of one regular file, bounded, with one word of state. Never raises."""
    target = Path(path)
    try:
        info = target.stat() if follow else target.lstat()
    except FileNotFoundError:
        return "absent", ""
    except OSError:
        return "unreadable", ""
    if not stat.S_ISREG(info.st_mode):
        return "not-regular", ""
    if info.st_size > FILE_LIMIT:
        return "too-large", ""
    try:
        return "ok", target.read_bytes().decode("utf-8", errors="replace")
    except OSError:
        return "unreadable", ""


def _owner_line(path: str) -> str:
    """`STATE KIND MODE UID GID` of one path by `lstat`; the path is never opened."""
    try:
        info = Path(path).lstat()
    except FileNotFoundError:
        return "absent none none none none"
    except OSError:
        return "unreadable none none none none"
    if stat.S_ISLNK(info.st_mode):
        kind = "link"
    elif stat.S_ISDIR(info.st_mode):
        kind = "dir"
    elif stat.S_ISREG(info.st_mode):
        kind = "file"
    else:
        kind = OTHER
    return f"present {kind} {info.st_mode & 0o7777:04o} {info.st_uid} {info.st_gid}"


def _count_media(data: Path) -> tuple[int, bool]:
    """The regular files under the media directories of one content volume's data, and whether the
    count stopped at `TREE_ENTRY_LIMIT`. Links are not followed or counted; `size` directly under
    `images` (resized variants) is left out. Only names are listed; no file is opened."""
    total = 0
    for media in MEDIA_DIRECTORIES:
        top = data / media
        # A media directory that is itself a link is not followed: it may point outside the volume.
        try:
            if not stat.S_ISDIR(top.lstat().st_mode):
                continue
        except OSError:
            continue
        stack = [top]
        while stack:
            directory = stack.pop()
            try:
                entries = list(os.scandir(directory))
            except OSError:
                continue
            for entry in entries:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if not (directory == top and media == "images" and entry.name == "size"):
                        stack.append(Path(entry.path))
                elif entry.is_file(follow_symlinks=False):
                    total += 1
                    if total >= TREE_ENTRY_LIMIT:
                        return total, True
    return total, False


@dataclass(frozen=True)
class HolderWalk:
    """What a walk of the scanned roots found, as counts. No path is kept."""

    found: int
    listed: int
    unlisted: int
    unreadable: int
    capped: bool
    rows: tuple[int, ...]


def _walk_holders(
    roots: Sequence[str],
    *,
    rows: Sequence[str] = HOLDER_PATH_REGEXES,
    directories: Sequence[str] = HOLDER_DIRECTORIES,
    pruned: frozenset[str] = HOLDER_PRUNED,
    installed_roots: Sequence[str] = HOLDER_INSTALLED_ROOTS,
    limit: int = HOLDER_ENTRY_LIMIT,
    seconds: float = HOLDER_SECONDS,
    clock: Callable[[], float] = time.monotonic,
) -> HolderWalk:
    """Walk the roots by `scandir`, without following a link and without opening a file.

    A file or link is *found* when its base name is a secret's usual name or it sits in a holder
    directory, unless it is installed code (a path under `HOLDER_INSTALLED_ROOTS`). It is *listed*
    when its whole path matches a row of the holder list, else *unlisted*. A directory of
    `HOLDER_PRUNED` is not entered, by its full path. `rows` counts the files each row matches,
    found or not. The walk stops at the entry limit or the time and says so.
    """
    names = re.compile("|".join(f"(?:{core})" for core in HOLDER_NAME_CORE))
    row_patterns = [re.compile(row) for row in rows]
    any_row = re.compile("|".join(f"(?:{row})" for row in rows))
    place = tuple(f"{directory}/" for directory in directories)
    installed = tuple(f"{root}/" for root in installed_roots)
    counts = [0] * len(row_patterns)
    found = listed = unreadable = visited = 0
    capped = False
    deadline = clock() + seconds
    pending = [root for root in roots if not Path(root).is_symlink()]
    while pending and not capped:
        directory = pending.pop()
        try:
            entries = list(os.scandir(directory))
        except OSError:
            unreadable += 1
            continue
        for entry in entries:
            visited += 1
            if visited > limit or clock() > deadline:
                capped = True
                break
            path = entry.path
            try:
                if entry.is_dir(follow_symlinks=False):
                    if path not in pruned:
                        pending.append(path)
                    continue
                if not (entry.is_file(follow_symlinks=False) or entry.is_symlink()):
                    continue
            except OSError:
                continue
            row = None
            if any_row.fullmatch(path):
                row = next(i for i, pattern in enumerate(row_patterns) if pattern.fullmatch(path))
                counts[row] += 1
            if (names.fullmatch(entry.name) or path.startswith(place)) and not path.startswith(
                installed
            ):
                found += 1
                listed += row is not None
    return HolderWalk(found, listed, found - listed, unreadable, capped, tuple(counts))


def _gate_targets(text: str) -> list[tuple[str, str]]:
    """The slot number and hostname of each `@slotN host NAME` line of the staged site file: the
    first line of each slot, a slot of the table, a name of a plain hostname shape."""
    seen: dict[str, str] = {}
    for slot, host in _GATE_SLOT_HOST.findall(text):
        if slot in SLOT_NAMES and slot not in seen and _GATE_HOSTNAME.fullmatch(host):
            seen[slot] = host
    return sorted(seen.items())


def _gate_status(hostname: str, path: str, address: str = GATE_ADDR, port: int = GATE_PORT) -> str:
    """One GET of `path` for `hostname`, sent to `address` (the name is only the name asked for,
    never resolved), with no cookie and no credential. The status word, or one word for why none.

    The certificate is not checked: the connection is to this host's own loopback address, nothing
    is sent but the GET, and the answer's body and headers are never read.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # noqa: S502 (loopback; only the status code is read)
    connection = http.client.HTTPSConnection(hostname, port, timeout=PROBE_SECONDS, context=context)
    try:
        raw = socket.create_connection((address, port), timeout=PROBE_SECONDS)
        try:
            connection.sock = context.wrap_socket(raw, server_hostname=hostname)
        except BaseException:
            raw.close()
            raise
        connection.request("GET", path)
        status = connection.getresponse().status
    except ConnectionRefusedError:
        return "refused"
    except TimeoutError:
        return "timeout"
    except ssl.SSLError:
        return "tls-error"
    except (OSError, http.client.HTTPException):
        return "error"
    finally:
        connection.close()
    return str(status) if str(status) in GATE_WORDS else "other-status"


class Files:
    """The file-reading step kinds, on the real filesystem. A test supplies another."""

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

    def fact(self, name: str) -> Raw:
        """One named read: a state word and the text of each file; for `owners`, a line per path.

        Files are read in the order `FACT_FILES` lists them, as a state word then the text. The text
        is read by the formatter and never printed. A link is not read, except the resolver file.
        """
        paths = FACT_FILES[name]
        if name == "owners":
            return Raw(0, tuple(_owner_line(path) for path in paths))
        lines: list[str] = []
        for path in paths:
            state, text = _read_text(path, follow=name in FOLLOWED_FACTS)
            lines += [state, text]
        return Raw(0, tuple(lines))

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

    def answer(self, slot: str, colour: str) -> Raw:
        """One loopback GET of the slot's router, asking for the colour's upstream, as the edge
        does. One word: the status code, or why there was none. Nothing is sent but the GET."""
        upstream = f"{EDGE_ADDR}:{slot_app_port(slot, colour)}"
        connection = http.client.HTTPConnection(
            EDGE_ADDR, slot_health_port(slot), timeout=PROBE_SECONDS
        )
        try:
            connection.request("GET", HEALTH_URI, headers={COLOUR_HEADER: upstream})
            status = connection.getresponse().status
        except ConnectionRefusedError:
            return Raw(0, ("refused",))
        except TimeoutError:
            return Raw(0, ("timeout",))
        except (OSError, http.client.HTTPException):
            return Raw(0, ("error",))
        finally:
            connection.close()
        word = str(status) if str(status) in ANSWER_WORDS else "other-status"
        return Raw(0, (word,))

    def holder_scan(self) -> Raw:
        """One line of counts (found, listed, unlisted, unreadable directories, capped) and one of
        the files each holder row matched. No name or path is kept, and no file is opened."""
        walk = _walk_holders(HOLDER_SCAN_ROOTS)
        counts = f"{walk.found} {walk.listed} {walk.unlisted} {walk.unreadable} {int(walk.capped)}"
        return Raw(0, (counts, " ".join(str(count) for count in walk.rows)))

    def edge_gate(self) -> Raw:
        """The staged site file's state word, then one line `SLOT PATH-NUMBER WORD` for each path of
        each slot it names. The hostnames are read to be asked for and are never kept."""
        text = _read_small(DEMO_CANDIDATE_PATH, FILE_LIMIT)
        if isinstance(text, Raw):
            return Raw(0, (_PIN_WORDS.get(text.code, "unreadable"),))
        deadline = time.monotonic() + GATE_SECONDS
        lines = ["ok"]
        for slot, hostname in _gate_targets(text):
            for number, path in enumerate(GATE_PATHS, start=1):
                late = time.monotonic() > deadline
                word = "timeout" if late else _gate_status(hostname, path)
                lines.append(f"{slot} {number} {word}")
        return Raw(0, tuple(lines))

    def media_trees(self) -> Raw:
        """One line per content volume: its media files and whether the count stopped at the limit.
        A volume's name is read to match it and never printed. Counts only, nothing is opened."""
        try:
            names = [entry.name for entry in os.scandir(DOCKER_VOLUME_ROOT)]
        except FileNotFoundError:
            return Raw(0)
        except OSError:
            return Raw(2)
        lines = []
        for name in sorted(names):
            if CONTENT_VOLUME.fullmatch(name):
                total, capped = _count_media(DOCKER_VOLUME_ROOT / name / "_data")
                lines.append(f"{total} {int(capped)}")
        return Raw(0, tuple(lines))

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

    def pin(self, path: str) -> Raw:
        """The digest one allowed pin file names, as the only line. Codes: 1 absent, 2 unreadable,
        3 not a regular file, 4 too large. The image name in the line is never kept."""
        return _pin_digest(path)

    def registry_config(self, path: str) -> Raw:
        """The size of one allowed docker client configuration; it is not opened (see `pin`)."""
        return _registry_file(path)


def _read_small(path: str, limit: int) -> Raw | str:
    """The text of one regular file no larger than `limit`, or the Raw that says why not (code 1
    absent, 2 unreadable, 3 not a regular file, 4 too large). A link counts as not regular."""
    try:
        info = Path(path).lstat()
    except FileNotFoundError:
        return Raw(1)
    except OSError:
        return Raw(2)
    if not stat.S_ISREG(info.st_mode):
        return Raw(3)
    if info.st_size > limit:
        return Raw(4)
    try:
        return Path(path).read_bytes().decode("utf-8", errors="replace")
    except OSError:
        return Raw(2)


def _pin_digest(path: str) -> Raw:
    """The one digest a pin file names, or `malformed`. The rest of the line is dropped here."""
    _, key = PIN_FILES[path]
    text = _read_small(path, PIN_FILE_LIMIT)
    if isinstance(text, Raw):
        return text
    lines = [line for line in text.splitlines() if line.strip()]
    match = (
        re.fullmatch(rf"{key}=[a-z0-9][a-z0-9._/:-]*@(sha256:[0-9a-f]{{64}})", lines[0])
        if len(lines) == 1
        else None
    )
    return Raw(0, (match[1] if match else "malformed",))


def _registry_file(path: str) -> Raw:
    """Whether one allowed docker client configuration exists and its size in bytes, by `lstat`. The
    file holds registry credentials once a login was made, so it is never opened. Codes: 1 absent,
    2 unreadable, 3 not a regular file (a link counts as one)."""
    try:
        info = Path(path).lstat()
    except FileNotFoundError:
        return Raw(1)
    except OSError:
        return Raw(2)
    if not stat.S_ISREG(info.st_mode):
        return Raw(3)
    return Raw(0, (str(info.st_size),))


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


def _each_image(fmt: str, runner: Runner) -> Raw:
    """One line per row of the image listing, in its order: that image's revision label text."""
    code, listing = runner(IMAGE_LS_ARGV, STEP_SECONDS)
    if code != 0:
        return Raw(code)
    seen: dict[str, str] = {}
    out: list[str] = []
    for line in [line for line in listing.splitlines() if line.strip()][:MAX_ITEMS]:
        columns = line.split("\t")
        image_id = columns[2] if len(columns) > 2 else ""
        if not _SHA_ID.fullmatch(image_id):
            out.append("")
            continue
        if image_id not in seen:
            argv = (DOCKER, "image", "inspect", "--format", fmt, image_id)
            _assert_command(argv)
            seen[image_id] = runner(argv, STEP_SECONDS)[1].strip()
        out.append(seen[image_id])
    return Raw(0, tuple(out))


def _named_containers(fmt: str, runner: Runner) -> Raw:
    """One line per service of `PORTAL_STACK_CONTAINERS`: `SERVICE absent` when its container is not
    running, else `SERVICE` and the inspect text. The running containers of any other name are only
    counted (in `skipped`); none is inspected, and none is named."""
    code, listing = runner((DOCKER, "ps", "--format", "{{.Names}}"), STEP_SECONDS)
    if code != 0:
        return Raw(code)
    running = {line.strip() for line in listing.splitlines() if line.strip()}
    out: list[str] = []
    for service, name in PORTAL_STACK_CONTAINERS.items():
        if name not in running:
            out.append(f"{service} absent")
            continue
        _, text = runner((DOCKER, "inspect", "--format", fmt, name), STEP_SECONDS)
        out.append(f"{service} {text.strip()}")
    return Raw(0, tuple(out), len(running - set(PORTAL_STACK_CONTAINERS.values())))


def run_step(step: Step, runner: Runner, files: Files) -> Raw:
    """Run one step that has passed `assert_read_only`, and return what it read."""
    assert_read_only(step)
    if isinstance(step, Run):
        code, text = runner(step.argv, STEP_SECONDS)
        return Raw(code, tuple(text.splitlines()))
    if isinstance(step, EachContainer):
        return _each_container(step.format, runner)
    if isinstance(step, NamedContainers):
        return _named_containers(step.format, runner)
    if isinstance(step, EachImage):
        return _each_image(step.format, runner)
    if isinstance(step, Fact):
        return files.fact(step.name)
    if isinstance(step, Tail):
        return files.tail(step.path)
    if isinstance(step, Digest):
        return files.digest(step.path)
    if isinstance(step, Document):
        return files.document(step.path)
    if isinstance(step, Pin):
        return files.pin(step.path)
    if isinstance(step, RegistryConfig):
        return files.registry_config(step.path)
    if isinstance(step, Answer):
        return files.answer(step.slot, step.colour)
    if isinstance(step, MediaTrees):
        return files.media_trees()
    if isinstance(step, Query):
        code, text = runner(query_argv(step.name), STEP_SECONDS)
        return Raw(code, tuple(text.splitlines()))
    if isinstance(step, HolderScan):
        return files.holder_scan()
    if isinstance(step, EdgeGate):
        return files.edge_gate()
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
# The source address of an accepted login: its kind is counted, the address is never printed.
_SSH_SOURCE: Final = re.compile(r"\bAccepted \w+ for \S+ from (\S+) port\b")
_OWNER_LINE: Final = re.compile(
    r"\bverb=owner slug=\S+ result=(done|failed|refused)(?: (?:reason|step)=(\S+))?"
)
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
        sources = [
            _address_kind(match[1]) for _, text in entries if (match := _SSH_SOURCE.search(text))
        ]
        for kind in SOURCE_CLASSES:
            out.put(f"{prefix}_accepted_from_{kind}", sources.count(kind.replace("_", "-")))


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
    """The floor, the last runs as named fields, the delivered files' digests, the demo edge."""
    floor, log, *rest = results
    *digests, edge, trees = rest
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
    _demo_edge(out, edge)
    _media_trees(out, trees)


def _media_trees(out: Out, raw: Raw) -> None:
    """The content volumes on the host and the media files they hold, counted; a count that hit
    the limit says so. On the demo host the content volumes are the demo slots'."""
    _exit(out, "demo_content_exit", raw)
    if raw.code != 0:
        return
    counts = [line.split() for line in raw.lines]
    out.put("demo_content_volumes", len(counts))
    out.put("demo_content_media_files", sum(int(total) for total, _ in counts))
    out.put("demo_content_media_capped", any(capped == "1" for _, capped in counts))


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
    unit_results = results[: len(UNITS)]
    sandbox = results[len(UNITS)]
    slot_end = len(UNITS) + 1 + len(SLOT_UNITS)
    _sandbox(out, sandbox)
    _slot_units(out, results[len(UNITS) + 1 : slot_end])
    _slot_answers(out, results[slot_end:])
    for unit, raw in zip(UNITS, unit_results, strict=True):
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


def _slot_units(out: Out, results: Sequence[Raw]) -> None:
    """Load, active and sub state of each slot's colour unit and of each slot's health router."""
    names = [f"slot_{slot}_colour_{colour}" for slot in SLOT_NAMES for colour in COLOURS]
    names += [f"slot_{slot}_router" for slot in SLOT_NAMES]
    for prefix, raw in zip(names, results, strict=True):
        props = _properties(raw)
        out.put(f"{prefix}_load", _pick(props.get("LoadState", ""), UNIT_LOAD, "unknown"))
        out.put(f"{prefix}_active", _pick(props.get("ActiveState", ""), UNIT_ACTIVE, "unknown"))
        out.put(f"{prefix}_sub", _pick(props.get("SubState", ""), UNIT_SUB, OTHER))


def _slot_answers(out: Out, results: Sequence[Raw]) -> None:
    """Each colour's health answer of each slot's router, as a status word."""
    keys = [(slot, colour) for slot in SLOT_NAMES for colour in COLOURS]
    for (slot, colour), raw in zip(keys, results, strict=True):
        word = raw.lines[0] if raw.lines else "error"
        out.put(f"slot_{slot}_colour_{colour}_health", _pick(word, ANSWER_WORDS, "error"))


def fmt_containers(out: Out, results: Sequence[Raw]) -> None:
    """How many containers are listed, up, unhealthy and restarting: never a name or an image."""
    listing, version = results
    _docker_version(out, version)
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


def _slot_volumes(out: Out, listing: Raw, directories: Sequence[Raw]) -> None:
    """Which of the demo slots' fixed volume names exist, how many others there are (counted, never
    named), and the entries of each such volume's data by kind. A name is never printed."""
    _exit(out, "volumes_exit", listing)
    if listing.code == 0:
        listed = {line.strip() for line in listing.lines if line.strip()}
        out.put("volumes_listed", len(listed))
        out.put("volumes_other", len(listed - set(SLOT_VOLUME_NAMES.values())))
        for key, name in SLOT_VOLUME_NAMES.items():
            out.put(f"{key}_present", name in listed)
    for key, raw in zip(SLOT_VOLUME_NAMES, directories, strict=True):
        out.put(f"{key}_state", {0: "present", 1: "absent"}.get(raw.code, "unreadable"))
        if raw.code == 0:
            rows = [line.split()[0] for line in raw.lines if line.split()]
            for kind, part in (("file", "files"), ("dir", "dirs"), ("link", "links")):
                out.put(f"{key}_{part}", rows.count(kind))


_STACK_REFERENCE: Final = re.compile(r"[a-z0-9][^\s@]*@(sha256:[0-9a-f]{64})\Z")


def _portal_stack(out: Out, named: Raw, pin: Raw) -> None:
    """The portal stack's fixed containers: whether each runs, the digest it was started from and,
    for the three on the owner's pin, whether that is the pin. Never a name or the reference."""
    if named.code != 0:
        return
    pinned = pin.lines[0] if pin.code == 0 and pin.lines else _PIN_WORDS.get(pin.code, "unreadable")
    out.put("portal_stack_pin", pinned)
    out.put("portal_stack_other_containers", named.skipped)
    for service, line in zip(PORTAL_STACK_CONTAINERS, named.lines, strict=True):
        text = line.removeprefix(f"{service} ")
        found = _STACK_REFERENCE.fullmatch(text)
        digest = found[1] if found else "none"
        out.put(f"portal_stack_{service}_running", text != "absent")
        out.put(f"portal_stack_{service}_digest", digest)
        if service in PORTAL_STACK_PINNED:
            out.put(
                f"portal_stack_{service}_matches_pin",
                digest != "none" and digest == pinned,
            )


def fmt_container_health(out: Out, results: Sequence[Raw]) -> None:
    """Per container, by position: image id, state, health, restart count, start time, and its
    named volumes (name and destination in the container); then the demo slots' volumes."""
    inspected, volume_list, named, pin, *directories = results
    _slot_volumes(out, volume_list, directories)
    _portal_stack(out, named, pin)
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


_PIN_WORDS: Final = {1: "absent", 2: "unreadable", 3: "not-regular", 4: "too-large"}


def _image_pins(out: Out, pins: Sequence[Raw], rows: Sequence[Sequence[str]] | None) -> None:
    """The digest each demo image pin names, and whether an image on the host has that digest as its
    digest or its id (`loaded`, only when the listing was read). The image name is never printed."""
    known = {word for row in rows or () for word in row[1:3]}
    for (name, _), raw in zip(PIN_FILES.values(), pins, strict=True):
        digest = (
            raw.lines[0] if raw.code == 0 and raw.lines else _PIN_WORDS.get(raw.code, "unreadable")
        )
        out.put(f"image_pin_{name}_digest", digest)
        if rows is not None:
            out.put(f"image_pin_{name}_loaded", digest in known and digest.startswith("sha256:"))


def _registry(out: Out, raw: Raw) -> None:
    """Whether root's docker client configuration exists and its size. It is never opened."""
    if raw.code != 0 or not raw.lines:
        out.put("registry_config_status", _PIN_WORDS.get(raw.code, "unreadable"))
        return
    out.put("registry_config_status", "present")
    out.put("registry_config_bytes", raw.lines[0])


def fmt_image_digests(out: Out, results: Sequence[Raw]) -> None:
    """Per image, by position: its digest, id and revision label. Never a repository or tag. Then
    each demo image pin's digest and whether that image is on the host, and the size of root's
    docker client configuration."""
    listing, revisions, *rest = results
    pins, registry = rest[: len(PIN_FILES)], rest[len(PIN_FILES) :]
    _exit(out, "images_exit", listing)
    _exit(out, "images_revision_exit", revisions)
    rows = [line.split("\t") for line in listing.lines if line.strip()]
    _image_pins(out, pins, rows if listing.code == 0 else None)
    for raw in registry:
        _registry(out, raw)
    if listing.code != 0:
        return
    out.put("images_listed", len(rows))
    out.put("images_omitted", max(0, len(rows) - MAX_ITEMS))
    for index, row in enumerate(rows[:MAX_ITEMS], start=1):
        digest = row[1] if len(row) > 1 and _SHA_ID.fullmatch(row[1]) else "none"
        image_id = row[2] if len(row) > 2 and _SHA_ID.fullmatch(row[2]) else "none"
        out.put(f"image_{index}_digest", digest)
        out.put(f"image_{index}_id", image_id)
        label = revisions.lines[index - 1] if index <= len(revisions.lines) else ""
        out.put(f"image_{index}_revision", label if _REVISION.fullmatch(label) else "none")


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
    out.put(
        f"{prefix}_files_not_private",
        sum(1 for row in rows if row[0] == "file" and (row[2] != "0" or int(row[1], 8) & 0o077)),
    )


def fmt_etc_branchleft(out: Out, results: Sequence[Raw]) -> None:
    """The count of entries in four directories, whether they are root-only, and three owners."""
    *directories, owners = results
    for prefix, raw in zip(
        ("etc_branchleft", "secrets_dir", "control_plane", "run_branchleft"),
        directories,
        strict=True,
    ):
        _directory(out, prefix, raw)
    _owners(out, owners)


def _address_class(local: str) -> str:
    host = local.rpartition(":")[0].strip("[]").partition("%")[0]
    if host.startswith("127.") or host == "::1":
        return "loopback"
    if host in ("*", "0.0.0.0", "::", ""):  # noqa: S104 (a word read from `ss`, nothing is bound)
        return "wildcard"
    return "other"


def fmt_listeners(out: Out, results: Sequence[Raw]) -> None:
    """The count of listening TCP sockets by kind of address, and the host's default routes and
    resolver by kind of address. Never an address or a port."""
    sockets, routes, resolver = results
    _routes(out, routes)
    _resolver(out, resolver)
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
    _owner_order(out, raw)


def _owner_order(out: Out, raw: Raw) -> None:
    """The owner verb's first and last result in the journal's order, and the word for the last
    one's reason (a refusal's reason or a failure's step). Never a slug."""
    owner = [m for _, text in _journal_entries(raw) if (m := _OWNER_LINE.search(text))]
    if not owner:
        out.put("entry_owner_first_result", "none")
        out.put("entry_owner_last_result", "none")
        out.put("entry_owner_last_reason", "none")
        return
    out.put("entry_owner_first_result", owner[0][1])
    out.put("entry_owner_last_result", owner[-1][1])
    reason = owner[-1][2] or "none"
    out.put("entry_owner_last_reason", _pick(reason, OWNER_REASONS, OTHER))


_OWNER_DATED_LINE: Final = re.compile(
    r"\bverb=owner slug=\S+ result=("
    + "|".join(ENTRY_RESULTS)
    + r")(?: (?:reason|step)=(\S+))?\s*\Z"
)


def _owner_lines(out: Out, raw: Raw) -> None:
    """The owner verb's results in the order logged, each with its UTC time and a fixed word for why
    it failed or was refused. Never a slug, a tenant name or any text of the line."""
    lines = [
        (moment, match)
        for moment, text in _journal_entries(raw)
        if (match := _OWNER_DATED_LINE.search(text))
    ]
    out.put("entry_owner_lines", len(lines))
    for index, (moment, match) in enumerate(lines[-MAX_RUNS:], start=1):
        result, word = match[1], match[2]
        out.put(f"entry_owner_{index}_at", moment.strftime("%Y-%m-%dT%H:%M:%SZ"))
        out.put(f"entry_owner_{index}_result", result)
        reason = "none" if word is None else _pick(word, ENTRY_REASON_WORDS, OTHER)
        out.put(f"entry_owner_{index}_reason", reason)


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
    unit, relay, entry, db_entry, ssh, tenant_ids = results
    _tenant_ids(out, tenant_ids)
    _controller(out, unit)
    _relay_results(out, relay)
    _entry_results(out, entry)
    _owner_lines(out, entry)
    _db_entry_results(out, db_entry)
    _journal(out, "journal_controller", unit)
    _journal(out, "journal_relay", relay)
    _journal(out, "journal_entry", entry)
    _journal(out, "journal_db_entry", db_entry)
    _journal(out, "journal_ssh", ssh, ssh=True)


def _docker_version(out: Out, raw: Raw) -> None:
    """The Docker server's major version as a number; the rest of the version is never printed."""
    _exit(out, "docker_server_exit", raw)
    first = next((line.strip() for line in raw.lines if line.strip()), "")
    match = re.match(r"(\d{1,3})\.\d", first)
    if raw.code == 0 and match:
        out.put("docker_server_major", match[1])


def _sandbox(out: Out, raw: Raw) -> None:
    """The broker unit's sandbox as the loaded unit states it: counts and facts, never a path."""
    _exit(out, "broker_sandbox_exit", raw)
    props = _properties(raw)
    writable = [path.lstrip("-+") for path in props.get("ReadWritePaths", "").split()]
    read_only = props.get("ReadOnlyPaths", "").split()
    out.put(
        "broker_sandbox_protect_system",
        _pick(props.get("ProtectSystem", ""), PROTECT_SYSTEM, OTHER),
    )
    out.put("broker_sandbox_rw_paths", len(writable))
    out.put("broker_sandbox_ro_paths", len(read_only))
    out.put("broker_sandbox_rw_docker_volumes", "/var/lib/docker/volumes" in writable)
    out.put("broker_sandbox_rw_run_branchleft", "/run/branchleft" in writable)
    out.put("broker_sandbox_need_daemon_reload", props.get("NeedDaemonReload", "") == "yes")


_SITE_BLOCK: Final = re.compile(r"^[^\s({#}][^{\n]*\{[ \t]*$", re.MULTILINE)
_FEDERATION_MATCHER: Final = re.compile(
    r"^[ \t]*@federationPaths[ \t]+path[ \t]+(.+?)[ \t]*$", re.MULTILINE
)
_FEDERATION_REFUSAL: Final = re.compile(
    r"^[ \t]*handle[ \t]+@federationPaths[ \t]*\{[ \t]*\n[ \t]*respond[ \t]+404[ \t]*\n[ \t]*\}",
    re.MULTILINE,
)
_FEDERATION_PREFIXES: Final = tuple(path.removesuffix("*") for path in FEDERATION_PATHS)


def _demo_edge(out: Out, raw: Raw) -> None:
    """The demo edge's candidate site file as counts: its site blocks, and how it routes federation.

    `federation_matchers` is the number of refusal matchers (one per slot), `_complete` those that
    name exactly the three federation paths, `refusals` the handlers that answer 404 for them, and
    `other_lines` any other line that names one of the paths (a route that could serve it).
    """
    state, text = raw.lines
    out.put("demo_edge_status", _pick(state, READ_STATUS, "unreadable"))
    if state != "ok":
        return
    matchers = [set(match.split()) for match in _FEDERATION_MATCHER.findall(text)]
    other = [
        line
        for line in text.splitlines()
        if any(prefix in line.lower() for prefix in _FEDERATION_PREFIXES)
        and not _FEDERATION_MATCHER.match(line)
    ]
    out.put("demo_edge_site_blocks", len(_SITE_BLOCK.findall(text)))
    out.put("demo_edge_federation_matchers", len(matchers))
    out.put(
        "demo_edge_federation_matchers_complete",
        sum(1 for paths in matchers if paths == set(FEDERATION_PATHS)),
    )
    out.put("demo_edge_federation_refusals", len(_FEDERATION_REFUSAL.findall(text)))
    out.put("demo_edge_federation_other_lines", len(other))


def _owners(out: Out, raw: Raw) -> None:
    """Owner, group and mode of the counter volume, the counter file and the lock directory."""
    for prefix, line in zip(_OWNER_PREFIXES, raw.lines, strict=True):
        state, kind, mode, uid, gid = line.split()
        out.put(f"{prefix}_state", state)
        out.put(f"{prefix}_kind", kind)
        out.put(f"{prefix}_mode", mode)
        out.put(f"{prefix}_owner_uid", uid)
        out.put(f"{prefix}_owner_gid", gid)


def _address_kind(text: str) -> str:
    """`private`, `public`, `loopback`, `link-local` or `other` for one address; else `other`."""
    try:
        address = ipaddress.ip_address(text.partition("%")[0])
    except ValueError:
        return OTHER
    if address.is_loopback:
        return "loopback"
    if address.is_link_local:
        return "link-local"
    if address.is_private:
        return "private"
    return "public" if address.is_global else OTHER


def _v4_routes(text: str) -> list[tuple[str, int]]:
    """The up default routes of `/proc/net/route` as (gateway kind, metric)."""
    found = []
    for line in text.splitlines()[1:]:
        columns = line.split()
        if len(columns) < 8 or columns[1] != "00000000" or columns[7] != "00000000":
            continue
        if not int(columns[3], 16) & 1:
            continue
        gateway = int(columns[2], 16)
        kind = (
            "onlink"
            if gateway == 0
            else _address_kind(str(ipaddress.IPv4Address(gateway.to_bytes(4, "little"))))
        )
        found.append((kind, int(columns[6])))
    return found


def _v6_default_count(text: str) -> int:
    """The up, non-reject default routes of `/proc/net/ipv6_route`."""
    count = 0
    for line in text.splitlines():
        columns = line.split()
        if len(columns) < 9 or columns[0] != "0" * 32 or columns[1] != "00":
            continue
        flags = int(columns[8], 16)
        count += bool(flags & 0x1) and not flags & 0x200
    return count


def _routes(out: Out, raw: Raw) -> None:
    """The host's default routes: how many, and the kind of each gateway. Never an address."""
    (v4_state, v4_text, v6_state, v6_text) = raw.lines
    out.put("default_route_v4_status", _pick(v4_state, READ_STATUS, "unreadable"))
    if v4_state == "ok":
        routes = _v4_routes(v4_text)
        out.put("default_route_v4_count", len(routes))
        for index, (kind, metric) in enumerate(routes[:MAX_ROUTES], start=1):
            out.put(f"default_route_v4_{index}_gateway", kind)
            out.put(f"default_route_v4_{index}_metric", metric)
    out.put("default_route_v6_status", _pick(v6_state, READ_STATUS, "unreadable"))
    if v6_state == "ok":
        out.put("default_route_v6_count", _v6_default_count(v6_text))


def _resolver(out: Out, raw: Raw) -> None:
    """The resolver file's nameservers counted by kind of address. Never an address or a domain."""
    state, text = raw.lines
    out.put("resolver_status", _pick(state, READ_STATUS, "unreadable"))
    if state != "ok":
        return
    kinds = [
        _address_kind(words[1])
        for words in (line.split() for line in text.splitlines())
        if len(words) >= 2 and words[0] == "nameserver"
    ]
    kinds = [OTHER if kind == "link-local" else kind for kind in kinds]
    out.put("resolver_nameservers", len(kinds))
    for kind in ("private", "loopback", "public", OTHER):
        out.put(f"resolver_nameservers_{kind}", kinds.count(kind))


def _json_object(state: str, text: str) -> dict[str, object] | None:
    if state != "ok":
        return None
    try:
        value = json.loads(text)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _items(document: dict[str, object] | None, key: str) -> list[dict[str, object]] | None:
    items = document.get(key) if document is not None else None
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        return None
    return items


def _id_set(items: list[dict[str, object]] | None, field: str) -> set[str]:
    found: set[str] = set()
    for item in items or []:
        value = item.get(field)
        if isinstance(value, str):
            found.add(value)
    return found


def _tenant_ids(out: Out, raw: Raw) -> None:
    """Whether the controller's register and the API's demo register carry the same tenant ids,
    and the pending Essentials requests of the demo tenants. Counts and booleans only."""
    c_state, c_text, d_state, d_text, s_state, s_text = raw.lines
    controller = _items(_json_object(c_state, c_text), "entries")
    demos = _items(_json_object(d_state, d_text), "demos")
    requests = _items(_json_object(s_state, s_text), "requests")
    out.put("tenant_ids_controller_status", _pick(c_state, READ_STATUS, "unreadable"))
    out.put("tenant_ids_demo_status", _pick(d_state, READ_STATUS, "unreadable"))
    out.put("request_store_status", _pick(s_state, READ_STATUS, "unreadable"))
    for name, state, items in (
        ("tenant_ids_controller", c_state, controller),
        ("tenant_ids_demo", d_state, demos),
        ("request_store", s_state, requests),
    ):
        if state == "ok":
            out.put(f"{name}_parse", "ok" if items is not None else "unreadable")
    controller_ids = _id_set(controller, "tenantId")
    demo_ids = _id_set(demos, "tenantId")
    if controller is not None:
        out.put("tenant_ids_controller_entries", len(controller))
        slots = sum(1 for entry in controller if entry.get("appHostSlot") == DEMO_TENANT_SLOT)
        out.put("tenant_ids_controller_demo_slot_entries", slots)
    if demos is not None:
        out.put("tenant_ids_demo_entries", len(demos))
    out.put("tenant_ids_both", len(controller_ids & demo_ids))
    out.put("tenant_ids_controller_only", len(controller_ids - demo_ids))
    out.put("tenant_ids_demo_only", len(demo_ids - controller_ids))
    out.put("tenant_ids_match", bool(controller_ids) and controller_ids == demo_ids)
    if requests is not None:
        essentials = [item for item in requests if item.get("tier") == "essentials"]
        pending = [item for item in essentials if item.get("state") == "pending"]
        for_demo = sum(1 for item in pending if item.get("tenant_id") in demo_ids)
        out.put("essentials_requests_total", len(essentials))
        out.put("essentials_requests_pending", len(pending))
        out.put("essentials_pending_demo_tenant", for_demo)
        out.put("essentials_pending_other_tenant", len(pending) - for_demo)


def fmt_portal_db(out: Out, results: Sequence[Raw]) -> None:
    """The row count and the newest row's UTC time of each named portal table, by position. Never a
    row, a column or a name from the database."""
    (raw,) = results
    _exit(out, "portal_db_exit", raw)
    if raw.code != 0:
        return
    found = {int(m[1]): (m[2], m[3]) for m in map(_PORTAL_ROW.fullmatch, raw.lines) if m}
    for number, table in enumerate(PORTAL_TABLES, start=1):
        if number in found:
            out.put(f"portal_db_{table}_rows", found[number][0])
            out.put(f"portal_db_{table}_newest", found[number][1])


def fmt_tenant_theme(out: Out, results: Sequence[Raw]) -> None:
    """The active theme of each tenant database as a bundled theme's name, `other` or `none`, and
    the count of each. A theme name that is not a bundled one is never printed."""
    (raw,) = results
    _exit(out, "tenant_theme_exit", raw)
    if raw.code != 0:
        return
    values = [line.strip() for line in raw.lines if _THEME_LINE.fullmatch(line.strip())]
    words = ["none" if value == "NULL" else _pick(value, BUNDLED_THEMES, OTHER) for value in values]
    out.put("tenant_theme_rows", len(words))
    out.put("tenant_theme_omitted", max(0, len(words) - MAX_ITEMS))
    for word in _THEME_WORDS:
        if word in words:
            out.put(f"tenant_theme_count_{word}", words.count(word))
    for index, word in enumerate(words[:MAX_ITEMS], start=1):
        out.put(f"tenant_theme_{index}_active", word)


def fmt_secret_holders(out: Out, results: Sequence[Raw]) -> None:
    """How many secret-named files the walk found, how many of those the holder list names, how
    many it does not, and the verdict; and how many files each row of the list matched."""
    counts, rows = results[0].lines
    found, listed, unlisted, unreadable, capped = (int(word) for word in counts.split())
    out.put("holders_found", found)
    out.put("holders_listed", listed)
    out.put("holders_unlisted", unlisted)
    out.put("holders_unreadable_dirs", unreadable)
    out.put("holders_capped", bool(capped))
    matched = [int(word) for word in rows.split()]
    out.put("holders_rows", len(matched))
    out.put("holders_rows_present", sum(1 for count in matched if count))
    for index, count in enumerate(matched[:MAX_ITEMS], start=1):
        out.put(f"holder_{index}_files", count)
    if unlisted:
        out.put("holders_verdict", "refused")
    else:
        out.put("holders_verdict", "incomplete" if capped else "accepted")


_GATE_ANSWER: Final = re.compile(r"(\d) ([1-9]\d?) (\S+)")


def fmt_edge_gate(out: Out, results: Sequence[Raw]) -> None:
    """The status word each path of each slot gave with no cookie: how many slots and answers, how
    many answered 200 (a path open to a stranger), whether every one was 401, and each word."""
    state, *answers = results[0].lines
    out.put("edge_gate_candidate_status", _pick(state, READ_STATUS, "unreadable"))
    if state != "ok":
        return
    parsed = [m for m in map(_GATE_ANSWER.fullmatch, answers) if m]
    words = [_pick(m[3], GATE_WORDS, "error") for m in parsed]
    out.put("edge_gate_slots", len({m[1] for m in parsed}))
    out.put("edge_gate_answers", len(words))
    out.put("edge_gate_open", words.count("200"))
    out.put("edge_gate_all_unauthorised", bool(words) and all(word == "401" for word in words))
    for match, word in zip(parsed, words, strict=True):
        out.put(f"edge_gate_slot_{match[1]}_path_{match[2]}", word)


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
    "portal-db": fmt_portal_db,
    "tenant-theme": fmt_tenant_theme,
    "secret-holders": fmt_secret_holders,
    "edge-gate": fmt_edge_gate,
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
