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

import base64
import binascii
import ctypes
import fnmatch
import grp
import hashlib
import http.client
import importlib.util
import ipaddress
import json
import os
import pwd
import re
import socket
import sqlite3
import stat
import subprocess  # noqa: S404 (the one place a command is started, argument list only)
import sys
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from itertools import islice
from pathlib import Path
from types import ModuleType
from typing import Final

# The hosts a look may be asked of. mx1 (live mail) is never here, and a test holds it out. edge1
# and edget, the two internet-facing hosts, are looked at by the owner's ruling of 4 Dec 2026.
HOSTS: Final[tuple[str, ...]] = (
    "app1",
    "appt1",
    "db1",
    "dbt1",
    "demo1",
    "edge1",
    "edget",
    "micros1",
    "ops1",
)
NEVER_HOSTS: Final[tuple[str, ...]] = ("mx1",)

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
    # The name the node_exporter role installs (ansible/roles/node_exporter/vars/main.yml). edge1
    # and demo1 run their exporter another way, so this unit reads inactive there by design.
    "node_exporter.service",
    "ring-controller.service",
    "ring-controller.timer",
    # ops1: the portal's health collector, which a timer runs once a minute and which writes
    # one journal line per tenant and one per run.
    "branchleft-health-collect.service",
    "branchleft-health-collect.timer",
    "provisioning-controller.service",
    "provisioning-controller.timer",
    "provisioning-controller.path",
    "provisioning-controller-relay.service",
    "provisioning-controller-relay.path",
    # ops1: the rollout pass's oneshot and its timer (provisioning_controller_host, off until the
    # rollout switch is set, so the timer reads inactive there by design).
    "provisioning-controller-rollout.service",
    "provisioning-controller-rollout.timer",
    # demo1: the egress program's unit and the dead-man timer that puts its last confirmed table
    # back (a transient unit: `inactive` means no apply is waiting to be confirmed).
    "branchleft-demo-egress.service",
    "branchleft-demo-egress-revert.timer",
    # The unit that timer starts, for its journal (`journal-egress-revert`).
    "branchleft-demo-egress-revert.service",
    # demo1: the egress metric's timer and its one-shot unit, which write the egress policy's
    # textfile metric for the node exporter (the role demo1_egress_spool).
    "branchleft-demo-egress-metric.service",
    "branchleft-demo-egress-metric.timer",
    # demo1: the demo edge's unit (written by demo1_edge; it starts only once the owner's go-live
    # has placed the live Caddyfile, so it reads inactive until then).
    "branchleft-demo-edge.service",
    # Private-only hosts: the host-egress reconciler (default route and resolver) and its timer.
    "branchleft-host-egress.service",
    "branchleft-host-egress.timer",
    # ops1: the binlog pull (every 15 minutes), the control-plane backup and its failure unit (which
    # its OnFailure= starts), and the warm-up controller, also the stage controller's timer.
    "branchleft-binlog-pull.service",
    "branchleft-binlog-pull.timer",
    "branchleft-control-plane-backup.service",
    "branchleft-control-plane-backup.timer",
    "branchleft-control-plane-backup-failed.service",
    # ops1: the nightly customer backup (`backup_worker`), another run than the control plane's.
    "branchleft-backup-worker.service",
    "branchleft-backup-worker.timer",
    # ops1: the enrolment of a tenant backup (tenant_backup_enrol, off by default). Its watcher, its
    # root oneshot and the timer that takes up what waits; the template names are the role's files.
    "branchleft-enrol-tenant-backup.path",
    "branchleft-enrol-tenant-backup.service",
    "branchleft-enrol-tenant-backup.timer",
    "enrol-tenant-backup.path",
    "enrol-tenant-backup.service",
    "enrol-tenant-backup.timer",
    # ops1: the Nextcloud backup program's oneshot service and its nightly timer (nextcloud_backup,
    # the timer off by default, so it reads inactive there by design).
    "branchleft-nextcloud-backup.service",
    "branchleft-nextcloud-backup.timer",
    # ops1: the demo lifecycle worker (control_plane, off until the owner sets its three inputs).
    "branchleft-demo-lifecycle.service",
    "branchleft-demo-lifecycle.timer",
    "warmup-controller.service",
    "warmup-controller.timer",
    # demo1: the settle timer that names loaded carried images (off until the owner switches it on,
    # so the unit reads inactive there by design). ops1: the listed-image push timer (off until a
    # command is set).
    "branchleft-image-settle.service",
    "branchleft-image-settle.timer",
    "branchleft-listed-image-push.service",
    "branchleft-listed-image-push.timer",
    # appt1: the public demo tenant's compose stack (its slot unit). A host without it reads
    # "not-found" and "inactive", as any absent unit does.
    "branchleft-compose@demo-tenant.service",
    # edge1: the monitoring stack's compose unit (the monitoring_stack role's unit variable).
    "branchleft-compose@monitoring.service",
    # The app hosts' DOCKER-USER isolation policy, reasserted at boot (the deploy_tooling role's
    # policy unit, `ansible/roles/deploy_tooling/vars/main.yml`). A host without it reads
    # "inactive" or "not-found", as any absent unit does.
    "branchleft-docker-user-policy.service",
    # The export bundler's seven-day sweep of finished bundles: installed only while its send verb
    # is on (ansible/roles/export_bundler/tasks/_sweep.yml), so it reads "not-found" until then.
    "branchleft-export-sweep.service",
    "branchleft-export-sweep.timer",
    # Every other unit a role installs (ansible/roles/*/files or templates). A test holds this list
    # to the roles, so a role that adds a unit adds it here too; a failed one prints by name.
    "branchleft-abuse-page.service",
    "branchleft-abuse-page.timer",
    # app1 and appt1: the break-glass grant's expiry timer and the support-access writer's timer
    # (the breakglass_grant_host role's units, `vars/main.yml`). Each reads inactive where it is not
    # installed.
    "branchleft-break-glass-expire.service",
    "branchleft-break-glass-expire.timer",
    "branchleft-break-glass-textfile.service",
    "branchleft-break-glass-textfile.timer",
    "branchleft-broker-tunnel.service",
    # ops1: the drop rule in front of the broker tunnel's address on the trial worker's network
    # (broker_tunnel_client). A oneshot that stays active.
    "branchleft-trial-broker-rule.service",
    "branchleft-db-binlog-ship.service",
    "branchleft-db-binlog-ship.timer",
    "branchleft-db-dump.service",
    "branchleft-db-dump.timer",
    "branchleft-db-prune.service",
    "branchleft-db-prune.timer",
    "branchleft-db-tunnel.service",
    "branchleft-dbt1-listener-rule.service",
    "branchleft-demo-gate.service",
    "branchleft-demo-host-deny.service",
    "branchleft-demo-host-deny.timer",
    "branchleft-docker-image-prune.service",
    "branchleft-docker-image-prune.timer",
    "branchleft-docker-user-watch.service",
    "branchleft-docker-user-watch.timer",
    "branchleft-edge-ban-owner.service",
    "branchleft-edge-ban-owner.timer",
    # ops1: the erasure-late gauges' timer and its service (the erasure_late_textfile role's units).
    # Each reads inactive where it is not installed.
    "branchleft-erasure-late-textfile.service",
    "branchleft-erasure-late-textfile.timer",
    "branchleft-media-backup.service",
    "branchleft-media-backup.timer",
    "branchleft-nat.service",
    "branchleft-probe-collect.service",
    "branchleft-probe-collect.timer",
    "branchleft-probe-reader.service",
    "branchleft-promote.service",
    "branchleft-promote.timer",
    "branchleft-sgw-listener-rule.service",
    "branchleft-sink-reader.service",
    "branchleft-slot-image-textfile.service",
    "branchleft-slot-image-textfile.timer",
    "branchleft-sweego-drain-rule.service",
    "branchleft-tenant-metrics-reader.service",
    "branchleft-tenant-mail-reader.service",
    "branchleft-tenant-mail-reader.timer",
    "branchleft-tenant-metrics-reader.timer",
    "branchleft-tenant-public-reader.service",
    "branchleft-tenant-public-reader.timer",
    "branchleft-mail-collector-metrics.service",
    "branchleft-mail-collector-metrics.timer",
    "branchleft-tenant-scrape.service",
    "content-safety.service",
    "content-safety-local.service",
    "mail-collector.service",
    "picture-reader.service",
    "restore-drill-failed.service",
    "snds-collector.service",
    "snds-collector.timer",
    "storage-gateway-probe.service",
    "storage-gateway-probe.timer",
    "storage-gateway.service",
    "uptime-collect.service",
    "uptime-collect.timer",
)
BROKER_UNIT: Final = "branchleft-broker.service"
# Syslog identifiers the two tenant entry points write under (not lines of any unit).
IDENTS: Final[tuple[str, ...]] = (
    "branchleft-tenant-entry",
    "branchleft-tenant-db-entry",
    "branchleft-deploy",
)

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
# The only repositories whose name a stack line may print: the portal's own image and the identity
# service's upstream image. A reference to any other repository (a tenant's own registry path,
# for one) is printed as `other`, never by name, so a tenant's name cannot reach the public log.
PORTAL_IMAGE_REPOSITORIES: Final[tuple[str, ...]] = (
    "ghcr.io/branchleft/portal-apps",
    "ghcr.io/zitadel/zitadel",
)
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
    # The deploy wrapper the `deploy_tooling` role copies byte for byte from
    # `hetzner/provision/branchleft_deploy.py` (its `program:`), so the digest equals the sha256 of
    # that file on the commit applied.
    "/usr/local/sbin/branchleft-deploy": "branchleft_deploy",
    # The tenant entry program (tenant_entry role), whose restack refuses a change to the
    # break-glass sign-in settings: its digest equals the sha256 of the same file on main.
    "/usr/local/sbin/branchleft-tenant-entry": "tenant_entry_program",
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
    # edge-t: the tenant edge's compose file, byte-copied by `edge_stack` from
    # `hetzner/edge-t/stack/compose.yml` (its `_deliver.yml` copy task), so the digest equals the
    # sha256 of that file on the commit applied.
    "/opt/branchleft/edge/compose.yml": "edge_t_compose",
    f"{DEMO_RELEASE_DIRECTORY}/demo_uid_claims.py": "demo_release_uid_claims",
    f"{DEMO_RELEASE_DIRECTORY}/health_router.py": "demo_release_health_router",
    f"{DEMO_RELEASE_DIRECTORY}/render_colour_units.py": "demo_release_render_colour_units",
    f"{DEMO_RELEASE_DIRECTORY}/render_demo_edge.py": "demo_release_render_demo_edge",
    f"{DEMO_RELEASE_DIRECTORY}/render_router_unit.py": "demo_release_render_router_unit",
    f"{DEMO_RELEASE_DIRECTORY}/render_slot_sudoers.py": "demo_release_render_slot_sudoers",
    f"{DEMO_RELEASE_DIRECTORY}/branchleft_slot.py": "demo_release_slot_wrapper",
    f"{DEMO_RELEASE_DIRECTORY}/demo_sidecar.py": "demo_release_sidecar",
    # demo1: the health router's template unit (`render_router_unit.py`): a rendered file a delivery
    # puts in place. The slot sudoers grant is owner and mode only (`FACT_FILES["owners"]`).
    "/etc/systemd/system/branchleft-health-router@.service": "unit_file_health_router",
    # edge1: three files of the monitoring stack the `monitoring_stack` role delivers by byte copy
    # (`monitoring_stack_files`): Alertmanager's template (placeholder names, no value), the alert
    # rules and the Prometheus config. Compare with `hetzner/monitoring/stack/` on the commit
    # applied; the config is the one of the role's two renderings that it chose.
    "/opt/branchleft/monitoring/alertmanager/alertmanager.yml.tmpl": "edge1_alertmanager_template",
    "/opt/branchleft/monitoring/prometheus/alerts.yml": "edge1_prometheus_alerts",
    "/opt/branchleft/monitoring/prometheus/prometheus.yml": "edge1_prometheus_config",
    # edge1 and edget: two CrowdSec files the `edge_stack` role delivers by byte copy, the login
    # brute-force scenario and the remediation simulation file. Compare with
    # `hetzner/edge/stack/crowdsec/` (edge1) or `hetzner/edge-t/stack/crowdsec/` (edget).
    "/opt/branchleft/edge/crowdsec/scenarios/ghost-admin-login-bruteforce.yaml": (
        "edge_crowdsec_login_scenario"
    ),
    "/opt/branchleft/edge/crowdsec/remediation/simulation.yaml": "edge_crowdsec_simulation",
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
    "/root/export-bundler/dist/demoOrigin.js": "export_bundler_demo_origin",
    "/root/export-bundler/dist/promotionUpload.js": "export_bundler_promotion_upload",
    "/root/export-bundler/dist/siteImportArgs.js": "export_bundler_site_import_args",
    "/root/export-bundler/dist/siteImportCleanup.js": "export_bundler_site_import_cleanup",
    "/root/export-bundler/dist/siteImportCli.js": "export_bundler_site_import_cli",
    "/root/export-bundler/dist/siteImportDatabase.js": "export_bundler_site_import_database",
    "/root/export-bundler/dist/siteImportFiles.js": "export_bundler_site_import_files",
    "/root/export-bundler/dist/siteImportGuard.js": "export_bundler_site_import_guard",
    "/root/export-bundler/dist/siteImportHttp.js": "export_bundler_site_import_http",
    "/root/export-bundler/dist/siteImportMain.js": "export_bundler_site_import_main",
    "/root/export-bundler/dist/siteImportMarker.js": "export_bundler_site_import_marker",
    "/root/export-bundler/dist/siteImportMembers.js": "export_bundler_site_import_members",
    "/root/export-bundler/dist/siteImportReset.js": "export_bundler_site_import_reset",
    "/root/export-bundler/dist/siteImportRows.js": "export_bundler_site_import_rows",
    "/root/export-bundler/dist/siteImportRunner.js": "export_bundler_site_import_runner",
    "/root/export-bundler/dist/siteImportSpool.js": "export_bundler_site_import_spool",
    "/root/export-bundler/dist/siteImportState.js": "export_bundler_site_import_state",
    "/root/export-bundler/dist/containerExport/approval.js": (
        "export_bundler_container_export_approval"
    ),
    "/root/export-bundler/dist/containerExport/approvedExport.js": (
        "export_bundler_container_export_approved_export"
    ),
    "/root/export-bundler/dist/containerExport/client.js": "export_bundler_container_export_client",
    "/root/export-bundler/dist/containerExport/program.js": (
        "export_bundler_container_export_program"
    ),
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
# The commit the export bundler was built from, which the role writes as one line. It is read as
# a commit id, not digested: `files-sha256` prints the id itself, and only when it is 40 lower-case
# hex (anything else is a word). A reader compares it with a commit on ghost-platform main; the look
# does not reach GitHub, and the id proves nothing about the bytes beside it (the digests do that).
EXPORT_COMMIT_PATH: Final = "/root/export-bundler/COMMIT"
EXPORT_COMMIT_FIELD: Final = "export_bundler_source_commit"
COMMIT_FILE_LIMIT: Final = 256
# Named JSON documents this program may read, for their mode, owner and a few fixed facts. The
# demo register lists each demo's tenant id, so only a SHA-256 of that id is ever printed; the
# pending-request store is counted by state. Neither is printed raw.
DEMO_REGISTER_PATH: Final = "/etc/branchleft/control-plane/provisioning/demos/demos.json"
PENDING_STORE_PATH: Final = "/var/lib/branchleft/control-plane/provisioning/state.json"
DOCUMENT_PATHS: Final[tuple[str, ...]] = (DEMO_REGISTER_PATH, PENDING_STORE_PATH)
# The host-only secret files the roles write once, each on the host that uses it (issue 5040): a
# generated value that is never printed. Only the metadata of each is read (`SecretStat`), so the
# names trip `SECRET_FILE_NAME` by design; this list is the one exemption from that rule, and only
# for these exact paths. A host without a file prints `absent` for it.
SECRET_STAT_FILES: Final[tuple[tuple[str, str], ...]] = (
    ("demo1_broker_env", "/etc/branchleft/broker.env"),  # demo1: the broker's environment
    ("demo1_mail_spool_env", "/etc/branchleft/mail-spool.env"),  # demo1: the drain secret
    ("demo1_node_exporter_key", "/etc/branchleft/node-exporter-tls/server.key"),  # demo1
    ("demo1_dns_zone_token", "/etc/branchleft/secrets/demo-zone-caddy-demo1-wildcard"),  # demo1
    ("control_plane_env", "/etc/branchleft/control-plane.env"),  # ops1
    ("control_plane_masterkey", "/etc/branchleft/control-plane/zitadel-masterkey"),  # ops1
    ("channel_key", "/etc/branchleft/content-safety/channel-signing.key"),  # ops1
    # ops1: the portal's support mail password, which the owner places and the control_plane role
    # sets the mode and owner of (`control_plane_portal_support_password_file`).
    (
        "portal_support_smtp_password",
        "/etc/branchleft/control-plane/portal-support/smtp-password",
    ),  # ops1
    ("db_exporter", "/etc/branchleft/db-exporter.my.cnf"),  # db1
    ("db_tunnel_key", "/etc/branchleft/db-tunnel/id_ed25519"),  # db1
    ("dbt1_env", "/etc/branchleft/dbt1.env"),  # dbt1: owner-placed; the db_t1 role only stats it
    ("edge_env", "/etc/branchleft/edge.env"),  # edge1
    ("ntfy_pager_env", "/etc/branchleft/ntfy-pager.env"),  # edge1: written by the ntfy_pager role
    ("broker_tunnel_key", "/etc/branchleft/broker-tunnel/id_ed25519"),  # ops1
    # demo1: the DNS token that pull_trigger's delivery brings, held for one apply (`demo1_build`).
    ("demo1_dns_token", "/run/pull-trigger-delivery/demo1-dns-token"),  # demo1
    # ops1: made by the control_plane_db delivery
    ("control_plane_prospect_url", "/etc/branchleft/control-plane/prospect-database-url"),  # ops1
    # ops1: made by the sign-in service on its first start; the control_plane role closes it to 0600
    (
        "control_plane_signin_token",
        "/var/lib/branchleft/control-plane/zitadel-state/reconciler.pat",
    ),  # ops1
    # ops1: whom the demo lifecycle worker may send trial mail; written by the control_plane role
    ("demo_lifecycle_mail_list", "/etc/branchleft/demo-lifecycle/arrival-accounts"),  # ops1
)
SECRET_STAT_PATHS: Final[frozenset[str]] = frozenset(path for _slug, path in SECRET_STAT_FILES)
# The only directories a digested file may sit in, and the file names never digested whatever the
# directory: a credential, an environment file, a key. `assert_read_only` holds every digest step to
# both, so a path added to `DIGEST_FIELDS` by mistake stops the program and no check runs.
DIGEST_DIRECTORIES: Final[frozenset[str]] = frozenset(
    {
        # The demo host's release directory, by its `current` link: one exact directory.
        DEMO_RELEASE_DIRECTORY,
        "/usr/local/sbin",
        "/etc/systemd/system",
        "/opt/branchleft/db/provision",
        "/opt/branchleft/website",
        "/opt/branchleft/mail-spool",
        # edge-t's compose project directory: one exact directory; its env files are in /etc.
        "/opt/branchleft/edge",
        # The edge's CrowdSec scenario and remediation directories: two exact directories, never
        # `crowdsec` itself, which holds `config.yaml.local`.
        "/opt/branchleft/edge/crowdsec/scenarios",
        "/opt/branchleft/edge/crowdsec/remediation",
        # edge1's monitoring stack: two exact directories, never the stack's root or the siblings
        # that hold credentials (`ntfy`, `grafana`).
        "/opt/branchleft/monitoring/alertmanager",
        "/opt/branchleft/monitoring/prometheus",
        "/usr/local/lib/branchleft",
        # The export_bundler role's fixed directories (`EXPORT_DIGEST_FIELDS`). Not a tree: the
        # state directory next to them, and any other path under /root, stay refused.
        "/root/export-bundler",
        "/root/export-bundler/dist",
        "/root/export-bundler/dist/containerExport",
    }
)
SECRET_FILE_NAME: Final = re.compile(
    r"secret|passw|token|credential|private|\.env\Z|\.pem\Z|\.key\Z|\Aid_|authorized_keys",
    re.IGNORECASE,
)
# The jump hosts' key file, one exact path. Its lines are public keys, but their options are the
# estate's forwarding rules, so it is never read whole: see `FACT_FILES["jump-keys"]`.
JUMP_KEY_FILE: Final = "/etc/ssh/authorized_keys.d/branchleft-jump"
# The controller's key file on edget (the edge_entry role's `edge_entry_authorized_keys`). Its one
# line holds a public key and the options that bound it; only the option word is printed.
EDGE_ENTRY_KEY_FILE: Final = "/home/edge-entry/.ssh/authorized_keys"
# Directories whose entries may be counted (the count, kinds, modes and owners; never a name or any
# content). Never `break-glass`, which is not here and which a listing of the top level shows only
# as a count.
LIST_DIRECTORIES: Final[tuple[str, ...]] = (
    "/etc/branchleft",
    "/etc/branchleft/secrets",
    "/etc/branchleft/control-plane",
    # The slot wrapper's lock directory (the broker unit makes it): counted, with its modes.
    "/run/branchleft",
    # ops1's journey directory (the test user's password file and the mail sink read token): only
    # the count of files, whether each is closed to everyone but root, and the directory's own
    # state. The token's name is not asked for: `SECRET_FILE_NAME` refuses it as a named read, and
    # a listing never prints a name.
    "/var/lib/branchleft/control-plane/journey",
    # edget: the tenant edge's descriptor directory (`edge_stack`): the count of files only.
    "/var/lib/branchleft/edge-descriptors",
    # app1 and appt1: the support-access writer's textfile directory (`breakglass_grant_host`).
    "/var/lib/branchleft/support-access-exporter",
)
# The only files whose lines may be read, and how many of the last lines. Their content is fixed
# fields written by the pull program, never a secret; even so, only named fields of it are printed.
TAIL_PATHS: Final[Mapping[str, int]] = {
    "/var/lib/pull-trigger/last-applied": 1,
    "/var/log/pull-trigger/pull-trigger.log": 5,
}
# The backup program's metric files (its `METRICS_DIR`, written by `record_success` and
# `record_failure`). Named here so the read and the program's paths are checked by a test.
BACKUP_METRICS_DIR: Final = "/var/lib/branchleft/backup-worker-exporter"
BACKUP_METRICS_FILE: Final = f"{BACKUP_METRICS_DIR}/control_plane_backup.prom"
BACKUP_FAILED_FILE: Final = f"{BACKUP_METRICS_DIR}/control_plane_backup_failed.prom"
# The mail collector's decision on its last run: one line, `<decision> <reason>`, written by the
# mail_collector role (ansible/roles/mail_collector, vars). A test pins the path to the role's own.
MAIL_COLLECTOR_STATE_FILE: Final = "/etc/branchleft/mail-collector/state"
# The time of the collector's last successful drain, written by the collector on each drain poll
# that returns (services/mail-collector `lastDrain.ts`). Its state directory is mounted at /state in
# the container, so the default `last-drain.json` beside `/state/dedupe.json` is this host file.
MAIL_COLLECTOR_LAST_DRAIN_FILE: Final = "/var/lib/branchleft/mail-collector/last-drain.json"
MAIL_COLLECTOR_DECISIONS: Final = ("on", "off", "left-running")
MAIL_COLLECTOR_REASONS: Final = ("ready", "not-configured", "no-host-listed", "value-not-usable")
# The 90-day uptime report the status page's collector writes on ops1 (`ansible/roles/status_page`,
# `report --out`). One exact path; a test pins it to the collector's `_publish` target.
STATUS_UPTIME_REPORT_FILE: Final = "/var/lib/branchleft/status-uptime/report.json"
# The mail spool's queue: the shim's SQLite store, in the named volume the mail-spool stack mounts
# at /data. Read by the sqlite3 module in read-only mode, never through a shell. Only the count
# of recipients in each status, the age of the newest batch and the age of the oldest recipient
# still to be drained are printed.
SPOOL_DB_PATH: Final = "/var/lib/docker/volumes/branchleft-mail-spool-data/_data/spool.sqlite"
SPOOL_TABLES: Final[tuple[str, ...]] = ("queue_batches", "queue_recipients")
# The statuses the shim writes (`QueueRecipientStatus` in services/mailgun-shim/src/store.ts). A
# status outside this list is counted as `mail_spool_other`, never named.
SPOOL_STATUSES: Final[tuple[str, ...]] = (
    "pending",
    "held",
    "sent",
    "delivered",
    "failed",
    "suppressed",
)
SPOOL_SECONDS_PER_HOUR: Final = 3600
SPOOL_SECONDS_PER_MINUTE: Final = 60
# The three fixed queries: the count of recipients in each status, the creation time of the newest
# batch, and the creation time of the oldest batch that still has a recipient to drain (the store's
# own `oldestUndrainedAgeSeconds` reads it). `created_at` is in Unix seconds: the shim stores
# `Date.now() / 1000`.
SPOOL_COUNT_SQL: Final = "SELECT status, COUNT(*) FROM queue_recipients GROUP BY status"
SPOOL_NEWEST_SQL: Final = "SELECT MAX(created_at) FROM queue_batches"
# The count of batches whose creation time is not a number: a text, a blob or a null. Any such row
# makes the answer unreadable, because MAX and MIN would otherwise hide it.
SPOOL_TYPE_SQL: Final = (
    "SELECT count(*) FROM queue_batches WHERE typeof(created_at) NOT IN ('integer', 'real')"
)
SPOOL_OLDEST_SQL: Final = (
    "SELECT MIN(queue_batches.created_at) FROM queue_recipients"
    " INNER JOIN queue_batches ON queue_batches.batch_id = queue_recipients.batch_id"
    " WHERE queue_recipients.status IN ('pending', 'held')"
)
# The age public key the `host_age_identity` role publishes (ansible/roles/host_age_identity). It is
# public by design; the role's defaults hold the same path, and a test pins the two together.
HOST_AGE_PUBLIC_FILE: Final = "/etc/branchleft/host-age.pub"
# The status file the same role writes beside it: one line for each sealed value, with its name, its
# state and `new`, `kept` or `none` (the role's `host_age_identity_status_file`). A test pins it to
# the role's default.
SEALED_STATUS_FILE: Final = "/etc/branchleft/sealed-status"
# The approval-signing public key the control_plane role publishes (ansible/roles/control_plane).
# Public by design; the role's defaults and the check's test pin the same path.
APPROVAL_SIGNING_PUBLIC_FILE: Final = "/etc/branchleft/approval-signing.pub"
# The request-signing public half the control_plane role publishes for the demo lifecycle worker:
# 64 lower-case hex digits and a line feed. Public by design; the role's defaults and the check's
# test pin the same path.
BROKER_REQUEST_PUBLIC_FILE: Final = "/etc/branchleft/broker-request-key.pub"
# The provisioning controller's `current` link on ops1 points at `releases/<bundle sha256>`, the
# release the role moved it to. The check prints that sha256's first 12 digits, never the path.
CONTROLLER_RELEASES_DIR: Final = "/opt/branchleft/provisioning-controller/releases"
CONTROLLER_CURRENT_LINK: Final = "/opt/branchleft/provisioning-controller/current"
# ops1's image-only public half, written by the `ops1_image_push` role beside its private half,
# which the role never prints or copies. The role's directory is root's and 0700 and
# its `make_push_key.py` opens this file with mode 0644 and no chown, so the file is root's and 0644
# under the usual umask 022. The content is 64 lower-case hex digits and a line feed. A test pins
# the path and these two values to the role once it is on main.
IMAGE_PUSH_PUBLIC_FILE: Final = "/etc/branchleft/image-push/push.pub.hex"
IMAGE_PUSH_PUBLIC_OWNER: Final = "0"
IMAGE_PUSH_PUBLIC_MODE: Final = "0644"
PUBLIC_KEY_FILE_LIMIT: Final = 4096
# The one public-key file a `PublicKeyFile` step may read: its owner, mode and text, never printed
# unless it is exactly the expected key (`fmt_approval_signing_key`).
PUBLIC_KEY_FILES: Final[frozenset[str]] = frozenset({IMAGE_PUSH_PUBLIC_FILE})
# The drain token of each tenant host the mail collector drains on ops1 (`mail_collector` role, "The
# drain tokens"): 32 random bytes written as 64 lower-case hex digits with no line end, one file per
# host. The `drain-token-hash` check prints only the SHA-256 of that text, the value a tenant's
# `tenant_mail_spool_drain_token_sha256` takes. The text is never printed nor given to a formatter.
DRAIN_TOKEN_FILES: Final[Mapping[str, str]] = {
    "appt1": "/etc/branchleft/mail-collector/drain-tokens/appt1",
}
# Larger than the 64 digits, so a token with a line end reads as `malformed` and not `too-large`.
DRAIN_TOKEN_LIMIT: Final = 128
DRAIN_TOKEN_STATES: Final = ("ok", "absent", "unreadable", "not-regular", "too-large", "malformed")
DRAIN_TOKEN_TEXT: Final = re.compile(r"[0-9a-f]{64}")
# The private blocks the `spool-alias-block` check tests on ops1 for `spool_paths_alias_block`.
# Each is inside 10/8 and outside 10.20.0.0/16 and Docker's default pools (172.16.0.0/12 and
# 192.168.0.0/16). The check prints each block's name and whether a non-default route of the main
# table overlaps it.
SPOOL_ALIAS_CANDIDATES: Final[tuple[str, ...]] = (
    "10.21.0.0/24",
    "10.22.0.0/24",
    "10.23.0.0/24",
)
# A database login's check value, written once by the database_login_values role
# (ansible/roles/database_login_values). The role's password file beside it is never named here.
DATABASE_VERIFIER_FILE: Final = "/etc/branchleft/database-logins/tenants-db-dump/verifier"
# The public CA certificate of db-t1's database, in the data volume its container keeps. That
# container can write the file, so its text is treated as hostile: one exact path, a regular file
# only, read up to `FACT_READ_LIMITS` bytes, and never through a link.
DATABASE_CA_FILE: Final = "/var/lib/docker/volumes/dbt1_mysql-data/_data/ca.pem"
# The monitoring tunnel's public half, copied by the `tenant_scrape_tunnel` role on edge1 under a
# plain name: its type and base64, one line, no comment. The role's
# `tenant_scrape_tunnel_public_copy_file` is this path; a test pins the two together.
TENANT_SCRAPE_PUBLIC_FILE: Final = "/etc/branchleft/tenant-scrape/tunnel-public-key"
# edge1's Prometheus, on its loopback port only (`hetzner/monitoring/stack/compose.yml` publishes
# it as 127.0.0.1:9090). The tenant hosts' `up` series are the `node` job's, labelled `host` as
# below (`hetzner/monitoring/stack/prometheus/prometheus.yml`); tests hold these to those files.
TENANT_SCRAPE_ADDRESS: Final = "127.0.0.1"
TENANT_SCRAPE_PORT: Final = 9090
TENANT_SCRAPE_JOB: Final = "node"
# Each tenant host's `host` label, with the name of its field in the look's output.
TENANT_SCRAPE_HOSTS: Final[tuple[tuple[str, str], ...]] = (
    ("db-t1", "db_t1"),
    ("app-t1", "app_t1"),
    ("edge-t", "edge_t"),
)
# The one fixed query, as PromQL and as the percent-encoded path of its GET (a test pins the two).
TENANT_SCRAPE_QUERY: Final = 'up{job="node",host=~"db-t1|app-t1|edge-t"}'
TENANT_SCRAPE_QUERY_PATH: Final = (
    "/api/v1/query?query=up%7Bjob%3D%22node%22%2Chost%3D~%22db-t1%7Capp-t1%7Cedge-t%22%7D"
)
# The most of the answer that is read; a longer body is an `error` for every host.
TENANT_SCRAPE_BODY_LIMIT: Final = 64 * 1024
TENANT_SCRAPE_WORDS: Final = ("up", "down", "absent", "refused", "timeout", "error")
# The live colour of each tenant name on edge-t, written beside routes.map by branchleft-edge-entry
# (hetzner/edge-t/entry). One exact path; a test pins it to the entry program's directory and name.
# The series read (`prometheus-series`), from the same loopback Prometheus. Each query is a
# constant; only a whole number or a closed word of each answer is kept. The mx1 counters are the
# three `mail/provision/lane_metrics.py` reads, and a test holds them to it.
PROMETHEUS_QUERIES: Final[tuple[tuple[str, str], ...]] = (
    ("prometheus_config_reload_ok", "prometheus_config_last_reload_successful"),
    ("prometheus_scrape_jobs", "count(count by (job) (up))"),
    ("mx1_deferral_6h", "sum(increase(queue_rescheduled[6h]))"),
    ("mx1_bounce_6h", "sum(increase(delivery_dsn_perm_fail[6h]))"),
    ("mx1_rejection_6h", "sum(increase(delivery_rcpt_to_rejected[6h]))"),
    ("snds_reputation_series", "count(snds_reputation_status)"),
    ("snds_reputation_red", 'sum(snds_reputation_status{status="red"})'),
    ("slot_image_series", "count(branchleft_slot_image_info)"),
)
# The loaded alert rules: their number, and one SHA-256 of their sorted names, to compare with the
# `alert:` lines of the rule files on main. No name or expression is printed.
PROMETHEUS_RULES_PATH: Final = "/api/v1/rules?type=alert"
PROMETHEUS_RULE_FIELDS: Final = ("prometheus_alert_rules", "prometheus_alert_names_sha256")
PROMETHEUS_FIELDS: Final[tuple[str, ...]] = (
    *(field for field, _query in PROMETHEUS_QUERIES),
    *PROMETHEUS_RULE_FIELDS,
)
PROMETHEUS_BODY_LIMIT: Final = 1024 * 1024
PROMETHEUS_WORDS: Final = ("absent", "refused", "timeout", "error")
# edge1's Grafana, on the private address its Compose file publishes (a test holds it there). Its
# health path needs no sign-in, and no credential or header is sent.
GRAFANA_ADDRESS: Final = "10.20.1.10"
GRAFANA_PORT: Final = 3000
GRAFANA_HEALTH_PATH: Final = "/api/health"
GRAFANA_BODY_LIMIT: Final = 4096
GRAFANA_WORDS: Final = ("ok", "failing", "refused", "timeout", "error")
# The masquerade counter of the edge firewall's NAT table (the edge_firewall role's
# `edge_firewall_nft_binary` and `edge_firewall_nat_table`): one fixed listing, of which only the
# counter numbers are printed.
NFT: Final = "/usr/sbin/nft"
NFT_NAT_ARGV: Final[tuple[str, ...]] = (NFT, "-j", "list", "table", "ip", "branchleft_edge_nat")

EDGE_ROUTES_DIR: Final = "/etc/branchleft/edge-tenants"
EDGE_LIVE_COLOURS_FILE: Final = f"{EDGE_ROUTES_DIR}/live-colours.txt"
# The paths the file-stat check reads the existence, kind, mode, owner and group names of, and the
# SHA-256 of a regular file's content (never printed). One exact path each, printed under its
# prefix. Both are the tenant edge's entry program's (hetzner/edge-t/entry); a test pins them to it.
# A path whose digest must never print is not listed here: its owner and mode are read by `lstat`
# under `FACT_FILES["owners"]` instead (the edge's entry grant, and the broker's state root).
STAT_PATHS: Final[Mapping[str, str]] = {
    "/etc/branchleft/edge-targets.json": "edge_targets",
    "/var/lib/branchleft/edge-descriptors": "edge_descriptors",
}
# The only owner and group names a stat prints. Any other name prints as `other`.
STAT_OWNER_NAMES: Final[tuple[str, ...]] = ("root", "nobody")
# The warm-up controller's ledger, at the path its unit's `ExecStart` gives it (the
# `warmup_controller` role). Read for counts, a day, a stage and a closed action word only: a reason
# string can name a receiver, so no other field of a row is ever printed.
WARMUP_LEDGER_FILE: Final = "/var/lib/branchleft/warmup-controller/ledger.jsonl"
WARMUP_ACTIONS: Final = ("advance", "hold", "wait", "step_down", "stop", "resume")
WARMUP_EVENT_DAYS: Final = 7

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
    # ops1: the controller's run history, one JSON record per line (`state.jsonl` of its executor).
    # Read for each approval's final event and its step counts, never printed: a line's text, an
    # approval id, a step key and a reason stay on the host (see `_run_state`).
    "run-state": ("/var/lib/branchleft/provisioning-controller/run-state.jsonl",),
    # ops1: the controller's configuration (mode 0600, root reads it). Read for whether the database
    # switch is on and which customer-stack settings are set, as yes or no; no value is printed.
    "controller-config": ("/etc/branchleft/provisioning-controller/config.json",),
    # demo1: the staged candidate of the demo edge's one combined site file, read for how many site
    # blocks it has and what it routes for ActivityPub, WebFinger and NodeInfo.
    "demo-edge": ("/var/lib/branchleft/demo-candidates/Caddyfile",),
    # Every host: the resolver file (a link to the resolver stub is followed, read only)
    # and the kernel's route tables.
    "resolver": ("/etc/resolv.conf",),
    "routes": ("/proc/net/route", "/proc/net/ipv6_route"),
    # The owner, group and mode of nine paths, by `lstat`: never read, never digested. In this
    # order: the website's failure counter volume directory, the counter file in it (app1), the slot
    # wrapper's lock directory (demo1), the broker's state root (`broker_deploy`), the edge's entry
    # grant on edget (`edge_entry`, its sudoers file), the three sudoers grants that were digested
    # before (the look's, the CI login's and the broker's slot grant), and the pull trigger's
    # config, which lists the signers root applies. Their text is rendered from templates, so a
    # digest of it could be checked against guessed text.
    "owners": (
        "/var/lib/docker/volumes/website_contact-metrics/_data",
        "/var/lib/docker/volumes/website_contact-metrics/_data/contact-send-failures.count",
        "/run/branchleft",
        "/var/lib/branchleft",
        "/etc/sudoers.d/edge-entry",
        "/etc/sudoers.d/ansible-ci",
        "/etc/sudoers.d/ansible-look",
        "/etc/sudoers.d/branchleft-slot",
        "/etc/pull-trigger/config.json",
    ),
    # The jump hosts' one key file (the ci_jump role's `ci_jump_key_file`): public key lines with
    # their forwarding options. Read for the controller's line alone, by key fingerprint, and only
    # its fingerprint and the closed labels of its `permitopen` targets are printed.
    "jump-keys": (JUMP_KEY_FILE,),
    # ops1: the backup program's two metric files in the exporter directory it writes to. The
    # success file holds the UTC times of its last verified and shipped stages; the failure file
    # holds the time its nightly unit last failed. Read for the age of the newest stored copy and
    # the last results; the text is never printed.
    "backup-status": (BACKUP_METRICS_FILE, BACKUP_FAILED_FILE),
    # Every host that runs the mail collector: its decision and reason, one line. Only the two
    # closed words are printed, and only when the line is exactly those two.
    "mail-collector-state": (MAIL_COLLECTOR_STATE_FILE,),
    # ops1: the collector's last successful drain, read whole and printed only as its UTC time.
    "mail-collector-last-drain": (MAIL_COLLECTOR_LAST_DRAIN_FILE,),
    # ops1: the 90-day uptime report, read whole and printed only as the fixed numbers below.
    "status-uptime": (STATUS_UPTIME_REPORT_FILE,),
    # ops1: the sign-in settings the control_plane_db identity step writes. Read whole for whether
    # the sign-up application's org and client ids are named and how many tenant ids it names; no
    # id, name or other text of the file is printed (`_signin_settings`).
    "signin-settings": ("/etc/branchleft/control-plane/identity-outputs.json",),
    # ops1: the outcome record the control_plane identity step writes on each apply. Read whole for
    # its outcome word, its exit code and which kinds it names; no name, detail or other text is
    # printed (`_identity_outcome`).
    "identity-outcome": ("/var/lib/branchleft/control-plane/identity-outcome.json",),
    # ops1: what the read-only identity check found, written by an apply of the control_plane role
    # while the reconciler is off. Read whole for its exit code and the kinds it names; no other
    # text is printed (`_identity_check`).
    "identity-check": ("/var/lib/branchleft/control-plane/identity-check.json",),
    # Any host: the memory file, then the root filesystem and the two directories' filesystems.
    # Each path is read by `statvfs` (totals and free bytes, never the path) and `/` is allowed for
    # this read alone (`assert_fact_path`). Free is the space an unprivileged user may use.
    "resources": ("/proc/meminfo", "/", "/var/backups", "/var/lib/docker"),
    # Every host: the age public key the `host_age_identity` role publishes. Only the key is
    # printed, and only when the file holds exactly one well-formed age public key.
    "host-age-public": (HOST_AGE_PUBLIC_FILE,),
    # Every host the role serves: the status file of the sealed values, printed only as the closed
    # words, counts and names that `_parse_sealed_status` returns.
    "host-age-sealed": (SEALED_STATUS_FILE,),
    # ops1: the approval-signing public key the control_plane role publishes. Only the key is
    # printed, and only when the file holds exactly one well-formed ed25519 public key line.
    "approval-signing-public": (APPROVAL_SIGNING_PUBLIC_FILE,),
    "broker-request-public": (BROKER_REQUEST_PUBLIC_FILE,),
    # The database login's check value (`_database_verifier`) and the database's certificate body
    # (`_database_certificate`). Read with `FACT_READ_LIMITS`, never through a link.
    "database-login-verifier": (DATABASE_VERIFIER_FILE,),
    "database-ca-certificate": (DATABASE_CA_FILE,),
    # edge1: the monitoring tunnel's public half (`TENANT_SCRAPE_PUBLIC_FILE`). Only its type and
    # base64 are printed (`_tenant_scrape_public`), never a comment or any other text.
    "tenant-scrape-public": (TENANT_SCRAPE_PUBLIC_FILE,),
    # edge-t: the live colour, routed port and live colour's port of each tenant name, one line
    # each. Read for the agreement of the two ports; only hashes, colours and ports are printed.
    "edge-live-colours": (EDGE_LIVE_COLOURS_FILE,),
    "warmup-ledger": (WARMUP_LEDGER_FILE,),
    # edget: the controller's one key line (`fmt_edge_entry_key`). Never the key, the command or any
    # other text of it: only the closed option word.
    "edge-entry-key": (EDGE_ENTRY_KEY_FILE,),
}
# The named reads that may hold a path the secret rule would refuse, each with that exact path. The
# jump keys' directory is named `authorized_keys.d`, and the certificate's name ends in `.pem`; both
# match `SECRET_FILE_NAME`. The rule is not widened: a read is exempt only under its own name and
# only for its whole path, and a test pins each.
FACT_PATH_EXEMPTIONS: Final[Mapping[str, str]] = {
    "jump-keys": JUMP_KEY_FILE,
    # The certificate's name ends in `.pem`, which `SECRET_FILE_NAME` matches. Its public text is
    # printed only as the certificate body (`_database_certificate`); only this name and path.
    "database-ca-certificate": DATABASE_CA_FILE,
    # The file is named `authorized_keys`, which `SECRET_FILE_NAME` matches.
    "edge-entry-key": EDGE_ENTRY_KEY_FILE,
}
# The most bytes a named read of these facts reads: a verifier is 70, a certificate body fits in
# 8192. A file over the limit is `too-large`, and nothing past the limit is read.
FACT_READ_LIMITS: Final[Mapping[str, int]] = {
    "database-login-verifier": 1024,
    "database-ca-certificate": 8192,
    "edge-entry-key": 4096,
}
FOLLOWED_FACTS: Final[frozenset[str]] = frozenset({"resolver"})

# The one `docker ps` of the compose labels, for `ghost-services`: the project (a tenant's stack,
# counted and never printed) and the service name, of running containers only.
GHOST_SERVICES_ARGV: Final[tuple[str, ...]] = (
    "/usr/bin/docker",
    "ps",
    "--filter",
    "status=running",  # plain `ps` also lists a container that is restarting
    "--format",
    '{{.Label "com.docker.compose.project"}}\t{{.Label "com.docker.compose.service"}}',
)
GHOST_SERVICE_NAMES: Final[tuple[str, str]] = ("ghost-a", "ghost-b")

# The one `docker ps` of the mail spool's compose project, for `mail-spool-running`: every container
# of the project, stopped ones included, as its service name and state. Nothing else is read.
MAIL_SPOOL_SERVICE: Final = "mail-spool"
# The container states docker reports (`State` in `docker ps`); any other word prints `unknown`.
_SPOOL_RUNNING_WORDS: Final[tuple[str, ...]] = (
    "running",
    "created",
    "restarting",
    "removing",
    "paused",
    "exited",
    "dead",
)
MAIL_SPOOL_ARGV: Final[tuple[str, ...]] = (
    "/usr/bin/docker",
    "ps",
    "-a",
    "--filter",
    "label=com.docker.compose.project=mail-spool",
    "--format",
    '{{.Label "com.docker.compose.service"}}\t{{.State}}',
)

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
# The read-only root filesystem of a running container, and its compose service name. The one label
# it reads is the compose service label; the name printed is one of `EDGE_SERVICES` or `other`, and
# the container's own name, id and every other label are never read.
ROOTFS_FORMAT: Final = (
    "readonly={{.HostConfig.ReadonlyRootfs}} "
    'service={{index .Config.Labels "com.docker.compose.service"}}'
)
ROOTFS_FORMATS: Final[frozenset[str]] = frozenset({ROOTFS_FORMAT})
# The services of the tenant edge's project: its compose file (hetzner/edge-t/stack/compose.yml) and
# the certificate check's override beside it (compose.override.yml.j2). A test holds this list equal
# to both files' services, so a new service turns it red until the list names it.
EDGE_SERVICES: Final[tuple[str, ...]] = ("caddy", "crowdsec", "media-cache", "odask")
# The one more `docker inspect` text: each container's environment, printed as fixed words only. The
# range prints `env-key` for an entry whose first nine characters are `NODE_ENV=` and
# `env-production` for the entry `NODE_ENV=production`; no entry, name or value is ever printed.
NODE_ENV_FORMAT: Final = (
    '{{range .Config.Env}}{{if eq (printf "%.9s" .) "NODE_ENV="}} env-key{{end}}'
    '{{if eq . "NODE_ENV=production"}} env-production{{end}}{{end}}'
)
# The one text a fixed-name inspect asks for: the reference the container was started from, of which
# only the `sha256:` digest after the `@` is ever kept (never the name before it).
CONFIG_IMAGE_FORMAT: Final = "{{.Config.Image}}"
# Whether the owner login's secret file is mounted in a portal-stack container: the mounts'
# destination paths are compared, and the template prints only the fixed words `checked` and
# `owner-secret`. It reads no source, name, environment or label, so no value or host path can be
# printed.
OWNER_FILE_MOUNT: Final = "/run/secrets/console-database-url"
OWNER_SECRET_FORMAT: Final = (
    'checked{{range .Mounts}}{{if eq .Destination "'
    + OWNER_FILE_MOUNT
    + '"}} owner-secret{{end}}{{end}}'
)
CONFIG_IMAGE_FORMATS: Final[frozenset[str]] = frozenset({CONFIG_IMAGE_FORMAT, OWNER_SECRET_FORMAT})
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


@dataclass(frozen=True)
class Run:
    """One command, an argument list. The first word is an absolute path."""

    argv: tuple[str, ...]


@dataclass(frozen=True)
class EachContainer:
    """`docker inspect --format F NAME` for each running container name that `docker ps` lists."""

    format: str


@dataclass(frozen=True)
class EachContainerRootfs:
    """`docker inspect --format ROOTFS_FORMAT NAME` for each running container. A failed inspect, or
    an answer of another shape, is `unreadable`: it never reads as a boolean."""


@dataclass(frozen=True)
class EgressProbe:
    """One TCP connect each, from inside each running container's network namespace, to the
    metadata service, to one other private address and to the database. No input: the addresses
    come from the host's own files, and nothing from the step is read."""


@dataclass(frozen=True)
class Tail:
    """The last lines of one named file, read by this program and not by a command."""

    path: str


@dataclass(frozen=True)
class Digest:
    """The SHA-256 of one named file, or the word `absent`."""

    path: str


@dataclass(frozen=True)
class Commit:
    """The text of one named one-line file, read only so `_commit` can check it is a commit id."""

    path: str


@dataclass(frozen=True)
class Stat:
    """One path of `STAT_PATHS`: its existence, kind, mode, owner and group by `lstat`, and the
    SHA-256 of a regular file's content. Nothing else of it is printed."""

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
class DemoEdgeImage:
    """The demo edge image the role pins, asked of Docker with the role's exact reference
    (`DEMO_EDGE_IMAGE`). Its answer is one word: `present`, `absent` or `unknown`."""


@dataclass(frozen=True)
class Fact:
    """One named read of `FACT_FILES`: its files are fixed there; the text is never printed."""

    name: str


@dataclass(frozen=True)
class Document:
    """One named JSON document: its mode, owner and group, and its text, read but never printed."""

    path: str


@dataclass(frozen=True)
class SecretStat:
    """The mode, owner, group and modification time of one listed secret file, from its metadata
    only. The file is never opened: its text is not read at all (`SECRET_STAT_FILES`)."""

    path: str


@dataclass(frozen=True)
class DrainTokenHash:
    """One host's drain token file (`DRAIN_TOKEN_FILES`): read, and only its SHA-256 returned."""

    slug: str


@dataclass(frozen=True)
class PublicKeyFile:
    """One file of `PUBLIC_KEY_FILES`: its owner and mode, and its text, read but never printed
    unless it is exactly the expected public key. A link is never followed."""

    path: str


@dataclass(frozen=True)
class ControllerRelease:
    """The `current` link of the provisioning controller: the release it points at, by digest."""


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
class ExportManifest:
    """The newest export's sidecar manifest, and the media count of the content volume its tenant
    names: counts and a short hash of the tenant, never a name, a path or a file in the manifest."""


@dataclass(frozen=True)
class TenantRouterUnits:
    """Each claimed tenant's router unit, by position: its systemd properties and the closed reason
    its journal gives. The uid, unit name and every journal message are read to ask and to match,
    and never printed."""


@dataclass(frozen=True)
class TenantRouters:
    """The tenant health routers: whether the router unit is installed, then one line per claimed
    tenant (its uid, app port and the status word of its `/healthz`). Read to count; never
    printed."""


@dataclass(frozen=True)
class TenantColours:
    """Each claimed tenant's router asked for each colour by name, and once with no colour named:
    three counts and a word, never a uid, port or address."""


@dataclass(frozen=True)
class NodeEnv:
    """Each running container's environment, read through `NODE_ENV_FORMAT` only: the fixed words
    of whether it carries `NODE_ENV` and whether that is `production`. No entry is printed."""


@dataclass(frozen=True)
class CaddyConfig:
    """The edge's Caddy: its state, image id and directory mount; the digest of the Caddyfile the
    running container reads; and the digest of the Caddyfile on the host. Nothing is printed but
    words, the image id and digests; the file is hashed and never opened for printing."""


@dataclass(frozen=True)
class EdgeUpstreams:
    """The site blocks of the edge's Caddyfile on the host (`EDGE_CADDY_DIR`): for each block a
    hash of its label, and for each `reverse_proxy` upstream a hash of its host, its port and one
    TCP-connect word. Read by this program; the upstreams are probed, never requested."""


@dataclass(frozen=True)
class UptimeSamples:
    """The independent uptime collector's sample files (`UPTIME_SAMPLES_DIR`): the count of samples
    in the last day, the number of endpoint files and the newest sample's time. Read to count."""


class SpoolQueue:
    """The mail spool's queue: the count of recipients in each status, the age of the newest
    batch and the age of the oldest recipient not yet drained. One fixed file (`SPOOL_DB_PATH`),
    opened read-only; nothing else."""


@dataclass(frozen=True)
class EdgeCertAsk:
    """The certificate check's answer for one served name and one unserved name: a status word
    each. No input; the served name is read from the descriptors here and never printed."""


@dataclass(frozen=True)
class TenantScrapeUp:
    """edge1's Prometheus answer for the three tenant hosts' `up` series: one word per host. No
    input; the one fixed query is `TENANT_SCRAPE_QUERY`, read by `_tenant_scrape_up`."""


@dataclass(frozen=True)
class PrometheusSeries:
    """edge1's Prometheus: the fixed queries and the loaded alert rules. No input."""


@dataclass(frozen=True)
class GrafanaHealth:
    """edge1's Grafana health answer, one word. No input."""


Step = (
    CaddyConfig
    | DemoEdgeImage
    | EdgeUpstreams
    | UptimeSamples
    | SpoolQueue
    | EdgeCertAsk
    | TenantScrapeUp
    | PrometheusSeries
    | GrafanaHealth
    | Run
    | EachContainer
    | EachContainerRootfs
    | EgressProbe
    | NamedContainers
    | Tail
    | Digest
    | Commit
    | Stat
    | Names
    | EachImage
    | Fact
    | Document
    | SecretStat
    | DrainTokenHash
    | PublicKeyFile
    | ControllerRelease
    | Pin
    | RegistryConfig
    | Answer
    | TenantRouterUnits
    | TenantRouters
    | TenantColours
    | NodeEnv
    | MediaTrees
    | ExportManifest
)

SYSTEMCTL: Final = "/usr/bin/systemctl"
LIST_UNITS_ARGV: Final = (SYSTEMCTL, "list-units", "--all", "--no-legend", "--no-pager", "--plain")
DOCKER: Final = "/usr/bin/docker"
# The edge's Caddy, for the `caddy-config` check. The container is the Compose service `caddy` of
# project `edge`; it has no fixed container name, so Compose names it `edge-caddy-1`. Its
# configuration is the directory mount `./caddy:/etc/caddy:ro`, so the file it reads is
# `EDGE_CADDY_DIR/Caddyfile` on the host. The Caddyfile the running container sees is read through
# the container's root under `PROC_ROOT`, and only its digest is kept. Nothing is printed but fixed
# words, the mount's mode and digests.
EDGE_CADDY_CONTAINER: Final = "edge-caddy-1"
EDGE_CADDY_DIR: Final = "/opt/branchleft/edge/caddy"
EDGE_CADDY_MOUNT: Final = "/etc/caddy"
EDGE_CADDY_FILE_IN_CONTAINER: Final = "/etc/caddy/Caddyfile"
# The media site files the Caddyfile imports (`import /etc/caddy-media/*.caddy`). The container
# mounts the host directory `EDGE_MEDIA_DIR` read-only there. An edge with no media has neither,
# and that is the word `absent`, not an error.
EDGE_MEDIA_IN_CONTAINER: Final = "/etc/caddy-media"
EDGE_MEDIA_DIR: Final = "/etc/branchleft/edge-media"
# Caddy's autosave of the last successful load, in the container's config volume. Caddy writes it
# on each successful load unless `persist_config` is off, which neither Caddyfile sets. A reload
# that yields an identical config writes nothing, so "no load after a change" cannot be told from
# "a load that changed nothing": `caddy_loaded` is `yes` or `unknown`, never `no`.
CADDY_AUTOSAVE_IN_CONTAINER: Final = "/config/caddy/autosave.json"
# What the Caddyfile imports, as (directory, pattern) in the container: the media sites, the media
# folder maps and the tenant maps. Each is read for its change times only, never for its content.
CADDY_IMPORTS: Final = (
    (EDGE_MEDIA_IN_CONTAINER, "*.caddy"),
    (f"{EDGE_MEDIA_IN_CONTAINER}/folders", "*.map"),
    ("/etc/caddy-tenants", "*.map"),
)
PROC_ROOT: Final = "/proc"
# The two fixed inspects of the caddy container: its state, image and mounts (the mount's source is
# compared with `EDGE_CADDY_DIR` inside the template, so no path is printed), and its init pid.
CADDY_INSPECT_FORMAT: Final = (
    "state={{.State.Status}} image={{.Image}}"
    '{{range .Mounts}}{{if eq .Destination "'
    + EDGE_CADDY_MOUNT
    + '"}} mount={{if eq .Source "'
    + EDGE_CADDY_DIR
    + '"}}expected{{else}}other{{end}}:{{if .RW}}rw{{else}}ro{{end}}{{end}}'
    '{{if eq .Destination "' + EDGE_CADDY_FILE_IN_CONTAINER + '"}} file-mount{{end}}{{end}}'
    " started={{.State.StartedAt}}"
)
CADDY_PID_FORMAT: Final = "{{.State.Pid}}"
CADDY_INSPECT_ARGV: Final = (
    DOCKER,
    "inspect",
    "--format",
    CADDY_INSPECT_FORMAT,
    EDGE_CADDY_CONTAINER,
)
CADDY_PID_ARGV: Final = (DOCKER, "inspect", "--format", CADDY_PID_FORMAT, EDGE_CADDY_CONTAINER)
CADDY_INSPECT_ARGVS: Final[frozenset[tuple[str, ...]]] = frozenset(
    {CADDY_INSPECT_ARGV, CADDY_PID_ARGV}
)
CADDY_PS_ARGV: Final = (DOCKER, "ps", "--format", "{{.Names}}")
CADDY_PID: Final = re.compile(r"[1-9][0-9]{0,9}")
# The container egress look (`container-egress`): from inside each running container's network
# namespace, one TCP connect each to the metadata service, to one other private address of the ring
# and to the database. Nothing is sent. The addresses come from the host's own files and the policy
# program's text and are never printed. The database connect is the control: without it, no `yes`.
EGRESS_MAX_CONTAINERS: Final = 8
EGRESS_METADATA: Final = ("169.254.169.254", 80)
# Only a `refused` or a `timeout` of a connect that started counts as blocked. Anything else is
# `not_tried` with its word: the look could not tell, so it does not claim the traffic was stopped.
EGRESS_CONNECT_WORDS: Final = (
    "connected",
    "refused",
    "timeout",
    "unreached",
    "tool-missing",
    "no-namespace",
    "child-failed",
)
# The peer for the private line: the database host the host was told, on ssh. Every estate host
# runs ssh.service
# (`UNITS`), and the host must reach it itself before a container's answer counts.
EGRESS_PEER_PORT: Final = 22
# The Ghost content mount (the tenant entry's CONTENT_MOUNT). A container that mounts it is a Ghost
# container: the database line is judged for it, and for no other.
GHOST_CONTENT_MOUNT: Final = "/var/lib/ghost/content"
# One inspect per container: its pid, its network mode and whether it mounts the Ghost content. The
# mode is read only to see `none`; nothing else of the container is read.
EGRESS_INSPECT_FORMAT: Final = (
    "{{.State.Pid}} {{.HostConfig.NetworkMode}}"
    '{{range .Mounts}}{{if eq .Destination "' + GHOST_CONTENT_MOUNT + '"}} ghost{{end}}{{end}}'
)
EGRESS_INSPECT_LINE: Final = re.compile(r"([1-9][0-9]{0,9}) ([A-Za-z0-9_.:-]{1,80})( ghost)?")
# The edge's Caddyfile on the host, read for its site blocks and `reverse_proxy` upstreams
# (`edge-caddy-upstreams`). Upstreams are probed by a TCP connect only, and only at IPv4 addresses
# in `TENANT_BIND_NETWORKS` (the private networks the tenant router probes already reach); a name
# is never resolved and a public address is never connected. At most `EDGE_PROBE_LIMIT` connects
# run. The counts cover every upstream; the per-upstream lines stop at `EDGE_UPSTREAM_LIMIT`.
EDGE_PROBE_LIMIT: Final = 40
EDGE_UPSTREAM_LIMIT: Final = 200
EDGE_CADDYFILE: Final = f"{EDGE_CADDY_DIR}/Caddyfile"
# The independent uptime collector's sample directory on ops1 (`ansible/roles/status_page`, one
# `<key>.tsv` per endpoint, a line `<unix time><TAB><1 or 0>` per probe). Read by count only.
UPTIME_SAMPLES_DIR: Final = "/var/lib/branchleft/status-uptime/samples"
UPTIME_WINDOW_SECONDS: Final = 24 * 60 * 60
_SAMPLE_LINE: Final = re.compile(r"(\d{1,11})\t[01]")
IPTABLES: Final = "/usr/sbin/iptables"
# The one firewall listing the docker-user-chain check makes: the DOCKER-USER chain of the filter
# table, read as root (the look runs under sudo), never with a rule printed.
DOCKER_USER_ARGV: Final = (IPTABLES, "-t", "filter", "-S", "DOCKER-USER")
IP6TABLES: Final = "/usr/sbin/ip6tables"
# The demo1 egress fence (the role demo1_egress_spool, whose README and molecule verify.yml hold
# the same names and shapes; a test holds these equal to that text). Two policy chains per family:
# the forwarding chain, jumped to first in DOCKER-USER, and the host chain, jumped to from INPUT.
DEMO_EGRESS_CHAIN: Final = "BRANCHLEFT-DEMO-EGRESS"
DEMO_INPUT_CHAIN: Final = "BRANCHLEFT-DEMO-INPUT"
# The chains the demo-egress-chain check lists, in the order its results come back: the two policy
# chains, then the built-in DOCKER-USER and INPUT chains that hold the jumps. Each is `-S`, one
# fixed argument list per chain and family, with no rule text printed.
DEMO_LISTED_CHAINS: Final[tuple[str, ...]] = (
    DEMO_EGRESS_CHAIN,
    DEMO_INPUT_CHAIN,
    "DOCKER-USER",
    "INPUT",
)
DEMO_EGRESS_ARGVS: Final[tuple[tuple[str, ...], ...]] = tuple(
    (tool, "-t", "filter", "-S", chain)
    for tool in (IPTABLES, IP6TABLES)
    for chain in DEMO_LISTED_CHAINS
)
# The only firewall listings a step may make: the DOCKER-USER listing, and the demo-egress listings
# in both families. Each is a fixed argument list; no other `-S`, `-L`, `-A`, `-I` or `-F` is one.
FIREWALL_LISTING_ARGVS: Final[frozenset[tuple[str, ...]]] = frozenset(
    {DOCKER_USER_ARGV, *DEMO_EGRESS_ARGVS}
)
# What `iptables -S` says for a chain that does not exist (the exit is non-zero, and it is absence).
DEMO_NO_CHAIN_TEXT: Final = "No chain/target/match by that name"
# The rules the fence must hold, as `iptables -S` prints them (one rule per line).
DEMO_JUMP_FIRST: Final = f"-A DOCKER-USER -j {DEMO_EGRESS_CHAIN}"
DEMO_INPUT_JUMPS: Final[tuple[str, ...]] = (
    f"-A INPUT -i docker0 -j {DEMO_INPUT_CHAIN}",
    f"-A INPUT -i br-+ -j {DEMO_INPUT_CHAIN}",
)
DEMO_DENY_RULES: Final[tuple[str, ...]] = (
    f"-A {DEMO_EGRESS_CHAIN} -i docker0 ! -o docker0 -j REJECT",
    f"-A {DEMO_EGRESS_CHAIN} -i br-+ ! -o br-+ -j REJECT",
)
DEMO_INPUT_DENY: Final = f"-A {DEMO_INPUT_CHAIN} -j REJECT"
# The field-name suffixes of the two families the fence is read in (IPv4 and IPv6).
DEMO_FAMILY_WORDS: Final[tuple[str, ...]] = ("v4", "v6")
# The policy program the deploy_tooling role installs, and the checks module the watch installs
# beside it. The verdict is that module's own check, so there is one definition of "in place".
POLICY_PROGRAM_PATH: Final = "/usr/local/sbin/branchleft-docker-user-policy"
# The settings file the program reads its database host from (the role writes it on class app).
# Absent on a host that was never told one: the program then takes its literal. The value is the
# file's one line, an IPv4 address, or empty for no database accept (the protected variant).
POLICY_DB_HOST_FILE_PATH: Final = "/etc/branchleft/policy-db-host"
POLICY_DB_HOST_VALUE: Final = re.compile(r"[0-9.]*")
CHAIN_MODULE_PATH: Final = "/usr/local/lib/deploy_tooling_chain.py"
CHAIN_MODULE_NAME: Final = "deploy_tooling_chain"
POLICY_TEXT_LIMIT: Final = 65536
# The variants a host may carry. The look is not told which one a host is, so it accepts the
# listing if either variant's rules are all there, and prints the variant that matched.
DOCKER_USER_VARIANTS: Final[tuple[str, ...]] = ("standard", "protected_no_db")
DOCKER_USER_VERDICTS: Final[tuple[str, ...]] = (
    "intact",
    "reopened",
    "cannot-check",
    "not-installed",
)
# The checks module's refusals that mean the policy is not in force (the watch's own list).
REOPENED_ERRORS: Final[frozenset[str]] = frozenset(
    {
        "ChainAbsentError",
        "RuleMissingError",
        "RuleMisplacedError",
        "RuleForbiddenError",
        "RuleBypassError",
        "ForwardBypassError",
    }
)
JOURNALCTL: Final = "/usr/bin/journalctl"
SS: Final = "/usr/bin/ss"
# ops1: the broker tunnel's port, and the two addresses it must be listening on: the loopback one
# (`branchleft-broker-tunnel.service`) and the trial network's gateway (its drop-in). Printed as yes
# or no only, under the fixed names below.
BROKER_LISTEN_PORT: Final = 18090
BROKER_LISTEN_ADDRESSES: Final[tuple[tuple[str, str], ...]] = (
    ("gateway", "172.31.250.1"),
    ("loopback", "127.0.0.1"),
)
SSHD: Final = "/usr/sbin/sshd"
# `sshd -T` prints the configuration the daemon resolves (every drop-in, first value wins) and
# `sshd -V` prints its version. Each is the one exact argument list; neither reads or changes a
# file, and neither is given a path, a user or an address.
SSHD_EFFECTIVE_ARGV: Final[tuple[str, ...]] = (SSHD, "-T")
SSHD_VERSION_ARGV: Final[tuple[str, ...]] = (SSHD, "-V")
SSHD_ARGVS: Final[frozenset[tuple[str, ...]]] = frozenset({SSHD_EFFECTIVE_ARGV, SSHD_VERSION_ARGV})
VOLUME_LS_ARGV: Final[tuple[str, ...]] = (DOCKER, "volume", "ls", "--format", "{{.Name}}")
# The one database read: the portal database's migrations, its approval table and the controller's
# two roles, inside the database container. `sh -c` runs this fixed script and nothing else, and the
# argument list is held to exactly this tuple (`PORTAL_DB_ARGVS`). The script names the password's
# variable, never its value, and asks the server for a read-only session, so the server refuses a
# write whatever it says. It prints one line: the count of applied migrations, the UTC time of the
# last one (or `none`), then three flags, 1 or 0. drizzle keeps no migration names, only a hash and
# a time, so the count and the last time are what can be read.
CONTROL_PLANE_DB_CONTAINER: Final = "control-plane-db-1"
PORTAL_DB_QUERY: Final = (
    "SELECT (SELECT count(*) FROM drizzle.__drizzle_migrations)"
    " || '|' || coalesce((SELECT to_char(t, 'YYYY-MM-DD') || 'T' || to_char(t, 'HH24:MI:SS') || 'Z'"
    " FROM (SELECT to_timestamp(max(created_at) / 1000.0) AT TIME ZONE 'UTC' AS t"
    " FROM drizzle.__drizzle_migrations) AS latest), 'none')"
    " || '|' || (SELECT count(*) FROM pg_tables"
    " WHERE schemaname = 'portal' AND tablename = 'approval')"
    " || '|' || (SELECT count(*) FROM pg_roles WHERE rolname = 'portal_controller')"
    " || '|' || (SELECT count(*) FROM pg_roles WHERE rolname = 'portal_controller_login')"
)
PORTAL_DB_SCRIPT: Final = (
    'PGOPTIONS="-c default_transaction_read_only=on" PGPASSWORD="$POSTGRES_PASSWORD" '
    "psql --username=postgres --dbname=portal --no-password --no-psqlrc -X -q -t -A "
    f'--set=ON_ERROR_STOP=1 --command="{PORTAL_DB_QUERY}"'
)
PORTAL_DB_ARGV: Final[tuple[str, ...]] = (
    DOCKER,
    "exec",
    CONTROL_PLANE_DB_CONTAINER,
    "sh",
    "-c",
    PORTAL_DB_SCRIPT,
)

# The portal settings reads (`portal-settings`): the same fixed container, session and script
# shape as the migrations read, with two queries. The first answers in one line, `|`-separated:
# whether the migration that added the settings, placement and history is recorded (drizzle keeps
# the sha256 of the migration file's bytes), how many of the register's nine settings and placement
# columns exist, whether the history table exists, and whether the tenant role holds UPDATE or
# DELETE on it (UPDATE with column grants included; DELETE by `has_table_privilege`, since DELETE
# is a table privilege). `to_regclass` and a `pg_roles` row give 0 for a table or
# role that is not there, so a missing object is an answer and never an error. The second is the
# history's row count, read only when the first says the table exists. Neither names a tenant, a
# value or a role's password.
SETTINGS_MIGRATION_HASH: Final = "8862404c302a9cfba32cf7b636a8a2498a2e1042740a96e342dbbcb5aa517ea0"
SETTINGS_COLUMNS: Final[tuple[str, ...]] = (
    "tier",
    "limit_storage_mb",
    "limit_monthly_mail",
    "limit_memory_mb",
    "mail_domain",
    "mail_dkim_selector",
    "ring",
    "host",
    "slot",
)
HISTORY_TENANT_ROLE: Final = "portal_tenant"
_SETTINGS_COLUMN_LIST: Final = ", ".join(f"'{name}'" for name in SETTINGS_COLUMNS)
_HISTORY_PRIVILEGE: Final = (
    "(SELECT count(*) FROM pg_roles r WHERE r.rolname = '{role}'"
    " AND {function}(r.rolname, to_regclass('portal.tenant_history'), '{priv}'))"
)
PORTAL_SETTINGS_QUERY: Final = (
    "SELECT (SELECT count(*) FROM drizzle.__drizzle_migrations WHERE hash = '"  # noqa: S608 (constant)
    f"{SETTINGS_MIGRATION_HASH}')"
    " || '|' || (SELECT count(*) FROM pg_attribute a"
    " JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace"
    " WHERE n.nspname = 'portal' AND c.relname = 'tenant_register' AND NOT a.attisdropped"
    f" AND a.attname IN ({_SETTINGS_COLUMN_LIST}))"
    " || '|' || (SELECT count(*) FROM pg_tables"
    " WHERE schemaname = 'portal' AND tablename = 'tenant_history')"
    " || '|' || (SELECT count(*) FROM pg_roles WHERE rolname = '"
    f"{HISTORY_TENANT_ROLE}')"
    " || '|' || "
    + _HISTORY_PRIVILEGE.format(
        role=HISTORY_TENANT_ROLE, function="has_any_column_privilege", priv="UPDATE"
    )
    + " || '|' || "
    + _HISTORY_PRIVILEGE.format(
        role=HISTORY_TENANT_ROLE, function="has_table_privilege", priv="DELETE"
    )
)
PORTAL_HISTORY_QUERY: Final = "SELECT count(*) FROM portal.tenant_history"


# One statement timeout for each new portal read, in milliseconds (the server cancels a longer one).
PORTAL_STATEMENT_MS: Final = 5000


def _portal_db_argv(query: str, statement_ms: int | None = None) -> tuple[str, ...]:
    """The fixed exec of one read: the migrations read's container, session and script shape.
    A `statement_ms` adds a statement timeout to the session (the new reads pass it)."""
    options = "-c default_transaction_read_only=on"
    if statement_ms is not None:
        options += f" -c statement_timeout={statement_ms}"
    script = (
        f'PGOPTIONS="{options}" PGPASSWORD="$POSTGRES_PASSWORD" '
        "psql --username=postgres --dbname=portal --no-password --no-psqlrc -X -q -t -A "
        f'--set=ON_ERROR_STOP=1 --command="{query}"'
    )
    return (DOCKER, "exec", CONTROL_PLANE_DB_CONTAINER, "sh", "-c", script)


PORTAL_SETTINGS_ARGV: Final[tuple[str, ...]] = _portal_db_argv(PORTAL_SETTINGS_QUERY)
PORTAL_HISTORY_ARGV: Final[tuple[str, ...]] = _portal_db_argv(PORTAL_HISTORY_QUERY)

# The billing read (`portal-billing`): the billing table's row count, whether the migration that
# adds it (0014) is recorded in drizzle's table, by its sha256, the customers marked overdue, the
# requests to erase on file, those from a customer with no approval, and the sign-ups the portal's
# own clean-up may delete by age: 30 days old, no approval, not paid (the rule of its
# `expire_signups`). One line, `|`-separated, counts only.
BILLING_MIGRATION_HASH: Final = "c315f1dd75ce54950061fe7e5788d5a89f15b992f834d4aa855e1ee143806616"
PORTAL_BILLING_QUERY: Final = (
    "SELECT (SELECT count(*) FROM drizzle.__drizzle_migrations WHERE hash = '"  # noqa: S608 (constant)
    f"{BILLING_MIGRATION_HASH}')"
    " || '|' || (SELECT count(*) FROM portal.tenant_billing)"
    " || '|' || (SELECT count(*) FROM portal.tenant_billing WHERE payment_state = 'overdue')"
    " || '|' || (SELECT count(*) FROM portal.tenant_erasure_request)"
    " || '|' || (SELECT count(*) FROM portal.tenant_erasure_request AS e WHERE NOT EXISTS"
    " (SELECT 1 FROM portal.approval AS a WHERE a.tenant_id = e.tenant_id))"
    " || '|' || (SELECT count(*) FROM portal.tenant_register AS r"
    " JOIN portal.account AS c ON c.account_id = r.account_id"
    " WHERE r.kind = 'REAL' AND r.tenant_name IS NOT NULL AND c.signup_key IS NOT NULL"
    " AND r.created_at <= now() - interval '30 days'"
    " AND NOT EXISTS (SELECT 1 FROM portal.approval AS a WHERE a.tenant_id = r.tenant_id)"
    " AND NOT EXISTS (SELECT 1 FROM portal.tenant_billing AS b"
    " WHERE b.tenant_id = r.tenant_id AND b.payment_state = 'paid'))"
)
PORTAL_BILLING_ARGV: Final[tuple[str, ...]] = _portal_db_argv(
    PORTAL_BILLING_QUERY, PORTAL_STATEMENT_MS
)

# The document read (`portal-documents`): the published versions (published_at has passed) and the
# tenants with at least one accepted version. Two counts, `|`-separated, no names.
PORTAL_DOCUMENTS_QUERY: Final = (
    "SELECT (SELECT count(*) FROM portal.document_version WHERE published_at <= now())"
    " || '|' || (SELECT count(DISTINCT tenant_id) FROM portal.document_acceptance)"
)
PORTAL_DOCUMENTS_ARGV: Final[tuple[str, ...]] = _portal_db_argv(
    PORTAL_DOCUMENTS_QUERY, PORTAL_STATEMENT_MS
)

# The account read (`portal-accounts`): the Professional enquiries, the accounts, the tenants with
# no account, the tenants whose identity organisation is not their account's, the support-access
# readings by state and the open support requests. One line, `|`-separated, counts only.
PORTAL_ACCOUNTS_FIELDS: Final[tuple[str, ...]] = (
    "portal_enquiries",
    "portal_accounts",
    "portal_tenants_without_account",
    "portal_tenants_identity_org_differs",
    "portal_support_access_open",
    "portal_support_access_closed",
    "portal_support_access_unknown",
    "portal_support_requests_open",
)
_SUPPORT_STATE_COUNT: Final = (
    "(SELECT count(*) FROM portal.support_access_reading WHERE state = '{state}')"
)
PORTAL_ACCOUNTS_QUERY: Final = (
    "SELECT (SELECT count(*) FROM portal.professional_enquiry)"  # noqa: S608 (constant)
    " || '|' || (SELECT count(*) FROM portal.account)"
    " || '|' || (SELECT count(*) FROM portal.tenant_register WHERE account_id IS NULL)"
    " || '|' || (SELECT count(*) FROM portal.tenant_register AS r"
    " JOIN portal.account AS c ON c.account_id = r.account_id"
    " WHERE r.zitadel_org_id IS DISTINCT FROM c.identity_org_id"
    # An erasure leaves the two placeholders unequal by design (migration 0036).
    " AND r.zitadel_org_id NOT LIKE 'erased:%')"
    " || '|' || " + _SUPPORT_STATE_COUNT.format(state="open") + ""
    " || '|' || " + _SUPPORT_STATE_COUNT.format(state="closed") + ""
    " || '|' || " + _SUPPORT_STATE_COUNT.format(state="unknown") + ""
    " || '|' || (SELECT count(*) FROM portal.support_access_request WHERE status = 'open')"
)
PORTAL_ACCOUNTS_ARGV: Final[tuple[str, ...]] = _portal_db_argv(
    PORTAL_ACCOUNTS_QUERY, PORTAL_STATEMENT_MS
)

# The controller role's grants on the approval tables (`portal-controller-grants`). The expected set
# is what ghost-platform commit f6f9ea9e grants, the commit the ops1 portal image is built from
# (`control_plane_app_image` in owner_vars/ops1.yml, digest 9919ea27). Its migrations 0031 and 0032
# and its manifest (`portal/data/provision/manifest.ts`, the `controllerRole` grants) agree on:
# SELECT on `approval` (table), INSERT and SELECT on `controller_fact` (columns), and SELECT on ten
# named columns of `move_approval` (0032 replaces 0031's eight). The query lists each (table,
# privilege) the role holds, table- or column-level, then the count of its readable `move_approval`
# columns and of those outside the ten. Every word printed is a fixed identifier from these tuples.
# `PORTAL_IMAGE_DIGEST` is the digest the test holds beside this list (`test_host_look.py`).
CONTROLLER_ROLE_NAME: Final = "portal_controller"
PORTAL_IMAGE_DIGEST: Final = "9919ea27821ba41f0a3e3e057ad9ec9d40ebf1679ae154af8b58bda2085a513c"
GRANT_TABLES: Final[tuple[str, ...]] = ("approval", "controller_fact", "move_approval")
GRANT_PRIVILEGES: Final[tuple[str, ...]] = (
    "SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER",
)  # fmt: skip
GRANT_PAIRS: Final[tuple[str, ...]] = tuple(
    f"{table}.{priv}" for table in GRANT_TABLES for priv in GRANT_PRIVILEGES
)
EXPECTED_CONTROLLER_GRANTS: Final = frozenset(
    {
        "approval.SELECT",
        "controller_fact.INSERT",
        "controller_fact.SELECT",
        "move_approval.SELECT",
    }
)
MOVE_APPROVAL_READ_COLUMNS: Final[tuple[str, ...]] = (
    "approval_id",
    "request_id",
    "demo_id",
    "consent_id",
    "consent_recorded_at",
    "consent_wording_version",
    "approved_at",
    "expires_at",
    "signature",
    "state",
)
# The privileges `has_any_column_privilege` accepts. PostgreSQL raises "unrecognized privilege type"
# for any other name (DELETE, TRUNCATE, TRIGGER), so those are checked with `has_table_privilege`.
PG_PRIVILEGE_NAMES: Final[tuple[str, ...]] = (
    "SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER",
)  # fmt: skip
COLUMN_PRIVILEGES: Final[tuple[str, ...]] = ("SELECT", "INSERT", "UPDATE", "REFERENCES")
COLUMN_PRIVILEGE_LIST_SQL: Final = ", ".join(f"'{name}'" for name in COLUMN_PRIVILEGES)
_GRANT_VALUES: Final = ", ".join(
    f"('{table}', '{priv}')" for table in GRANT_TABLES for priv in GRANT_PRIVILEGES
)
_MOVE_COLUMN_LIST: Final = ", ".join(f"'{name}'" for name in MOVE_APPROVAL_READ_COLUMNS)
_MOVE_APPROVAL_OID: Final = "'portal.move_approval'::regclass"
PORTAL_CONTROLLER_GRANTS_QUERY: Final = (
    "SELECT coalesce(string_agg(v.t || '.' || v.p, ',' ORDER BY v.t, v.p), 'none')"  # noqa: S608
    f" || '|' || (SELECT count(*) FROM pg_attribute a WHERE a.attrelid = {_MOVE_APPROVAL_OID}"
    " AND a.attnum > 0 AND NOT a.attisdropped"
    f" AND has_column_privilege('{CONTROLLER_ROLE_NAME}', a.attrelid, a.attnum, 'SELECT'))"
    f" || '|' || (SELECT count(*) FROM pg_attribute a WHERE a.attrelid = {_MOVE_APPROVAL_OID}"
    " AND a.attnum > 0 AND NOT a.attisdropped"
    f" AND a.attname NOT IN ({_MOVE_COLUMN_LIST})"
    f" AND has_column_privilege('{CONTROLLER_ROLE_NAME}', a.attrelid, a.attnum, 'SELECT'))"
    f" FROM (VALUES {_GRANT_VALUES}) AS v(t, p)"
    f" WHERE CASE WHEN v.p IN ({COLUMN_PRIVILEGE_LIST_SQL})"
    f" THEN has_any_column_privilege('{CONTROLLER_ROLE_NAME}', 'portal.' || v.t, v.p)"
    f" ELSE has_table_privilege('{CONTROLLER_ROLE_NAME}', 'portal.' || v.t, v.p) END"
)
PORTAL_CONTROLLER_GRANTS_ARGV: Final[tuple[str, ...]] = _portal_db_argv(
    PORTAL_CONTROLLER_GRANTS_QUERY, PORTAL_STATEMENT_MS
)

# The placement read (`portal-placement`): the allocated tenants (a host or a slot), those with all
# of host, slot and image digest, the distinct host count, the history rows that record placement,
# and the allocated tenants per ring. Counts only.
PLACEMENT_RINGS: Final[tuple[str, ...]] = ("slot-0", "demos", "entry", "professional")
_PLACEMENT_RING_SQL: Final = "".join(
    " || '|' || (SELECT count(*) FROM portal.tenant_register"  # noqa: S608 (constant)
    f" WHERE ring = '{ring}' AND (host IS NOT NULL OR slot IS NOT NULL))"
    for ring in PLACEMENT_RINGS
)
PORTAL_PLACEMENT_QUERY: Final = (
    "SELECT (SELECT count(*) FROM portal.tenant_register"  # noqa: S608 (constant)
    " WHERE host IS NOT NULL OR slot IS NOT NULL)"
    " || '|' || (SELECT count(*) FROM portal.tenant_register WHERE host IS NOT NULL"
    " AND slot IS NOT NULL AND image_digest IS NOT NULL)"
    " || '|' || (SELECT count(DISTINCT host) FROM portal.tenant_register)"
    " || '|' || (SELECT count(*) FROM portal.tenant_history"
    " WHERE field IN ('host', 'slot', 'image_digest'))" + _PLACEMENT_RING_SQL
)
PORTAL_PLACEMENT_ARGV: Final[tuple[str, ...]] = _portal_db_argv(
    PORTAL_PLACEMENT_QUERY, PORTAL_STATEMENT_MS
)

# The trial read (`portal-trial-states`): how many trials are in each state. A trial is a demo,
# and its state is the `to_state` of its newest `demo_state_event` row (the highest sequence). The
# states are the portal's DEMO_STATES (portal/data/src/demoStates.ts), in that order, then one
# count of any state outside that list. Counts only: no demo id, label or address is read out.
DEMO_STATES: Final[tuple[str, ...]] = (
    "VERIFIED",
    "WAITING",
    "CLAIMED",
    "PROVISIONING",
    "LIVE",
    "EXTENDED",
    "EXPIRING",
    "REBUILDING",
    "PROMOTING",
    "PROMOTED",
    "FAILED",
    "KILLED",
    "FROZEN",
    "PURGED",
)
_DEMO_STATE_LIST_SQL: Final = ", ".join(f"'{state}'" for state in DEMO_STATES)
_TRIAL_COUNT_SQL: Final = (
    " || '|' || ".join(f"count(*) FILTER (WHERE to_state = '{state}')" for state in DEMO_STATES)
    + f" || '|' || count(*) FILTER (WHERE to_state NOT IN ({_DEMO_STATE_LIST_SQL}))"
)
PORTAL_TRIAL_STATES_QUERY: Final = (
    "WITH latest AS (SELECT DISTINCT ON (demo_id) demo_id, to_state"  # noqa: S608 (constant)
    " FROM portal.demo_state_event ORDER BY demo_id, sequence DESC)"
    f" SELECT {_TRIAL_COUNT_SQL} FROM latest"
)
PORTAL_TRIAL_STATES_ARGV: Final[tuple[str, ...]] = _portal_db_argv(
    PORTAL_TRIAL_STATES_QUERY, PORTAL_STATEMENT_MS
)

# The certificate check on the tenant edge (odask, the on-demand TLS ask). Its ask endpoint sits
# on the edge's Compose network at `edge_stack_odask_address` (ansible/roles/edge_stack/vars/
# main.yml; a test holds the two equal). The host sends one plain GET of `/?domain=NAME` and keeps
# only the status code. The served name is the first tenant descriptor's own hostname, derived as
# render-core's `servedHostnameOf` does for an `ours` name; it is never printed. The unserved name
# is fixed and
# under `.invalid`, which no tenant can hold. A served name is never throttled; each unserved ask
# spends one token of the service's miss bucket.
EDGE_ODASK_ADDRESS: Final = "172.30.53.2"
EDGE_ODASK_PORT: Final = 9000
EDGE_ODASK_SECONDS: Final = 5
EDGE_PLATFORM_ZONE: Final = "sites.publicpress.co.uk"
EDGE_DESCRIPTOR_DIR: Final = "/var/lib/branchleft/edge-descriptors"
EDGE_DESCRIPTOR_LIMIT: Final = 65536
EDGE_UNSERVED_NAME: Final = "look-check.invalid"
EDGE_LABEL: Final = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
EDGE_NAME: Final = re.compile(rf"(?:{EDGE_LABEL}\.){{1,20}}{EDGE_LABEL}")
EDGE_SUB: Final = re.compile(EDGE_LABEL)
EDGE_ASK_WORDS: Final[Mapping[int, str]] = {200: "200", 400: "400", 403: "403", 429: "429"}
# The look login's read (`portal-db-look`): the portal database's migration level and counts,
# as the read-only `look` login (control_plane_db_look_login). The login holds SELECT on the
# migration table
# and nothing else. Its password is never in an argument: psql reads it from the password file the
# stack mounts in the container, named by PGPASSFILE (a path, not a secret). The query prints one
# line: the count of applied migrations, the UTC time of the last one (or `none`), and whether the
# approval table exists. The argument list is held to exactly this tuple (`PORTAL_DB_LOOK_ARGV`).
PORTAL_DB_LOOK_QUERY: Final = (
    "SELECT (SELECT count(*) FROM drizzle.__drizzle_migrations)"
    " || '|' || coalesce((SELECT to_char(t, 'YYYY-MM-DD') || 'T' || to_char(t, 'HH24:MI:SS') || 'Z'"
    " FROM (SELECT to_timestamp(max(created_at) / 1000.0) AT TIME ZONE 'UTC' AS t"
    " FROM drizzle.__drizzle_migrations) AS latest), 'none')"
    " || '|' || (SELECT count(*) FROM pg_tables"
    " WHERE schemaname = 'portal' AND tablename = 'approval')"
)
PORTAL_DB_LOOK_ARGV: Final[tuple[str, ...]] = (
    DOCKER,
    "exec",
    "--user",
    "postgres",
    "--env",
    "PGPASSFILE=/run/look/pgpass",
    CONTROL_PLANE_DB_CONTAINER,
    "psql",
    "--username=look",
    "--dbname=portal",
    "--no-psqlrc",
    "--tuples-only",
    "--no-align",
    "--set=ON_ERROR_STOP=1",
    f"--command={PORTAL_DB_LOOK_QUERY}",
)
PORTAL_DB_ARGVS: Final[frozenset[tuple[str, ...]]] = frozenset(
    {
        PORTAL_DB_ARGV,
        PORTAL_SETTINGS_ARGV,
        PORTAL_HISTORY_ARGV,
        PORTAL_DB_LOOK_ARGV,
        PORTAL_BILLING_ARGV,
        PORTAL_DOCUMENTS_ARGV,
        PORTAL_CONTROLLER_GRANTS_ARGV,
        PORTAL_PLACEMENT_ARGV,
        PORTAL_ACCOUNTS_ARGV,
        PORTAL_TRIAL_STATES_ARGV,
    }
)
_PORTAL_SETTINGS_LINE: Final = re.compile(
    r"(\d{1,3})\|(\d{1,2})\|([01])\|(\d{1,3})\|(\d{1,3})\|(\d{1,3})\Z"
)
_PORTAL_HISTORY_LINE: Final = re.compile(r"\d{1,12}\Z")
_PORTAL_DB_LINE: Final = re.compile(
    r"(\d{1,9})\|(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z|none)\|([01])\|([01])\|([01])\Z"
)

# The sign-in service's counts and dates (`identity-counts`): how many organisations and people it
# holds, when they were made, and how many came through its own sign-up forms. They come from its
# event log, `eventstore.events2` in the `zitadel` database of the same container. The log keeps an
# entry after a deletion, and its table name does not change between versions. Both reads run as the
# database administrator in a read-only session, and select counts and dates only: no row value (a
# name, a login, an id, a domain or a payload) is read. A sign-up form's entry has creator `LOGIN`,
# or is `user.human.selfregistered`. `user.removed` covers machine users as well as people.
IDENTITY_DATABASES: Final[frozenset[str]] = frozenset({"portal", "zitadel"})


def _identity_db_argv(query: str, database: str) -> tuple[str, ...]:
    """The fixed exec of one read in a database of the closed set: the portal reads' shape.

    Raises:
        ValueError: the database is not in the closed set.
    """
    if database not in IDENTITY_DATABASES:
        raise ValueError("database-not-in-closed-set")
    script = (
        'PGOPTIONS="-c default_transaction_read_only=on" PGPASSWORD="$POSTGRES_PASSWORD" '
        f"psql --username=postgres --dbname={database} --no-password --no-psqlrc -X -q -t -A "
        f'--set=ON_ERROR_STOP=1 --command="{query}"'
    )
    return (DOCKER, "exec", CONTROL_PLANE_DB_CONTAINER, "sh", "-c", script)


_ORG_MADE: Final = "event_type = 'org.added'"
_PERSON_MADE: Final = "event_type IN ('user.human.added', 'user.human.selfregistered')"
_MADE: Final = f"(event_type = 'org.added' OR {_PERSON_MADE})"
_ORG_FORM: Final = f"({_ORG_MADE} AND creator = 'LOGIN')"
_PERSON_FORM: Final = (
    "(event_type = 'user.human.selfregistered'"
    " OR (event_type = 'user.human.added' AND creator = 'LOGIN'))"
)
_FORM_MADE: Final = f"({_ORG_FORM} OR {_PERSON_FORM})"


def _latest_utc(condition: str) -> str:
    """The latest entry meeting the condition, as the check prints it: UTC time, or `none`."""
    latest = f"max(created_at) FILTER (WHERE {condition})"
    return (
        f"coalesce(to_char(({latest}) AT TIME ZONE 'UTC', 'YYYY-MM-DD')"
        f" || 'T' || to_char(({latest}) AT TIME ZONE 'UTC', 'HH24:MI:SS') || 'Z', 'none')"
    )


# One line, `|`-separated: organisations made, removed, the latest made; people made, removed, the
# latest made; machine users made; organisations and people made through a sign-up form; the latest
# made through a form. Every count is over the whole log, so a count of zero is a read, not a guess.
IDENTITY_COUNTS_QUERY: Final = (
    "SELECT count(*) FILTER (WHERE event_type = 'org.added')"  # noqa: S608 (constants only)
    " || '|' || count(*) FILTER (WHERE event_type = 'org.removed')"
    f" || '|' || {_latest_utc(_ORG_MADE)}"
    f" || '|' || count(*) FILTER (WHERE {_PERSON_MADE})"
    " || '|' || count(*) FILTER (WHERE event_type = 'user.removed')"
    f" || '|' || {_latest_utc(_PERSON_MADE)}"
    " || '|' || count(*) FILTER (WHERE event_type = 'user.machine.added')"
    f" || '|' || count(*) FILTER (WHERE {_ORG_FORM})"
    f" || '|' || count(*) FILTER (WHERE {_PERSON_FORM})"
    f" || '|' || {_latest_utc(_FORM_MADE)}"
    " FROM eventstore.events2"
)
# One line per UTC day, latest first, for the last 60 days that have any made entry:
# `YYYY-MM-DD orgs=N people=N form=N`. At most 60 lines, so the check's indexed fields are bounded.
IDENTITY_DAYS_QUERY: Final = (
    "SELECT to_char(day_utc::timestamp, 'YYYY-MM-DD') || ' orgs=' || orgs"  # noqa: S608 (constants only)
    " || ' people=' || people || ' form=' || form"
    " FROM (SELECT (created_at AT TIME ZONE 'UTC')::date AS day_utc,"
    " count(*) FILTER (WHERE event_type = 'org.added') AS orgs,"
    f" count(*) FILTER (WHERE {_PERSON_MADE}) AS people,"
    f" count(*) FILTER (WHERE {_FORM_MADE}) AS form"
    " FROM eventstore.events2"
    f" WHERE {_MADE} AND created_at >= now() - interval '60 days'"
    " GROUP BY day_utc) AS days"
    " ORDER BY day_utc DESC LIMIT 60"
)
IDENTITY_COUNTS_ARGV: Final[tuple[str, ...]] = _identity_db_argv(IDENTITY_COUNTS_QUERY, "zitadel")
IDENTITY_DAYS_ARGV: Final[tuple[str, ...]] = _identity_db_argv(IDENTITY_DAYS_QUERY, "zitadel")
IDENTITY_DB_ARGVS: Final[frozenset[tuple[str, ...]]] = frozenset(
    {IDENTITY_COUNTS_ARGV, IDENTITY_DAYS_ARGV}
)
_IDENTITY_SUMMARY_LINE: Final = re.compile(
    r"(\d{1,9})\|(\d{1,9})\|(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z|none)\|(\d{1,9})\|(\d{1,9})\|"
    r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z|none)\|(\d{1,9})\|(\d{1,9})\|(\d{1,9})\|"
    r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z|none)\Z"
)
_IDENTITY_DAY: Final = re.compile(r"\d{4}-\d{2}-\d{2} orgs=\d{1,9} people=\d{1,9} form=\d{1,9}")


SHOW_PROPERTY_FLAG: Final = (
    "--property=LoadState,ActiveState,SubState,UnitFileState,Result,NRestarts,ActiveEnterTimestamp,"
    "ExecMainExitTimestamp"
)
# What the broker unit's sandbox is: the paths it may write and read, as the loaded unit says. Read
# for counts and two yes-or-no facts, never printed as paths.
SANDBOX_PROPERTY_FLAG: Final = (
    "--property=ProtectSystem,ReadWritePaths,ReadOnlyPaths,NeedDaemonReload"
)
# One tenant router unit's state, restarts and exit status (`_tenant_show`).
TENANT_UNIT_PROPERTY_FLAG: Final = "--property=ActiveState,SubState,Result,NRestarts,ExecMainStatus"


# The failed units, whatever they are: one fixed command with no unit name in it. `Id` and the
# unit's own file are read to choose the word that is printed (`_failed_word`), never printed raw.
FAILED_UNITS_ARGV: Final = (
    SYSTEMCTL, "show", "--no-pager", "--timestamp=utc", "--state=failed",
    "--property=Id,ActiveState,FragmentPath,Result,ExecMainStatus,StateChangeTimestamp", "*",
)  # fmt: skip


def _show(unit: str) -> tuple[str, ...]:
    return (SYSTEMCTL, "show", "--no-pager", "--timestamp=utc", SHOW_PROPERTY_FLAG, unit)


def _show_sandbox(unit: str) -> tuple[str, ...]:
    return (SYSTEMCTL, "show", "--no-pager", SANDBOX_PROPERTY_FLAG, unit)


def _tenant_show(unit: str) -> tuple[str, ...]:
    return (SYSTEMCTL, "show", "--no-pager", TENANT_UNIT_PROPERTY_FLAG, unit)


def _tenant_journal(unit: str) -> tuple[str, ...]:
    return (
        JOURNALCTL, "-u", unit, "-n", str(TENANT_JOURNAL_LINES), "--no-pager", "-o", "short-iso",
    )  # fmt: skip


IMAGE_LS_ARGV: Final = (DOCKER, "image", "ls", "--digests", "--no-trunc", "--format", IMAGE_FORMAT)
DOCKER_VERSION_ARGV: Final = (DOCKER, "version", "--format", VERSION_FORMAT)

# The demo edge image the role pins: `demo1_edge_image` in
# ansible/roles/demo1_edge/defaults/main.yml.
# This program runs on the host and cannot read that repository file, so the pin is held here as a
# constant, and a test holds it equal to the role's pin. Empty while the role's pin is empty: then
# nothing is asked of Docker and the word is `unknown`. Only `present`, `absent` or `unknown` is
# printed; the reference itself is never printed.
DEMO_EDGE_IMAGE: Final = ""
DEMO_EDGE_PIN: Final = re.compile(r"[a-z][a-z0-9-]*@sha256:[0-9a-f]{64}")


JOURNAL_MAX_LINES: Final = 500
# The one wider read: the ssh unit's accepted logins alone. The filter is the exact word below (no
# other `--grep` is allowed) and the bound holds only for that unit with that filter; every other
# journal read stays at JOURNAL_MAX_LINES.
SSH_UNIT: Final = "ssh.service"
JOURNAL_WIDE_MAX_LINES: Final = 5000
JOURNAL_ACCEPTED_GREP: Final = "--grep=Accepted \\w+ for "


def _journal_unit(unit: str, lines: int) -> Run:
    return Run((JOURNALCTL, "-u", unit, "-n", str(lines), "--no-pager", "-o", "short-iso"))


def _journal_accepted(unit: str, lines: int) -> Run:
    """The last `lines` accepted logins of the unit: the same read with one filter, so the window
    holds only logins and reaches back past the failed attempts a public host collects."""
    return Run(
        (
            JOURNALCTL, "-u", unit, "-n", str(lines), "--no-pager", "-o", "short-iso",
            JOURNAL_ACCEPTED_GREP,
        )
    )  # fmt: skip


def _journal_ident(ident: str, lines: int) -> Run:
    return Run((JOURNALCTL, "-t", ident, "-n", str(lines), "--no-pager", "-o", "short-iso"))


# The deploy wrapper's journal lines (`branchleft-deploy`, written by `log_refusal` in
# hetzner/provision/branchleft_deploy.py). The newest DEPLOY_ENTRIES since a fixed bound: a refusal
# older than that is not read. The bound is one more allowed journal flag, nothing else.
DEPLOY_IDENT: Final = "branchleft-deploy"
DEPLOY_ENTRIES: Final = 20
JOURNAL_DEPLOY_SINCE: Final = "--since=-14d"
# The owner step's own success line in the entry journal, over 30 days. At most OWNER_ENTRY_LINES
# lines are read: a read that fills the bound does not reach the window's start, so it answers
# `beyond-reach`, never a zero.
JOURNAL_OWNER_SINCE: Final = "--since=-30d"
OWNER_ENTRY_LINES: Final = 500
_OWNER_DONE: Final = re.compile(r"\bverb=owner\b.*\bresult=done\b")


def _journal_owner() -> Run:
    return Run(
        (
            JOURNALCTL, "-t", "branchleft-tenant-entry", "-n", str(OWNER_ENTRY_LINES), "--no-pager",
            "-o", "short-iso", JOURNAL_OWNER_SINCE,
        )
    )  # fmt: skip


def _journal_deploy() -> Run:
    return Run(
        (
            JOURNALCTL, "-t", DEPLOY_IDENT, "-n", str(DEPLOY_ENTRIES), "--no-pager", "-o",
            "short-iso", JOURNAL_DEPLOY_SINCE,
        )
    )  # fmt: skip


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
        Run(FAILED_UNITS_ARGV),
    ),
    # `systemctl show` of the named properties of every named unit (the journal checks count lines).
    # The slot units and the health routers, then one loopback answer of each colour's router.
    "unit-status": (
        *(Run(_show(unit)) for unit in UNITS),
        Run(_show_sandbox(BROKER_UNIT)),
        *(Run(_show(unit)) for unit in SLOT_UNITS),
        *(Answer(slot, colour) for slot in SLOT_NAMES for colour in COLOURS),
        # The unit list (the claimed tenants' router units are not named in advance), then the
        # routers.
        Run(LIST_UNITS_ARGV),
        TenantRouters(),
        TenantColours(),
        # The mail collector's decision file, read as a fact (no command): the state of the unit
        # as the mail_collector role left it, never the file's text.
        Fact("mail-collector-state"),
    ),
    # The tenant health routers, one unit per claimed tenant (by position, never by uid): its
    # systemd state and restarts, and the closed reason its journal gives. Read only.
    "tenant-routers": (TenantRouterUnits(),),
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
        # Last: the portal stack's containers, whether the owner login's secret is mounted in each.
        NamedContainers(OWNER_SECRET_FORMAT),
        # Last of all: each running container's NODE_ENV, as fixed words (`NODE_ENV_FORMAT`).
        NodeEnv(),
    ),
    # The images, the digest each demo image pin names, and the registry credentials docker holds.
    "image-digests": (
        Run(IMAGE_LS_ARGV),
        EachImage(IMAGE_REVISION_FORMAT),
        DemoEdgeImage(),
        *(Pin(path) for path in PIN_FILES),
        *(RegistryConfig(path) for path in REGISTRY_CONFIG_PATHS),
    ),
    "files-sha256": (
        *(Digest(path) for path in (*DIGEST_PATHS, *EXPORT_DIGEST_PATHS)),
        Commit(EXPORT_COMMIT_PATH),
        *(Document(path) for path in DOCUMENT_PATHS),
    ),
    "etc-branchleft": (
        *(Names(directory) for directory in LIST_DIRECTORIES),
        Fact("tenant-scrape-public"),
        TenantScrapeUp(),
        Fact("owners"),
        Fact("signin-settings"),
        Fact("identity-outcome"),
        Fact("identity-check"),
    ),
    # The edge's Caddy: its state, image and directory mount; the digest of the Caddyfile its
    # running process reads and of the host's; and whether the two agree.
    "caddy-config": (CaddyConfig(),),
    # The edge's Caddyfile on the host: each site block's label hash, and each reverse_proxy
    # upstream's host hash, port and TCP-connect word (`fmt_edge_upstreams`). Nothing is requested.
    "edget-caddy-upstreams": (EdgeUpstreams(),),
    # The certificate check's answer for a served and an unserved name (`fmt_edge_cert_check`).
    "edget-cert-check": (EdgeCertAsk(),),
    # The independent uptime collector's samples in the last day, its endpoint files and the newest
    # sample (`fmt_uptime_independent`). Counts and a time only.
    "uptime-independent-count": (UptimeSamples(),),
    # The owner, group, mode and existence of each path of `STAT_PATHS`, and a digest of a file.
    "file-stat": tuple(Stat(path) for path in STAT_PATHS),
    # The listening sockets, and the host's way out: its default routes and its resolver.
    "listeners": (Run((SS, "-H", "-l", "-t", "-n")), Fact("routes"), Fact("resolver")),
    # ops1: whether a TCP listener covers the broker tunnel's port on each expected address
    # (`fmt_trial_broker_listen`). The socket list is read whole; only yes or no is printed.
    "trial-broker-listen": (Run((SS, "-H", "-l", "-t", "-n")),),
    # What sshd resolves for its key exchange and which OpenSSH it is. The output of `sshd -T` is
    # read here and only the exchange names (from the closed list `KEX_NAMES`) are printed.
    "ssh-effective": (Run(SSHD_EFFECTIVE_ARGV), Run(SSHD_VERSION_ARGV)),
    # `journalctl -u UNIT -n N` of the units whose lines the Town 1 evidence is read from.
    "journal-docker": (_journal_unit("docker.service", 200),),
    "journal-ssh": (_journal_unit("ssh.service", 200),),
    # The accepted logins of the ssh unit, by key: which key (its fingerprint and a label from a
    # closed table), from what source (a label or a kind of address), for which account (a closed
    # list, else `other`). No address, and no account name outside the list, is printed.
    # The window is the last JOURNAL_WIDE_MAX_LINES accepted logins, not the last lines of the
    # journal, so a key that logs in rarely, or on a host that failed attempts crowd, is still in
    # it. The key file read is for the controller's key alone (`fmt_journal_ssh_keys`).
    "journal-ssh-keys": (
        _journal_accepted(SSH_UNIT, JOURNAL_WIDE_MAX_LINES),
        Fact("jump-keys"),
    ),
    "journal-broker": (_journal_unit("branchleft-broker.service", 200),),
    "journal-health": (_journal_unit("branchleft-health-collect.service", 200),),
    "journal-ring": (_journal_unit("ring-controller.service", 200),),
    # demo1: the dead-man revert's own journal, which shows whether the egress table was put back.
    "journal-egress-revert": (_journal_unit("branchleft-demo-egress-revert.service", 200),),
    # The portal's enquiry, account and support-access counts (`fmt_portal_accounts`).
    "portal-accounts": (Run(PORTAL_ACCOUNTS_ARGV),),
    # The compose stacks with a Ghost service, and how many run both (`fmt_ghost_services`).
    "ghost-services": (Run(GHOST_SERVICES_ARGV),),
    # The mail spool's compose service state on demo1: one word, from the project's labels.
    "mail-spool-running": (Run(MAIL_SPOOL_ARGV),),
    "mail-collector-last-drain": (Fact("mail-collector-last-drain"),),
    # The warm-up ledger's counts and position (`fmt_warmup_ledger`). One fixed file.
    "warmup-ledger": (Fact("warmup-ledger"),),
    # The approvals relay's own journal on ops1: its add, unchange and refusal lines, and how many
    # departures it left out of the ledger. Counts only; the approvals themselves are never printed.
    "journal-relay": (_journal_unit("provisioning-controller-relay.service", 200),),
    # The newest refusals of the deploy wrapper: one stack and one closed class per refusal, never
    # the message (`DEPLOY_REFUSAL_WORDS`).
    "journal-deploy": (_journal_deploy(),),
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
        Fact("run-state"),
        Fact("controller-config"),
        Run(PORTAL_DB_ARGV),
        _journal_owner(),
    ),
    # The newest stored portal copy's age and the backup's last results, from the metric files the
    # backup program writes on ops1 (`FACT_FILES["backup-status"]`). One named read, no command.
    "backup-status": (Fact("backup-status"),),
    # ops1: the 90-day uptime report's state, window, endpoint count and the lowest and highest
    # uptime and coverage across its endpoints. Its names are never printed.
    "status-uptime": (Fact("status-uptime"),),
    # The mail spool's recipients by status, the age in whole minutes of the newest batch, and the
    # age in whole hours of the oldest recipient still to be drained (`spool_queue_summary`). One
    # fixed file, no argument.
    "mail-spool-queue": (SpoolQueue(),),
    # Memory, swap and the three filesystems' totals and free space, from `FACT_FILES["resources"]`.
    # One named read, no command and no input.
    # The portal database's settings, placement and history read (`fmt_portal_settings`): whether
    # the migration is recorded, the tables and the tenant role's grants, and the history's row
    # count. Two fixed reads of the one container; no input and no tenant data.
    "portal-settings": (Run(PORTAL_SETTINGS_ARGV), Run(PORTAL_HISTORY_ARGV)),
    # The portal database's migration level and counts, read as the look login
    # (`fmt_portal_db_look`).
    # One fixed read of the one container; no input, no row data and no password.
    "portal-db-look": (Run(PORTAL_DB_LOOK_ARGV),),
    # The billing table's row count and its migration's recorded state (`fmt_portal_billing`). One
    # fixed read of the one container; no row data.
    "portal-billing": (Run(PORTAL_BILLING_ARGV),),
    # The published document versions and the tenants with an accepted one (`fmt_portal_documents`).
    "portal-documents": (Run(PORTAL_DOCUMENTS_ARGV),),
    # The controller role's grants on the approval tables, against the pinned set
    # (`fmt_portal_controller_grants`). One fixed read; names are fixed identifiers only.
    "portal-controller-grants": (Run(PORTAL_CONTROLLER_GRANTS_ARGV),),
    # The allocated tenants' placement counts (`fmt_portal_placement`). Counts only, no names.
    "portal-placement": (Run(PORTAL_PLACEMENT_ARGV),),
    # The trials' count in each demo state, counts only (`fmt_portal_trial_states`).
    "portal-trial-states": (Run(PORTAL_TRIAL_STATES_ARGV),),
    "resources": (Fact("resources"),),
    # The sign-in service's counts and dates (`fmt_identity_counts`): organisations and people it
    # holds, when made, and how many through its sign-up forms. Two fixed reads of the one container
    # and the zitadel database; counts and dates only, no row value.
    "identity-counts": (Run(IDENTITY_COUNTS_ARGV), Run(IDENTITY_DAYS_ARGV)),
    "host-age-key": (Fact("host-age-public"), Fact("host-age-sealed")),
    "controller-release": (ControllerRelease(),),
    # ops1: the SHA-256 of appt1's drain token, the value `tenant_mail_spool_drain_token_sha256`
    # takes (`fmt_drain_token_hash`). One state word, then the hash only when the file is exactly
    # the expected shape.
    "drain-token-hash": tuple(DrainTokenHash(slug) for slug in DRAIN_TOKEN_FILES),
    # ops1: each candidate private block's name and whether a non-default route overlaps it
    # (`fmt_spool_alias_block`). The one route table is read, and no address is printed.
    "spool-alias-block": (Fact("routes"),),
    "approval-signing-key": (
        Fact("approval-signing-public"),
        Fact("broker-request-public"),
        PublicKeyFile(IMAGE_PUSH_PUBLIC_FILE),
    ),
    # A database login's check value and the database's CA certificate body. Each prints one
    # state word, then the value only in its own shape (`fmt_database_login`).
    "database-login": (Fact("database-login-verifier"), Fact("database-ca-certificate")),
    # The app host's DOCKER-USER chain read back against the isolation policy: one verdict word, the
    # variant that matched, and the counts of the policy's rules and of the other rules. No rule and
    # no error text is printed.
    "docker-user-chain": (Run(DOCKER_USER_ARGV),),
    # The demo1 egress fence read back in both families: the two policy chains, the jump to the
    # forwarding chain first in DOCKER-USER, the two jumps in INPUT, and each deny rule last.
    # Eight fixed `-S` listings (`DEMO_EGRESS_ARGVS`); only words and counts are printed.
    "demo-egress-chain": tuple(Run(argv) for argv in DEMO_EGRESS_ARGVS),
    "edge-live-colour": (Fact("edge-live-colours"),),
    # Each running container's compose service name (a closed list, else `other`) and whether its
    # root filesystem is read-only; `unreadable` when its inspect did not answer.
    "edge-rootfs-readonly": (EachContainerRootfs(),),
    # Whether a running container can reach the metadata service or another private address, and
    # whether it reaches the database (the control). One word per connect; `container_egress_ok`.
    "container-egress": (EgressProbe(),),
    # The mode, owner, group and age of each listed secret file, from its metadata alone.
    "secret-file-mode": tuple(SecretStat(path) for _slug, path in SECRET_STAT_FILES),
    "demo-export-manifest": (ExportManifest(),),
    # edge1: the loaded alert rules, the scrape jobs and the mx1 and reputation series
    # (`fmt_prometheus_series`). Loopback GETs of constant queries.
    "prometheus-series": (PrometheusSeries(),),
    # edge1: the masquerade counter of the firewall's NAT table (`fmt_edge_nat_counter`).
    "edge-nat-counter": (Run(NFT_NAT_ARGV),),
    # edge1: Grafana's health word (`fmt_grafana_health`).
    "grafana-health": (GrafanaHealth(),),
    # edget: the option word of the controller's key line (`fmt_edge_entry_key`).
    "edge-entry-key": (Fact("edge-entry-key"),),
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
        TENANT_UNIT_PROPERTY_FLAG,
    }
)
_JOURNAL_FLAGS: Final[frozenset[str]] = frozenset(
    {"--no-pager", "-o", "short-iso", JOURNAL_DEPLOY_SINCE, JOURNAL_OWNER_SINCE}
)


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
    elif isinstance(step, Commit):
        if step.path != EXPORT_COMMIT_PATH:
            raise NotReadOnly("commit-path-not-allowed")
        assert_digest_path(step.path)
    elif isinstance(step, Names):
        if step.directory not in LIST_DIRECTORIES and step.directory not in SLOT_VOLUME_DIRECTORIES:
            raise NotReadOnly("directory-not-allowed")
    elif isinstance(step, Document):
        if step.path not in DOCUMENT_PATHS:
            raise NotReadOnly("document-path-not-allowed")
    elif isinstance(step, Stat):
        if step.path not in STAT_PATHS:
            raise NotReadOnly("stat-path-not-allowed")
        assert_fact_path(step.path)
    elif isinstance(step, EachContainerRootfs):
        pass  # the format and the names are fixed in code; nothing from the step is read
    elif isinstance(step, EgressProbe):
        pass  # no input: the names, the pids and the addresses are read in code
    elif isinstance(step, EachContainer):
        if step.format not in INSPECT_FORMATS:
            raise NotReadOnly("inspect-format-not-allowed")
    elif isinstance(step, EachImage):
        if step.format not in IMAGE_REVISION_FORMATS:
            raise NotReadOnly("image-format-not-allowed")
    elif isinstance(step, SpoolQueue):
        pass  # no field: the one fixed file, opened read-only by `spool_queue_summary`
    elif isinstance(step, Fact):
        if step.name not in FACT_FILES:
            raise NotReadOnly("fact-not-on-the-list")
        for path in FACT_FILES[step.name]:
            assert_fact_path(path, step.name)
    elif isinstance(step, SecretStat):
        if step.path not in SECRET_STAT_PATHS:
            raise NotReadOnly("secret-stat-path-not-allowed")
    elif isinstance(step, DrainTokenHash):
        if step.slug not in DRAIN_TOKEN_FILES:
            raise NotReadOnly("drain-token-not-allowed")
    elif isinstance(step, PublicKeyFile):
        if step.path not in PUBLIC_KEY_FILES:
            raise NotReadOnly("public-key-path-not-allowed")
        assert_fact_path(step.path, "public-key-file")
    elif isinstance(step, ControllerRelease):
        pass
    elif isinstance(step, NamedContainers):
        if step.format not in CONFIG_IMAGE_FORMATS:
            raise NotReadOnly("inspect-format-not-allowed")
    elif isinstance(step, Pin):
        if step.path not in PIN_FILES:
            raise NotReadOnly("pin-path-not-allowed")
    elif isinstance(step, RegistryConfig):
        if step.path not in REGISTRY_CONFIG_PATHS:
            raise NotReadOnly("registry-config-path-not-allowed")
    elif isinstance(step, TenantRouterUnits):
        # No input: each router's unit is named by a uid read from the register, and its commands
        # are checked where they are built (`_tenant_router_units`).
        return
    elif isinstance(step, Answer):
        if step.slot not in SLOT_NAMES or step.colour not in COLOURS:
            raise NotReadOnly("answer-not-a-slot-and-colour-of-the-table")
    elif isinstance(step, MediaTrees | ExportManifest | TenantRouters | TenantColours | NodeEnv):
        # No input: the one format of `NodeEnv` is the constant `NODE_ENV_FORMAT`.
        return
    elif isinstance(step, CaddyConfig):
        # Fixed argument lists only (see `_assert_docker`); nothing is read from the input.
        for argv in (CADDY_INSPECT_ARGV, CADDY_PID_ARGV):
            _assert_command(argv)
        return
    elif isinstance(step, EdgeUpstreams | UptimeSamples | EdgeCertAsk | TenantScrapeUp):
        return
    elif isinstance(step, PrometheusSeries | GrafanaHealth):
        return  # no input: the addresses, the paths and the method are constants
    elif isinstance(step, DemoEdgeImage):
        # The reference is a constant; when set it must be a name@sha256 pin, as the role's is.
        if DEMO_EDGE_IMAGE and not DEMO_EDGE_PIN.fullmatch(DEMO_EDGE_IMAGE):
            raise NotReadOnly("demo-edge-image-not-a-pin")
        return
    else:
        _assert_command(step.argv)


def _assert_command(argv: Sequence[str]) -> None:
    if not argv or not argv[0].startswith("/"):
        raise NotReadOnly("a-command-starts-with-an-absolute-path")
    if tuple(argv) in PORTAL_DB_ARGVS or tuple(argv) in IDENTITY_DB_ARGVS:
        # The one `docker exec`: the fixed database read above, by exact match. Any other exec, any
        # other script, or the same script with one more word, is refused below.
        return
    if tuple(argv) == FAILED_UNITS_ARGV:
        # The one `systemctl show` of a pattern, by exact match: the failed units. A pattern in any
        # other command is still refused below.
        return
    if tuple(argv) == VOLUME_LS_ARGV:
        # The one `docker volume` command: a listing of names, in exactly this shape. Every other
        # use of the word `volume` is still refused below.
        return
    if tuple(argv) == GHOST_SERVICES_ARGV:
        # The one `docker ps` of the two compose labels, by exact match.
        return
    if tuple(argv) == NFT_NAT_ARGV:
        # The one `nft` command, by exact match: it lists the NAT table and changes nothing.
        return
    if tuple(argv) == MAIL_SPOOL_ARGV:
        # The one `docker ps` of the mail spool's compose project, by exact match.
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
    elif program in (IPTABLES, IP6TABLES):
        if tuple(argv) not in FIREWALL_LISTING_ARGVS:
            raise NotReadOnly("iptables-takes-the-closed-listing-set")
    elif program == SS:
        if tuple(args) != ("-H", "-l", "-t", "-n"):
            raise NotReadOnly("ss-takes-its-one-fixed-argument-list")
    elif program == SSHD:
        if tuple(argv) not in SSHD_ARGVS:
            raise NotReadOnly("sshd-takes-t-or-v-and-nothing-else")
    else:
        raise NotReadOnly("program-not-allowed")


def _assert_systemctl(args: Sequence[str]) -> None:
    if not args or args[0] not in _SYSTEMCTL_VERBS:
        raise NotReadOnly("systemctl-verb-not-allowed")
    for word in args[1:]:
        if word not in _SYSTEMCTL_FLAGS and not UNIT_NAME.fullmatch(word):
            raise NotReadOnly("systemctl-argument-not-allowed")
        if (
            UNIT_NAME.fullmatch(word)
            and word not in ALL_UNITS
            and not TENANT_ROUTER_UNIT_RE.fullmatch(word)
        ):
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
    elif tuple(args[:1]) == ("inspect",):
        if (DOCKER, *args) not in CADDY_INSPECT_ARGVS:
            raise NotReadOnly("docker-inspect-takes-the-caddy-argument-lists")
    else:
        raise NotReadOnly("docker-verb-not-allowed")


def _assert_journalctl(args: Sequence[str]) -> None:
    if len(args) < 4 or args[0] not in ("-u", "-t") or args[2] != "-n":
        raise NotReadOnly("journalctl-takes-u-unit-or-t-ident-then-n-n")
    selector, name, count = args[0], args[1], args[3]
    if selector == "-u" and (
        not UNIT_NAME.fullmatch(name)
        or (name not in UNITS and not TENANT_ROUTER_UNIT_RE.fullmatch(name))
    ):
        raise NotReadOnly("unit-not-on-the-list")
    if selector == "-t" and (not IDENT_NAME.fullmatch(name) or name not in IDENTS):
        raise NotReadOnly("identifier-not-on-the-list")
    rest = args[4:]
    wide = JOURNAL_ACCEPTED_GREP in rest
    if wide and (rest.count(JOURNAL_ACCEPTED_GREP) != 1 or (selector, name) != ("-u", SSH_UNIT)):
        raise NotReadOnly("the-accepted-logins-window-is-the-ssh-unit-alone")
    limit = JOURNAL_WIDE_MAX_LINES if wide else JOURNAL_MAX_LINES
    if not count.isdigit() or not 1 <= int(count) <= limit:
        raise NotReadOnly("the-line-count-is-a-number-within-its-bound")
    for word in rest:
        if word not in _JOURNAL_FLAGS and word != JOURNAL_ACCEPTED_GREP:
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


def assert_fact_path(path: str, name: str = "") -> None:
    """Refuse a named read's path that is not a clean absolute path or is named like a secret.

    The one exemption from the secret rule is the named read and the exact path of
    `FACT_PATH_EXEMPTIONS`; the path must still be clean.

    Raises:
        NotReadOnly: for a relative path, an empty, `.` or `..` component, a trailing slash, or any
            component that `SECRET_FILE_NAME` matches (the exempted read's own path apart).
    """
    if path == "/" and name == "resources":
        return  # the root filesystem, the one path with no component; no other read may name it
    parts = path.split("/")
    if parts[0] != "" or len(parts) < 2 or any(part in ("", ".", "..") for part in parts[1:]):
        raise NotReadOnly("fact-path-is-not-a-clean-absolute-path")
    if FACT_PATH_EXEMPTIONS.get(name) == path:
        return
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
# A Ghost version: major.minor.patch, the only shape the collector prints.
_VERSION_WORD: Final = r"\d{1,3}\.\d{1,3}\.\d{1,3}"
_SHA256: Final = re.compile(
    r"sha256:[0-9a-f]{64}|[0-9a-f]{64}|absent|not-regular|too-large|unreadable|none"
)
_COMMIT: Final = re.compile(r"[0-9a-f]{40}|absent|unreadable|malformed|none")
_SHORT_COMMIT: Final = re.compile(r"[0-9a-f]{12}|absent|malformed")
_INT_OR_NONE: Final = re.compile(r"\d{1,9}|none")
# A UTC time as the collector writes it (`Date.toISOString()`): millisecond precision, `Z`.
_UTC_TIME: Final = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z")
_KEY: Final = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_INDEX: Final = re.compile(r"_\d{1,3}(?=_|\Z)")
_MODE_OR_NONE: Final = re.compile(r"[0-7]{4}|none")
_REVISION: Final = re.compile(r"[0-9a-f]{40}|none")


def _enum(*words: str) -> re.Pattern[str]:
    return re.compile("|".join(re.escape(word) for word in words))


# Where the operating system's packages put unit files, and where the estate's roles put theirs.
PACKAGED_UNIT_DIRS: Final = ("/usr/lib/systemd/system", "/lib/systemd/system")
OWN_UNIT_DIR: Final = "/etc/systemd/system"
# The roles' template units, by file name: an instance can be a site's name, its file never is.
OWN_UNIT_TEMPLATES: Final = (
    "branchleft-backup-worker-first-dump@.service",
    "branchleft-compose@.service",
    "branchleft-health-router@.service",
    "branchleft-spool-path@.service",
    "branchleft-tenant-health@.service",
    "branchleft-tenants-path@.service",
)
# A packaged unit file's name: no escape, no slash, and nothing between an `@` and the suffix.
_PACKAGED_UNIT: Final = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9_.-]{0,60}@?\.(?:service|socket|timer|path|mount|target|slice|scope)"
)
_FAILED_WORD: Final = re.compile(
    rf"{_PACKAGED_UNIT.pattern}|{_enum(*UNITS, 'own-unlisted', 'no-packaged-file').pattern}"
)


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
# Where each known plan step stands in the last run: done in it, done before it (skipped), not
# applicable, the step the run stopped at, or not reached.
STEP_PLACES: Final = ("ran", "skipped", "not-applicable", "stopped", "not-reached")
OWNER_SECRET_STATES: Final = ("yes", "no", "not-running", "unreadable")
# The verbs of the app host's entry point (`STEPS` in branchleft_tenant_entry.py) and the three
# results a request line ends in. A line of any other verb or result is not counted.
ENTRY_VERBS: Final = (
    "status",
    "prefetch",
    "claim",
    "secrets",
    "stack",
    "enable",
    "key",
    "owner",
    "restack",
)
ENTRY_RESULTS: Final = ("done", "failed", "refused")
# The words an entry point line ends in after `reason=` (a refusal) or `step=` (a failed step): the
# literals of `refuse(...)` and `fail(...)` in the app host's entry program, which a test holds to
# that file. Any other word is `other`; the line's text is never printed.
ENTRY_REASON_WORDS: Final = (
    "bind-address", "claim-mismatch", "claim-missing", "claims", "claims-unreadable",
    "compose-not-accepted", "container-not-running", "enable", "enable-first", "field-colour",
    "field-environment", "field-length", "field-mail", "field-size", "field-template",
    "field-values", "frozen-setting", "image-reference", "judge-missing", "judge-refused",
    "judge-unsafe", "judge-yaml-missing", "marker", "no-free-port", "no-free-uid",
    "not-claimed-here", "owner", "path-outside-slot", "payload-keys", "payload-not-json",
    "payload-not-object", "payload-too-large", "pin-not-accepted", "program-missing", "pull",
    "register-unsafe", "request-shape", "router",
    "restart", "secrets", "secrets-file", "secrets-first", "slot", "slot-exists", "slot-register",
    "stack-read", "slug-in-use", "slug-shape", "stack-exists", "stack-first", "timeout",
    "unknown-verb", "volumes", "write",
    "age-missing", "already-deployed", "awaiting-exists", "decrypt-failed", "disk-full",
    "header-json", "header-keys", "header-short", "header-too-large", "import",
    "import-dir-unsafe", "key-in-use", "key-malformed", "key-missing", "keygen",
    "marker-other-attempt", "marker-present", "media-base", "no-awaiting-record",
    "promotion-mismatch",
    "record", "record-passed", "record-unreadable", "runner-missing", "site-address",
    "spool", "stack-missing", "stack-unreadable", "stack-user", "stop",
    "stream-long", "stream-sha256", "stream-short", "stream-total",
    "proof-digest", "proof-encoding", "proof-missing", "proof-unknown-image", "proof-verify",
    "stage-proof", "verifier-missing",
    "bad-expiry", "expired", "no-key", "sign", "sign-key-missing",
)  # fmt: skip
STOP_REASON: Final = ("step-failed", "input-changed", "none")
# The events of the controller's run history (`STEP_EVENTS` and `RUN_EVENTS` in its
# `executePorts.ts`): a line of any other event is refused, and an approval's final event is one of
# them.
RUN_STATE_STEP_EVENTS: Final = (
    "started", "complete", "not-applicable", "attempt-failed", "step-failed", "digest-mismatch",
)  # fmt: skip
RUN_STATE_RUN_EVENTS: Final = ("run-halted", "run-complete")
RUN_STATE_EVENTS: Final = (*RUN_STATE_STEP_EVENTS, *RUN_STATE_RUN_EVENTS)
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
# The tenant health routers (ansible/roles/tenant_health_router): one unit per claimed tenant, named
# by the tenant's uid; each claim's marker sits in the tenant register, beside the router's private
# bind address. The router takes only a private or loopback address (the router's own rule).
TENANT_REGISTER_DIR: Final = "/etc/branchleft/tenant-entry"
TENANT_BIND_FILE: Final = f"{TENANT_REGISTER_DIR}/bind-address"
TENANT_ROUTER_UNIT_FILE: Final = "/etc/systemd/system/branchleft-tenant-health@.service"
TENANT_ROUTER_UNIT: Final = "branchleft-tenant-health@{uid}.service"
TENANT_HEALTH_OFFSET: Final = 2
# Each colour's app port is the claim's app port plus its offset (colour a is the claim's own port).
# Copied from the vendored router, which the drift test loads and compares with these.
TENANT_COLOUR_OFFSETS: Final[Mapping[str, int]] = {"a": 0, "b": 1}
TENANT_MARKER: Final = re.compile(r"[a-z0-9][a-z0-9-]{0,62}\.json\Z")
TENANT_BIND_NETWORKS: Final[tuple[ipaddress.IPv4Network, ...]] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
)
TENANT_STATE_WORDS: Final = ("not-wired", "no-register", "no-bind", "bind-refused", "ok", "error")
TENANT_NOT_PROBED: Final = "not-probed"
# One router's unit, by the uid the register allocated (30000 to 30999, the role's own range). The
# unit name is read to match and to ask systemd; it is never printed.
TENANT_UNIT_UID: Final = re.compile(r"30[0-9]{3}")
TENANT_ROUTER_UNIT_RE: Final = re.compile(r"branchleft-tenant-health@30[0-9]{3}\.service")
TENANT_JOURNAL_LINES: Final = 60
# The reason a router's journal gives, in closed words. The exception is the Python class name
# alone (never its message), and only when it is not secret-like; a secret-like name is `redacted`.
TENANT_ERROR_CLASSES: Final = ("exit-code", "signal", "timeout", "none", "other")
TENANT_EXIT_CODE: Final = re.compile(r"Main process exited, code=(exited|killed|dumped), status=")
TENANT_EXCEPTION_NAME: Final = re.compile(r"([A-Za-z_][A-Za-z0-9_.]{0,127})(?::|\Z)")
TENANT_EXCEPTION_SUFFIX: Final = ("Error", "Exception", "Interrupt", "Exit")
# A word that looks like a secret: a secret, token, password, credential or key marker, or a long
# run with a digit in it (an identifier, a digest). Matched words print as `redacted`.
SECRET_LIKE: Final = re.compile(
    r"(?i)secret|token|passw|credential|bearer|private|api_?key|cookie|dsn|auth"
    r"|(?=[A-Za-z0-9+/_-]*\d)[A-Za-z0-9+/_-]{20,}"
)
TENANT_EXCEPTION_WORDS: Final = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]{0,63}(?:Error|Exception|Interrupt|Exit)|none|redacted|other"
)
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
# The sidecar manifest each export writes in the clear beside its archive (ghost-platform's
# services/export-bundler, the export's `out` directory under its state directory). The newest one
# by modification time is read: its tenant's name (hashed, never printed) and its media counts.
EXPORT_OUT_DIR: Final = Path("/root/export-bundler-state/out")
EXPORT_MANIFEST_SUFFIX: Final = ".manifest.json"
EXPORT_MANIFEST_LIMIT: Final = 65536
TENANT_SLUG: Final = re.compile(r"[a-z0-9-]{1,63}\Z")
OTHER: Final = "other"
# What a named read says of a file: it was read, or one word for why it was not.
READ_STATUS: Final = ("ok", "absent", "unreadable", "not-regular", "too-large")
# The required customer-stack settings of the controller's configuration, as (the name printed, the
# key in `customerStack`). The role's template writes these keys; a test holds them to it.
CUSTOMER_STACK_SETTINGS: Final[tuple[tuple[str, str], ...]] = (
    ("size", "size"),
    ("database_host", "databaseHost"),
    ("database_port", "databasePort"),
    ("s3_region", "s3Region"),
    ("s3_endpoint", "s3Endpoint"),
)
PARSE: Final = ("ok", "unreadable")
PATH_KIND: Final = ("file", "dir", "link", OTHER, "none")
# A default route's gateway, by kind of address: never the address.
GATEWAY_CLASS: Final = ("onlink", "private", "public", "loopback", "link-local", OTHER)
PROTECT_SYSTEM: Final = ("yes", "full", "strict", "no", OTHER)
# The controller's register entry for the test tenant keeps this slot (its `appHostSlot`).
DEMO_TENANT_SLOT: Final = "demo-tenant"
# What a run-history approval's tenant is called: the public slug when it is the test tenant (the
# register entry that keeps `DEMO_TENANT_SLOT`), else one word. `none` is an approval with no step
# line, `mixed` one whose step keys name more than one tenant, `unknown` a tenant the register does
# not show or a register that could not be read. No other tenant datum is ever printed.
RUN_STATE_TENANTS: Final = (DEMO_TENANT_SLOT, OTHER, "unknown", "mixed", "none")
# A run-history line is one JSON object; its identifiers must be of the controller's own shapes.
RUN_STATE_ID: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
RUN_STATE_AT: Final = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.[0-9]{1,9})?Z\Z", re.ASCII
)
# The controller caps a reason at 200 characters; a longer one is not its own line.
RUN_STATE_REASON_LIMIT: Final = 1000

# The key exchange names a look may print, and nothing else: a name outside this list is counted and
# printed as `other`. The hybrids are the post-quantum ones; `KEX_CURVE25519` are the classical
# exchanges nearly every client offers, so a client without a hybrid still connects.
KEX_HYBRIDS: Final[tuple[str, ...]] = (
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
)
KEX_CURVE25519: Final[tuple[str, ...]] = ("curve25519-sha256", "curve25519-sha256@libssh.org")
KEX_NAMES: Final[tuple[str, ...]] = (
    *KEX_HYBRIDS,
    *KEX_CURVE25519,
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group1-sha1",
)
_KEX_ONE: Final = "(?:" + "|".join(re.escape(name) for name in (*KEX_NAMES, OTHER)) + ")"
_KEX_LIST: Final = re.compile(f"{_KEX_ONE}(?:,{_KEX_ONE}){{0,31}}")

# What `journal-ssh-keys` may print of a login, and nothing else. A test holds each table equal to
# the repository's own copy (the second hop's owner variables and the roles' account names), so a
# rotated key or a moved host makes that test fail, and the look never says `other` by surprise.
# A key is named by the SHA256 fingerprint of its public half; a fingerprint outside the table is
# printed as it is (a hash of a public key) under the label `other`.
CONTROLLER_FINGERPRINT: Final = "SHA256:Lm48k5iloLSnPjuaSFRxmNr/fmHTi59fVmWQ1sqlVoI"
KEY_LABELS: Final[Mapping[str, str]] = {
    CONTROLLER_FINGERPRINT: "controller",
    "SHA256:MDIsZuEy3wpzqeeRSwksfA82kcNUyryjj0S6AjGr4gQ": "ci",
}
KEY_LABEL_WORDS: Final[tuple[str, ...]] = ("controller", "ci", OTHER)
# The source address the tenants hosts see for a login that came through the second hop. Any other
# source is printed as its kind (`private`, `loopback`, `public`, `link-local`), never as an
# address.
KEY_SOURCES: Final[Mapping[str, str]] = {"10.20.1.210": "edget"}
KEY_SOURCE_WORDS: Final[tuple[str, ...]] = (
    "edget",
    "private",
    "loopback",
    "public",
    "link-local",
    OTHER,
)
# The accounts a login may be printed as. The jump account is not here: its name is held out of
# this public repository, and a login as it prints `other`.
KEY_ACCOUNTS: Final[tuple[str, ...]] = (
    "tenant-entry",
    "tenantdb",
    "ansible-look",
    "ansible-ci",
    "dbtunnel",
    "root",
)
_FINGERPRINT: Final = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
# The destinations the controller's line in the jump key file may permit, each printed as the name
# of its host and port. A destination outside the table is printed as `other`, never as it is. A
# test holds the table equal to the two jump hosts' owner variables.
PERMITOPEN_TARGETS: Final[Mapping[str, str]] = {
    "94.130.108.53:22": "edget:22",
    "10.20.1.201:22": "appt1:22",
    "10.20.1.200:22": "dbt1:22",
    "10.20.1.202:22": "micros1:22",
}
PERMITOPEN_WORDS: Final[tuple[str, ...]] = (*PERMITOPEN_TARGETS.values(), OTHER)
JUMP_KEY_STATES: Final[tuple[str, ...]] = (
    "ok", "absent", "unreadable", "not-regular", "too-large",
)  # fmt: skip
READABLE_UNREADABLE: Final = "unreadable"
_READABLE: Final = re.compile(rf"\d{{1,9}}|{READABLE_UNREADABLE}")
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


_HEALTH_RUN_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "journal_health_runs": _INT,
    "journal_health_last_run": _TS,
    "journal_health_idle_runs": _INT,
    "journal_health_last_idle_run": _TS,
    "journal_health_last_recorded": _INT,
    "journal_health_last_unknown": _INT,
    "journal_health_last_left_out": _INT,
    "journal_health_last_failed": _INT,
    "journal_health_tenants_recorded": _INT,
    "journal_health_versions_tenants": _INT,
    "journal_health_versions_match_true": _INT,
    "journal_health_versions_match_false": _INT,
    "journal_health_versions_unrecognised": _INT,
    "journal_health_version_#": re.compile(_VERSION_WORD),
}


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
_EXPORT_COMMIT_SCHEMA: Final = {EXPORT_COMMIT_FIELD: _COMMIT}
_OWNER_PREFIXES: Final = (
    "counter_volume",
    "counter_file",
    "run_branchleft_dir",
    "state_root",
    "sudoers_edge_entry",
    "sudoers_ansible_ci",
    "sudoers_ansible_look",
    "sudoers_branchleft_slot",
    "pull_trigger_config",
)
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
# The newest export's manifest against the served tree of its tenant's content volume.
_EXPORT_MANIFEST_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "export_manifest_status": _enum(
        "ok",
        "absent",
        "unreadable",
        "not-regular",
        "too-large",
        "malformed",
        "no-media",
        "no-breakdown",
        "other",
    ),
    "export_manifest_tenant": re.compile(r"[0-9a-f]{12}"),
    "export_manifest_tree_files": _INT,
    "export_manifest_carried": _INT,
    "export_manifest_served_status": _enum("ok", "absent"),
    "export_manifest_served_files": _INT,
    "export_manifest_served_capped": _BOOL,
    "export_manifest_left_out": _INT,
    "export_manifest_carried_agree": _enum("yes", "no"),
    "export_manifest_agree": _enum("yes", "no"),
}
# Each slot's colour units and its router: load, active and sub state; a colour's health answer.
_TENANT_ROUTER_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "tenant_routers_wired": _enum("yes", "no"),
    "tenant_routers_state": _enum(*TENANT_STATE_WORDS),
    "tenant_routers_claims": _INT,
    "tenant_routers_active": _INT,
    "tenant_routers_absent": _INT,
    "tenant_routers_healthy": _INT,
    "tenant_routers_red": _INT,
    "tenant_routers_colour_a_answering": _INT,
    "tenant_routers_colour_b_answering": _INT,
    "tenant_routers_no_colour_refused": _BOOL,
}
_MAIL_COLLECTOR_STATE_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "mail_collector_state_status": _enum(
        "ok", "absent", "unreadable", "not-regular", "too-large", "malformed"
    ),
    "mail_collector_decision": _enum(*MAIL_COLLECTOR_DECISIONS),
    "mail_collector_reason": _enum(*MAIL_COLLECTOR_REASONS),
}
_MAIL_COLLECTOR_LAST_DRAIN_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "mail_collector_last_drain_status": _enum(
        "ok", "absent", "unreadable", "not-regular", "too-large", "malformed"
    ),
    "mail_collector_last_drain_at": _UTC_TIME,
}
_MAIL_SPOOL_RUNNING_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "mail_spool_running": _enum(*_SPOOL_RUNNING_WORDS, "absent", "unreadable", "unknown"),
}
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
# A stack container's reference as the image is named: the repository on the closed list, an
# optional tag, and the digest. `other` for any reference outside the list; `none` when not running.
_PORTAL_IMAGE: Final = re.compile(
    "(?:" + "|".join(re.escape(repo) for repo in PORTAL_IMAGE_REPOSITORIES) + ")"
    r"(?::[A-Za-z0-9._-]{1,128})?@sha256:[0-9a-f]{64}|other|none"
)
_PORTAL_STACK_SCHEMA: Final = {
    "portal_stack_other_containers": _INT,
    "portal_stack_pin": re.compile(
        r"sha256:[0-9a-f]{64}|absent|unreadable|not-regular|too-large|malformed"
    ),
    **{f"portal_stack_{service}_running": _BOOL for service in PORTAL_STACK_CONTAINERS},
    **{f"portal_stack_{service}_digest": _STACK_DIGEST for service in PORTAL_STACK_CONTAINERS},
    **{f"portal_stack_{service}_image": _PORTAL_IMAGE for service in PORTAL_STACK_CONTAINERS},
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
# The controller's run history (`run-state.jsonl`), by approval in the order each first appears and
# never by id: how the file read, the counts of its lines, and for each of the last `MAX_RUNS`
# approvals its final event, its tenant (the public test slug or one word), its step counts, its
# last failure as a word and the time of its last line. No id, key, digest or reason is printed.
# A controller step's state in a run's history, as one word: the last event its key has there.
# `absent` is a step the run never reached; `unreadable` is a history that was not read.
STEP_STATES: Final = (
    "complete", "not-applicable", "failed", "digest-mismatch", "started", "absent", "unreadable",
)  # fmt: skip
_STEP_STATE_OF: Final[Mapping[str, str]] = {
    "complete": "complete",
    "not-applicable": "not-applicable",
    "step-failed": "failed",
    "digest-mismatch": "digest-mismatch",
    "started": "started",
    "attempt-failed": "started",
}
# A count, or the word `unreadable` for a read that failed (never a zero for it).
_COUNT_OR_UNREADABLE: Final = re.compile(r"\d{1,9}|unreadable")
_COUNT_OR_BEYOND_OR_UNREADABLE: Final = re.compile(r"\d{1,9}|beyond-reach|unreadable")
_TS_OR_UNREADABLE: Final = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z|none|unreadable")
_RUN_STATE_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "run_state_status": _enum(*READ_STATUS),
    "run_state_lines": _INT,
    "run_state_lines_refused": _INT,
    "run_state_approvals": _INT,
    "run_state_approvals_run_complete": _INT,
    "run_state_approvals_run_halted": _INT,
    "run_state_first_record": _TS,
    "run_state_last_record": _TS,
    "run_state_#_final": _enum(*RUN_STATE_EVENTS),
    "run_state_#_tenant": _enum(*RUN_STATE_TENANTS),
    "run_state_#_steps_complete": _INT,
    "run_state_#_steps_not_applicable": _INT,
    "run_state_#_steps_failed": _INT,
    "run_state_#_attempts_failed": _INT,
    "run_state_#_digest_mismatches": _INT,
    "run_state_#_run_complete_records": _INT,
    "run_state_#_last_failure": _enum(*_CONTROLLER_FAILURE_WORDS, "none"),
    "run_state_#_last_record": _TS,
    # The state of each controller step in the demo tenant's latest run (the last event its key has
    # in that run's history), by the closed list of step names.
    **{f"run_state_step_{_slug(step)}": _enum(*STEP_STATES) for step in CONTROLLER_STEPS},
    "controller_secret_shaped_state": _COUNT_OR_UNREADABLE,
}

_PORTAL_DATABASE_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "database_status": _enum("read", "unreadable"),
    "database_migrations_applied": _INT,
    "database_migrations_last_applied": _TS,
    "database_approval_table": _BOOL,
    "database_controller_role": _BOOL,
    "database_controller_login": _BOOL,
}

_UTC_TIME_OR_NONE: Final = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z|none")
_PORTAL_DB_LOOK_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "portal_db_look_status": _enum("read", "unreadable"),
    "portal_db_look_migrations": _INT,
    "portal_db_look_last_migration": _UTC_TIME_OR_NONE,
    "portal_db_look_approval_table": _BOOL,
}

_PORTAL_BILLING_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "portal_billing_status": _enum("read", "unreadable"),
    "portal_billing_migration_recorded": _BOOL,
    "portal_billing_rows": _INT,
    "portal_cleanup_would_act": _enum("none", "some", "unreadable"),
}

_PORTAL_DOCUMENTS_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "portal_documents_status": _enum("read", "unreadable"),
    "portal_document_versions_published": _INT,
    "portal_documents_tenants_accepted": _INT,
}

# `grant_#` is positional: `portal_controller_grant_1` is one of the held (table, privilege) pairs.
_PORTAL_CONTROLLER_GRANTS_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "portal_controller_grants_status": _enum("read", "unreadable"),
    "portal_controller_grant_#": _enum(*GRANT_PAIRS),
    "portal_controller_grants_count": _INT,
    "portal_controller_move_approval_columns": _INT,
    "portal_controller_move_approval_unexpected_columns": _INT,
    "portal_controller_grants_within_expected": _BOOL,
}

_PORTAL_TRIAL_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "portal_trials_status": _enum("read", "unreadable"),
    **{f"portal_trials_{state.lower()}": _INT for state in DEMO_STATES},
    "portal_trials_other_state": _INT,
}
_EDGE_CERT_WORDS: Final = ("200", "400", "403", "429", "other", "unreachable")
_EDGE_CERT_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "edget_cert_check_served": _enum(
        *_EDGE_CERT_WORDS, "no-served-name", "no-descriptor-dir", "unreadable"
    ),
    "edget_cert_check_unserved": _enum(*_EDGE_CERT_WORDS, "unreadable"),
}
_PORTAL_PLACEMENT_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "portal_placement_status": _enum("read", "unreadable"),
    "portal_placement_tenants_allocated": _INT,
    "portal_placement_tenants_complete": _INT,
    "portal_placement_allocated_complete": _BOOL,
    "portal_placement_hosts": _INT,
    "portal_placement_history_rows": _INT,
    "portal_placement_ring_slot0": _INT,
    "portal_placement_ring_demos": _INT,
    "portal_placement_ring_entry": _INT,
    "portal_placement_ring_professional": _INT,
}

_PORTAL_SETTINGS_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "portal_settings_status": _enum("read", "unreadable"),
    "portal_settings_migration_recorded": _BOOL,
    "portal_settings_columns_present": _INT,
    "portal_history_table": _BOOL,
    "portal_history_status": _enum("read", "absent", "unreadable"),
    "portal_history_rows": _INT,
    "portal_tenant_role": _BOOL,
    "portal_tenant_history_update": _BOOL,
    "portal_tenant_history_delete": _BOOL,
}

_IDENTITY_COUNTS_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "identity_counts_status": _enum("read", "unreadable"),
    "identity_orgs_made": _INT,
    "identity_orgs_removed": _INT,
    "identity_orgs_last_made": _UTC_TIME_OR_NONE,
    "identity_people_made": _INT,
    "identity_people_and_machines_removed": _INT,
    "identity_people_last_made": _UTC_TIME_OR_NONE,
    "identity_machines_made": _INT,
    "identity_orgs_made_by_form": _INT,
    "identity_people_made_by_form": _INT,
    "identity_form_last_made": _UTC_TIME_OR_NONE,
    "identity_day_#": _IDENTITY_DAY,
}

_BACKUP_STATUS_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "backup_metrics_status": _enum(*READ_STATUS),
    "backup_shipped_offsite_last": _TS,
    "backup_shipped_offsite_age_hours": _INT,
    "backup_verified_on_host_last": _TS,
    "backup_shipped_offsite_sha256": _SHA256,
    "backup_failure_status": _enum(*READ_STATUS),
    "backup_failure_last": _TS,
    "backup_failed_after_last_ship": _BOOL,
}

_EDGET_CADDY_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "edget_caddy_state": _enum("read", "absent", "not-regular", "unreadable", "too-large"),
    "edget_caddy_sites": _INT,
    "edget_caddy_upstreams": _INT,
    "edget_caddy_upstreams_reachable": _INT,
    "edget_caddy_upstreams_unreachable": _INT,
    "edget_caddy_upstreams_unparsed": _INT,
    "edget_caddy_upstreams_unlisted": _INT,
    "edget_caddy_upstream_#_reachable": _enum("yes", "no"),
    "edget_caddy_upstream_#_tcp": _enum(
        "open", "refused", "timeout", "error", "skipped", "not-ipv4", "not-private", "unparsed"
    ),
}

_UPTIME_INDEPENDENT_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "uptime_independent_state": _enum("read", "absent", "unreadable"),
    "uptime_independent_samples_24h": _INT,
    "uptime_independent_endpoints": _INT,
    "uptime_independent_newest": _TS,
}

_ROOTFS_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "rootfs_state": _enum("read", "unreadable"),
    "rootfs_containers": _INT,
    "rootfs_omitted": _INT,
    "rootfs_#_service": _enum(*EDGE_SERVICES, OTHER, "none"),
    "rootfs_#_readonly": _enum("true", "false", "unreadable"),
}

_SPOOL_QUEUE_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "mail_spool_state": _enum("ok", "absent", "unreadable", "not-regular"),
    "mail_spool_pending": _INT,
    "mail_spool_held": _INT,
    "mail_spool_sent": _INT,
    "mail_spool_delivered": _INT,
    "mail_spool_failed": _INT,
    "mail_spool_suppressed": _INT,
    "mail_spool_other": _INT,
    "mail_spool_newest_batch_minutes": _INT_OR_NONE,
    "mail_spool_oldest_undrained_hours": _INT_OR_NONE,
}
_STATUS_UPTIME_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "status_uptime_state": _enum(*READ_STATUS, "malformed"),
    "status_uptime_generated": _TS,
    "status_uptime_window_days": _INT,
    "status_uptime_endpoints": _INT,
    "status_uptime_min_samples": _INT,
    "status_uptime_min_uptime_percent": re.compile(r"\d{1,3}\.\d{4}"),
    "status_uptime_max_uptime_percent": re.compile(r"\d{1,3}\.\d{4}"),
    "status_uptime_min_coverage_percent": re.compile(r"\d{1,3}\.\d{2}"),
}

_SIGNIN_SETTINGS_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "signin_settings_status": _enum(*READ_STATUS, "malformed"),
    "signin_settings_prospect_org": _BOOL,
    "signin_settings_prospect_client": _BOOL,
    "signin_settings_tenants": _INT,
}

# The outcome words the identity step writes, and the kinds it names. Any other word prints
# `unknown`, and any kind outside RUN_KINDS sets `signin_run_kind_other`.
RUN_OUTCOME_WORDS: Final = (
    "running", "clean", "hostname", "token", "drift", "failed", "tenants", "restart", "other",
)  # fmt: skip
RUN_KINDS: Final = (
    "organisation", "project", "role", "application", "grant", "smtp", "user", "text", "policy",
    "restriction",
)  # fmt: skip
_EXIT_OR_NONE: Final = re.compile(r"25[0-5]|2[0-4]\d|1\d\d|\d{1,2}|none")
_IDENTITY_OUTCOME_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "signin_run_status": _enum(*READ_STATUS, "malformed"),
    "signin_run_outcome": _enum(*RUN_OUTCOME_WORDS, "unknown"),
    "signin_run_exit": _EXIT_OR_NONE,
    **{f"signin_run_kind_{kind}": _BOOL for kind in (*RUN_KINDS, "other")},
}
# The kinds of object the identity check names, and the word printed for each: `none`, `create`,
# `differs`, or `both`. Any kind outside the list is counted under `other` and never printed.
IDENTITY_KINDS: Final = RUN_KINDS
IDENTITY_FOUND: Final = ("none", "create", "differs", "both")
_IDENTITY_CHECK_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "signin_check_status": _enum(*READ_STATUS, "malformed"),
    "signin_check_exit": re.compile(r"25[0-5]|2[0-4]\d|1\d\d|\d{1,2}"),
    **{f"signin_check_{kind}": _enum(*IDENTITY_FOUND) for kind in (*IDENTITY_KINDS, "other")},
}

_MIB_OR_ABSENT: Final = re.compile(r"\d{1,9}|absent")
# An age public key, classic (`age1` and 58 bech32 characters) or post-quantum hybrid (`age1pq1`
# and 1952 bech32 characters, a 1959-character line in all).
_AGE_PUBLIC_KEY: Final = re.compile(
    r"age1(?:pq1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{1952}|[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58})"
)
# An OpenSSH ed25519 public key line: the type and the 68-character base64 blob, nothing after it.
_SSH_ED25519_PUBLIC_KEY: Final = re.compile(r"ssh-ed25519 [A-Za-z0-9+/]{68}")
# The demo lifecycle worker's request-signing public half: 64 lower-case hex digits.
_BROKER_REQUEST_PUBLIC_KEY: Final = re.compile(r"[0-9a-f]{64}")
# The image-only public half: the same 64 lower-case hex digits, printed only as that exact key.
_IMAGE_PUSH_PUBLIC_KEY: Final = re.compile(r"[0-9a-f]{64}")
_CONTROLLER_DIGEST: Final = re.compile(r"[0-9a-f]{64}")
_CONTROLLER_RELEASE_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "controller_release": re.compile(r"sha256:[0-9a-f]{12}|absent|unreadable|not-a-link|malformed"),
}
_APPROVAL_SIGNING_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "approval_signing_public_status": _enum(
        "ok", "absent", "unreadable", "not-regular", "too-large", "malformed"
    ),
    "approval_signing_public_key": _SSH_ED25519_PUBLIC_KEY,
    "broker_request_public_status": _enum(
        "ok", "absent", "unreadable", "not-regular", "too-large", "malformed"
    ),
    "broker_request_public_key": _BROKER_REQUEST_PUBLIC_KEY,
    "image_push_public_status": _enum(
        "ok",
        "absent",
        "unreadable",
        "not-regular",
        "too-large",
        "wrong-access",
        "malformed",
    ),
    "image_push_public_key": _IMAGE_PUSH_PUBLIC_KEY,
}
# A database login's check value: `$A$005$`, a 20-character salt and a 43-character digest, all in
# the crypt alphabet. Printed only as that whole line.
_DATABASE_VERIFIER: Final = re.compile(r"\$A\$005\$[./0-9A-Za-z]{20}[./0-9A-Za-z]{43}")
# A certificate's base64 body on one line: a DER sequence (`MII`), 400 to 8192 characters.
_DATABASE_CA_BODY: Final = re.compile(r"MII[A-Za-z0-9+/=]{397,8189}")
_DATABASE_STATUS: Final = _enum(
    "ok", "absent", "unreadable", "not-regular", "too-large", "malformed"
)
_DATABASE_LOGIN_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "database_login_verifier_status": _DATABASE_STATUS,
    "database_login_verifier": _DATABASE_VERIFIER,
    "database_ca_certificate_status": _DATABASE_STATUS,
    "database_ca_certificate": _DATABASE_CA_BODY,
}
# A sealed value's name, its state and what is at its destination: the closed words the role writes.
_SEALED_NAME: Final = r"[a-z][a-z0-9-]{0,62}"
SEALED_STATES: Final = ("ok", "not-opened", "wrong-access", "empty", "blank")
SEALED_DISPOSITIONS: Final = ("new", "kept", "none")
_SEALED_REFUSED_ITEM: Final = (
    rf"{_SEALED_NAME}=(?:not-opened|wrong-access|empty|blank)/(?:kept|none)"
)
_TENANT_SCRAPE_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "tenant_scrape_public_status": _enum("ok", "absent", "unreadable", "not-regular", "too-large"),
    "tenant_scrape_public_key": _SSH_ED25519_PUBLIC_KEY,
}
_TENANT_SCRAPE_UP_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    f"tenant_scrape_up_{field}": _enum(*TENANT_SCRAPE_WORDS) for _host, field in TENANT_SCRAPE_HOSTS
}
_HOST_AGE_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "host_age_public_status": _enum(
        "ok", "absent", "unreadable", "not-regular", "too-large", "malformed"
    ),
    "host_age_public_key": _AGE_PUBLIC_KEY,
    "sealed_status": _enum("ok", "absent", "unreadable", "not-regular", "too-large", "malformed"),
    "sealed_ok_count": _INT,
    "sealed_refused_count": _INT,
    "sealed_refused": re.compile(rf"none|{_SEALED_REFUSED_ITEM}(?:,{_SEALED_REFUSED_ITEM})*"),
}
# Each listed secret file: its state, then (when present) its mode, owner and group ids, and its age
# in whole days. Never its name beyond the fixed slug, never its text.
_SECRET_STAT_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    field: pattern
    for slug, _path in SECRET_STAT_FILES
    for field, pattern in (
        (f"secret_{slug}_state", _enum("present", "absent", "not-regular", "unreadable")),
        (f"secret_{slug}_mode", _MODE),
        (f"secret_{slug}_owner", _INT),
        (f"secret_{slug}_group", _INT),
        (f"secret_{slug}_age_days", _INT),
    )
}
_EDGE_COUNT: Final = re.compile(r"\d{1,3}")
_EDGE_PORT: Final = re.compile(r"40\d{3}")
# One line of the live-colours file: a tenant name, its live colour, the port routes.map sends it
# to, and the live colour's own port. The name is only ever hashed (`fmt_edge_live_colour`).
_EDGE_LIVE_LINE: Final = re.compile(
    r"(?P<host>[a-z0-9.-]{1,253}) (?P<colour>[ab]) (?P<routed>40\d{3}) (?P<live>40\d{3})"
)
# A check's per-tenant fields are numbered (`edge_live_1_hash`, ...); the schema holds each once.
_EDGE_LIVE_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    "edge_live_status": _enum(
        "ok", "absent", "unreadable", "not-regular", "too-large", "malformed", "too-many"
    ),
    "edge_live_tenants": _EDGE_COUNT,
    "edge_live_agree": _EDGE_COUNT,
    "edge_live_#_hash": re.compile(r"[0-9a-f]{12}"),
    "edge_live_#_colour": _enum("a", "b"),
    "edge_live_#_port": _EDGE_PORT,
    "edge_live_#_live_port": _EDGE_PORT,
    "edge_live_#_agree": _enum("yes", "no"),
}
_RESOURCES_SCHEMA: Final[Mapping[str, re.Pattern[str]]] = {
    name: _MIB_OR_ABSENT
    for name in (
        "mem_total_mib",
        "mem_available_mib",
        "swap_total_mib",
        "swap_free_mib",
        "disk_root_total_mib",
        "disk_root_free_mib",
        "disk_var_backups_total_mib",
        "disk_var_backups_free_mib",
        "disk_var_lib_docker_total_mib",
        "disk_var_lib_docker_free_mib",
    )
}

# The deploy wrapper's refusals, as the journal holds them: `'<stack>': refused: <error>`. The
# message is never printed; it is read as one closed word, the first pattern that finds it. There
# is one pattern per distinct message the wrapper can raise (every `DeployError` in
# hetzner/provision/branchleft_deploy.py), and a message that is the same text at two raise sites
# shares its word (`login_needed`). A wrapper that only adds a prefix to another's message
# (`service 'x': ...`) carries the inner message's word. `other` is any text none matches.
# `test_deploy_refusal_words` takes every raise site's own text from the wrapper's source and
# holds each to a word, so a new raise without a pattern fails.
DEPLOY_REFUSAL_WORDS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("stack_name", re.compile(r"invalid stack name:")),
    ("image_ref", re.compile(r"must be digest-pinned")),
    ("signer", re.compile(r"register signer is not owner/repo")),
    ("offline_refused", re.compile(r"cannot verify \S+ offline:")),
    ("login_needed", re.compile(r"needs GitHub credentials this host does not hold")),
    ("offline_not_attested", re.compile(r"is not attested by \S+ on \S+ in the staged bundle")),
    ("unregistered_image", re.compile(r"is not a registered image and stack")),
    # The gh (offline) and the verifier (online) messages differ only by the path they name.
    ("verifier_unrunnable", re.compile(r"could not run \S+ \(")),
    ("registry_refused", re.compile(r"the registry refused to serve")),
    ("not_attested", re.compile(r"is not attested by \S+ on \S+; refusing")),
    ("lock_timeout", re.compile(r"could not acquire the deploy lock")),
    ("no_compose_file", re.compile(r"no compose file at")),
    ("image_fail_open", re.compile(r"reaches for IMAGE in a form that survives an empty")),
    ("image_unresolved", re.compile(r"does not resolve its image from")),
    ("compose_unrunnable", re.compile(r"could not run `docker compose config`")),
    ("compose_config_failed", re.compile(r"`docker compose config` failed in")),
    ("compose_not_json", re.compile(r"did not print a JSON object")),
    ("compose_top_level_key", re.compile(r"has a top-level `")),
    ("compose_no_services", re.compile(r"has no services; refusing")),
    ("compose_service_shape", re.compile(r"is not a mapping in the Compose model")),
    ("compose_service_runs_other", re.compile(r"so what it runs is not an image this program")),
    ("compose_image_mount", re.compile(r"mounts an image \(`type: image`\)")),
    ("compose_no_image", re.compile(r"names no `image:` in the Compose model")),
    ("compose_interpolated", re.compile(r"is interpolated, and only")),
    ("no_pin_service", re.compile(r"takes its image from the pin")),
    ("no_health_signal", re.compile(r"has no health signal for:")),
    ("no_previous_pin", re.compile(r"and there was no previous pin")),
    ("pin_status_unknown", re.compile(r"whether the newly pinned image itself came up")),
    ("pin_kept_image_up", re.compile(r"a container running the newly pinned")),
    ("rollback_failed", re.compile(r"AND the rollback to")),
    ("rolled_back", re.compile(r"failed; rolled back to")),
    ("nextcloud_stack", re.compile(r"is Nextcloud's compose project")),
    ("env_unreadable", re.compile(r"could not read \S+ \(\w+\), so the project")),
    ("compose_variable", re.compile(r"which can point the unit's")),
    ("nextcloud_model", re.compile(r"a Nextcloud project or volume")),
    ("slot_too_long", re.compile(r"exceeds \S+ bytes; expected one")),
    ("slot_empty", re.compile(r"no image reference on stdin")),
    ("slot_lines", re.compile(r"expected exactly one line on stdin")),
    ("third_party_row", re.compile(r"refusing a third-party image")),
    ("reference_not_canonical", re.compile(r"reference-not-canonical:")),
    ("no_record", re.compile(r"no-record:")),
    ("record_unreadable", re.compile(r"record-unreadable:")),
    ("record_other_digest", re.compile(r"record-other-digest:")),
    ("record_failed", re.compile(r"record-failed:")),
)
DEPLOY_REFUSAL_CLASSES: Final[tuple[str, ...]] = tuple(word for word, _ in DEPLOY_REFUSAL_WORDS)
# The stack a refusal names is printed only when it is a platform stack in this closed list; any
# other name (on app hosts it is a tenant's slug, which must never reach the public log) is `other`.
PLATFORM_STACKS: Final[frozenset[str]] = frozenset(
    {
        "control-plane",
        "db",
        "dbt1",
        "edge",
        "mail-spool",
        "mail-spool-for-all-tenant-sites",
        "monitoring",
        "nextcloud1",
        "publicpress-website",
        "sweego-receiver",
        "website",
    }
)
_DEPLOY_STACK_FIELD: Final = re.compile(
    "|".join(re.escape(name) for name in sorted(PLATFORM_STACKS)) + "|other"
)
# One journal message of the wrapper: the host, the tag, the stack as Python's repr writes it, then
# `refused:`. A line that is not this shape is not a refusal and is not counted as one.
_DEPLOY_REFUSED: Final = re.compile(
    r"\S+ branchleft-deploy(?:\[\d+\])?: (?P<stack>'[^']*'|\"[^\"]*\"): refused: (?P<error>.*)\Z"
)


def deploy_refusal_word(error: str) -> str:
    """The closed word for a refusal's message, or `other` when no pattern matches it."""
    return next((word for word, pattern in DEPLOY_REFUSAL_WORDS if pattern.search(error)), OTHER)


_CADDY_DIGEST: Final = re.compile(r"[0-9a-f]{64}|absent|unreadable|too-large|none")
_CADDY_IMAGE: Final = re.compile(r"sha256:[0-9a-f]{64}|none")
_SHA_HEX: Final = re.compile(r"[0-9a-f]{64}")

_STAT_DIGEST: Final = re.compile(r"[0-9a-f]{64}|dir|too-large|unreadable|none")
_STAT_NAME: Final = _enum(*STAT_OWNER_NAMES, "unknown", OTHER, "none")


def _stat_schema(prefix: str) -> dict[str, re.Pattern[str]]:
    return {
        f"{prefix}_state": _enum("present", "absent", "unreadable"),
        f"{prefix}_kind": _enum(*PATH_KIND),
        f"{prefix}_mode": _MODE_OR_NONE,
        f"{prefix}_owner": _STAT_NAME,
        f"{prefix}_group": _STAT_NAME,
        f"{prefix}_sha256": _STAT_DIGEST,
    }


_EGRESS_WORD: Final = _enum(
    "connected",
    "refused_or_dropped refused",
    "refused_or_dropped timeout",
    "not_tried no-namespace",
    "not_tried tool-missing",
    "not_tried unreached",
    "not_tried child-failed",
    "not_tried no-metadata-address",
    "not_tried no-private-address",
    "not_tried no-private-listener",
    "not_tried no-database-address",
    "not_applicable network-none",
    "not_applicable not-ghost",
)

SCHEMAS: Final[Mapping[str, Schema]] = {
    "container-egress": _schema(
        {
            "egress_listing_exit": _INT,
            "containers_probed": _INT,
            "containers_omitted": _INT,
            "container_egress_ok": _enum("yes", "no", "unknown"),
            "container_#_metadata": _EGRESS_WORD,
            "container_#_private": _EGRESS_WORD,
            "container_#_database": _EGRESS_WORD,
        }
    ),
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
            "health_report_last_word": _enum(
                "green", "red", "known-red", "none", "absent", "malformed"
            ),
            "health_report_last_count": _INT_OR_NONE,
            "health_report_last_commit": _SHORT_COMMIT,
        },
        _DIGEST_SCHEMA,
        _DEMO_EDGE_SCHEMA,
        _MEDIA_SCHEMA,
    ),
    "units": _schema(
        {key: _enum(*UNIT_ACTIVE, "unknown") for key in _unit_keys("active")},
        {"failed_unit_#": _enum(*UNITS, OTHER)},
        {
            "failed_#_unit": _FAILED_WORD,
            "failed_#_since": _TS,
            "failed_#_result": _enum(*UNIT_RESULT, "none", OTHER),
            "failed_#_exit_status": _INT_OR_NONE,
            "failed_show_exit": _INT,
        },
        {f"unit_{_slug(unit)}_next": _TS for unit in UNITS if unit.endswith(".timer")},
        {
            "failed_units": _INT,
            "failed_units_exit": _INT,
            "timers_listed": _INT,
            "timers_exit": _INT,
        },
    ),
    "tenant-routers": _schema(
        {
            "tenant_routers_units": _INT,
            "tenant_router_#_active": _enum(*UNIT_ACTIVE, "unknown"),
            "tenant_router_#_sub": _enum(*UNIT_SUB, OTHER),
            "tenant_router_#_result": _enum(*UNIT_RESULT, OTHER),
            "tenant_router_#_restarts": _INT_OR_NONE,
            "tenant_router_#_exec_status": _INT_OR_NONE,
            "tenant_router_#_error_class": _enum(*TENANT_ERROR_CLASSES),
            "tenant_router_#_exception": TENANT_EXCEPTION_WORDS,
        }
    ),
    "docker-user-chain": _schema(
        {
            "docker_user_listing_exit": _INT,
            "docker_user_chain": _enum(*DOCKER_USER_VERDICTS),
            "docker_user_variant": _enum(*DOCKER_USER_VARIANTS, "none"),
            "docker_user_policy_rules": _INT,
            "docker_user_foreign_rules": _INT,
        }
    ),
    "demo-egress-chain": _schema(
        {
            "demo_egress_fence": _enum("installed", "not-installed", "incomplete", "cannot-check"),
        },
        {f"demo_egress_{f}_listing_exit": _INT for f in DEMO_FAMILY_WORDS},
        {f"demo_egress_{f}_chain": _enum("present", "absent") for f in DEMO_FAMILY_WORDS},
        {f"demo_input_{f}_chain": _enum("present", "absent") for f in DEMO_FAMILY_WORDS},
        {f"demo_egress_{f}_jump_first": _enum("yes", "no") for f in DEMO_FAMILY_WORDS},
        {f"demo_input_{f}_jumps": _enum("0", "1", "2") for f in DEMO_FAMILY_WORDS},
        {f"demo_egress_{f}_rules": _INT for f in DEMO_FAMILY_WORDS},
        {f"demo_input_{f}_rules": _INT for f in DEMO_FAMILY_WORDS},
        {f"demo_egress_{f}_deny_last": _enum("yes", "no") for f in DEMO_FAMILY_WORDS},
        {f"demo_input_{f}_deny_last": _enum("yes", "no") for f in DEMO_FAMILY_WORDS},
    ),
    "unit-status": _schema(
        {key: _enum(*UNIT_LOAD, "unknown") for key in _unit_keys("load")},
        {key: _enum(*UNIT_ACTIVE, "unknown") for key in _unit_keys("active")},
        {key: _enum(*UNIT_SUB, OTHER) for key in _unit_keys("sub")},
        {key: _enum(*UNIT_ENABLED, OTHER) for key in _unit_keys("enabled")},
        {key: _enum(*UNIT_RESULT, OTHER) for key in _unit_keys("result")},
        {key: _INT_OR_NONE for key in _unit_keys("restarts")},
        {key: _TS for key in _unit_keys("since")},
        {key: _TS for key in _unit_keys("finished")},
        {key: _INT for key in _unit_keys("exit")},
        _SANDBOX_SCHEMA,
        _SLOT_SCHEMA,
        _TENANT_ROUTER_SCHEMA,
        _MAIL_COLLECTOR_STATE_SCHEMA,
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
        {"provisioning_owner_login_secret_mounted": _enum(*OWNER_SECRET_STATES)},
        {
            "containers_node_env_checked": _INT,
            "containers_node_env_production": _INT,
            "containers_node_env_production_all": _BOOL,
        },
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
            "demo_edge_image": _enum("present", "absent", "unknown"),
        },
        _IMAGE_PIN_SCHEMA,
        _REGISTRY_SCHEMA,
    ),
    "files-sha256": _schema(
        _DIGEST_SCHEMA, _EXPORT_DIGEST_SCHEMA, _EXPORT_COMMIT_SCHEMA, _DOCUMENT_SCHEMA
    ),
    "caddy-config": _schema(
        {
            "caddy_exit": _INT,
            "caddy_state": _enum(*CONTAINER_STATE, "absent", OTHER),
            "caddy_image_id": _CADDY_IMAGE,
            "caddy_dir_mount": _enum("expected", "other", "none"),
            "caddy_dir_mode": _enum("rw", "ro", "none"),
            "caddy_file_mount": _enum("yes", "no"),
            "caddy_running_sha256": _CADDY_DIGEST,
            "caddy_host_sha256": _CADDY_DIGEST,
            "caddy_running_matches_host": _enum("yes", "no", "unknown"),
            "caddy_media_count": _INT,
            "caddy_media_sha256": _CADDY_DIGEST,
            "caddy_media_host_count": _INT,
            "caddy_media_host_sha256": _CADDY_DIGEST,
            "caddy_media_matches_host": _enum("yes", "no", "unknown"),
            "caddy_loaded": _enum("yes", "no", "unknown"),
        }
    ),
    "file-stat": _schema(
        *(_stat_schema(prefix) for prefix in STAT_PATHS.values()),
    ),
    "etc-branchleft": _schema(
        _dir_schema("etc_branchleft"),
        _dir_schema("secrets_dir"),
        _dir_schema("control_plane"),
        _dir_schema("run_branchleft"),
        _dir_schema("journey_dir"),
        _dir_schema("edge_descriptors"),
        _dir_schema("support_access"),
        _OWNERS_SCHEMA,
        _SIGNIN_SETTINGS_SCHEMA,
        _IDENTITY_OUTCOME_SCHEMA,
        _IDENTITY_CHECK_SCHEMA,
        _TENANT_SCRAPE_SCHEMA,
        _TENANT_SCRAPE_UP_SCHEMA,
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
    "trial-broker-listen": _schema(
        {
            "broker_listen_gateway": _enum("yes", "no"),
            "broker_listen_loopback": _enum("yes", "no"),
            "broker_listen_exit": _INT,
        },
    ),
    "ssh-effective": _schema(
        {
            "sshd_effective_exit": _INT,
            "sshd_version_exit": _INT,
            "openssh_major": _INT,
            "openssh_minor": _INT,
            "kexalgorithms_lines": _INT,
            "kexalgorithms": _KEX_LIST,
            "kex_count": _INT,
            "kex_other": _INT,
            "kex_post_quantum_first": _BOOL,
            "kex_curve25519_offered": _BOOL,
        }
    ),
    "journal-docker": _schema(_journal_schema("journal_docker")),
    "journal-ssh": _schema(_journal_schema("journal_ssh", ssh=True)),
    "journal-ssh-keys": _schema(
        _journal_schema("journal_ssh_keys"),
        {
            "journal_ssh_keys_accepted": _INT,
            "journal_ssh_keys_accepted_with_key": _INT,
            "journal_ssh_keys_accepted_without_key": _INT,
            "journal_ssh_keys_groups": _INT,
            "ssh_key_#_fingerprint": _FINGERPRINT,
            "ssh_key_#_label": _enum(*KEY_LABEL_WORDS),
            "ssh_key_#_source": _enum(*KEY_SOURCE_WORDS),
            "ssh_key_#_user": _enum(*KEY_ACCOUNTS, OTHER),
            "ssh_key_#_count": _INT,
            "jump_keys_state": _enum(*JUMP_KEY_STATES),
            "jump_controller_key_lines": _INT,
            "jump_controller_key_fingerprint": re.compile(re.escape(CONTROLLER_FINGERPRINT)),
            "jump_controller_key_permitopen_count": _INT,
            "jump_controller_key_permitopen_#": _enum(*PERMITOPEN_WORDS),
        },
    ),
    "journal-broker": _schema(_journal_schema("journal_broker")),
    "journal-egress-revert": _schema(_journal_schema("journal_egress_revert")),
    "portal-accounts": _schema(
        {"portal_accounts_status": _enum("read", "unreadable")},
        dict.fromkeys(PORTAL_ACCOUNTS_FIELDS, _INT),
    ),
    "ghost-services": _schema(
        {
            "ghost_services_status": _enum("read", "unreadable"),
            "ghost_stacks": _INT,
            "ghost_stacks_both_up": _INT,
            "ghost_stacks_one_up": _INT,
        }
    ),
    "warmup-ledger": _schema(
        {
            "warmup_ledger_status": _enum(
                "read", "absent", "not-regular", "too-large", "unreadable", "malformed"
            ),
            "warmup_ledger_day_rows": _INT,
            "warmup_ledger_last_day": re.compile(r"\d{4}-\d{2}-\d{2}"),
            "warmup_ledger_stage": _INT,
            "warmup_ledger_last_action": _enum(*WARMUP_ACTIONS, "other"),
            "warmup_ledger_previous_day_real_sent": _INT,
            "warmup_ledger_events_7d": _INT,
        }
    ),
    "prometheus-series": _schema(
        {
            field: re.compile(r"\d{1,9}|" + "|".join(PROMETHEUS_WORDS))
            for field, _query in PROMETHEUS_QUERIES
        },
        {
            "prometheus_alert_rules": re.compile(r"\d{1,9}|" + "|".join(PROMETHEUS_WORDS)),
            "prometheus_alert_names_sha256": re.compile(
                r"[0-9a-f]{64}|" + "|".join(PROMETHEUS_WORDS)
            ),
        },
    ),
    "edge-nat-counter": _schema(
        {
            "edge_nat_status": _enum("read", "no-counter", "no-masquerade", "unreadable"),
            "edge_nat_masquerade_rules": _INT,
            "edge_nat_masquerade_packets": re.compile(r"\d{1,20}"),
            "edge_nat_masquerade_bytes": re.compile(r"\d{1,20}"),
        }
    ),
    "grafana-health": _schema({"grafana_health": _enum(*GRAFANA_WORDS)}),
    "edge-entry-key": _schema(
        {
            "edge_entry_key_status": _enum(
                "read", "absent", "not-regular", "too-large", "unreadable", "not-one-line"
            ),
            "edge_entry_key_option": _enum("restrict", "none", "other"),
        }
    ),
    "journal-health": _schema(_journal_schema("journal_health"), _HEALTH_RUN_SCHEMA),
    "journal-ring": _schema(_journal_schema("journal_ring")),
    "journal-relay": _schema(
        _journal_schema("journal_relay"),
        {
            "relay_runs_added": _INT,
            "relay_approvals_added": _INT,
            "relay_runs_removed": _INT,
            "relay_approvals_removed": _INT,
            "relay_runs_unchanged": _INT,
            "relay_runs_refused": _INT,
            "relay_ledger_held_last": _INT_OR_NONE,
            "relay_runs_departures_left_out": _INT,
            "relay_departures_left_out": _INT,
        },
    ),
    "journal-deploy": _schema(
        _journal_schema("journal_deploy"),
        {
            "journal_deploy_refusals": _INT,
            "journal_deploy_refusal_#_at": _TS,
            "journal_deploy_refusal_#_stack": _DEPLOY_STACK_FIELD,
            "journal_deploy_refusal_#_class": _enum(*DEPLOY_REFUSAL_CLASSES, OTHER),
        },
    ),
    "controller-pass": _schema(
        _journal_schema("journal_controller"),
        _journal_schema("journal_relay"),
        _journal_schema("journal_entry"),
        _journal_schema("journal_db_entry"),
        _journal_schema("journal_ssh", ssh=True),
        _RUN_STATE_SCHEMA,
        {
            "controller_runs": _INT,
            "controller_runs_complete": _INT,
            "controller_runs_stopped": _INT,
            # Counts of secret-shaped text in the controller's own journal lines, and of the entry
            # journal's lines that say an image was verified and attested. Counts only.
            "controller_secret_shaped_log": _COUNT_OR_UNREADABLE,
            "entry_attested_verified_lines": _COUNT_OR_UNREADABLE,
            "controller_errors": _INT,
            "controller_errors_other": _INT,
            # The controller's count of the approvals its database role can read, from the line it
            # prints on each pass: a number, or the fixed word when it could not be read.
            "readable_approvals": _READABLE,
            # The controller's configuration: whether the database switch is on, and for the
            # customer stack its required settings, each as yes or no (`_customer_stack`).
            "controller_config_status": _enum(*READ_STATUS, "malformed"),
            "controller_database_switch": _BOOL,
            "controller_customer_stack_present": _BOOL,
            **{f"controller_customer_{name}_set": _BOOL for name, _ in CUSTOMER_STACK_SETTINGS},
            **{f"controller_errors_{name}": _INT for name in _CONTROLLER_ERRORS.values()},
            "controller_run_#_status": _enum(*RUN_STATUS),
            "controller_run_#_ran": _INT,
            "controller_run_#_skipped": _INT,
            "controller_run_#_not_applicable": _INT,
            "controller_run_#_report_failures": _INT,
            "controller_run_#_stop_reason": _enum(*STOP_REASON),
            "controller_run_#_stopped_step": _enum(*CONTROLLER_STEPS, "none", OTHER),
            # The last run's place for each known step, by the closed list (no field when no run).
            **{
                f"controller_last_run_step_{_slug(step)}": _enum(*STEP_PLACES)
                for step in CONTROLLER_STEPS
            },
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
            # The restacks refused for changing a frozen setting (break-glass key, support identity,
            # tenant name): a count of the entry point's own refusal lines.
            "entry_restack_frozen_setting_refused": _COUNT_OR_UNREADABLE,
            # The owner verb's result lines, one per line by position (the last 20), dated, each
            # with the fixed word that says why it failed or was refused (`none` when it was done).
            "entry_owner_lines": _INT,
            "owner_created_lines": _COUNT_OR_BEYOND_OR_UNREADABLE,
            "owner_created_newest": _TS_OR_UNREADABLE,
            "entry_owner_#_at": _TS,
            "entry_owner_#_result": _enum(*ENTRY_RESULTS),
            "entry_owner_#_reason": _enum(*ENTRY_REASON_WORDS, "none", OTHER),
            "db_entry_created": _INT,
            "db_entry_created_undelivered": _INT,
            "db_entry_refused": _INT,
            "relay_runs_added": _INT,
            "relay_approvals_added": _INT,
            "relay_runs_removed": _INT,
            "relay_approvals_removed": _INT,
            "relay_runs_unchanged": _INT,
            "relay_runs_refused": _INT,
            "relay_ledger_held_last": _INT_OR_NONE,
            # The owner verb's first and last result on the app host, and the word for why.
            "entry_owner_first_result": _enum(*OWNER_RESULTS),
            "entry_owner_last_result": _enum(*OWNER_RESULTS),
            "entry_owner_last_reason": _enum(*OWNER_REASONS),
        },
        _TENANT_IDS_SCHEMA,
        _PORTAL_DATABASE_SCHEMA,
    ),
    "backup-status": _schema(_BACKUP_STATUS_SCHEMA),
    "status-uptime": _schema(_STATUS_UPTIME_SCHEMA),
    "edget-caddy-upstreams": _schema(_EDGET_CADDY_SCHEMA),
    "uptime-independent-count": _schema(_UPTIME_INDEPENDENT_SCHEMA),
    "mail-spool-queue": _schema(_SPOOL_QUEUE_SCHEMA),
    "mail-collector-last-drain": _schema(_MAIL_COLLECTOR_LAST_DRAIN_SCHEMA),
    "mail-spool-running": _schema(_MAIL_SPOOL_RUNNING_SCHEMA),
    "portal-settings": _schema(_PORTAL_SETTINGS_SCHEMA),
    "portal-db-look": _schema(_PORTAL_DB_LOOK_SCHEMA),
    "portal-billing": _schema(_PORTAL_BILLING_SCHEMA),
    "portal-documents": _schema(_PORTAL_DOCUMENTS_SCHEMA),
    "portal-controller-grants": _schema(_PORTAL_CONTROLLER_GRANTS_SCHEMA),
    "portal-placement": _schema(_PORTAL_PLACEMENT_SCHEMA),
    "portal-trial-states": _schema(_PORTAL_TRIAL_SCHEMA),
    "edget-cert-check": _schema(_EDGE_CERT_SCHEMA),
    "resources": _schema(_RESOURCES_SCHEMA),
    "identity-counts": _schema(_IDENTITY_COUNTS_SCHEMA),
    "host-age-key": _schema(_HOST_AGE_SCHEMA),
    "approval-signing-key": _schema(_APPROVAL_SIGNING_SCHEMA),
    "drain-token-hash": _schema(
        {
            **{
                f"drain_token_{slug}_status": _enum(*DRAIN_TOKEN_STATES)
                for slug in DRAIN_TOKEN_FILES
            },
            **{f"drain_token_{slug}_sha256": _SHA256 for slug in DRAIN_TOKEN_FILES},
        },
    ),
    # The schema's keys use `#` for a position (`_INDEX`), so one pattern covers every candidate.
    "spool-alias-block": _schema(
        {
            "spool_alias_routes_status": _enum(*READ_STATUS),
            "spool_alias_candidate_#_block": _enum(*SPOOL_ALIAS_CANDIDATES),
            "spool_alias_candidate_#": _enum("collides", "clear", "unknown"),
        },
    ),
    "controller-release": _schema(_CONTROLLER_RELEASE_SCHEMA),
    "database-login": _schema(_DATABASE_LOGIN_SCHEMA),
    "secret-file-mode": _schema(_SECRET_STAT_SCHEMA),
    "edge-live-colour": _schema(_EDGE_LIVE_SCHEMA),
    "edge-rootfs-readonly": _schema(_ROOTFS_SCHEMA),
    "demo-export-manifest": _schema(_EXPORT_MANIFEST_SCHEMA),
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


def _read_bounded(path: str, limit: int) -> tuple[str, str]:
    """The text of one regular file, read at most `limit` bytes, with one word of state. A link is
    not followed (the descriptor must be the file `lstat` named), and nothing past the limit is
    read. Never raises."""
    try:
        info = Path(path).lstat()
    except FileNotFoundError:
        return "absent", ""
    except OSError:
        return "unreadable", ""
    if not stat.S_ISREG(info.st_mode):
        return "not-regular", ""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return "unreadable", ""
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (
            info.st_dev,
            info.st_ino,
        ):
            return "not-regular", ""
        if opened.st_size > limit:
            return "too-large", ""
        data = os.read(fd, limit + 1)
    except OSError:
        return "unreadable", ""
    finally:
        os.close(fd)
    if len(data) > limit:
        return "too-large", ""
    return "ok", data.decode("utf-8", errors="replace")


def _stat_name(name: str) -> str:
    """An account name as read, or `unknown` when it is not a plain account name (never raw)."""
    return name if re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", name) else "unknown"


def _regular_digest(path: str, size: int) -> str:
    """The SHA-256 of one regular file's content, or the word why it was not read."""
    if size > FILE_LIMIT:
        return "too-large"
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return "unreadable"


def _stat_line(path: str) -> str:
    """`STATE KIND MODE OWNER GROUP DIGEST` of one path by `lstat`; a link is not followed, and a
    file's content is hashed, never printed. Names are plain account names or `unknown`."""
    try:
        info = Path(path).lstat()
    except FileNotFoundError:
        return "absent none none none none none"
    except OSError:
        return "unreadable none none none none none"
    if stat.S_ISLNK(info.st_mode):
        kind, digest = "link", "none"
    elif stat.S_ISDIR(info.st_mode):
        kind, digest = "dir", "dir"
    elif stat.S_ISREG(info.st_mode):
        kind, digest = "file", _regular_digest(path, info.st_size)
    else:
        kind, digest = OTHER, "none"
    try:
        owner = _stat_name(pwd.getpwuid(info.st_uid).pw_name)
    except KeyError:
        owner = "unknown"
    try:
        group = _stat_name(grp.getgrgid(info.st_gid).gr_name)
    except KeyError:
        group = "unknown"
    return f"present {kind} {info.st_mode & 0o7777:04o} {owner} {group} {digest}"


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


def _tenant_bind(text: str) -> str | None:
    """The bind address if it is one IPv4 address the router takes, else None."""
    try:
        address = ipaddress.IPv4Address(text)
    except ValueError:
        return None
    return str(address) if any(address in net for net in TENANT_BIND_NETWORKS) else None


def _read_claim(path: str) -> tuple[int, int] | None:
    """The uid and app port of one claim marker, or None when it is not that shape."""
    try:
        with open(path, "rb") as handle:  # noqa: PTH123
            value = json.loads(handle.read(4096).decode("utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(value, dict):
        return None
    uid, port = value.get("uid"), value.get("port")
    if type(uid) is not int or type(port) is not int:
        return None
    if uid <= 0 or not 0 < port <= 65535 - TENANT_HEALTH_OFFSET:
        return None
    return uid, port


@dataclass(frozen=True)
class _Register:
    """The tenant register as the routers read it: an exit code, the state word, the bind address
    the router takes (or None), and one claim per marker (None when that marker is unreadable)."""

    code: int
    state: str
    bind: str | None
    claims: tuple[tuple[int, int] | None, ...]


def _read_register() -> _Register:
    """The bind address file, then the claim markers of the tenant register, read once. Shared by
    every step that asks the routers, so each reads the same register the same way."""
    try:
        with open(TENANT_BIND_FILE, "rb") as handle:  # noqa: PTH123
            bind_text = handle.read(64).decode("ascii", errors="replace").strip()
    except FileNotFoundError:
        bind_text = ""
    except OSError:
        return _Register(2, "error", None, ())
    bind = _tenant_bind(bind_text)
    try:
        names = sorted(os.listdir(TENANT_REGISTER_DIR))
    except FileNotFoundError:
        return _Register(0, "no-register", None, ())
    except OSError:
        return _Register(2, "error", None, ())
    state = "ok" if bind is not None else ("bind-refused" if bind_text else "no-bind")
    claims = tuple(
        _read_claim(os.path.join(TENANT_REGISTER_DIR, name))
        for name in names
        if TENANT_MARKER.fullmatch(name)
    )
    return _Register(0, state, bind, claims)


def _tenant_answer(bind: str, port: int, colour: str | None) -> str:
    """One GET of a claim's `/healthz` on the bind address. Named colour `a` or `b`: the header
    names that colour's upstream, as the edge does. `None`: no colour header at all. One word: the
    status code, or why there was none."""
    connection = http.client.HTTPConnection(
        bind, port + TENANT_HEALTH_OFFSET, timeout=PROBE_SECONDS
    )
    headers: dict[str, str] = {}
    if colour is not None:
        headers[COLOUR_HEADER] = f"{bind}:{port + TENANT_COLOUR_OFFSETS[colour]}"
    try:
        connection.request("GET", HEALTH_URI, headers=headers)
        status = connection.getresponse().status
    except ConnectionRefusedError:
        return "refused"
    except TimeoutError:
        return "timeout"
    except (OSError, http.client.HTTPException):
        return "error"
    finally:
        connection.close()
    return str(status) if str(status) in ANSWER_WORDS else "other-status"


def _tenant_scrape_up_parse(body: bytes) -> dict[str, str]:
    """Each tenant host's word from the answer to the one query. A body that is not the expected
    vector is `error` for every host. An entry for a host seen twice, or whose value is neither
    `1` nor `0`, is `error` for that host; another entry's word stands. Only the host names of
    `TENANT_SCRAPE_HOSTS` are looked at, so no other label or value reaches the output."""
    known = {host for host, _field in TENANT_SCRAPE_HOSTS}
    failed = dict.fromkeys(known, "error")
    try:
        payload = json.loads(body)
    except (ValueError, RecursionError):
        return failed
    if not isinstance(payload, dict) or payload.get("status") != "success":
        return failed
    data = payload.get("data")
    if not isinstance(data, dict) or data.get("resultType") != "vector":
        return failed
    result = data.get("result")
    if not isinstance(result, list):
        return failed
    words = dict.fromkeys(known, "absent")
    seen: set[str] = set()
    for entry in result:
        metric = entry.get("metric") if isinstance(entry, dict) else None
        host = metric.get("host") if isinstance(metric, dict) else None
        if not isinstance(host, str) or host not in known:
            continue
        value = entry.get("value")
        text = value[1] if isinstance(value, list) and len(value) == 2 else None
        if host in seen or not isinstance(text, str):
            words[host] = "error"
        else:
            words[host] = {"1": "up", "0": "down"}.get(text, "error")
        seen.add(host)
    return words


def _tenant_scrape_up(
    factory: type[http.client.HTTPConnection] = http.client.HTTPConnection,
) -> dict[str, str]:
    """One GET of edge1's Prometheus query for the three tenant hosts: the path is the constant
    `TENANT_SCRAPE_QUERY_PATH`, and no header is sent beyond the defaults. No redirect is followed.
    One word per host (see `_tenant_scrape_up_parse`); a refused connection or a timeout is that
    word for every host, and any other failure, or a status other than 200, is `error`."""
    failed = {host: "error" for host, _field in TENANT_SCRAPE_HOSTS}
    connection = factory(TENANT_SCRAPE_ADDRESS, TENANT_SCRAPE_PORT, timeout=PROBE_SECONDS)
    try:
        connection.request("GET", TENANT_SCRAPE_QUERY_PATH)
        response = connection.getresponse()
        if response.status != 200:
            return failed
        body = response.read(TENANT_SCRAPE_BODY_LIMIT + 1)
    except ConnectionRefusedError:
        return {host: "refused" for host, _field in TENANT_SCRAPE_HOSTS}
    except TimeoutError:
        return {host: "timeout" for host, _field in TENANT_SCRAPE_HOSTS}
    except (OSError, http.client.HTTPException):
        return failed
    finally:
        connection.close()
    if len(body) > TENANT_SCRAPE_BODY_LIMIT:
        return failed
    return _tenant_scrape_up_parse(body)


def _tenant_scrape_up_fields(out: Out, raw: Raw) -> None:
    """One `tenant_scrape_up_<host>` field per tenant host, from the `HOST WORD` lines of
    `Files.tenant_scrape_up`. A host with no line is `error`."""
    words = dict(line.split(" ", 1) for line in raw.lines if " " in line)
    for host, field in TENANT_SCRAPE_HOSTS:
        out.put(f"tenant_scrape_up_{field}", words.get(host, "error"))


def _loopback_get(
    factory: type[http.client.HTTPConnection],
    address: str,
    port: int,
    path: str,
    limit: int,
) -> tuple[str, int, bytes]:
    """One GET of a constant path, with no header beyond the defaults and no redirect followed.
    Returns a word (`ok`, `refused`, `timeout` or `error`), the status and the body."""
    connection = factory(address, port, timeout=PROBE_SECONDS)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        status = response.status
        body = response.read(limit + 1)
    except ConnectionRefusedError:
        return "refused", 0, b""
    except TimeoutError:
        return "timeout", 0, b""
    except (OSError, http.client.HTTPException):
        return "error", 0, b""
    finally:
        connection.close()
    if len(body) > limit:
        return "error", status, b""
    return "ok", status, body


def _prometheus_data(body: bytes) -> dict[str, object] | None:
    """The `data` object of a successful Prometheus answer, or None."""
    try:
        payload = json.loads(body)
    except (ValueError, RecursionError):
        return None
    if not isinstance(payload, dict) or payload.get("status") != "success":
        return None
    data = payload.get("data")
    return data if isinstance(data, dict) else None


def _prometheus_number(body: bytes) -> str:
    """The one value of an instant query as a whole number, `absent` for no series, else `error`."""
    data = _prometheus_data(body)
    if data is None or data.get("resultType") != "vector":
        return "error"
    result = data.get("result")
    if result == []:
        return "absent"
    if not isinstance(result, list) or len(result) != 1 or not isinstance(result[0], dict):
        return "error"
    value = result[0].get("value")
    if not isinstance(value, list) or len(value) != 2 or not isinstance(value[1], str):
        return "error"
    try:
        number = float(value[1])
    except ValueError:
        return "error"
    if not 0 <= number < 999_999_999:  # also false for NaN and the infinities
        return "error"
    return str(round(number))


def _prometheus_rules(body: bytes) -> tuple[str, str]:
    """The number of loaded alert rules and the SHA-256 of their names, sorted, one per line."""
    data = _prometheus_data(body)
    groups = data.get("groups") if data is not None else None
    if not isinstance(groups, list):
        return "error", "error"
    names: list[str] = []
    for group in groups:
        rules = group.get("rules") if isinstance(group, dict) else None
        if not isinstance(rules, list):
            return "error", "error"
        for rule in rules:
            name = rule.get("name") if isinstance(rule, dict) else None
            if not isinstance(name, str):
                return "error", "error"
            names.append(name)
    listing = "".join(f"{name}\n" for name in sorted(names))
    return str(len(names)), hashlib.sha256(listing.encode("utf-8", "replace")).hexdigest()


def _prometheus_series(
    factory: type[http.client.HTTPConnection] = http.client.HTTPConnection,
) -> dict[str, str]:
    """A word or number per field of `PROMETHEUS_FIELDS`, by constant GETs of edge1's loopback
    Prometheus. The first request that gets no connection or no answer gives its word to every
    field still unread, so a dead Prometheus costs one timeout and not one per query."""
    words: dict[str, str] = {}
    reads: list[tuple[tuple[str, ...], str]] = [
        (
            (field,),
            "/api/v1/query?" + urllib.parse.urlencode({"query": query}),
        )
        for field, query in PROMETHEUS_QUERIES
    ]
    reads.append((PROMETHEUS_RULE_FIELDS, PROMETHEUS_RULES_PATH))
    for fields, path in reads:
        word, status, body = _loopback_get(
            factory, TENANT_SCRAPE_ADDRESS, TENANT_SCRAPE_PORT, path, PROMETHEUS_BODY_LIMIT
        )
        if word in ("refused", "timeout"):
            return dict.fromkeys(PROMETHEUS_FIELDS, word) | words
        if word != "ok" or status != 200:
            words.update(dict.fromkeys(fields, "error"))
        elif fields == PROMETHEUS_RULE_FIELDS:
            words.update(zip(fields, _prometheus_rules(body), strict=True))
        else:
            words[fields[0]] = _prometheus_number(body)
    return words


def _grafana_health(
    factory: type[http.client.HTTPConnection] = http.client.HTTPConnection,
) -> str:
    """Grafana's own word for its database (`ok` or `failing`), or why there was none."""
    word, _status, body = _loopback_get(
        factory, GRAFANA_ADDRESS, GRAFANA_PORT, GRAFANA_HEALTH_PATH, GRAFANA_BODY_LIMIT
    )
    if word != "ok":
        return word
    try:
        payload = json.loads(body)
    except (ValueError, RecursionError):
        return "error"
    database = payload.get("database") if isinstance(payload, dict) else None
    return database if database in ("ok", "failing") else "error"


def _caddy_sites(text: str) -> list[tuple[str, list[str]]]:
    """Each top-level site block of a rendered Caddyfile: its label, and the upstream tokens of each
    `reverse_proxy` line inside it (a `@matcher` and the options after `{` are not upstreams).
    Blocks start at column 0 with a label and `{`; global options and `(snippet)` blocks are
    skipped."""
    sites: list[tuple[str, list[str]]] = []
    current: list[str] | None = None
    for line in text.splitlines():
        if current is None:
            label = line.rstrip()
            if label.endswith("{") and label[:1] not in ("", " ", "\t", "{", "(", "#"):
                current = []
                sites.append((label[:-1].strip(), current))
            continue
        if line.rstrip() == "}":
            current = None
            continue
        tokens = line.split()
        if tokens[:1] != ["reverse_proxy"]:
            continue
        for item in tokens[1:]:
            if item == "{":
                break
            if not item.startswith("@"):
                current.append(item)
    return sites


_ASCII_PORT: Final = re.compile(r"[0-9]{1,5}")


def _split_upstream(token: str) -> tuple[str, int] | None:
    """The host and port of one `host:port` upstream, or None when it is not that shape. The port
    is ASCII digits only, 1 to 65535: `isdigit` would accept a superscript digit and then fail."""
    host, sep, port = token.rpartition(":")
    if not sep or _ASCII_PORT.fullmatch(port) is None or not 0 < int(port) <= 65535:
        return None
    return host, int(port)


def _tcp_word(host: str, port: int, budget: list[int]) -> str:
    """One TCP connect to a private IPv4 upstream, within `PROBE_SECONDS`; nothing is sent. Returns
    a word: `open`, `refused`, `timeout`, `error`, `skipped` (the connect budget is spent), or why
    no connect was made (`not-ipv4`, `not-private`)."""
    try:
        address = ipaddress.IPv4Address(host)
    except ValueError:
        return "not-ipv4"
    if not any(address in net for net in TENANT_BIND_NETWORKS):
        return "not-private"
    if budget[0] <= 0:
        return "skipped"
    budget[0] -= 1
    try:
        with socket.create_connection((str(address), port), timeout=PROBE_SECONDS):
            return "open"
    except ConnectionRefusedError:
        return "refused"
    except TimeoutError:
        return "timeout"
    except OSError:
        return "error"


class Files:
    """The file-reading step kinds, on the real filesystem. A test supplies another."""

    def egress_targets(self) -> tuple[str | None, int | None, str | None, int | None]:
        """The database host the host was told, the database port its policy carries, and one peer
        of the ring: the database host itself, on ssh (port 22). Each is None when the host does not
        give one. Read here; none is printed.
        The peer is only tried after the host itself has reached it (`host_connect`)."""
        told = _read_small(POLICY_DB_HOST_FILE_PATH, POLICY_TEXT_LIMIT)
        policy = _read_small(POLICY_PROGRAM_PATH, POLICY_TEXT_LIMIT)
        if not isinstance(policy, str):
            return None, None, None, None
        checks = _load_chain_checks()
        if checks is None:
            return None, None, None, None
        try:
            literals = checks.read_literals(policy)
        except Exception:  # noqa: BLE001 (a policy the chain module cannot read gives no addresses)
            return None, None, None, None
        told_text = told.strip() if isinstance(told, str) else ""
        db_host = told_text if _private_ipv4(told_text) else None
        db_port_text = literals.db_port
        db_port = (
            int(db_port_text)
            if _ASCII_PORT.fullmatch(db_port_text) and 0 < int(db_port_text) <= 65535
            else None
        )
        # The peer is the database host itself, on ssh. The policy admits a container to the
        # database port alone, so a container's connect to 22 is refused by the subnet drop, while
        # the host's own connect is not forwarded and is the precondition.
        peer, peer_port = (db_host, EGRESS_PEER_PORT) if db_host is not None else (None, None)
        return db_host, db_port, peer, peer_port

    def host_connect(self, host: str, port: int) -> str:
        """One TCP connect from this process's own namespace: the host's own reach. Returns a word
        of `EGRESS_CONNECT_WORDS`. Nothing is sent."""
        return _connect_here(host, port)

    def egress_connect(self, pid: int, host: str, port: int) -> str:
        """One TCP connect from inside network namespace `pid`. It is made in a forked child, so
        this process keeps its own namespace; the child writes one word, which is returned."""
        try:
            read_end, write_end = os.pipe()
        except OSError:
            return "child-failed"
        try:
            child = os.fork()
        except OSError:
            os.close(read_end)
            os.close(write_end)
            return "child-failed"
        if child == 0:
            # The child never returns into the look: its whole life is this try, and it ends in
            # os._exit. A failure, or any exit before the write, leaves the pipe empty.
            try:
                os.close(read_end)
                word = _connect_in_namespace(pid, host, port)
                os.write(write_end, word.encode("ascii"))
            except BaseException:  # noqa: BLE001, S110 (the child never goes on: an empty pipe)
                pass  # the parent reads an empty pipe as `child-failed`
            finally:
                os._exit(0)  # noqa: SLF001 (the child must not run the parent's exit handlers)
        os.close(write_end)
        chunks: list[bytes] = []
        try:
            while chunk := os.read(read_end, 64):
                chunks.append(chunk)
        except OSError:
            chunks = []
        finally:
            os.close(read_end)
            try:
                os.waitpid(child, 0)
            except OSError:
                pass
        word = b"".join(chunks).decode("ascii", errors="replace").strip()
        return word if word in EGRESS_CONNECT_WORDS else "child-failed"

    def edge_cert_ask(self) -> Raw:
        """Two lines: `served WORD` for the served name and `unserved WORD` for the fixed unserved
        name. WORD is an ask status (200, 400, 403, 429), `other`, or `unreachable`; the served line
        may also read `no-served-name` or `no-descriptor-dir`. The served name is never returned."""
        name, why = _served_name()
        served = _ask_word(name) if name is not None else why
        return Raw(0, (f"served {served}", f"unserved {_ask_word(EDGE_UNSERVED_NAME)}"))

    def tenant_scrape_up(self) -> Raw:
        """Three lines, `HOST WORD`, one per tenant host in `TENANT_SCRAPE_HOSTS` order. The word
        is `up`, `down`, `absent`, `refused`, `timeout` or `error`; nothing else is kept."""
        words = _tenant_scrape_up()
        return Raw(0, tuple(f"{host} {words[host]}" for host, _field in TENANT_SCRAPE_HOSTS))

    def prometheus_series(self) -> Raw:
        """One `FIELD WORD` line per field of `PROMETHEUS_FIELDS`."""
        words = _prometheus_series()
        return Raw(0, tuple(f"{field} {words[field]}" for field in PROMETHEUS_FIELDS))

    def grafana_health(self) -> Raw:
        """One line: a word of `GRAFANA_WORDS`."""
        return Raw(0, (_grafana_health(),))

    def edge_upstreams(self) -> Raw:
        """The Caddyfile's state word (code 1 absent, 2 unreadable, 3 not a regular file, 4 too
        large), then one bare `site` line per site block and one `upstream <tcp word>` line per
        upstream, in file order (`upstream unparsed` for a token that is not host:port). No label,
        host or port is returned: the text is read here and never printed."""
        try:
            info = Path(EDGE_CADDYFILE).lstat()
        except FileNotFoundError:
            return Raw(1)
        except OSError:
            return Raw(2)
        if not stat.S_ISREG(info.st_mode):
            return Raw(3)
        if info.st_size > FILE_LIMIT:
            return Raw(4)
        try:
            text = Path(EDGE_CADDYFILE).read_bytes().decode("utf-8", errors="replace")
        except OSError:
            return Raw(2)
        budget = [EDGE_PROBE_LIMIT]
        lines: list[str] = []
        for _label, tokens in _caddy_sites(text):
            lines.append("site")
            for token in tokens:
                parsed = _split_upstream(token)
                if parsed is None:
                    lines.append("upstream unparsed")
                    continue
                host, port = parsed
                lines.append(f"upstream {_tcp_word(host, port, budget)}")
        return Raw(0, tuple(lines))

    def uptime_samples(self) -> Raw:
        """`<samples in the last day>|<endpoint files>|<newest sample's unix time or none>`, from
        the collector's sample files. Code 1 is absent, 2 unreadable or not the sample shape. Only
        the count and the times are kept; no endpoint name is printed."""
        try:
            names = sorted(os.listdir(UPTIME_SAMPLES_DIR))
        except FileNotFoundError:
            return Raw(1)
        except OSError:
            return Raw(2)
        now = datetime.now(UTC).timestamp()
        recent, endpoints, newest = 0, 0, None
        for name in names:
            if not name.endswith(".tsv"):
                continue
            endpoints += 1
            try:
                with open(os.path.join(UPTIME_SAMPLES_DIR, name), "rb") as handle:  # noqa: PTH123
                    data = handle.read(FILE_LIMIT + 1)
            except OSError:
                return Raw(2)
            if len(data) > FILE_LIMIT:
                return Raw(2)
            for line in data.decode("ascii", errors="replace").splitlines():
                match = _SAMPLE_LINE.fullmatch(line)
                if match is None:
                    return Raw(2)
                when = int(match[1])
                newest = when if newest is None or when > newest else newest
                if now - UPTIME_WINDOW_SECONDS < when <= now:
                    recent += 1
        return Raw(0, (f"{recent}|{endpoints}|{'none' if newest is None else newest}",))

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
        if name == "resources":
            state, text = _read_text(paths[0])
            return Raw(0, (state, text, *(_statvfs_line(path) for path in paths[1:])))
        if name in FACT_READ_LIMITS:
            state, text = _read_bounded(paths[0], FACT_READ_LIMITS[name])
            return Raw(0, (state, text))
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

    def commit(self, path: str) -> Raw:
        """The text of one allowed one-line file, or code 1 when it is absent. The caller prints
        it only if `_commit` finds it is a commit id; any other text is printed as malformed."""
        target = Path(path)
        try:
            if target.is_symlink() or (target.exists() and not target.is_file()):
                return Raw(0, ("not-regular",))
            if not target.exists():
                return Raw(1)
            if target.stat().st_size > COMMIT_FILE_LIMIT:
                return Raw(0, ("too-large",))
            return Raw(0, tuple(target.read_bytes().decode("ascii", "replace").splitlines()))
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

    def tenant_router_uids(self) -> Raw:
        """The uid of each claimed tenant whose marker is well formed, one per line, sorted. Nothing
        is listed when the router unit is not installed. Read to match; never printed."""
        if not os.path.lexists(TENANT_ROUTER_UNIT_FILE):
            return Raw(0)
        try:
            names = sorted(os.listdir(TENANT_REGISTER_DIR))
        except FileNotFoundError:
            return Raw(0)
        except OSError:
            return Raw(2)
        uids: set[str] = set()
        for name in names:
            if not TENANT_MARKER.fullmatch(name):
                continue
            claim = _read_claim(os.path.join(TENANT_REGISTER_DIR, name))
            if claim is not None and TENANT_UNIT_UID.fullmatch(str(claim[0])):
                uids.add(str(claim[0]))
        return Raw(0, tuple(sorted(uids)))

    def tenant_routers(self) -> Raw:
        """The router state, then one line per claimed tenant: its uid, its app port and the status
        word of its `/healthz` on the router's bind address (`not-probed` when the bind address is
        not one the router takes). A host the routers are not installed on reads `not-wired` and no
        claim. Only the GETs are sent; a uid, port or bind address is read to match and never
        printed."""
        if not os.path.lexists(TENANT_ROUTER_UNIT_FILE):
            return Raw(0, ("not-wired",))
        register = _read_register()
        if register.code != 0:
            return Raw(register.code, ("error",))
        if register.state == "no-register":
            return Raw(0, ("no-register",))
        lines = [register.state]
        for claim in register.claims:
            if claim is None:
                lines.append("unreadable")
                continue
            uid, port = claim
            answer = (
                TENANT_NOT_PROBED
                if register.bind is None
                else _tenant_answer(register.bind, port, "a")
            )
            lines.append(f"{uid} {port} {answer}")
        return Raw(0, tuple(lines))

    def tenant_colours(self) -> Raw:
        """Three words: how many claims' colour a answers 200, how many colour b does, and whether
        every claim refuses a GET that names no colour (true only with at least one claim and no
        unreadable one). Counts and a word only; the GETs are the only thing sent."""
        answering_a = answering_b = 0
        refused = False
        if os.path.lexists(TENANT_ROUTER_UNIT_FILE):
            register = _read_register()
            if register.code == 0 and register.bind is not None and register.claims:
                refused = True
                for claim in register.claims:
                    if claim is None:
                        refused = False
                        continue
                    _uid, port = claim
                    answering_a += _tenant_answer(register.bind, port, "a") == "200"
                    answering_b += _tenant_answer(register.bind, port, "b") == "200"
                    refused = refused and _tenant_answer(register.bind, port, None) == "503"
        return Raw(0, (str(answering_a), str(answering_b), "true" if refused else "false"))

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

    def export_manifest(self) -> Raw:
        """The newest sidecar manifest in the export's output directory, by modification time, read
        without following a link; then the status, a hash of its tenant, its media count and carried
        count, and the media count of that tenant's content volume. Codes: 1 no export yet, 2
        unreadable, 3 not a regular file, 4 too large. No name or path is returned."""
        try:
            entries = list(os.scandir(EXPORT_OUT_DIR))
        except FileNotFoundError:
            return Raw(1)
        except OSError:
            return Raw(2)
        newest: tuple[float, str] | None = None
        for entry in entries:
            if not entry.name.endswith(EXPORT_MANIFEST_SUFFIX):
                continue
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                return Raw(2)
            if not stat.S_ISREG(info.st_mode):
                return Raw(3)
            if newest is None or info.st_mtime > newest[0]:
                newest = (info.st_mtime, entry.path)
        if newest is None:
            return Raw(1)
        try:
            fd = os.open(newest[1], os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            return Raw(2)
        try:
            chunks: list[bytes] = []
            size = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                size += len(chunk)
                if size > EXPORT_MANIFEST_LIMIT:
                    return Raw(4)
                chunks.append(chunk)
        except OSError:
            return Raw(2)
        finally:
            os.close(fd)
        try:
            manifest = json.loads(b"".join(chunks).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return Raw(0, ("malformed",))
        if not isinstance(manifest, dict):
            return Raw(0, ("malformed",))
        tenant = manifest.get("tenantId")
        if not isinstance(tenant, str) or TENANT_SLUG.fullmatch(tenant) is None:
            return Raw(0, ("malformed",))
        media = manifest.get("mediaFiles")
        if not isinstance(media, dict):
            return Raw(0, ("no-media",))
        tree = media.get("treeFileCount")
        carried = media.get("carried")
        # The files the bundler deliberately leaves out: oversized, not sent, unreferenced and
        # unrepresentable. Every other tree file is carried, so carried must equal the rest.
        left_out_keys = ("oversized", "notSent", "unreferenced", "unrepresentable")
        if any(key not in media for key in left_out_keys):
            return Raw(0, ("no-breakdown",))
        left_out = [media.get(key) for key in left_out_keys]
        counts = (tree, carried, *left_out)
        if not all(isinstance(n, int) and not isinstance(n, bool) and n >= 0 for n in counts):
            return Raw(0, ("malformed",))
        tenant_hash = hashlib.sha256(tenant.encode("ascii")).hexdigest()[:12]
        volume = DOCKER_VOLUME_ROOT / f"ghost-{tenant}-content" / "_data"
        try:
            served_ok = stat.S_ISDIR(volume.lstat().st_mode)
        except OSError:
            served_ok = False
        served, capped = _count_media(volume) if served_ok else (0, False)
        return Raw(
            0,
            (
                "ok",
                tenant_hash,
                str(tree),
                str(carried),
                "ok" if served_ok else "absent",
                str(served),
                "1" if capped else "0",
                str(sum(n for n in left_out if isinstance(n, int))),
            ),
        )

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

    def secret_stat(self, path: str) -> Raw:
        """The mode, owner, group and modification time (whole seconds) of one listed secret file,
        read from its metadata as `lstat` returns it; the file is never opened. Codes: 1 absent,
        2 unreadable, 3 not a regular file (a link counts as one)."""
        try:
            info = Path(path).lstat()
        except FileNotFoundError:
            return Raw(1)
        except OSError:
            return Raw(2)
        if (info.st_mode & 0o170000) != 0o100000:
            return Raw(3)
        mode = f"{info.st_mode & 0o7777:04o} {info.st_uid} {info.st_gid} {int(info.st_mtime)}"
        return Raw(0, (mode,))

    def controller_release(self) -> Raw:
        """The sha256 release directory name the controller's `current` link points at, read by
        `readlink` only and never followed. Codes: 1 absent, 2 unreadable, 3 not a link, 4 a target
        that is not a digest directory under the releases directory."""
        try:
            info = Path(CONTROLLER_CURRENT_LINK).lstat()
        except FileNotFoundError:
            return Raw(1)
        except OSError:
            return Raw(2)
        if not stat.S_ISLNK(info.st_mode):
            return Raw(3)
        try:
            target = os.readlink(CONTROLLER_CURRENT_LINK)
        except OSError:
            return Raw(2)
        name = os.path.basename(target)
        if os.path.dirname(target) != CONTROLLER_RELEASES_DIR or not _CONTROLLER_DIGEST.fullmatch(
            name
        ):
            return Raw(4)
        return Raw(0, (name,))

    def public_key_file(self, path: str) -> Raw:
        """The owner and mode of one allowed public-key file, then its text. Codes: 1 absent, 2
        unreadable, 3 not a regular file (a link counts as one, and is never followed), 4 too large.
        The text is returned to the formatter only, which prints it only as the exact key."""
        try:
            info = Path(path).lstat()
        except FileNotFoundError:
            return Raw(1)
        except OSError:
            return Raw(2)
        if not stat.S_ISREG(info.st_mode):
            return Raw(3)
        if info.st_size > PUBLIC_KEY_FILE_LIMIT:
            return Raw(4)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            return Raw(2)
        with os.fdopen(fd, "rb") as source:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode):
                return Raw(3)
            data = source.read(PUBLIC_KEY_FILE_LIMIT + 1)
        if len(data) > PUBLIC_KEY_FILE_LIMIT:
            return Raw(4)
        owner_mode = f"{opened.st_mode & 0o7777:04o} {opened.st_uid}"
        return Raw(0, (owner_mode, data.decode("utf-8", errors="replace")))

    def drain_token_hash(self, slug: str) -> Raw:
        """One word of state, then the SHA-256 of the token's text when the file is exactly 64
        lower-case hex digits with no line end. The text itself is never returned: it is read here,
        hashed here, and dropped."""
        text = _read_small(DRAIN_TOKEN_FILES[slug], DRAIN_TOKEN_LIMIT)
        if isinstance(text, Raw):
            words = {1: "absent", 2: "unreadable", 3: "not-regular", 4: "too-large"}
            return Raw(0, (words.get(text.code, "unreadable"),))
        if not DRAIN_TOKEN_TEXT.fullmatch(text):
            return Raw(0, ("malformed",))
        return Raw(0, ("ok", hashlib.sha256(text.encode("ascii")).hexdigest()))

    def file_stat(self, path: str) -> Raw:
        """The one line `_stat_line` makes for one allowed path: state, kind, mode, owner, group and
        the content's digest. Nothing is opened except a regular file, which is hashed."""
        return Raw(0, (_stat_line(path),))

    def pin(self, path: str) -> Raw:
        """The digest one allowed pin file names, as the only line. Codes: 1 absent, 2 unreadable,
        3 not a regular file, 4 too large. The image name in the line is never kept."""
        return _pin_digest(path)

    def spool_queue(self) -> Raw:
        """The mail spool's queue summary (`spool_queue_summary`) for the one fixed file."""
        return spool_queue_summary(SPOOL_DB_PATH)

    def registry_config(self, path: str) -> Raw:
        """The size of one allowed docker client configuration; it is not opened (see `pin`)."""
        return _registry_file(path)


def _tenant_served_name(text: str) -> str | None:
    """The name a tenant descriptor serves, when it is an `ours` tenant with a plain label. Matches
    render-core's `servedHostnameOf`: a demo serves nothing here. None for any other shape."""
    try:
        descriptor = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(descriptor, dict) or descriptor.get("kind") != "tenant":
        return None
    hostname = descriptor.get("hostname")
    if not isinstance(hostname, dict) or hostname.get("kind") != "ours":
        return None
    sub = hostname.get("sub")
    if not isinstance(sub, str) or EDGE_SUB.fullmatch(sub) is None:
        return None
    name = f"{sub}.{EDGE_PLATFORM_ZONE}"
    return name if EDGE_NAME.fullmatch(name) is not None else None


def _served_name() -> tuple[str | None, str]:
    """A name the first tenant descriptor serves (in file-name order), with a word saying why there
    is none: `no-descriptor-dir` when the directory cannot be listed, `no-served-name` when no file
    gives one. The name goes to the caller only; it is never printed."""
    try:
        names = sorted(
            path.name for path in Path(EDGE_DESCRIPTOR_DIR).iterdir() if path.name.endswith(".json")
        )
    except OSError:
        return None, "no-descriptor-dir"
    for file_name in names:
        text = _read_small(f"{EDGE_DESCRIPTOR_DIR}/{file_name}", EDGE_DESCRIPTOR_LIMIT)
        if not isinstance(text, str):
            continue
        name = _tenant_served_name(text)
        if name is not None:
            return name, "found"
    return None, "no-served-name"


def _ask_word(name: str) -> str:
    """One GET of the ask endpoint for `name`, a checked hostname: its status as a closed word, or
    `unreachable` for any failure. The response body (it echoes the name) is never read or kept, and
    the error text is never kept either, so no name reaches the output."""
    connection = http.client.HTTPConnection(
        EDGE_ODASK_ADDRESS, EDGE_ODASK_PORT, timeout=EDGE_ODASK_SECONDS
    )
    try:
        connection.request("GET", f"/?domain={name}")
        status = connection.getresponse().status
    except (OSError, http.client.HTTPException):
        return "unreachable"
    finally:
        connection.close()
    return EDGE_ASK_WORDS.get(status, "other")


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


def _whole_age(now: float, moment: object, unit_seconds: int) -> str:
    """The age of `moment` at `now` in whole units, never negative; `none` when there is none, and
    `unreadable` when the value is not a number (a text, a blob or a bool is never an age)."""
    if moment is None:
        return "none"
    if isinstance(moment, bool) or not isinstance(moment, int | float):
        return "unreadable"
    return str(max(0, int((now - float(moment)) // unit_seconds)))


def _spool_sidecars(path: str) -> tuple[bool, bool] | None:
    """Whether the spool's write-ahead log (`-wal`) and its shared-memory index (`-shm`) exist, or
    None when either cannot be asked about (the look then reads nothing)."""
    found: list[bool] = []
    for suffix in ("-wal", "-shm"):
        try:
            Path(path + suffix).lstat()
            found.append(True)
        except FileNotFoundError:
            found.append(False)
        except OSError:
            return None
    return found[0], found[1]


def spool_queue_summary(path: str, now: Callable[[], float] = time.time) -> Raw:
    """The mail spool's queue as `ok`, then the count of recipients in each shim status, the count
    of recipients in any other status (`mail_spool_other`), the age of the newest batch in whole
    minutes and the age of the oldest undrained recipient's batch in whole hours (`none` where
    there is none). Otherwise the state word alone: `absent`, `not-regular` or `unreadable`. A file
    that is not a spool with the two queue tables is `unreadable`, never zero. The database is
    opened read-only; no row is read except as a count, a status word or a batch's creation time."""
    try:
        info = Path(path).lstat()
    except FileNotFoundError:
        return Raw(0, ("absent",))
    except OSError:
        return Raw(0, ("unreadable",))
    if not stat.S_ISREG(info.st_mode):
        return Raw(0, ("not-regular",))
    # The sidecars decide how the file may be opened, and nothing else may be created beside it. A
    # WAL database read with its -shm present (ro) creates nothing; with neither -wal nor -shm it is
    # read immutable, which makes no file. A -wal without its -shm is not read at all.
    before = _spool_sidecars(path)
    if before is None or before == (True, False):
        return Raw(0, ("unreadable",))
    uri_mode = "mode=ro" if before[1] else "mode=ro&immutable=1"
    uri = f"{Path(path).as_uri()}?{uri_mode}"
    try:
        connection = sqlite3.connect(uri, uri=True, timeout=5)
    except sqlite3.Error:
        return Raw(0, ("unreadable",))
    try:
        with connection:
            found = connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (?, ?)",
                SPOOL_TABLES,
            ).fetchall()
            if {row[0] for row in found} != set(SPOOL_TABLES):
                return Raw(0, ("unreadable",))
            typed_wrong = connection.execute(SPOOL_TYPE_SQL).fetchone()[0]
            by_status = dict(connection.execute(SPOOL_COUNT_SQL).fetchall())
            newest_row = connection.execute(SPOOL_NEWEST_SQL).fetchone()
            oldest_row = connection.execute(SPOOL_OLDEST_SQL).fetchone()
    except sqlite3.Error:
        return Raw(0, ("unreadable",))
    finally:
        connection.close()
    # A change to the sidecars during the read makes the answer unknown, never a zero.
    if _spool_sidecars(path) != before or typed_wrong:
        return Raw(0, ("unreadable",))
    current = now()
    newest = newest_row[0] if newest_row else None
    oldest = oldest_row[0] if oldest_row else None
    newest_age = _whole_age(current, newest, SPOOL_SECONDS_PER_MINUTE)
    oldest_age = _whole_age(current, oldest, SPOOL_SECONDS_PER_HOUR)
    if "unreadable" in (newest_age, oldest_age):
        return Raw(0, ("unreadable",))
    counts = [str(int(by_status.get(status, 0))) for status in SPOOL_STATUSES]
    other = sum(int(n) for status, n in by_status.items() if status not in SPOOL_STATUSES)
    return Raw(0, ("ok", *counts, str(other), newest_age, oldest_age))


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


def _each_container_rootfs(runner: Runner) -> Raw:
    code, listing = runner((DOCKER, "ps", "--format", "{{.Names}}"), STEP_SECONDS)
    if code != 0:
        return Raw(code)
    lines: list[str] = []
    for name in (line.strip() for line in listing.splitlines() if line.strip()):
        if not CONTAINER_NAME.fullmatch(name):
            lines.append("unreadable")
            continue
        code, text = runner((DOCKER, "inspect", "--format", ROOTFS_FORMAT, name), STEP_SECONDS)
        lines.append(text.strip() if code == 0 else "unreadable")
    return Raw(0, tuple(lines))


def _demo_edge_image(runner: Runner) -> Raw:
    """One word for the demo edge image: `present` or `absent` by the role's own check (the exact
    reference is among the image's repository digests), asked of Docker with the role's exact
    command. `unknown` when no reference is pinned, when Docker fails or times out, or when the
    answer is not in a shape the check reads. A failure is never `absent`. Only the word is
    printed."""
    reference = DEMO_EDGE_IMAGE
    if not reference:
        return Raw(0, ("unknown",))
    argv = (DOCKER, "image", "inspect", "--format", "{{json .RepoDigests}}", reference)
    code, text = runner(argv, STEP_SECONDS)
    if code == 0:
        try:
            digests = json.loads(text)
        except json.JSONDecodeError:
            return Raw(0, ("unknown",))
        if not isinstance(digests, list) or not all(isinstance(item, str) for item in digests):
            return Raw(0, ("unknown",))
        return Raw(0, ("present" if reference in digests else "absent",))
    if code == 1 and "No such image" in text:
        return Raw(0, ("absent",))
    return Raw(0, ("unknown",))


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


def _caddyfile_digest(path: str) -> str:
    """The SHA-256 of one regular file's content, or the word why not. Never printed."""
    try:
        info = Path(path).lstat()
    except FileNotFoundError:
        return "absent"
    except OSError:
        return "unreadable"
    if not stat.S_ISREG(info.st_mode):
        return "none"
    if info.st_size > FILE_LIMIT:
        return "too-large"
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return "unreadable"


_STARTED: Final = re.compile(r" started=(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z")


def _lstat(path: str) -> os.stat_result:
    """`os.lstat` under one name: every change time the load check reads goes through it."""
    return os.lstat(path)


def _later(newest: float | None, value: float) -> float:
    return value if newest is None else max(newest, value)


def _absent_ctime(path: str) -> float | None:
    """When `path` truly does not exist: the change time of its nearest existing ancestor, which a
    create or delete below it changes. None if `path` exists, or the ancestor is not a real
    directory, or anything cannot be read. A broken path is never taken for an absent one."""
    try:
        _lstat(path)
    except FileNotFoundError:
        ancestor = Path(path).parent
    except OSError:
        return None
    else:
        return None
    while True:
        try:
            info = _lstat(str(ancestor))
        except FileNotFoundError:
            if ancestor.parent == ancestor:
                return None
            ancestor = ancestor.parent
            continue
        except OSError:
            return None
        return info.st_ctime if stat.S_ISDIR(info.st_mode) else None


def _matching(directory: str, pattern: str) -> list[str] | None:
    """The names directly in `directory` that `pattern` matches, in name order; None if the
    directory cannot be listed. A listing error is never an empty listing."""
    try:
        with os.scandir(directory) as entries:
            names = [entry.name for entry in entries if fnmatch.fnmatchcase(entry.name, pattern)]
    except OSError:
        return None
    return sorted(names)


def _media_listing(directory: str) -> tuple[int, str]:
    """The count of `*.caddy` files directly in `directory`, and one digest over them. The digest
    is over each file in name order: its name, a NUL, its length in decimal, a NUL, then its bytes.
    Never printed. A directory that truly does not exist is `absent`; a matched entry that is not a
    regular file is `none`; the others are `too-large` or `unreadable`."""
    try:
        info = _lstat(directory)
    except FileNotFoundError:
        return (0, "absent") if _absent_ctime(directory) is not None else (0, "unreadable")
    except OSError:
        return 0, "unreadable"
    if not stat.S_ISDIR(info.st_mode):
        return 0, "none"
    names = _matching(directory, "*.caddy")
    if names is None:
        return 0, "unreadable"
    digest = hashlib.sha256()
    for name in names:
        path = f"{directory}/{name}"
        try:
            info = _lstat(path)
        except OSError:
            return len(names), "unreadable"
        if not stat.S_ISREG(info.st_mode):
            return len(names), "none"
        if info.st_size > FILE_LIMIT:
            return len(names), "too-large"
        try:
            data = Path(path).read_bytes()
        except OSError:
            return len(names), "unreadable"
        digest.update(name.encode() + b"\0" + str(len(data)).encode() + b"\0" + data)
    return len(names), digest.hexdigest()


def _ctime(path: str) -> float | None:
    """The change time of one regular file, or None if it is not one."""
    try:
        info = _lstat(path)
    except OSError:
        return None
    return info.st_ctime if stat.S_ISREG(info.st_mode) else None


def _import_change_time(root: str) -> float | None:
    """The newest change time among what the Caddyfile imports, read through the container root
    `root`: each import directory, its nearest existing ancestor when it truly does not exist (so a
    create, delete or rename counts), and each file its pattern matches. None when any of it is not
    as it must be: a symlink, a non-regular file, a file over `FILE_LIMIT`, or unreadable."""
    newest: float | None = None
    for directory, pattern in CADDY_IMPORTS:
        path = f"{root}{directory}"
        try:
            info = _lstat(path)
        except FileNotFoundError:
            gone = _absent_ctime(path)
            if gone is None:
                return None
            newest = _later(newest, gone)
            continue
        except OSError:
            return None
        if not stat.S_ISDIR(info.st_mode):
            return None
        newest = _later(newest, info.st_ctime)
        names = _matching(path, pattern)
        if names is None:
            return None
        for name in names:
            try:
                entry = _lstat(f"{path}/{name}")
            except OSError:
                return None
            if not stat.S_ISREG(entry.st_mode) or entry.st_size > FILE_LIMIT:
                return None
            newest = _later(newest, entry.st_ctime)
    return newest


def _load_time(pid: str, state: str) -> float | None:
    """The mtime of Caddy's autosave in the container, when it is a regular file written after the
    container started. None otherwise. The start alone is never evidence of a load."""
    start = _STARTED.search(state)
    if start is None:
        return None
    base = datetime.strptime(start.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC)
    started = base.timestamp() + (float(f"0{start.group(2)}") if start.group(2) else 0.0)
    try:
        info = _lstat(f"{PROC_ROOT}/{pid}/root{CADDY_AUTOSAVE_IN_CONTAINER}")
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_mtime <= started:
        return None
    return info.st_mtime


def _caddy_loaded(
    pid: str,
    state: str,
    running: str,
    host: str,
    running_media: tuple[int, str],
    host_media: tuple[int, str],
    root: str,
) -> str:
    """`yes` only when every input is as it must be and the autosave is a load written after every
    change to what Caddy reads: the Caddyfile (its host file, which is what the mount shows), every
    import directory and file. The mount must be the expected directory mount, not a file mount.
    `no` is never printed: a reload that yields an identical config writes nothing, so a load that
    did not happen cannot be told from one that changed nothing. Anything else is `unknown`."""
    if CADDY_PID.fullmatch(pid) is None:
        return "unknown"
    line = _CADDY_LINE.fullmatch(state.strip())
    if line is None or line.group(3) != "expected" or line.group(5):
        return "unknown"
    if _SHA_HEX.fullmatch(running) is None or running != host:
        return "unknown"
    media = running_media[1]
    if media != host_media[1] or (media != "absent" and _SHA_HEX.fullmatch(media) is None):
        return "unknown"
    caddyfile = _ctime(f"{EDGE_CADDY_DIR}/Caddyfile")
    imports = _import_change_time(root)
    load = _load_time(pid, state)
    if caddyfile is None or imports is None or load is None:
        return "unknown"
    return "yes" if load > max(caddyfile, imports) else "unknown"


def _caddy_config(runner: Runner) -> Raw:
    """Six lines: the STATE-line of the caddy container (or `absent`); the digest of the Caddyfile
    its running process sees through the container root; the digest of the host's Caddyfile; the
    media files the container sees and the host's, each as `COUNT DIGEST`; then `caddy_loaded`."""
    host = _caddyfile_digest(f"{EDGE_CADDY_DIR}/Caddyfile")
    host_media = _media_listing(EDGE_MEDIA_DIR)
    code, listing = runner(CADDY_PS_ARGV, STEP_SECONDS)
    if code != 0:
        return Raw(code)
    if EDGE_CADDY_CONTAINER not in {line.strip() for line in listing.splitlines()}:
        return Raw(0, ("absent", "none", host, "0 none", _media_line(host_media), "unknown"))
    _, state = runner(CADDY_INSPECT_ARGV, STEP_SECONDS)
    _, pid = runner(CADDY_PID_ARGV, STEP_SECONDS)
    pid = pid.strip()
    root = f"{PROC_ROOT}/{pid}/root"
    valid = CADDY_PID.fullmatch(pid) is not None
    running = _caddyfile_digest(f"{root}{EDGE_CADDY_FILE_IN_CONTAINER}") if valid else "none"
    running_media = _media_listing(f"{root}{EDGE_MEDIA_IN_CONTAINER}") if valid else (0, "none")
    loaded = _caddy_loaded(pid, state, running, host, running_media, host_media, root)
    return Raw(
        0,
        (
            state.strip(),
            running,
            host,
            _media_line(running_media),
            _media_line(host_media),
            loaded,
        ),
    )


def _media_line(listing: tuple[int, str]) -> str:
    count, digest = listing
    return f"{count} {digest}"


def _private_ipv4(text: str) -> bool:
    """Whether `text` is an IPv4 address of a private range: not loopback, not link-local (so the
    metadata service's own address is not one of them)."""
    try:
        address = ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return address.is_private and not address.is_loopback and not address.is_link_local


def _connect_in_namespace(pid: int, host: str, port: int) -> str:
    """In the calling process only, which is the forked child of `Files.egress_connect`: enter the
    network namespace of `pid` with setns(2), then make one TCP connect. Returns one word of
    `EGRESS_CONNECT_WORDS`. Nothing is sent."""
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        setns = libc.setns
    except (OSError, AttributeError):
        return "tool-missing"
    setns.argtypes = (ctypes.c_int, ctypes.c_int)
    setns.restype = ctypes.c_int
    try:
        fd = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY)
    except OSError:
        return "no-namespace"
    try:
        entered = setns(fd, 0) == 0
    finally:
        os.close(fd)
    if not entered:
        return "no-namespace"
    return _connect_here(host, port)


def _connect_here(host: str, port: int) -> str:
    """One TCP connect from the calling process's own namespace. Refused and timed out are the two
    blocked words; any other failure is `unreached` and never counts as blocked."""
    try:
        with socket.create_connection((host, port), timeout=PROBE_SECONDS):
            return "connected"
    except ConnectionRefusedError:
        return "refused"
    except TimeoutError:
        return "timeout"
    except OSError:
        return "unreached"


def _egress_inspect(text: str) -> tuple[int, bool, bool] | None:
    """The pid, whether the network mode is `none`, and whether the Ghost content is mounted; None
    when the answer is not that shape (the container is then judged as not inspected)."""
    match = EGRESS_INSPECT_LINE.fullmatch(text.strip())
    if match is None:
        return None
    pid, mode, ghost = match.groups()
    return int(pid), mode == "none", ghost is not None


def _egress_word(word: str) -> str:
    """The printed word of one connect: `connected`; `refused_or_dropped` with its reason; or
    `not_tried` with why no connect was made."""
    if word == "connected":
        return "connected"
    if word in ("refused", "timeout"):
        return f"refused_or_dropped {word}"
    return f"not_tried {word}"


def _probe_word(files: Files, pid: int | None, target: tuple[str, int] | None, missing: str) -> str:
    """One connect's printed word: not tried when the address is unknown or the namespace is not."""
    if target is None:
        return f"not_tried {missing}"
    if pid is None:
        return "not_tried no-namespace"
    return _egress_word(files.egress_connect(pid, target[0], target[1]))


def _container_egress(runner: Runner, files: Files) -> Raw:
    """One line per probed running container, its three words joined by `|` (metadata, private,
    database), after a leading `omitted=N` line that counts the containers past the bound. Each
    container is named by position only; its name is used to inspect it and never returned."""
    code, listing = runner((DOCKER, "ps", "--format", "{{.Names}}"), STEP_SECONDS)
    if code != 0:
        return Raw(code)
    db_host, db_port, peer, peer_port = files.egress_targets()
    db_target = (db_host, db_port) if db_host and db_port else None
    # The peer is tried from the container only when the host reaches it itself first.
    peer_target: tuple[str, int] | None = None
    peer_missing = "no-private-address"
    if peer is not None and peer_port is not None:
        if files.host_connect(peer, peer_port) == "connected":
            peer_target = (peer, peer_port)
        else:
            peer_missing = "no-private-listener"
    names = [
        name
        for name in (line.strip() for line in listing.splitlines())
        if CONTAINER_NAME.fullmatch(name)
    ]
    lines = [f"omitted={max(0, len(names) - EGRESS_MAX_CONTAINERS)}"]
    for name in names[:EGRESS_MAX_CONTAINERS]:
        _, text = runner((DOCKER, "inspect", "--format", EGRESS_INSPECT_FORMAT, name), STEP_SECONDS)
        parsed = _egress_inspect(text)
        if parsed is None:
            words = ("not_tried no-namespace",) * 3
        else:
            pid, network_none, ghost = parsed
            if network_none:
                # Nothing can leave a container with no network: none of its three lines is judged.
                words = ("not_applicable network-none",) * 3
            else:
                words = (
                    _probe_word(files, pid, EGRESS_METADATA, "no-metadata-address"),
                    _probe_word(files, pid, peer_target, peer_missing),
                    _probe_word(files, pid, db_target, "no-database-address")
                    if ghost
                    else "not_applicable not-ghost",
                )
        lines.append("|".join(words))
    return Raw(0, tuple(lines))


def run_step(step: Step, runner: Runner, files: Files) -> Raw:
    """Run one step that has passed `assert_read_only`, and return what it read."""
    assert_read_only(step)
    if isinstance(step, CaddyConfig):
        return _caddy_config(runner)
    if isinstance(step, EgressProbe):
        return _container_egress(runner, files)
    if isinstance(step, Run):
        code, text = runner(step.argv, STEP_SECONDS)
        return Raw(code, tuple(text.splitlines()))
    if isinstance(step, EachContainerRootfs):
        return _each_container_rootfs(runner)
    if isinstance(step, EachContainer):
        return _each_container(step.format, runner)
    if isinstance(step, NamedContainers):
        return _named_containers(step.format, runner)
    if isinstance(step, EachImage):
        return _each_image(step.format, runner)
    if isinstance(step, DemoEdgeImage):
        return _demo_edge_image(runner)
    if isinstance(step, Fact):
        return files.fact(step.name)
    if isinstance(step, Tail):
        return files.tail(step.path)
    if isinstance(step, Digest):
        return files.digest(step.path)
    if isinstance(step, Commit):
        return files.commit(step.path)
    if isinstance(step, Stat):
        return files.file_stat(step.path)
    if isinstance(step, Document):
        return files.document(step.path)
    if isinstance(step, SecretStat):
        return files.secret_stat(step.path)
    if isinstance(step, DrainTokenHash):
        return files.drain_token_hash(step.slug)
    if isinstance(step, PublicKeyFile):
        return files.public_key_file(step.path)
    if isinstance(step, ControllerRelease):
        return files.controller_release()
    if isinstance(step, Pin):
        return files.pin(step.path)
    if isinstance(step, RegistryConfig):
        return files.registry_config(step.path)
    if isinstance(step, Answer):
        return files.answer(step.slot, step.colour)
    if isinstance(step, TenantRouterUnits):
        return _tenant_router_units(runner, files)
    if isinstance(step, TenantRouters):
        return files.tenant_routers()
    if isinstance(step, TenantColours):
        return files.tenant_colours()
    if isinstance(step, NodeEnv):
        return _each_container(NODE_ENV_FORMAT, runner)
    if isinstance(step, MediaTrees):
        return files.media_trees()
    if isinstance(step, ExportManifest):
        return files.export_manifest()
    if isinstance(step, EdgeCertAsk):
        return files.edge_cert_ask()
    if isinstance(step, TenantScrapeUp):
        return files.tenant_scrape_up()
    if isinstance(step, PrometheusSeries):
        return files.prometheus_series()
    if isinstance(step, GrafanaHealth):
        return files.grafana_health()
    if isinstance(step, EdgeUpstreams):
        return files.edge_upstreams()
    if isinstance(step, UptimeSamples):
        return files.uptime_samples()
    if isinstance(step, SpoolQueue):
        return files.spool_queue()
    return files.names(step.directory)


# --- the formatters: raw output in, allowed fields out ---------------------------------------

Formatter = Callable[[Out, Sequence[Raw]], None]

_JOURNAL_LINE: Final = re.compile(
    r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})([+-]\d{2}:?\d{2}|Z)\s+(.*)\Z"
)
_ERROR_CLASS: Final = re.compile(r"(?i)\b(error|fatal|panic|exception|failed|failure)\b")
_TIMEOUT_CLASS: Final = re.compile(r"(?i)time[ds]?[ -]?out")
_DENIED_CLASS: Final = re.compile(r"(?i)\b(denied|refused|unauthori[sz]ed|forbidden)\b")
# A login is the whole message of a journal entry: host, the program's name with its pid, a colon,
# then `Accepted`. The words anywhere else in a message (a refused user named `Accepted`, a user
# name that holds a prefix) are not a login. `_JOURNAL_LINE` has already taken the time off.
_SSH_MESSAGE: Final = r"^\S+ [\w.@-]+(?:\[\d+\])?: Accepted "
_SSH_ACCEPTED: Final = re.compile(_SSH_MESSAGE + r"\w+ for\b")
# The source address of an accepted login: its kind is counted, the address is never printed.
_SSH_SOURCE: Final = re.compile(_SSH_MESSAGE + r"\w+ for \S+ from (\S+) port\b")
# An accepted login as sshd logs it at the default level: the method, the account, the source and,
# for a key, the type and the fingerprint (a certificate's own fingerprint comes first). The
# fingerprint must be exactly 43 characters and end the word, so a longer string is no fingerprint.
_SSH_KEY_LOGIN: Final = re.compile(
    _SSH_MESSAGE + r"\w+ for (\S+) from (\S+) port \d{1,5} ssh2"
    r"(?:: \S+ (SHA256:[A-Za-z0-9+/]{43})(?=\s|\Z))?"
)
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
# The health report's line in the delivery log (pull_trigger.py writes it beside a run's line).
HEALTH_PREFIX: Final = "health-report="
_HEALTH_LINE: Final = re.compile(
    r"health-report=(?P<word>green|red|known-red|none) count=(?P<count>[0-9]{1,6})"
    r" commit=(?P<commit>[0-9a-f]{40})(?: reason=[a-z-]+)?\Z"
)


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
    # The earliest and latest times, whichever order journalctl lists them in (with `--grep` and
    # `-n` it may list the newest first).
    first = (
        min(moment for moment, _ in entries).strftime("%Y-%m-%dT%H:%M:%SZ") if entries else "none"
    )
    last = (
        max(moment for moment, _ in entries).strftime("%Y-%m-%dT%H:%M:%SZ") if entries else "none"
    )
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
    lines = [line.strip() for line in log.lines if line.strip()]
    # The health report writes its own line beside a run's; it is not a run, and is shown alone.
    health = [line for line in lines if line.startswith(HEALTH_PREFIX)]
    runs = [dict(_LOG_FIELD.findall(line)) for line in lines if not line.startswith(HEALTH_PREFIX)]
    out.put("runs_logged", len(runs))
    _health_report(out, health[-1] if health else None)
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


def _health_report(out: Out, line: str | None) -> None:
    """The newest health report line, as three fixed fields: its word, its count and a short commit.

    Nothing else of the line is shown. No line gives ``absent``; a line of another shape gives
    ``malformed`` and no count or commit.
    """
    if line is None:
        out.put("health_report_last_word", "absent")
        out.put("health_report_last_count", "none")
        out.put("health_report_last_commit", "absent")
        return
    found = _HEALTH_LINE.match(line)
    if found is None:
        out.put("health_report_last_word", "malformed")
        out.put("health_report_last_count", "none")
        out.put("health_report_last_commit", "malformed")
        return
    out.put("health_report_last_word", found["word"])
    out.put("health_report_last_count", found["count"])
    out.put("health_report_last_commit", found["commit"][:12])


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


def _failed_name(line: str) -> str:
    """The unit a `list-units --failed` line names, when it is on the closed list; else `other`."""
    words = line.replace("\u25cf", " ").split()
    return words[0] if words and words[0] in UNITS else OTHER


def _failed_word(name: str, file: str) -> str:
    """The word for one failed unit, safe in a public log.

    A unit on the closed list is named. So is one whose file the operating system's packages
    installed, by its file's name: `foo@.service` for every instance, so what stands behind the `@`
    is never printed. A unit file of the estate's own that is on no list may carry a site's name, so
    it is `own-unlisted`; one with no file of either kind is `no-packaged-file`.
    """
    if name in UNITS:
        return name
    directory, _, base = file.rpartition("/")
    if base in OWN_UNIT_TEMPLATES:
        return base
    if directory in PACKAGED_UNIT_DIRS and _PACKAGED_UNIT.fullmatch(base):
        return base
    return "own-unlisted" if directory == OWN_UNIT_DIR else "no-packaged-file"


def _failed_details(out: Out, raw: Raw) -> None:
    """For each failed unit: its word, since when, its result and its last exit code."""
    _exit(out, "failed_show_exit", raw)
    if raw.code != 0:
        return
    index = 0
    for block in "\n".join(raw.lines).split("\n\n"):
        props = _properties(Raw(0, tuple(block.splitlines())))
        if props.get("ActiveState") != "failed":
            continue
        index += 1
        word = _failed_word(props.get("Id", ""), props.get("FragmentPath", ""))
        since = _SYSTEMD_STAMP.fullmatch(props.get("StateChangeTimestamp", ""))
        status = props.get("ExecMainStatus", "")
        out.put(f"failed_{index}_unit", word)
        out.put(f"failed_{index}_since", _stamp(since[1], since[2]) if since else "none")
        out.put(
            f"failed_{index}_result", _pick(props.get("Result", "") or "none", UNIT_RESULT, OTHER)
        )
        out.put(f"failed_{index}_exit_status", status if status.isdigit() else "none")


def fmt_units(out: Out, results: Sequence[Raw]) -> None:
    """Each named unit's active state, the failed units (each named if listed), and the timers."""
    active, failed, timers, details = results
    _failed_details(out, details)
    states = [line.strip() for line in active.lines if line.strip()]
    for index, unit in enumerate(UNITS):
        state = states[index] if len(states) == len(UNITS) else "unknown"
        out.put(f"unit_{_slug(unit)}_active", _pick(state, UNIT_ACTIVE, "unknown"))
    _exit(out, "failed_units_exit", failed)
    if failed.code == 0:
        named = [line for line in failed.lines if line.strip()]
        out.put("failed_units", len(named))
        for index, line in enumerate(named, start=1):
            out.put(f"failed_unit_{index}", _failed_name(line))
    _exit(out, "timers_exit", timers)
    if timers.code == 0:
        out.put(
            "timers_listed",
            sum(1 for line in timers.lines if any(w.endswith(".timer") for w in line.split())),
        )
        for unit in UNITS:
            if unit.endswith(".timer"):
                out.put(f"unit_{_slug(unit)}_next", _timer_next(timers.lines, unit))


def _timer_next(lines: Sequence[str], timer: str) -> str:
    """The next run of a timer, as the list prints it in its first four words (UTC), or `none`."""
    for line in lines:
        words = line.split()
        if timer in words:
            found = _SYSTEMD_STAMP.fullmatch(" ".join(words[:4]))
            return _stamp(found[1], found[2]) if found else "none"
    return "none"


def _properties(raw: Raw) -> dict[str, str]:
    return dict(line.partition("=")[::2] for line in raw.lines if "=" in line)


def _journal_reason(text: str) -> tuple[str, str]:
    """The closed error class and the exception class name of one router's journal, read from the
    message of each entry. Messages are matched and never printed; only the class name is kept."""
    error_class, exception = "none", "none"
    for line in text.splitlines():
        found = _JOURNAL_LINE.fullmatch(line)
        if found is None:
            continue
        message = found[3].partition(": ")[2]
        exit_match = TENANT_EXIT_CODE.search(message)
        if exit_match is not None:
            error_class = "exit-code" if exit_match[1] == "exited" else "signal"
        name_match = TENANT_EXCEPTION_NAME.match(message)
        if name_match is not None:
            name = name_match[1].rsplit(".", 1)[-1]
            if name.endswith(TENANT_EXCEPTION_SUFFIX):
                exception = "redacted" if SECRET_LIKE.search(name) else name
    return error_class, exception


def _tenant_unit_line(show_text: str, journal_text: str) -> str:
    """One unit's fields joined by `|`, each already a closed word or a count."""
    props = _properties(Raw(0, tuple(show_text.splitlines())))
    error_class, exception = _journal_reason(journal_text)
    restarts = props.get("NRestarts", "")
    status = props.get("ExecMainStatus", "")
    return "|".join(
        (
            _pick(props.get("ActiveState", ""), UNIT_ACTIVE, "unknown"),
            _pick(props.get("SubState", ""), UNIT_SUB, OTHER),
            _pick(props.get("Result", ""), UNIT_RESULT, OTHER),
            restarts if restarts.isdigit() else "none",
            status if status.isdigit() else "none",
            error_class,
            exception,
        )
    )


def _tenant_router_units(runner: Runner, files: Files) -> Raw:
    """One line per claimed tenant's router unit, in uid order (the lines carry no uid)."""
    uids = files.tenant_router_uids()
    if uids.code != 0:
        return Raw(uids.code)
    lines: list[str] = []
    for uid in uids.lines:
        unit = TENANT_ROUTER_UNIT.format(uid=uid)
        show_argv, journal_argv = _tenant_show(unit), _tenant_journal(unit)
        _assert_command(show_argv)
        _assert_command(journal_argv)
        show_text = runner(show_argv, STEP_SECONDS)[1]
        journal_text = runner(journal_argv, STEP_SECONDS)[1]
        lines.append(_tenant_unit_line(show_text, journal_text))
    return Raw(0, tuple(lines))


def fmt_tenant_routers(out: Out, results: Sequence[Raw]) -> None:
    """Per tenant router unit, by position: active and sub state, result, restarts, exec status,
    and the closed error class and exception class from its journal. Never a uid, name or message.
    """
    units = results[0].lines
    out.put("tenant_routers_units", str(len(units)))
    for index, line in enumerate(units, start=1):
        fields = line.split("|")
        if len(fields) != 7:
            continue
        active, sub, result, restarts, status, error_class, exception = fields
        out.put(f"tenant_router_{index}_active", active)
        out.put(f"tenant_router_{index}_sub", sub)
        out.put(f"tenant_router_{index}_result", result)
        out.put(f"tenant_router_{index}_restarts", restarts)
        out.put(f"tenant_router_{index}_exec_status", status)
        out.put(f"tenant_router_{index}_error_class", error_class)
        out.put(f"tenant_router_{index}_exception", exception)


def fmt_unit_status(out: Out, results: Sequence[Raw]) -> None:
    """Load, active and sub state, enablement, result, restarts and start time of each unit."""
    unit_results = results[: len(UNITS)]
    sandbox = results[len(UNITS)]
    slot_end = len(UNITS) + 1 + len(SLOT_UNITS)
    answers_end = slot_end + len(SLOT_NAMES) * len(COLOURS)
    _sandbox(out, sandbox)
    _slot_units(out, results[len(UNITS) + 1 : slot_end])
    _slot_answers(out, results[slot_end:answers_end])
    _tenant_routers(out, results[answers_end], results[answers_end + 1])
    _tenant_colours(out, results[answers_end + 2])
    _mail_collector_state(out, results[answers_end + 3])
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
        finish = _SYSTEMD_STAMP.fullmatch(props.get("ExecMainExitTimestamp", ""))
        out.put(f"unit_{slug}_finished", _stamp(finish[1], finish[2]) if finish else "none")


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


def _unit_states(raw: Raw) -> dict[str, str]:
    """The active state of each tenant router unit the unit list names."""
    states: dict[str, str] = {}
    for line in raw.lines:
        tokens = line.lstrip("● ").split()
        if len(tokens) >= 3 and tokens[0].startswith("branchleft-tenant-health@"):
            states[tokens[0]] = tokens[2]
    return states


def _tenant_routers(out: Out, units: Raw, probe: Raw) -> None:
    """Whether the tenant routers are on this host, and for each claimed tenant whether its unit is
    active and its `/healthz` answers 200. A claimed tenant with no router, or a router that is not
    healthy, is red. A host the routers are not installed on says `no` and is not red. Counts
    only."""
    state = probe.lines[0] if probe.code == 0 and probe.lines else "error"
    wired = state != "not-wired"
    out.put("tenant_routers_wired", "yes" if wired else "no")
    out.put("tenant_routers_state", _pick(state, TENANT_STATE_WORDS, "error"))
    states = _unit_states(units)
    claims = active = absent = healthy = red = 0
    for line in probe.lines[1:] if wired else ():
        claims += 1
        parts = line.split()
        if len(parts) != 3 or not parts[0].isdigit():
            red += 1
            continue
        uid, _port, answer = parts
        unit = TENANT_ROUTER_UNIT.format(uid=uid)
        unit_active = states.get(unit) == "active"
        active += unit_active
        absent += unit not in states
        healthy += answer == "200"
        red += not (unit_active and answer == "200")
    out.put("tenant_routers_claims", str(claims))
    out.put("tenant_routers_active", str(active))
    out.put("tenant_routers_absent", str(absent))
    out.put("tenant_routers_healthy", str(healthy))
    out.put("tenant_routers_red", str(red))


def _tenant_colours(out: Out, raw: Raw) -> None:
    """How many claims' colour a answers 200, how many colour b does, and whether every claim
    refuses a GET that names no colour. Counts and a closed word only; zero when the look could
    not read."""
    words = raw.lines if raw.code == 0 and len(raw.lines) == 3 else ("0", "0", "false")
    out.put("tenant_routers_colour_a_answering", words[0])
    out.put("tenant_routers_colour_b_answering", words[1])
    out.put("tenant_routers_no_colour_refused", words[2])


def _node_env(out: Out, raw: Raw) -> None:
    """How many containers carry a NODE_ENV entry, how many of those are production, and whether
    every one is. Only the fixed words of `NODE_ENV_FORMAT` are counted; a container with no
    NODE_ENV entry (a sidecar, say) is not counted at all."""
    checked = production = 0
    for line in raw.lines if raw.code == 0 else ():
        words = line.split()
        if "env-key" in words:
            checked += 1
            production += "env-production" in words
    out.put("containers_node_env_checked", checked)
    out.put("containers_node_env_production", production)
    out.put("containers_node_env_production_all", checked >= 1 and production == checked)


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
_STACK_IMAGE: Final = re.compile(
    r"([a-z0-9][a-z0-9._/-]{0,199})(?::([A-Za-z0-9._-]{1,128}))?@(sha256:[0-9a-f]{64})\Z"
)


def _stack_image(text: str) -> str:
    """The reference a container runs, as `repository:tag@digest` (the tag optional) when the
    repository is on `PORTAL_IMAGE_REPOSITORIES`; `other` for any other reference, `none` when the
    container is not running or the reference has no digest."""
    if text == "absent" or not text:
        return "none"
    found = _STACK_IMAGE.fullmatch(text)
    if found is None:
        return "other"
    repo, tag, digest = found[1], found[2], found[3]
    if repo not in PORTAL_IMAGE_REPOSITORIES:
        return "other"
    return f"{repo}:{tag}@{digest}" if tag else f"{repo}@{digest}"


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
        out.put(f"portal_stack_{service}_image", _stack_image(text))
        if service in PORTAL_STACK_PINNED:
            out.put(
                f"portal_stack_{service}_matches_pin",
                digest != "none" and digest == pinned,
            )


_OWNER_SECRET_LINE: Final = re.compile(r"checked( owner-secret)?")


def _owner_secret(out: Out, raw: Raw) -> None:
    """Whether the provisioning service has the owner login's secret mounted: yes or no, or why not.
    The line must be exactly the format's words; any other text is `unreadable`, never printed."""
    if raw.code != 0:
        out.put("provisioning_owner_login_secret_mounted", "unreadable")
        return
    service = next(
        (line.partition(" ")[2] for line in raw.lines if line.startswith("provisioning ")),
        None,
    )
    if service is None or service == "absent":
        out.put("provisioning_owner_login_secret_mounted", "not-running")
        return
    found = _OWNER_SECRET_LINE.fullmatch(service.strip())
    if found is None:
        out.put("provisioning_owner_login_secret_mounted", "unreadable")
    else:
        out.put("provisioning_owner_login_secret_mounted", "yes" if found[1] else "no")


def _egress_verdict(rows: Sequence[tuple[str, str, str]], omitted: int) -> str:
    """`no` when the metadata service or the peer connected in any judged container. `yes` only when
    nothing was omitted, every Ghost container's database connect succeeded (the control, and at
    least one Ghost container must be judged), and no metadata or peer probe was not tried.
    Otherwise `unknown`. A `not_applicable` word is a line the policy keeps off on purpose.
    """
    if any(word == "connected" for metadata, other, _db in rows for word in (metadata, other)):
        return "no"
    if omitted > 0:
        return "unknown"
    ghosts = [
        database
        for _metadata, _other, database in rows
        if not database.startswith("not_applicable")
    ]
    if not ghosts or any(database != "connected" for database in ghosts):
        return "unknown"
    probes = [
        word
        for metadata, other, _db in rows
        for word in (metadata, other)
        if not word.startswith("not_applicable")
    ]
    if any(word.startswith("not_tried") for word in probes):
        return "unknown"
    return "yes"


def fmt_container_egress(out: Out, results: Sequence[Raw]) -> None:
    """Per probed container, by position: the word of each of the three connects; then how many
    containers were past the bound, and the summary word. A listing that failed is `unknown`."""
    (raw,) = results
    _exit(out, "egress_listing_exit", raw)
    rows: list[tuple[str, str, str]] = []
    omitted = 0
    if raw.code == 0:
        for line in raw.lines:
            if line.startswith("omitted="):
                omitted = int(line.removeprefix("omitted="))
                continue
            parts = [part.strip() for part in line.split("|")]
            if len(parts) == 3:
                rows.append((parts[0], parts[1], parts[2]))
    out.put("containers_probed", len(rows))
    out.put("containers_omitted", omitted)
    for index, (metadata, other, database) in enumerate(rows, start=1):
        out.put(f"container_{index}_metadata", metadata)
        out.put(f"container_{index}_private", other)
        out.put(f"container_{index}_database", database)
    out.put("container_egress_ok", _egress_verdict(rows, omitted) if raw.code == 0 else "unknown")


def fmt_container_health(out: Out, results: Sequence[Raw]) -> None:
    """Per container, by position: image id, state, health, restart count, start time, and its
    named volumes (name and destination in the container); then the demo slots' volumes."""
    inspected, volume_list, named, pin, *rest = results
    *directories, owner_secret, node_env = rest
    _slot_volumes(out, volume_list, directories)
    _portal_stack(out, named, pin)
    _owner_secret(out, owner_secret)
    _node_env(out, node_env)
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
    listing, revisions, edge, *rest = results
    pins, registry = rest[: len(PIN_FILES)], rest[len(PIN_FILES) :]
    _exit(out, "images_exit", listing)
    _exit(out, "images_revision_exit", revisions)
    out.put("demo_edge_image", edge.lines[0] if edge.lines else "unknown")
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
    the export bundler's commit id; then the two documents."""
    digest_paths = (*DIGEST_PATHS, *EXPORT_DIGEST_PATHS)
    count = len(digest_paths)
    digests, commit, (demo, pending) = results[:count], results[count], results[count + 1 :]
    _put_digests(out, digests, digest_paths)
    out.put(EXPORT_COMMIT_FIELD, _commit(commit))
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


def _named_id(value: object) -> bool:
    """Whether a value is a non-empty string, as the sign-in settings reader requires of an id."""
    return isinstance(value, str) and value != ""


def _customer_setting_set(value: object) -> bool:
    """Whether a setting holds a value: a non-empty text, or a number (never a boolean)."""
    if isinstance(value, bool):
        return False
    return isinstance(value, int) or (isinstance(value, str) and value != "")


def _customer_stack(out: Out, raw: Raw) -> None:
    """Whether the controller's configuration switches the database on, and for its customer stack
    whether each required setting is set. Yes or no only: no value, host, region, endpoint or path
    of the file is printed. A file that is not an object prints its state word alone."""
    state = raw.lines[0] if raw.lines else "absent"
    text = raw.lines[1] if len(raw.lines) > 1 else ""
    document = _json_object(state, text)
    if document is None:
        status = "malformed" if state == "ok" else _pick(state, READ_STATUS, "unreadable")
        out.put("controller_config_status", status)
        return
    stack = document.get("customerStack")
    settings = stack if isinstance(stack, dict) else {}
    out.put("controller_config_status", "ok")
    out.put("controller_database_switch", document.get("source") == "database")
    out.put("controller_customer_stack_present", isinstance(stack, dict))
    for name, key in CUSTOMER_STACK_SETTINGS:
        out.put(f"controller_customer_{name}_set", _customer_setting_set(settings.get(key)))


def _signin_settings(out: Out, raw: Raw) -> None:
    """Whether the sign-up application's org and client ids are named, and how many tenant ids the
    sign-in settings name. Only these are printed: a file that is not an object with a tenant map
    prints its state word alone. No id, name or other text of the file is printed."""
    state = raw.lines[0] if raw.lines else "absent"
    text = raw.lines[1] if len(raw.lines) > 1 else ""
    document = _json_object(state, text)
    tenants = document.get("tenantOrgIds") if document is not None else None
    if document is None or not isinstance(tenants, dict):
        status = "malformed" if state == "ok" else _pick(state, READ_STATUS, "unreadable")
        out.put("signin_settings_status", status)
        return
    clients = document.get("clientIds")
    out.put("signin_settings_status", "ok")
    out.put("signin_settings_prospect_org", _named_id(document.get("prospectOrgId")))
    out.put(
        "signin_settings_prospect_client",
        _named_id(clients.get("prospect")) if isinstance(clients, dict) else False,
    )
    out.put("signin_settings_tenants", len(tenants))


def _identity_outcome(out: Out, raw: Raw) -> None:
    """The identity step's outcome record: its outcome word (`unknown` for any other word), its exit
    code (0 to 255, or none) and one boolean per kind it names. A file that is not exactly an object
    of the three keys, with the types the step writes, prints its status word alone. No text of the
    file is printed."""
    state = raw.lines[0] if raw.lines else "absent"
    text = raw.lines[1] if len(raw.lines) > 1 else ""
    document = _json_object(state, text)
    kinds = document.get("kinds") if document is not None else None
    exit_code = document.get("exit") if document is not None else None
    outcome = document.get("outcome") if document is not None else None
    well_formed = (
        document is not None
        and set(document) == {"outcome", "kinds", "exit"}
        and isinstance(outcome, str)
        and isinstance(kinds, list)
        and all(isinstance(kind, str) for kind in kinds)
        and (exit_code is None or (type(exit_code) is int and 0 <= exit_code <= 255))
    )
    if not well_formed:
        status = "malformed" if state == "ok" else _pick(state, READ_STATUS, "unreadable")
        out.put("signin_run_status", status)
        return
    named = {kind for kind in kinds if isinstance(kind, str)} if isinstance(kinds, list) else set()
    out.put("signin_run_status", "ok")
    out.put("signin_run_outcome", outcome if outcome in RUN_OUTCOME_WORDS else "unknown")
    out.put("signin_run_exit", "none" if exit_code is None else exit_code)
    for kind in RUN_KINDS:
        out.put(f"signin_run_kind_{kind}", kind in named)
    out.put("signin_run_kind_other", bool(named - set(RUN_KINDS)))


def _word_set(value: object) -> frozenset[str] | None:
    """The words of a JSON list of strings, or None for anything else."""
    if not isinstance(value, list) or not all(isinstance(word, str) for word in value):
        return None
    return frozenset(str(word) for word in value)


def _found(create: bool, differs: bool) -> str:
    """The word of `IDENTITY_FOUND` for one kind of object."""
    return IDENTITY_FOUND[int(create) + 2 * int(differs)]


def _identity_check(out: Out, raw: Raw) -> None:
    """What the read-only identity check found: its exit code (0 to 255) and, for each kind of
    object, whether some would be created, some differ, both or none. A file that is not exactly an
    object of the three keys, with the types the role writes, prints its status word alone. No text
    of the file is printed."""
    state = raw.lines[0] if raw.lines else "absent"
    text = raw.lines[1] if len(raw.lines) > 1 else ""
    document = _json_object(state, text) or {}
    create, differs = _word_set(document.get("create")), _word_set(document.get("differs"))
    code = document.get("exit")
    if (
        set(document) != {"create", "differs", "exit"}
        or create is None
        or differs is None
        or type(code) is not int
        or not 0 <= code <= 255
    ):
        status = "malformed" if state == "ok" else _pick(state, READ_STATUS, "unreadable")
        out.put("signin_check_status", status)
        return
    out.put("signin_check_status", "ok")
    out.put("signin_check_exit", code)
    for kind in IDENTITY_KINDS:
        out.put(f"signin_check_{kind}", _found(kind in create, kind in differs))
    known = frozenset(IDENTITY_KINDS)
    out.put("signin_check_other", _found(bool(create - known), bool(differs - known)))


def _tenant_scrape_public(out: Out, raw: Raw) -> None:
    """The monitoring tunnel's public half when the file holds exactly one `ssh-ed25519` line of two
    or three fields (type, base64, and an optional comment); only the type and the base64 are
    printed. Any other text, or more than one line, is `unreadable`, and none of it is printed."""
    state = raw.lines[0] if raw.lines else "absent"
    text = raw.lines[1] if len(raw.lines) > 1 else ""
    lines = text.splitlines()
    fields = lines[0].split() if len(lines) == 1 else []
    if state == "ok" and len(fields) in (2, 3):
        key = f"{fields[0]} {fields[1]}"
        if _SSH_ED25519_PUBLIC_KEY.fullmatch(key):
            out.put("tenant_scrape_public_status", "ok")
            out.put("tenant_scrape_public_key", key)
            return
    out.put("tenant_scrape_public_status", "unreadable" if state == "ok" else state)


def fmt_etc_branchleft(out: Out, results: Sequence[Raw]) -> None:
    """The count of entries in seven directories, whether they are root-only, the monitoring
    tunnel's public half (`_tenant_scrape_public`) and edge1's Prometheus view of the tenant hosts
    (`_tenant_scrape_up_fields`), then three owners, the sign-in settings' ids and tenant count, the
    identity step's outcome record, and what the identity check found."""
    *directories, scrape, up, owners, signin, identity, identity_check = results
    for prefix, raw in zip(
        (
            "etc_branchleft",
            "secrets_dir",
            "control_plane",
            "run_branchleft",
            "journey_dir",
            "edge_descriptors",
            "support_access",
        ),
        directories,
        strict=True,
    ):
        _directory(out, prefix, raw)
    _owners(out, owners)
    _signin_settings(out, signin)
    _identity_outcome(out, identity)
    _identity_check(out, identity_check)
    _tenant_scrape_public(out, scrape)
    _tenant_scrape_up_fields(out, up)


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


def _covers(local: str, address: str) -> bool:
    """Whether a listening socket's local address (`host:port`, as `ss` prints it) is the expected
    address on the broker port, or a wildcard on that port (which accepts on every address)."""
    host, _, port = local.rpartition(":")
    host = host.strip("[]").partition("%")[0]
    wildcard = host in ("*", "0.0.0.0", "::")  # noqa: S104 (a word read from `ss`, nothing is bound)
    return port == str(BROKER_LISTEN_PORT) and (host == address or wildcard)


def fmt_drain_token_hash(out: Out, results: Sequence[Raw]) -> None:
    """Each drain token file's state word, and its SHA-256 only when the state is `ok`. The
    formatter sees the hash and the word, never the token: the step returns nothing else."""
    for slug, raw in zip(DRAIN_TOKEN_FILES, results, strict=True):
        lines = raw.lines
        state = lines[0] if lines else "unreadable"
        out.put(f"drain_token_{slug}_status", _pick(state, DRAIN_TOKEN_STATES, "unreadable"))
        if state == "ok" and len(lines) == 2:
            out.put(f"drain_token_{slug}_sha256", lines[1])


def _v4_destinations(text: str) -> list[ipaddress.IPv4Network]:
    """The destination networks of the up, non-default routes of `/proc/net/route`. Each column is
    a hex word of the address's bytes as a little-endian integer. A default route (mask 0) is left
    out: it covers every block and says nothing about one."""
    found = []
    for line in text.splitlines()[1:]:
        columns = line.split()
        if len(columns) < 8 or not int(columns[3], 16) & 1:
            continue
        prefix = bin(int(columns[7], 16)).count("1")
        if prefix == 0:
            continue
        address = ipaddress.IPv4Address(int(columns[1], 16).to_bytes(4, "little"))
        found.append(ipaddress.IPv4Network(f"{address}/{prefix}", strict=False))
    return found


def fmt_spool_alias_block(out: Out, results: Sequence[Raw]) -> None:
    """Each candidate block's name, then `collides` or `clear` against the main route table's
    non-default routes; `unknown` for every candidate when the table is not readable."""
    v4_state, v4_text, _v6_state, _v6_text = results[0].lines
    out.put("spool_alias_routes_status", _pick(v4_state, READ_STATUS, "unreadable"))
    routes = _v4_destinations(v4_text) if v4_state == "ok" else None
    for index, block in enumerate(SPOOL_ALIAS_CANDIDATES, start=1):
        out.put(f"spool_alias_candidate_{index}_block", block)
        if routes is None:
            out.put(f"spool_alias_candidate_{index}", "unknown")
            continue
        network = ipaddress.IPv4Network(block)
        hit = any(network.overlaps(route) for route in routes)
        out.put(f"spool_alias_candidate_{index}", "collides" if hit else "clear")


def fmt_trial_broker_listen(out: Out, results: Sequence[Raw]) -> None:
    """Whether a listener covers the broker tunnel's port on each expected address: `yes` or `no`
    under the names `broker_listen_gateway` and `broker_listen_loopback`. A failed read prints its
    exit code and no yes or no, so it never reads as a `no`. Never an address."""
    (sockets,) = results
    _exit(out, "broker_listen_exit", sockets)
    if sockets.code != 0:
        return
    locals_ = [line.split()[3] for line in sockets.lines if len(line.split()) >= 4]
    for name, address in BROKER_LISTEN_ADDRESSES:
        covered = any(_covers(local, address) for local in locals_)
        out.put(f"broker_listen_{name}", "yes" if covered else "no")


_OPENSSH_VERSION: Final = re.compile(r"OpenSSH_(\d{1,3})\.(\d{1,3})")


def fmt_ssh_effective(out: Out, results: Sequence[Raw]) -> None:
    """The OpenSSH version as two numbers and the key exchange the daemon resolves, as names from
    the closed list `KEX_NAMES` (any other name is `other`). No other line of `sshd -T` is
    printed."""
    effective, version = results
    _exit(out, "sshd_effective_exit", effective)
    _exit(out, "sshd_version_exit", version)
    found = next((m for m in map(_OPENSSH_VERSION.search, version.lines) if m), None)
    if found:
        out.put("openssh_major", found[1])
        out.put("openssh_minor", found[2])
    if effective.code != 0:
        return
    rows = [line.split() for line in effective.lines]
    values = [row[1] for row in rows if len(row) == 2 and row[0] == "kexalgorithms"]
    out.put("kexalgorithms_lines", len(values))
    if len(values) != 1:
        return
    names = values[0].split(",")
    shown = [name if name in KEX_NAMES else OTHER for name in names]
    out.put("kexalgorithms", ",".join(shown))
    out.put("kex_count", len(names))
    out.put("kex_other", shown.count(OTHER))
    out.put("kex_post_quantum_first", names[0] in KEX_HYBRIDS)
    out.put("kex_curve25519_offered", any(name in KEX_CURVE25519 for name in names))


def fmt_journal_deploy(out: Out, results: Sequence[Raw]) -> None:
    """The deploy wrapper's journal as the usual counts, then for each refusal among its newest
    entries the time it was written, the stack (a valid name, else `other`) and the closed word of
    its message. The message itself is never printed."""
    raw = results[0]
    _journal(out, "journal_deploy", raw)
    refusals = [
        (moment, match)
        for moment, text in _journal_entries(raw)
        if (match := _DEPLOY_REFUSED.match(text))
    ]
    out.put("journal_deploy_refusals", len(refusals))
    for index, (moment, match) in enumerate(refusals, start=1):
        name = match["stack"][1:-1]
        out.put(f"journal_deploy_refusal_{index}_at", moment.strftime("%Y-%m-%dT%H:%M:%SZ"))
        out.put(
            f"journal_deploy_refusal_{index}_stack",
            name if name in PLATFORM_STACKS else OTHER,
        )
        out.put(f"journal_deploy_refusal_{index}_class", deploy_refusal_word(match["error"]))


def _journal_formatter(prefix: str, *, ssh: bool = False) -> Formatter:
    def fmt(out: Out, results: Sequence[Raw]) -> None:
        _journal(out, prefix, results[0], ssh=ssh)

    return fmt


def _key_source(text: str) -> str:
    """The label of a login's source: `edget` for the one listed address, else its kind.

    An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is read as the IPv4 address it carries, so the
    listed address matches however sshd spells it. Nothing that is not an address is a label.
    """
    try:
        address = ipaddress.ip_address(text.partition("%")[0])
    except ValueError:
        return OTHER
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return KEY_SOURCES.get(str(address)) or _address_kind(str(address))


_KEY_TYPE: Final = re.compile(r"(?:ssh-|ecdsa-sha2-|sk-)[a-z0-9@.-]{1,60}\Z")


def _split_outside_quotes(text: str, separators: str) -> list[str]:
    """Split on any separator character that is not inside double quotes (a backslash inside
    quotes escapes the next character, as in sshd's key options). Empty parts are dropped."""
    parts: list[str] = []
    current: list[str] = []
    quoted = escaped = False
    for char in text:
        if escaped:
            escaped = False
        elif quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif char in separators and not quoted:
            parts.append("".join(current))
            current = []
            continue
        current.append(char)
    parts.append("".join(current))
    return [part for part in parts if part]


def _key_line(line: str) -> tuple[str, list[str]] | None:
    """The fingerprint and the `permitopen` destinations of one authorized-keys line, or None.

    The options come first (one word, as they hold no space outside quotes), then the key type and
    the key. A destination is read only from an option of that name, never from inside another
    option's quoted value. Comments and blank lines, and a line that is no key line, give None.
    """
    words = _split_outside_quotes(line, " \t")
    for index in (0, 1):
        if len(words) <= index + 1 or not _KEY_TYPE.fullmatch(words[index]):
            continue
        try:
            blob = base64.b64decode(words[index + 1], validate=True)
        except (binascii.Error, ValueError):
            return None
        digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        options = _split_outside_quotes(words[0], ",") if index == 1 else []
        targets = []
        for option in options:
            name, _, value = option.partition("=")
            if name.lower() == "permitopen" and len(value) >= 2 and value[0] == value[-1] == '"':
                targets.append(value[1:-1])
        return f"SHA256:{digest}", targets
    return None


def _jump_key_rows(out: Out, raw: Raw) -> None:
    """The controller's line in the jump key file: its fingerprint, and each `permitopen`
    destination as a label from `PERMITOPEN_TARGETS` (else `other`). Nothing else of the file."""
    state, text = (raw.lines + ("unreadable", ""))[:2]
    out.put("jump_keys_state", state)
    if state != "ok":
        return
    lines = 0
    labels: list[str] = []
    for line in text.splitlines():
        parsed = _key_line(line)
        if parsed is not None and parsed[0] == CONTROLLER_FINGERPRINT:
            lines += 1
            labels += [PERMITOPEN_TARGETS.get(target, OTHER) for target in parsed[1]]
    out.put("jump_controller_key_lines", lines)
    if lines:
        out.put("jump_controller_key_fingerprint", CONTROLLER_FINGERPRINT)
    out.put("jump_controller_key_permitopen_count", len(labels))
    for index, label in enumerate(islice(sorted(labels), MAX_ITEMS), start=1):
        out.put(f"jump_controller_key_permitopen_{index}", label)


def fmt_journal_ssh_keys(out: Out, results: Sequence[Raw]) -> None:
    """The accepted logins of the ssh unit, one row per distinct key, source and account.

    A row is the key's fingerprint and its label from `KEY_LABELS` (else `other`), the source as
    its label from `KEY_SOURCES` or else the kind of its address, the account when it is in
    `KEY_ACCOUNTS` (else `other`), and how many logins it was. No address and no account name
    outside the list is printed. A login without a key (a password) is counted, with no row.
    Then, from the jump key file, the controller's line alone (`_jump_key_rows`).
    """
    raw, keys = results
    _jump_key_rows(out, keys)
    _journal(out, "journal_ssh_keys", raw)
    entries = _journal_entries(raw)
    accepted = [match for _, text in entries if (match := _SSH_KEY_LOGIN.search(text))]
    total = sum(1 for _, text in entries if _SSH_ACCEPTED.search(text))
    out.put("journal_ssh_keys_accepted", total)
    rows: dict[tuple[str, str, str, str], int] = {}
    for match in accepted:
        user, source, fingerprint = match[1], match[2], match[3]
        if fingerprint is None:
            continue
        row = (
            fingerprint,
            KEY_LABELS.get(fingerprint, OTHER),
            _key_source(source),
            user if user in KEY_ACCOUNTS else OTHER,
        )
        rows[row] = rows.get(row, 0) + 1
    with_key = sum(rows.values())
    out.put("journal_ssh_keys_accepted_with_key", with_key)
    out.put("journal_ssh_keys_accepted_without_key", total - with_key)
    out.put("journal_ssh_keys_groups", len(rows))
    for index, ((fingerprint, label, source, user), count) in enumerate(
        islice(rows.items(), MAX_ITEMS), start=1
    ):
        out.put(f"ssh_key_{index}_fingerprint", fingerprint)
        out.put(f"ssh_key_{index}_label", label)
        out.put(f"ssh_key_{index}_source", source)
        out.put(f"ssh_key_{index}_user", user)
        out.put(f"ssh_key_{index}_count", count)


_HEALTH_RUN: Final = re.compile(
    r"health: run done: recorded=(\d{1,6}) unknown=(\d{1,6}) left_out=(\d{1,6}) "
    r"failed=(\d{1,6})\Z"
)
# A run that found no tenant placed: the program exits 0 and writes this one line, and no `run done`
# line. Fixed text, matched to its end, so a line with anything more after it is not a run.
_HEALTH_IDLE: Final = re.compile(
    r"branchleft-health-collect: the portal places no tenant on a host: nothing to read\Z"
)
# The collector's per-tenant line: `recorded read`, or `recorded unknown: <reason>` (the reason is
# free text from the portal and is never read out). The name is counted, never printed.
_HEALTH_TENANT: Final = re.compile(
    r"health: [a-z0-9][a-z0-9-]{0,62}: recorded (?:read|unknown)(?:: [^\n]{1,200})?\Z"
)
# The counts line of a run: its readings that carry a version, the matches and mismatches among
# them, and the distinct versions in order (version strings only, never a tenant).
_HEALTH_VERSIONS: Final = re.compile(
    r"health: health_versions tenants=(\d{1,6}) version_match_true=(\d{1,6}) "
    rf"version_match_false=(\d{{1,6}}) unrecognised=(\d{{1,6}}) "
    rf"versions=((?:{_VERSION_WORD}(?:,{_VERSION_WORD}){{0,31}})?)\Z"
)


def fmt_journal_health(out: Out, results: Sequence[Raw]) -> None:
    """The collector's journal as the usual counts, and from its own `run done` lines: how many
    runs, the last run's time and its four counts. The lines that name a tenant are only counted;
    no slug, address or version is read out."""
    raw = results[0]
    _journal(out, "journal_health", raw)
    entries = _journal_entries(raw)
    runs = [(moment, match) for moment, text in entries if (match := _HEALTH_RUN.search(text))]
    out.put("journal_health_runs", len(runs))
    idle = [moment for moment, text in entries if _HEALTH_IDLE.search(text)]
    out.put("journal_health_idle_runs", len(idle))
    if idle:
        out.put("journal_health_last_idle_run", idle[-1].strftime("%Y-%m-%dT%H:%M:%SZ"))
    out.put(
        "journal_health_tenants_recorded",
        sum(1 for _, text in entries if _HEALTH_TENANT.search(text)),
    )
    if runs:
        moment, match = runs[-1]
        out.put("journal_health_last_run", moment.strftime("%Y-%m-%dT%H:%M:%SZ"))
        for name, value in zip(
            ("recorded", "unknown", "left_out", "failed"), match.groups(), strict=True
        ):
            out.put(f"journal_health_last_{name}", value)
    versions = [match for _, text in entries if (match := _HEALTH_VERSIONS.search(text))]
    if versions:
        last = versions[-1]
        out.put("journal_health_versions_tenants", last[1])
        out.put("journal_health_versions_match_true", last[2])
        out.put("journal_health_versions_match_false", last[3])
        out.put("journal_health_versions_unrecognised", last[4])
        for index, version in enumerate((v for v in last[5].split(",") if v), start=1):
            out.put(f"journal_health_version_{index}", version)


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


def _readable_approvals(out: Out, records: Sequence[dict[str, object]]) -> None:
    """The latest `readable_approvals` the controller printed: a non-negative number or the word
    `unreadable`. Any other value (text, a boolean, a negative or fractional number, an object) is
    never passed on: the field is refused, which the output counts, and nothing of it is printed."""
    seen = [record["readable_approvals"] for record in records if "readable_approvals" in record]
    if not seen:
        return
    value = seen[-1]
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        out.put("readable_approvals", value)
    elif value == READABLE_UNREADABLE and isinstance(value, str):
        out.put("readable_approvals", value)
    else:
        out.put("readable_approvals", "refused")


def _step_set(run: Mapping[str, object], name: str) -> set[str]:
    listed = run.get(name)
    return {_step_of(key) for key in listed} if isinstance(listed, list) else set()


def _last_run_places(out: Out, run: Mapping[str, object]) -> None:
    """Each known plan step's place in the last run, by the controller's own lists. A key of any
    other step is never printed, and matches no field of this check."""
    ran = _step_set(run, "ran")
    skipped = _step_set(run, "skipped")
    not_applicable = _step_set(run, "notApplicable")
    stopped = _stopped_step(run.get("stoppedAt"))
    for step in CONTROLLER_STEPS:
        if step in ran:
            place = "ran"
        elif step in skipped:
            place = "skipped"
        elif step in not_applicable:
            place = "not-applicable"
        elif step == stopped:
            place = "stopped"
        else:
            place = "not-reached"
        out.put(f"controller_last_run_step_{_slug(step)}", place)


def _recorded_run_events(raw: Raw) -> list[str] | None:
    """The run-level events (`run-complete`, `run-halted`) of the run history; None if unreadable.

    The history is the whole of `run-state.jsonl`, not a journal window, so a run recorded days ago
    still counts. A line of another shape is skipped, as `_run_state` skips it.
    """
    status, text = raw.lines
    if status != "ok":
        return None
    lines = text.split("\n")
    lines.pop()  # the last piece is a write that never finished, or nothing
    parsed = (_state_line(line) for line in lines)
    events = (record.event for record in parsed if record is not None)
    return [event for event in events if event in RUN_STATE_RUN_EVENTS]


def _controller(out: Out, raw: Raw, run_state: Raw) -> None:
    _controller_log_secrets(out, raw)
    records = _controller_records(raw)
    _readable_approvals(out, records)
    runs = [record for record in records if record.get("status") in RUN_STATUS]
    if runs:
        _last_run_places(out, runs[-1])
    errors = [record for record in records if "error" in record and "status" not in record]
    recorded = _recorded_run_events(run_state)
    if recorded is None:
        out.put("controller_runs", len(runs))
        for status in RUN_STATUS:
            out.put(f"controller_runs_{status}", sum(1 for run in runs if run["status"] == status))
    else:
        out.put("controller_runs", len(recorded))
        out.put("controller_runs_complete", recorded.count("run-complete"))
        out.put("controller_runs_stopped", recorded.count("run-halted"))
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
# A restack the entry point refused because it would change a frozen setting (the break-glass key,
# the support identity or the tenant name). The refusal line names the setting list only; it is
# counted, never printed.
_ENTRY_FROZEN_RESTACK: Final = re.compile(
    r"\bverb=restack slug=\S+ result=refused reason=frozen-setting\b"
)
_DB_ENTRY_RESULT: Final = re.compile(r"\]: (created-undelivered|created|refused)(?: |\Z)")
_RELAY_ADDED: Final = re.compile(r"\brelay: (\d{1,9}) new approval\(s\) added")
_RELAY_UNCHANGED: Final = re.compile(r"\brelay: ledger up to date")
_RELAY_HELD_UP_TO_DATE: Final = re.compile(
    r"\brelay: ledger up to date, (\d{1,9}) approval\(s\) held"
)
_RELAY_HELD_AFTER_ADD: Final = re.compile(
    r"\brelay: (\d{1,9}) new approval\(s\) added, (\d{1,9}) already held"
)
_RELAY_REFUSED: Final = re.compile(r"\brelay refused:")
_RELAY_REMOVED: Final = re.compile(
    r"\brelay: (\d{1,9}) approval\(s\) no longer listed removed from the ledger"
)
_RELAY_DEPARTURES: Final = re.compile(r"\brelay: (\d{1,9}) departure\(s\) left out of the ledger")


def _entry_results(out: Out, raw: Raw) -> None:
    """Count the app host entry point's result lines by verb and result: never a slug."""
    counts = dict.fromkeys(((verb, result) for verb in ENTRY_VERBS for result in ENTRY_RESULTS), 0)
    for _, text in _journal_entries(raw):
        match = _ENTRY_RESULT.search(text)
        if match:
            counts[(match[1], match[2])] += 1
    for (verb, result), count in counts.items():
        out.put(f"entry_verb_{verb}_{result}", count)
    # A failed read says so: a count of 0 would read as a healthy host with no refusals.
    if raw.code != 0:
        out.put("entry_restack_frozen_setting_refused", "unreadable")
    else:
        frozen = sum(1 for _, text in _journal_entries(raw) if _ENTRY_FROZEN_RESTACK.search(text))
        out.put("entry_restack_frozen_setting_refused", frozen)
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


def _owner_created(out: Out, raw: Raw) -> None:
    """The owner step's success lines (`verb=owner ... result=done`) in the 30-day window: their
    count, the newest one's UTC time. `beyond-reach` when the read filled its bound, `unreadable`
    when the read failed; never a line, slug or name."""
    if raw.code != 0:
        out.put("owner_created_lines", "unreadable")
        out.put("owner_created_newest", "unreadable")
        return
    entries = _journal_entries(raw)
    done = [moment for moment, text in entries if _OWNER_DONE.search(text)]
    out.put(
        "owner_created_lines",
        "beyond-reach" if len(entries) >= OWNER_ENTRY_LINES else len(done),
    )
    out.put("owner_created_newest", max(done).strftime("%Y-%m-%dT%H:%M:%SZ") if done else "none")


def _db_entry_results(out: Out, raw: Raw) -> None:
    """Count the database host entry point's outcomes: never a database name or a reason."""
    words = [m[1] for _, text in _journal_entries(raw) if (m := _DB_ENTRY_RESULT.search(text))]
    out.put("db_entry_created", words.count("created"))
    out.put("db_entry_created_undelivered", words.count("created-undelivered"))
    out.put("db_entry_refused", words.count("refused"))


def _relay_results(out: Out, raw: Raw) -> None:
    """Count the approvals relay's runs: those that added approvals, removed approvals, changed
    nothing, refused."""
    texts = [text for _, text in _journal_entries(raw)]
    added = [int(m[1]) for text in texts if (m := _RELAY_ADDED.search(text))]
    out.put("relay_runs_added", sum(1 for number in added if number > 0))
    out.put("relay_approvals_added", sum(added))
    removed = [int(m[1]) for text in texts if (m := _RELAY_REMOVED.search(text))]
    out.put("relay_runs_removed", sum(1 for number in removed if number > 0))
    out.put("relay_approvals_removed", sum(removed))
    out.put("relay_runs_unchanged", sum(1 for text in texts if _RELAY_UNCHANGED.search(text)))
    out.put("relay_runs_refused", sum(1 for text in texts if _RELAY_REFUSED.search(text)))
    out.put("relay_ledger_held_last", _relay_held_last(texts))


def _relay_held_last(texts: Sequence[str]) -> str:
    """How many approvals the ledger held after the last relay run that printed a count. A run that
    added prints the ones it found held before the add, so the add is taken on top; the relay's own
    figure, so an absent source file still reads as what the relay printed."""
    held = "none"
    for text in texts:
        if (match := _RELAY_HELD_AFTER_ADD.search(text)) is not None:
            held = str(int(match[1]) + int(match[2]))
        elif (match := _RELAY_HELD_UP_TO_DATE.search(text)) is not None:
            held = match[1]
    return held


def fmt_journal_relay(out: Out, results: Sequence[Raw]) -> None:
    """The approvals relay's journal as the usual counts, its add, removal, unchange and refusal
    counts, and how many departures it left out of the ledger (counts only; no slug or approval is
    read)."""
    raw = results[0]
    _journal(out, "journal_relay", raw)
    _relay_results(out, raw)
    departures = [
        int(m[1]) for _, text in _journal_entries(raw) if (m := _RELAY_DEPARTURES.search(text))
    ]
    out.put("relay_runs_departures_left_out", sum(1 for number in departures if number > 0))
    out.put("relay_departures_left_out", sum(departures))


@dataclass(frozen=True)
class _StateLine:
    """One run-history line that has the controller's own shape. Read here, never printed."""

    approval: str
    event: str
    tenant: str | None
    key: str | None
    at: str
    reason: object


def _run_state_time(at: object) -> str | None:
    """A history line's time as `YYYY-MM-DDTHH:MM:SSZ`, or None unless it is ASCII, a real UTC
    date and time, and ends in `Z` (a fraction of a second is cut off)."""
    stamp = RUN_STATE_AT.match(at) if isinstance(at, str) else None
    if stamp is None:
        return None
    try:
        datetime.strptime(stamp[1], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None
    return f"{stamp[1]}Z"


def _state_line(text: str) -> _StateLine | None:
    """The record a history line holds, or None when it is not one of the controller's own shape.

    A record is one JSON object whose `approvalId`, `at` and `event` are present and fit the shapes
    and the closed event list above; a step event also carries a `key` of the form `TENANT/STEP`
    (the step one of `CONTROLLER_STEPS`) and an `inputDigest` text, a run event carries no `key`,
    and `attempt` and `reason`, when present, are a whole number and text. Anything else is refused.
    """
    try:
        value = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(value, dict):
        return None
    approval, event, at = value.get("approvalId"), value.get("event"), value.get("at")
    if not (isinstance(approval, str) and RUN_STATE_ID.match(approval)):
        return None
    if not (isinstance(event, str) and event in RUN_STATE_EVENTS):
        return None
    stamp = _run_state_time(at)
    if stamp is None:
        return None
    attempt, reason = value.get("attempt"), value.get("reason")
    if attempt is not None and not (isinstance(attempt, int) and not isinstance(attempt, bool)):
        return None
    if reason is not None and not (
        isinstance(reason, str) and len(reason) <= RUN_STATE_REASON_LIMIT
    ):
        return None
    key, tenant = value.get("key"), None
    if event in RUN_STATE_STEP_EVENTS:
        if not (isinstance(key, str) and isinstance(value.get("inputDigest"), str)):
            return None
        tenant, _, step = key.rpartition("/")
        if not (RUN_STATE_ID.match(tenant) and step in CONTROLLER_STEPS):
            return None
    elif key is not None:
        return None
    return _StateLine(approval, event, tenant, key, stamp, reason)


def _run_state_tenant(tenants: set[str], demo: set[str], known: set[str] | None) -> str:
    """One word for the tenants an approval's step keys name, by the controller's register."""
    if not tenants:
        return "none"
    if len(tenants) > 1:
        return "mixed"
    (tenant,) = tenants
    if known is None or tenant not in known:
        return "unknown"
    return DEMO_TENANT_SLOT if tenant in demo else OTHER


# Secret-shaped text: counted, never printed or located. A `name=value` or `"name": "value"` pair
# whose name says secret counts once. A bare run of 32 or more key characters counts once, unless
# it is a digest or a UUID, which the controller writes on every line of its history. A bare
# secret of exactly digest shape is not counted: the look says so; it is a count, not a proof.
_SECRET_PAIR: Final = re.compile(
    r'(?i)(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|credential)[\w-]*"?'
    r'\s*[=:]\s*"?[^\s",;}]{4,}'
)
_KEY_RUN: Final = re.compile(r"[A-Za-z0-9+/_-]{32,}={0,2}")
_NOT_SECRET_RUN: Final = re.compile(
    r"(?:sha256:)?[0-9a-f]{64}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)
_ATTESTED_LINE: Final = re.compile(r"\bverified: \S+ was attested by \S+")


def _secret_shaped(text: str) -> int:
    """How many secret-shaped values the text holds. The count is all that leaves this function."""
    pairs = len(_SECRET_PAIR.findall(text))
    rest = _SECRET_PAIR.sub(" ", text)
    bare = [run for run in _KEY_RUN.findall(rest) if not _NOT_SECRET_RUN.fullmatch(run)]
    return pairs + len(bare)


def _state_secret_count(lines: Sequence[str]) -> int:
    """The secret-shaped count of the history: a record's reason, or a refused line whole."""
    total = 0
    for line in lines:
        record = _state_line(line)
        reason = record.reason if record is not None else None
        text = line if record is None else (reason if isinstance(reason, str) else "")
        total += _secret_shaped(text)
    return total


def _controller_log_secrets(out: Out, raw: Raw) -> None:
    """The controller's journal lines: the count of secret-shaped text, or `unreadable`."""
    if raw.code != 0:
        out.put("controller_secret_shaped_log", "unreadable")
        return
    total = sum(_secret_shaped(text) for _, text in _journal_entries(raw))
    out.put("controller_secret_shaped_log", total)


def _attested_lines(out: Out, raw: Raw) -> None:
    """The entry journal's lines that say an image was verified and attested: a count, or
    `unreadable` when the journal was not read."""
    if raw.code != 0:
        out.put("entry_attested_verified_lines", "unreadable")
        return
    matched = sum(1 for _, text in _journal_entries(raw) if _ATTESTED_LINE.search(text))
    out.put("entry_attested_verified_lines", matched)


_STEP_DONE: Final = ("complete", "not-applicable")


def _step_state_fields(
    out: Out, history: Sequence[_StateLine] | None, refused: bool = False
) -> None:
    """Each controller step's state for the demo tenant, from its records across every approval, in
    file order. A completion on record (`complete` or `not-applicable`) is not replaced by a later
    started, failed or refused record: the last completion wins, as the controller's own
    `completedDigests` keeps it. Otherwise the last event of the step is the state. complete means
    a completion is on record; it does not say that the step's inputs are unchanged. A step key is
    `TENANT/STEP`, so a record counts only through its tenant; run records carry no key and name no
    step. `unreadable` for every step when the register was not read or holds no demo entry
    (`history` is None). When any line of the file was refused (`refused`), a step with no
    completion on record is `unreadable` too: the refused line may have been its record. `absent`
    only when the demo entry is there, the file was whole, and no record of the step is."""
    last: dict[str, str] = {}
    for record in history or ():
        state = _STEP_STATE_OF.get(record.event)
        if state is None or record.key is None:
            continue
        step = record.key.rpartition("/")[2]
        if last.get(step) in _STEP_DONE and state not in _STEP_DONE:
            continue
        last[step] = state
    for step in CONTROLLER_STEPS:
        if history is None:
            word = "unreadable"
        elif last.get(step) in _STEP_DONE:
            word = last[step]
        else:
            word = "unreadable" if refused else last.get(step, "absent")
        out.put(f"run_state_step_{_slug(step)}", word)


def _run_state(out: Out, raw: Raw, register: Raw) -> None:
    """Each approval's final event, tenant word and step counts from the controller's run history.

    By position (the order each approval first appears), never by id: no approval id, step key,
    input digest, reason or tenant id is printed. A line that is not of the controller's own shape
    is counted in `run_state_lines_refused` and nothing of it is read further. The tenant is the
    public test slug when the approval's step keys name the register entry that keeps it.
    """
    status, text = raw.lines
    out.put("run_state_status", _pick(status, READ_STATUS, "unreadable"))
    if status != "ok":
        _step_state_fields(out, None)
        out.put("controller_secret_shaped_state", "unreadable")
        return
    entries = _items(_json_object(register.lines[0], register.lines[1]), "entries")
    known = None if entries is None else _id_set(entries, "tenantId")
    kept = [entry for entry in entries or [] if entry.get("appHostSlot") == DEMO_TENANT_SLOT]
    demo = _id_set(kept, "tenantId")
    lines = text.split("\n")
    lines.pop()  # the last piece is a write that never finished, or nothing; the executor skips it
    parsed = [_state_line(line) for line in lines]
    records = [record for record in parsed if record is not None]
    out.put("run_state_lines", len(records))
    out.put("run_state_lines_refused", len(parsed) - len(records))
    out.put("controller_secret_shaped_state", _state_secret_count(lines))
    by_approval: dict[str, list[_StateLine]] = {}
    for record in records:
        by_approval.setdefault(record.approval, []).append(record)
    out.put("run_state_approvals", len(by_approval))
    finals = [history[-1].event for history in by_approval.values()]
    out.put("run_state_approvals_run_complete", finals.count("run-complete"))
    out.put("run_state_approvals_run_halted", finals.count("run-halted"))
    if records:
        out.put("run_state_first_record", min(record.at for record in records))
        out.put("run_state_last_record", max(record.at for record in records))
    demo_records = [record for record in records if record.tenant in demo]
    _step_state_fields(out, demo_records if demo else None, refused=len(parsed) > len(records))
    for index, history in enumerate(list(by_approval.values())[-MAX_RUNS:], start=1):
        done: dict[str, str] = {}
        for record in history:
            if record.key is not None and record.event in ("complete", "not-applicable"):
                done[record.key] = record.event
        events = [record.event for record in history]
        failures = [record for record in history if record.event == "step-failed"]
        tenants = {record.tenant for record in history if record.tenant is not None}
        prefix = f"run_state_{index}"
        out.put(f"{prefix}_final", events[-1])
        out.put(f"{prefix}_tenant", _run_state_tenant(tenants, demo, known))
        out.put(f"{prefix}_steps_complete", list(done.values()).count("complete"))
        out.put(f"{prefix}_steps_not_applicable", list(done.values()).count("not-applicable"))
        out.put(f"{prefix}_steps_failed", len(failures))
        out.put(f"{prefix}_attempts_failed", events.count("attempt-failed"))
        out.put(f"{prefix}_digest_mismatches", events.count("digest-mismatch"))
        out.put(f"{prefix}_run_complete_records", events.count("run-complete"))
        why = _failure_word(failures[-1].reason) if failures else "none"
        out.put(f"{prefix}_last_failure", why)
        out.put(f"{prefix}_last_record", history[-1].at)


def fmt_portal_database(out: Out, raw: Raw) -> None:
    """The portal database's migrations and its controller roles: counts, a UTC time and flags.

    The answer is one line of the fixed query. Any other answer, including a failed read whose
    text is never printed, is the word `unreadable` and nothing more.
    """
    single = raw.code == 0 and len(raw.lines) == 1
    match = _PORTAL_DB_LINE.fullmatch(raw.lines[0]) if single else None
    if match is None:
        out.put("database_status", "unreadable")
        return
    applied, last, approval, role, login = match.groups()
    out.put("database_status", "read")
    out.put("database_migrations_applied", applied)
    out.put("database_migrations_last_applied", last)
    out.put("database_approval_table", approval == "1")
    out.put("database_controller_role", role == "1")
    out.put("database_controller_login", login == "1")


_BACKUP_STAGE_LINE: Final = re.compile(
    r"control_plane_backup_last_success_timestamp_seconds"
    r'\{stage="(shipped_offsite|verified_on_host)"\} (\d{1,10})'
)
_BACKUP_DIGEST_LINE: Final = re.compile(
    r'control_plane_backup_last_shipped_sha256\{sha256="([0-9a-f]{64})"\} 1'
)
_BACKUP_FAILURE_LINE: Final = re.compile(
    r"control_plane_backup_last_failure_timestamp_seconds (\d{1,10})"
)


def _backup_stamp(seconds: int) -> str:
    return datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _backup_status(out: Out, raw: Raw, now: float) -> None:
    """The newest stored copy's age, and the last verified, shipped and failed times of the backup.

    Only the program's own stage and failure lines are read; any other line is ignored. A file
    that is not `ok` prints its state word and no time. The age is whole hours at `now`.
    """
    m_state, m_text, f_state, f_text = raw.lines
    stages: dict[str, int] = {}
    for line in m_text.splitlines():
        match = _BACKUP_STAGE_LINE.fullmatch(line)
        if match:
            stages[match[1]] = int(match[2])
    digest: str | None = None
    for line in m_text.splitlines():
        digest_match = _BACKUP_DIGEST_LINE.fullmatch(line)
        if digest_match:
            digest = digest_match[1]
    failure: int | None = None
    for line in f_text.splitlines():
        match = _BACKUP_FAILURE_LINE.fullmatch(line)
        if match:
            failure = int(match[1])
    out.put("backup_metrics_status", _pick(m_state, READ_STATUS, "unreadable"))
    out.put("backup_failure_status", _pick(f_state, READ_STATUS, "unreadable"))
    shipped = stages.get("shipped_offsite")
    if m_state == "ok":
        verified = stages.get("verified_on_host")
        shipped_text = _backup_stamp(shipped) if shipped is not None else "none"
        verified_text = _backup_stamp(verified) if verified is not None else "none"
        out.put("backup_shipped_offsite_last", shipped_text)
        if shipped is not None:
            out.put("backup_shipped_offsite_age_hours", max(0, int(now - shipped)) // 3600)
        out.put("backup_verified_on_host_last", verified_text)
        out.put("backup_shipped_offsite_sha256", digest if digest is not None else "none")
    if f_state == "ok":
        out.put("backup_failure_last", _backup_stamp(failure) if failure is not None else "none")
    if failure is not None and shipped is not None:
        out.put("backup_failed_after_last_ship", failure > shipped)


def fmt_backup_status(out: Out, results: Sequence[Raw]) -> None:
    """The backup's copy age and last results, read at the moment of the look."""
    _backup_status(out, results[0], datetime.now(UTC).timestamp())


_MEMINFO_LINE: Final = re.compile(r"(MemTotal|MemAvailable|SwapTotal|SwapFree):[ \t]+(\d{1,15}) kB")
_MEMINFO_FIELDS: Final[tuple[tuple[str, str], ...]] = (
    ("MemTotal", "mem_total_mib"),
    ("MemAvailable", "mem_available_mib"),
    ("SwapTotal", "swap_total_mib"),
    ("SwapFree", "swap_free_mib"),
)
_FILESYSTEM_FIELDS: Final[tuple[str, ...]] = (
    "disk_root",
    "disk_var_backups",
    "disk_var_lib_docker",
)
_MIB: Final = 1024 * 1024


def _statvfs_line(path: str) -> str:
    """`STATE TOTAL FREE` of one filesystem, in bytes, by `statvfs`; the path is never printed."""
    try:
        info = os.statvfs(path)
    except FileNotFoundError:
        return "absent none none"
    except OSError:
        return "unreadable none none"
    return f"ok {info.f_blocks * info.f_frsize} {info.f_bavail * info.f_frsize}"


def _resources(out: Out, raw: Raw) -> None:
    """Memory and swap in MiB from the meminfo file, and each filesystem's total and free MiB.

    Only the four named meminfo lines are parsed. A value that cannot be read prints `absent`.
    """
    m_state, m_text, *mounts = raw.lines
    kib: dict[str, int] = {}
    if m_state == "ok":
        for line in m_text.splitlines():
            match = _MEMINFO_LINE.fullmatch(line)
            if match:
                kib[match[1]] = int(match[2])
    for label, key in _MEMINFO_FIELDS:
        out.put(key, kib[label] // 1024 if label in kib else "absent")
    for prefix, line in zip(_FILESYSTEM_FIELDS, mounts, strict=True):
        parts = line.split()
        if len(parts) == 3 and parts[0] == "ok" and parts[1].isdigit() and parts[2].isdigit():
            out.put(f"{prefix}_total_mib", int(parts[1]) // _MIB)
            out.put(f"{prefix}_free_mib", int(parts[2]) // _MIB)
        else:
            out.put(f"{prefix}_total_mib", "absent")
            out.put(f"{prefix}_free_mib", "absent")


def _parse_sealed_status(text: str) -> tuple[int, list[str]] | None:
    """The counts and the refused values of the status file, or None when any line is not exactly
    `<name> <state> <disposition>` with the closed words. Only names, states and counts leave here.

    Returns:
        (the number of good values, `name=state/disposition` of each refused one), or None.
    """
    line_pattern = re.compile(
        rf"({_SEALED_NAME}) ({'|'.join(SEALED_STATES)}) ({'|'.join(SEALED_DISPOSITIONS)})"
    )
    ok_count = 0
    refused: list[str] = []
    for line in text.splitlines():
        match = line_pattern.fullmatch(line)
        if match is None:
            return None
        name, state, disposition = match.groups()
        if state == "ok":
            ok_count += 1
        else:
            refused.append(f"{name}={state}/{disposition}")
    return ok_count, refused


def fmt_host_age_key(out: Out, results: Sequence[Raw]) -> None:
    """The host's age public key when the file holds exactly one; otherwise a word for why not.
    Then the sealed-value status: its state, and when ok, the counts and the refused values by
    name."""
    pub, sealed = results
    state = pub.lines[0] if pub.lines else "absent"
    text = pub.lines[1].strip() if len(pub.lines) > 1 else ""
    if state == "ok" and _AGE_PUBLIC_KEY.fullmatch(text):
        out.put("host_age_public_status", "ok")
        out.put("host_age_public_key", text)
    else:
        out.put("host_age_public_status", "malformed" if state == "ok" else state)
    sealed_state = sealed.lines[0] if sealed.lines else "absent"
    if sealed_state != "ok":
        out.put("sealed_status", sealed_state)
        return
    parsed = _parse_sealed_status(sealed.lines[1] if len(sealed.lines) > 1 else "")
    if parsed is None:
        out.put("sealed_status", "malformed")
        return
    ok_count, refused = parsed
    out.put("sealed_status", "ok")
    out.put("sealed_ok_count", ok_count)
    out.put("sealed_refused_count", len(refused))
    out.put("sealed_refused", ",".join(refused) if refused else "none")


_PUBLIC_KEY_STATE: Final[Mapping[int, str]] = {
    1: "absent",
    2: "unreadable",
    3: "not-regular",
    4: "too-large",
}


def _image_push_public(out: Out, raw: Raw) -> None:
    """The image-only public half when its file is the owner's root 0644 and holds exactly 64
    lower-case hex digits and an optional line feed; otherwise one word for why not. The file's text
    is never printed unless it is that key: a wrong owner or mode is `wrong-access` before the text
    is looked at, and wrong content is `malformed`."""
    if raw.code != 0:
        out.put("image_push_public_status", _PUBLIC_KEY_STATE.get(raw.code, "unreadable"))
        return
    owner_mode, text = raw.lines[0].split(), raw.lines[1]
    if owner_mode != [IMAGE_PUSH_PUBLIC_MODE, IMAGE_PUSH_PUBLIC_OWNER]:
        out.put("image_push_public_status", "wrong-access")
        return
    if re.fullmatch(r"[0-9a-f]{64}\n?", text):
        out.put("image_push_public_status", "ok")
        out.put("image_push_public_key", text.rstrip("\n"))
    else:
        out.put("image_push_public_status", "malformed")


def _mail_collector_state(out: Out, raw: Raw) -> None:
    """The collector's decision and reason, when the file holds exactly those two closed words."""
    state = raw.lines[0] if raw.lines else "absent"
    text = raw.lines[1].strip() if len(raw.lines) > 1 else ""
    words = text.split(" ")
    if state == "ok" and len(words) == 2:
        decision, reason = words
        if decision in MAIL_COLLECTOR_DECISIONS and reason in MAIL_COLLECTOR_REASONS:
            out.put("mail_collector_state_status", "ok")
            out.put("mail_collector_decision", decision)
            out.put("mail_collector_reason", reason)
            return
    out.put("mail_collector_state_status", "malformed" if state == "ok" else state)


def fmt_approval_signing_key(out: Out, results: Sequence[Raw]) -> None:
    """The approval-signing public key when the file holds exactly one ed25519 key line, and the
    request-signing public half when its file holds exactly 64 lower-case hex digits and an optional
    line feed; otherwise a word for why not. No file's text is printed otherwise."""
    ssh_raw, broker_raw, image_raw = results
    _image_push_public(out, image_raw)
    state = ssh_raw.lines[0] if ssh_raw.lines else "absent"
    text = ssh_raw.lines[1].strip() if len(ssh_raw.lines) > 1 else ""
    if state == "ok" and _SSH_ED25519_PUBLIC_KEY.fullmatch(text):
        out.put("approval_signing_public_status", "ok")
        out.put("approval_signing_public_key", text)
    else:
        out.put("approval_signing_public_status", "malformed" if state == "ok" else state)
    state = broker_raw.lines[0] if broker_raw.lines else "absent"
    text = broker_raw.lines[1] if len(broker_raw.lines) > 1 else ""
    if state == "ok" and re.fullmatch(r"[0-9a-f]{64}\n?", text):
        out.put("broker_request_public_status", "ok")
        out.put("broker_request_public_key", text.rstrip("\n"))
    else:
        out.put("broker_request_public_status", "malformed" if state == "ok" else state)


def fmt_controller_release(out: Out, results: Sequence[Raw]) -> None:
    """`sha256:` and the first 12 digits of the release the controller's `current` link points at;
    otherwise one word for why not. The path is never printed."""
    raw = results[0]
    words = {1: "absent", 2: "unreadable", 3: "not-a-link", 4: "malformed"}
    if raw.code == 0 and raw.lines and _CONTROLLER_DIGEST.fullmatch(raw.lines[0]):
        value = f"sha256:{raw.lines[0][:12]}"
    else:
        value = words.get(raw.code, "unreadable")
    out.put("controller_release", value)


def _database_verifier(out: Out, raw: Raw) -> None:
    """The check value when the whole file is one value, with at most one line end; else a word."""
    state = raw.lines[0] if raw.lines else "absent"
    text = raw.lines[1] if len(raw.lines) > 1 else ""
    body = text[:-1] if text.endswith("\n") else text
    if state == "ok" and _DATABASE_VERIFIER.fullmatch(body):
        out.put("database_login_verifier_status", "ok")
        out.put("database_login_verifier", body)
    else:
        out.put("database_login_verifier_status", "malformed" if state == "ok" else state)


# One certificate block and nothing else: the header, the base64 body in lines of 64 (the last
# line shorter), the footer, and exactly one line end after it.
_CERTIFICATE_FILE: Final = re.compile(
    r"-----BEGIN CERTIFICATE-----\n"
    r"(?P<body>(?:[A-Za-z0-9+/]{64}\n)*[A-Za-z0-9+/=]{1,64})\n"
    r"-----END CERTIFICATE-----\n"
)


class _DerError(ValueError):
    """A DER shape that the database certificate check does not accept."""


@dataclass(frozen=True)
class _Der:
    """One DER element: its tag, its contents and its whole encoding."""

    tag: int
    body: bytes
    raw: bytes


def _der_element(data: bytes, pos: int) -> tuple[_Der, int]:
    """The element that starts at `pos`, and the position after it. Only one-byte tags and definite,
    minimal lengths are read, and the element must end inside `data`.

    Raises:
        _DerError: for a tag, a length or an end that is not one of those.
    """
    if pos + 2 > len(data) or data[pos] & 0x1F == 0x1F:
        raise _DerError("tag")
    first = data[pos + 1]
    start = pos + 2
    if first & 0x80:
        count = first & 0x7F
        if not 1 <= count <= 4 or start + count > len(data) or data[start] == 0:
            raise _DerError("length")
        length = int.from_bytes(data[start : start + count], "big")
        if length < 0x80:
            raise _DerError("length")
        start += count
    else:
        length = first
    end = start + length
    if end > len(data):
        raise _DerError("length")
    return _Der(data[pos], data[start:end], data[pos:end]), end


def _der_children(data: bytes) -> list[_Der]:
    """Every element of `data`, in order, with no bytes left over."""
    children: list[_Der] = []
    pos = 0
    while pos < len(data):
        element, pos = _der_element(data, pos)
        children.append(element)
    return children


def _der_shape(data: bytes, tags: tuple[int, ...]) -> list[_Der]:
    """The children of `data`, which must have exactly these tags in this order.

    Raises:
        _DerError: when the tags are not these, in this order.
    """
    children = _der_children(data)
    if [child.tag for child in children] != list(tags):
        raise _DerError("shape")
    return children


_SEQUENCE: Final = 0x30
_SET: Final = 0x31
_TIME_TAGS: Final = (0x17, 0x18)
_STRING_TAGS: Final = (0x0C, 0x13)
_COMMON_NAME_OID: Final = bytes.fromhex("0603550403")
_BASIC_CONSTRAINTS_OID: Final = bytes.fromhex("0603551d13")
_CA_COMMON_NAME: Final = re.compile(
    r"MySQL_Server_[0-9A-Za-z.\-]{1,32}_Auto_Generated_CA_Certificate"
)


def _check_ca_certificate(der: bytes) -> bool:
    """Whether `der` is one certificate of the one shape accepted: v3, self-signed, a commonName
    of the database's CA name, exactly one extension (basicConstraints, CA true), and nothing else.
    The signature is not verified; hidden bytes inside a field are not detected."""
    (certificate,) = _der_shape(der, (_SEQUENCE,))
    signed = _der_shape(certificate.body, (_SEQUENCE, _SEQUENCE, 0x03))
    if signed[2].body[:1] != b"\x00" or len(signed[2].body) < 2:
        return False
    tbs = _der_shape(
        signed[0].body, (0xA0, 0x02, _SEQUENCE, _SEQUENCE, _SEQUENCE, _SEQUENCE, _SEQUENCE, 0xA3)
    )
    version, serial, _, issuer, validity, subject, key_info, extensions = tbs
    if _der_shape(version.body, (0x02,))[0].body != b"\x02" or not serial.body:
        return False
    if issuer.raw != subject.raw:
        return False
    times = _der_children(validity.body)
    if len(times) != 2 or any(time.tag not in _TIME_TAGS for time in times):
        return False
    (rdn,) = _der_shape(subject.body, (_SET,))
    (name,) = _der_shape(rdn.body, (_SEQUENCE,))
    parts = _der_children(name.body)
    if len(parts) != 2 or parts[0].raw != _COMMON_NAME_OID or parts[1].tag not in _STRING_TAGS:
        return False
    if _CA_COMMON_NAME.fullmatch(parts[1].body.decode("ascii")) is None:
        return False
    _der_shape(key_info.body, (_SEQUENCE, 0x03))
    (extension_list,) = _der_shape(extensions.body, (_SEQUENCE,))
    extension_items = _der_children(extension_list.body)
    if len(extension_items) != 1 or extension_items[0].tag != _SEQUENCE:
        return False
    fields = _der_children(extension_items[0].body)
    if not fields or fields[0].raw != _BASIC_CONSTRAINTS_OID:
        return False
    value, optional = fields[-1], fields[1:-1]
    if value.tag != 0x04:
        return False
    if optional and not (
        len(optional) == 1 and optional[0].tag == 0x01 and optional[0].body == b"\xff"
    ):
        return False
    (constraints,) = _der_shape(value.body, (_SEQUENCE,))
    (ca_flag,) = _der_shape(constraints.body, (0x01,))
    return ca_flag.body == b"\xff"


def _certificate_body(text: str) -> str | None:
    """The base64 body of a file that is exactly one certificate block, on one line, when it decodes
    strictly and passes `_check_ca_certificate`; otherwise None."""
    found = _CERTIFICATE_FILE.fullmatch(text)
    if found is None:
        return None
    body = found.group("body").replace("\n", "")
    if _DATABASE_CA_BODY.fullmatch(body) is None:
        return None
    try:
        der = base64.b64decode(body, validate=True)
        valid = _check_ca_certificate(der)
    except ValueError:
        return None
    return body if valid else None


def _database_certificate(out: Out, raw: Raw) -> None:
    """The certificate's body when the file is one certificate block (`_certificate_body`); the
    text of anything else is never printed, only the word `malformed`."""
    state = raw.lines[0] if raw.lines else "absent"
    text = raw.lines[1] if len(raw.lines) > 1 else ""
    body = _certificate_body(text) if state == "ok" else None
    if body is not None:
        out.put("database_ca_certificate_status", "ok")
        out.put("database_ca_certificate", body)
    else:
        out.put("database_ca_certificate_status", "malformed" if state == "ok" else state)


def fmt_database_login(out: Out, results: Sequence[Raw]) -> None:
    """The database login's check value, then the database's CA certificate body: each a state word,
    and the value only when it has its own shape. No file's text is printed otherwise."""
    verifier_raw, certificate_raw = results
    _database_verifier(out, verifier_raw)
    _database_certificate(out, certificate_raw)


def fmt_secret_file_mode(out: Out, results: Sequence[Raw]) -> None:
    """Each listed secret file's state, mode, owner and group ids, and age in whole days, from its
    metadata. No file is opened and no name or text is printed."""
    now = datetime.now(UTC).timestamp()
    for (slug, _path), raw in zip(SECRET_STAT_FILES, results, strict=True):
        state = {0: "present", 1: "absent", 3: "not-regular"}.get(raw.code, "unreadable")
        out.put(f"secret_{slug}_state", state)
        if raw.code != 0:
            continue
        mode, uid, gid, mtime = raw.lines[0].split()
        out.put(f"secret_{slug}_mode", mode)
        out.put(f"secret_{slug}_owner", uid)
        out.put(f"secret_{slug}_group", gid)
        out.put(f"secret_{slug}_age_days", max(0, int(now - int(mtime))) // 86400)


_PORTAL_DB_LOOK_LINE: Final = re.compile(
    r"(\d{1,9})\|(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z|none)\|([01])\Z"
)


def fmt_portal_db_look(out: Out, results: Sequence[Raw]) -> None:
    """The migration count, the UTC time of the last migration (or `none`) and whether the approval
    table exists, as the look login reads them. One line, fully matched; anything else prints
    `portal_db_look_status: unreadable` and nothing of the answer.
    """
    answer = results[0]
    single = answer.code == 0 and len(answer.lines) == 1
    match = _PORTAL_DB_LOOK_LINE.fullmatch(answer.lines[0]) if single else None
    if match is None:
        out.put("portal_db_look_status", "unreadable")
        return
    count, last, table = match.groups()
    out.put("portal_db_look_status", "read")
    out.put("portal_db_look_migrations", count)
    out.put("portal_db_look_last_migration", last)
    out.put("portal_db_look_approval_table", table == "1")


_PORTAL_BILLING_LINE: Final = re.compile(r"(\d{1,3})\|" + r"(\d{1,9})\|" * 4 + r"(\d{1,9})\Z")
_PORTAL_DOCUMENTS_LINE: Final = re.compile(r"(\d{1,9})\|(\d{1,9})\Z")
_PORTAL_GRANTS_LINE: Final = re.compile(
    r"(none|[a-z_]+\.[A-Z]+(?:,[a-z_]+\.[A-Z]+)*)\|(\d{1,3})\|(\d{1,3})\Z"
)
_PORTAL_PLACEMENT_LINE: Final = re.compile(r"(\d{1,9})\|" * 7 + r"(\d{1,9})\Z")


def _single_answer(raw: Raw) -> str | None:
    """The one line a fixed read printed, when it exited 0 and printed nothing else."""
    return raw.lines[0] if raw.code == 0 and len(raw.lines) == 1 else None


def fmt_prometheus_series(out: Out, results: Sequence[Raw]) -> None:
    """One field per name of `PROMETHEUS_FIELDS`; a field with no line is `error`."""
    words = dict(line.split(" ", 1) for line in results[0].lines if " " in line)
    for field in PROMETHEUS_FIELDS:
        out.put(field, words.get(field, "error"))


def fmt_grafana_health(out: Out, results: Sequence[Raw]) -> None:
    """Grafana's health word."""
    word = results[0].lines[0] if results[0].lines else "error"
    out.put("grafana_health", word)


def _nat_counters(text: str) -> list[tuple[int, int] | None] | None:
    """(packets, bytes) of each masquerade rule in the JSON listing, None for a rule with no
    counter; or None when the text is not a listing. No other part of a rule is taken."""
    try:
        items = json.loads(text)["nftables"]
        counters: list[tuple[int, int] | None] = []
        for item in items:
            if "rule" not in item:
                continue
            statements = item["rule"]["expr"]
            if not any("masquerade" in statement for statement in statements):
                continue
            found: tuple[int, int] | None = None
            for statement in statements:
                if "counter" in statement:
                    packets = statement["counter"]["packets"]
                    size = statement["counter"]["bytes"]
                    if type(packets) is not int or type(size) is not int:
                        return None
                    found = (packets, size)
            counters.append(found)
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    return counters


def fmt_edge_nat_counter(out: Out, results: Sequence[Raw]) -> None:
    """The masquerade rules of the NAT table and the sum of their counters. A listing that failed
    (the table is not loaded, or `nft` is not there) prints only `unreadable`."""
    counters = _nat_counters("\n".join(results[0].lines)) if results[0].code == 0 else None
    if counters is None:
        out.put("edge_nat_status", "unreadable")
        return
    counted = [counter for counter in counters if counter is not None]
    if not counters:
        out.put("edge_nat_status", "no-masquerade")
    else:
        out.put("edge_nat_status", "read" if len(counted) == len(counters) else "no-counter")
    out.put("edge_nat_masquerade_rules", len(counters))
    if counted:
        out.put("edge_nat_masquerade_packets", sum(packets for packets, _size in counted))
        out.put("edge_nat_masquerade_bytes", sum(size for _packets, size in counted))


# The role's line is `restrict,command="..." ssh-ed25519 <body>`. Anything added to the options
# (which could give back what `restrict` took) makes the word `other`.
_EDGE_ENTRY_RESTRICTED: Final = re.compile(
    r'restrict,command="[^"\\]*" ssh-ed25519 [A-Za-z0-9+/]+={0,2}( [^\r\n]*)?'
)


def _edge_entry_option_word(line: str) -> str:
    """`restrict` for the role's exact shape, `none` for a key with no options, else `other`."""
    if _EDGE_ENTRY_RESTRICTED.fullmatch(line):
        return "restrict"
    return "none" if line.startswith("ssh-") else OTHER


def fmt_edge_entry_key(out: Out, results: Sequence[Raw]) -> None:
    """The option word of the controller's one key line. Never the key, the command or a comment;
    a file that is not one line prints no word."""
    state, text = (results[0].lines + ("unreadable", ""))[:2]
    if state != "ok":
        out.put("edge_entry_key_status", state)
        return
    lines = [line for line in text.split("\n") if line.strip() and not line.startswith("#")]
    if len(lines) != 1:
        out.put("edge_entry_key_status", "not-one-line")
        return
    out.put("edge_entry_key_status", "read")
    out.put("edge_entry_key_option", _edge_entry_option_word(lines[0]))


def fmt_portal_accounts(out: Out, results: Sequence[Raw]) -> None:
    """The enquiry, account and support-access counts. A failed or odd answer prints
    `portal_accounts_status: unreadable` and nothing of the answer."""
    answer = _single_answer(results[0])
    counts = answer.split("|") if answer is not None else []
    if len(counts) != len(PORTAL_ACCOUNTS_FIELDS) or not all(
        re.fullmatch(r"[0-9]{1,9}", count) for count in counts
    ):
        out.put("portal_accounts_status", "unreadable")
        return
    out.put("portal_accounts_status", "read")
    for name, count in zip(PORTAL_ACCOUNTS_FIELDS, counts, strict=True):
        out.put(name, count)


def fmt_ghost_services(out: Out, results: Sequence[Raw]) -> None:
    """The compose stacks that run a Ghost service, those running both colours and those running
    one. A stack with neither up is not listed by docker, so it is not counted here."""
    if results[0].code != 0:
        out.put("ghost_services_status", "unreadable")
        return
    stacks: dict[str, set[str]] = {}
    for line in results[0].lines:
        project, separator, service = line.partition("\t")
        if separator and project and service in GHOST_SERVICE_NAMES:
            stacks.setdefault(project, set()).add(service)
    both = sum(len(up) == len(GHOST_SERVICE_NAMES) for up in stacks.values())
    out.put("ghost_services_status", "read")
    out.put("ghost_stacks", len(stacks))
    out.put("ghost_stacks_both_up", both)
    out.put("ghost_stacks_one_up", len(stacks) - both)


def fmt_mail_collector_last_drain(out: Out, results: Sequence[Raw]) -> None:
    """The collector's last successful drain, as its UTC time, when the file holds exactly that one
    key with a time in the collector's format. Any other file prints its state word alone."""
    lines = results[0].lines
    state = lines[0] if lines else "absent"
    value: object = None
    if state == "ok" and len(lines) > 1:
        try:
            value = json.loads(lines[1])
        except ValueError:
            value = None
    at = value.get("lastDrainAt") if isinstance(value, dict) and len(value) == 1 else None
    if state == "ok" and isinstance(at, str) and _UTC_TIME.fullmatch(at):
        out.put("mail_collector_last_drain_status", "ok")
        out.put("mail_collector_last_drain_at", at)
        return
    out.put(
        "mail_collector_last_drain_status",
        _pick(state, ("absent", "unreadable", "not-regular", "too-large"), "malformed"),
    )


def fmt_mail_spool_running(out: Out, results: Sequence[Raw]) -> None:
    """The mail spool's compose service state, one word: the state docker reports for the service
    `MAIL_SPOOL_SERVICE`, `absent` when no container of the project has that service."""
    if results[0].code != 0:
        out.put("mail_spool_running", "unreadable")
        return
    states = {
        service: state
        for service, separator, state in (line.partition("\t") for line in results[0].lines)
        if separator
    }
    if MAIL_SPOOL_SERVICE not in states:
        out.put("mail_spool_running", "absent")
        return
    state = states[MAIL_SPOOL_SERVICE]
    out.put("mail_spool_running", _pick(state, _SPOOL_RUNNING_WORDS, "unknown"))


def _ledger_rows(text: str) -> list[tuple[str, date, str, int, int]] | None:
    """(kind, day, action, stage, real sent) of each row, or None if any row is not one."""
    rows: list[tuple[str, date, str, int, int]] = []
    for line in text.splitlines():
        try:
            row = json.loads(line)
            kind, action = row["kind"], row["action"]
            stage, sent = row["stageAfter"], row["realSent"]
            day = date.fromisoformat(row["day"])
        except (ValueError, KeyError, TypeError, RecursionError):
            return None
        if kind not in ("daily", "event") or not isinstance(action, str):
            return None
        if type(stage) is not int or type(sent) is not int:
            return None
        rows.append((kind, day, action, stage, sent))
    return rows


def fmt_warmup_ledger(out: Out, results: Sequence[Raw]) -> None:
    """The ledger's day rows, last day, stage, last action, the previous day's real sends and event
    rows of its last seven days (counted back from the last day, so no clock is
    read). No reason, alert, gate or receiver is ever taken from a row."""
    state, text = results[0].lines[0], results[0].lines[1]
    if state != "ok":
        out.put("warmup_ledger_status", state)
        return
    rows = _ledger_rows(text)
    if rows is None:
        out.put("warmup_ledger_status", "malformed")
        return
    out.put("warmup_ledger_status", "read")
    out.put("warmup_ledger_day_rows", sum(row[0] == "daily" for row in rows))
    if not rows:
        return
    last_day = max(row[1] for row in rows)
    _kind, _day, action, stage, _sent = rows[-1]
    out.put("warmup_ledger_last_day", last_day.isoformat())
    out.put("warmup_ledger_stage", stage)
    out.put("warmup_ledger_last_action", action if action in WARMUP_ACTIONS else "other")
    daily = [row for row in rows if row[0] == "daily" and row[1] == last_day]
    if daily:
        out.put("warmup_ledger_previous_day_real_sent", daily[-1][4])
    events = [r for r in rows if r[0] == "event" and (last_day - r[1]).days < WARMUP_EVENT_DAYS]
    out.put("warmup_ledger_events_7d", len(events))


def fmt_portal_billing(out: Out, results: Sequence[Raw]) -> None:
    """Whether the billing migration is recorded, the billing table's row count, the customers
    marked overdue, the requests to erase on file, those with no approval, and the sign-ups the
    clean-up may delete by age. A failed or odd answer prints `portal_billing_status: unreadable`
    and nothing of the answer."""
    answer = _single_answer(results[0])
    match = _PORTAL_BILLING_LINE.fullmatch(answer) if answer is not None else None
    if match is None:
        out.put("portal_billing_status", "unreadable")
        out.put("portal_cleanup_would_act", "unreadable")
        return
    recorded, rows, overdue, requests, unapproved, lapsed = match.groups()
    out.put("portal_billing_status", "read")
    out.put("portal_billing_migration_recorded", recorded != "0")
    out.put("portal_billing_rows", rows)
    # One word, not the three counts: the log is public, and a count of 1 would say which customer
    # it is. Which rule the clean-up would apply is read in the admin portal, by the owner.
    counts = (int(overdue), int(requests), int(lapsed))
    out.put("portal_cleanup_would_act", "none" if not any(counts) else "some")


def fmt_portal_documents(out: Out, results: Sequence[Raw]) -> None:
    """The count of published document versions and of tenants with an accepted one. A failed or
    odd answer prints `portal_documents_status: unreadable` and nothing of the answer."""
    answer = _single_answer(results[0])
    match = _PORTAL_DOCUMENTS_LINE.fullmatch(answer) if answer is not None else None
    if match is None:
        out.put("portal_documents_status", "unreadable")
        return
    versions, accepted = match.groups()
    out.put("portal_documents_status", "read")
    out.put("portal_document_versions_published", versions)
    out.put("portal_documents_tenants_accepted", accepted)


def fmt_portal_controller_grants(out: Out, results: Sequence[Raw]) -> None:
    """The (table, privilege) pairs the controller role holds on the approval tables, printed as
    fixed identifiers, the readable `move_approval` columns and those outside the expected eight,
    and whether the grants are exactly the pinned set. A pair not in `GRANT_PAIRS` makes the answer
    `unreadable`, and nothing of it is printed."""
    answer = _single_answer(results[0])
    match = _PORTAL_GRANTS_LINE.fullmatch(answer) if answer is not None else None
    held = [] if match is None or match[1] == "none" else match[1].split(",")
    if match is None or any(pair not in GRANT_PAIRS for pair in held):
        out.put("portal_controller_grants_status", "unreadable")
        return
    columns, unexpected = int(match[2]), int(match[3])
    out.put("portal_controller_grants_status", "read")
    for index, pair in enumerate(held, start=1):
        out.put(f"portal_controller_grant_{index}", pair)
    out.put("portal_controller_grants_count", len(held))
    out.put("portal_controller_move_approval_columns", columns)
    out.put("portal_controller_move_approval_unexpected_columns", unexpected)
    within = (
        frozenset(held) == EXPECTED_CONTROLLER_GRANTS
        and columns == len(MOVE_APPROVAL_READ_COLUMNS)
        and unexpected == 0
    )
    out.put("portal_controller_grants_within_expected", within)


def fmt_portal_placement(out: Out, results: Sequence[Raw]) -> None:
    """Counts of allocated tenants, of those with a host, a slot and a digest, the distinct hosts,
    the placement history rows and the allocated tenants per ring. Nothing is named. A failed or odd
    answer prints `portal_placement_status: unreadable` and nothing of the answer."""
    answer = _single_answer(results[0])
    match = _PORTAL_PLACEMENT_LINE.fullmatch(answer) if answer is not None else None
    if match is None:
        out.put("portal_placement_status", "unreadable")
        return
    allocated, complete, hosts, history, slot0, demos, entry, professional = match.groups()
    out.put("portal_placement_status", "read")
    out.put("portal_placement_tenants_allocated", allocated)
    out.put("portal_placement_tenants_complete", complete)
    out.put("portal_placement_allocated_complete", int(allocated) == int(complete))
    out.put("portal_placement_hosts", hosts)
    out.put("portal_placement_history_rows", history)
    out.put("portal_placement_ring_slot0", slot0)
    out.put("portal_placement_ring_demos", demos)
    out.put("portal_placement_ring_entry", entry)
    out.put("portal_placement_ring_professional", professional)


def fmt_portal_settings(out: Out, results: Sequence[Raw]) -> None:
    """The portal database's settings, placement and history: whether the migration that added them
    is recorded, the tables and the tenant role's grants on the history, and its row count.

    A failed or odd answer prints `portal_settings_status: unreadable` and nothing of the answer.
    The history count is printed only when the first read says the table exists; if the count is
    not one number the history status is `unreadable`, and nothing of the answer is printed.
    """
    flags, history = results
    single = flags.code == 0 and len(flags.lines) == 1
    match = _PORTAL_SETTINGS_LINE.fullmatch(flags.lines[0]) if single else None
    if match is None:
        out.put("portal_settings_status", "unreadable")
        out.put("portal_history_status", "unreadable")
        return
    migration, columns, table, role, update, delete = match.groups()
    out.put("portal_settings_status", "read")
    out.put("portal_settings_migration_recorded", migration != "0")
    out.put("portal_settings_columns_present", columns)
    out.put("portal_history_table", table == "1")
    out.put("portal_tenant_role", role != "0")
    out.put("portal_tenant_history_update", update != "0")
    out.put("portal_tenant_history_delete", delete != "0")
    if table != "1":
        out.put("portal_history_status", "absent")
        return
    counted = history.code == 0 and len(history.lines) == 1
    if counted and _PORTAL_HISTORY_LINE.fullmatch(history.lines[0]):
        out.put("portal_history_status", "read")
        out.put("portal_history_rows", history.lines[0])
    else:
        out.put("portal_history_status", "unreadable")


def fmt_identity_counts(out: Out, results: Sequence[Raw]) -> None:
    """The sign-in service's counts and dates: how many organisations and people it holds, when they
    were made, and how many came through its sign-up forms, with one line per recent day.

    Both reads must exit 0 and be exactly the expected shape, and the log must hold at least one
    organisation: a running service always has its first, so none means the wrong place was read.
    Otherwise the check prints `identity_counts_status: unreadable` and nothing else.
    """
    summary, days = results
    match = (
        _IDENTITY_SUMMARY_LINE.fullmatch(summary.lines[0])
        if summary.code == 0 and len(summary.lines) == 1
        else None
    )
    day_lines = tuple(line for line in days.lines if line) if days.code == 0 else None
    if (
        match is None
        or int(match.group(1)) == 0
        or day_lines is None
        or len(day_lines) > MAX_ITEMS
        or not all(_IDENTITY_DAY.fullmatch(line) for line in day_lines)
    ):
        out.put("identity_counts_status", "unreadable")
        return
    (
        orgs_made,
        orgs_removed,
        orgs_last,
        people_made,
        people_removed,
        people_last,
        machines,
        orgs_form,
        people_form,
        form_last,
    ) = match.groups()
    out.put("identity_counts_status", "read")
    out.put("identity_orgs_made", orgs_made)
    out.put("identity_orgs_removed", orgs_removed)
    out.put("identity_orgs_last_made", orgs_last)
    out.put("identity_people_made", people_made)
    out.put("identity_people_and_machines_removed", people_removed)
    out.put("identity_people_last_made", people_last)
    out.put("identity_machines_made", machines)
    out.put("identity_orgs_made_by_form", orgs_form)
    out.put("identity_people_made_by_form", people_form)
    out.put("identity_form_last_made", form_last)
    for index, line in enumerate(day_lines, start=1):
        out.put(f"identity_day_{index:02d}", line)


_EDGE_LIVE_LIMIT: Final = 999


_ROOTFS_LINE: Final = re.compile(r"readonly=(true|false) service=([a-z0-9][a-z0-9_.-]{0,62})?")


def fmt_edge_rootfs(out: Out, results: Sequence[Raw]) -> None:
    """Per running container, by position: its compose service name (one of `EDGE_SERVICES`,
    `other`, or `none` for no label), and whether its root filesystem is read-only: `true`, `false`,
    or `unreadable` when its inspect did not answer in that shape. A failed listing prints its state
    word alone, so a missing listing never reads as no containers."""
    (raw,) = results
    if raw.code != 0:
        out.put("rootfs_state", "unreadable")
        return
    out.put("rootfs_state", "read")
    out.put("rootfs_containers", len(raw.lines))
    out.put("rootfs_omitted", max(0, len(raw.lines) - MAX_ITEMS))
    for index, line in enumerate(raw.lines[:MAX_ITEMS], start=1):
        match = _ROOTFS_LINE.fullmatch(line)
        if match is None:
            service, readonly = "none", "unreadable"
        else:
            label = match[2] or ""
            service = "none" if not label else _pick(label, EDGE_SERVICES, OTHER)
            readonly = match[1]
        out.put(f"rootfs_{index}_service", service)
        out.put(f"rootfs_{index}_readonly", readonly)


def fmt_edge_live_colour(out: Out, results: Sequence[Raw]) -> None:
    """Each tenant name's route on the edge: a short hash of the name (never the name), the live
    colour, the port routes.map sends it to, the live colour's port, and whether those two agree.

    A line that is not one of those four fields, or a file with more than the limit, prints only
    its status. The counts are the tenants and the agreeing ones.
    """
    (raw,) = results
    state = raw.lines[0] if raw.lines else "absent"
    text = raw.lines[1] if len(raw.lines) > 1 else ""
    if state != "ok":
        out.put("edge_live_status", state)
        return
    rows = [row for row in text.splitlines() if row and not row.startswith("#")]
    matches = [_EDGE_LIVE_LINE.fullmatch(row) for row in rows]
    found = [match for match in matches if match is not None]
    if len(found) != len(matches):
        out.put("edge_live_status", "malformed")
        return
    if len(found) > _EDGE_LIVE_LIMIT:
        out.put("edge_live_status", "too-many")
        return
    out.put("edge_live_status", "ok")
    agreeing = 0
    for index, match in enumerate(found, start=1):
        agree = match.group("routed") == match.group("live")
        agreeing += agree
        name_hash = hashlib.sha256(match.group("host").encode("ascii")).hexdigest()[:12]
        out.put(f"edge_live_{index}_hash", name_hash)
        out.put(f"edge_live_{index}_colour", match.group("colour"))
        out.put(f"edge_live_{index}_port", match.group("routed"))
        out.put(f"edge_live_{index}_live_port", match.group("live"))
        out.put(f"edge_live_{index}_agree", "yes" if agree else "no")
    out.put("edge_live_tenants", len(found))
    out.put("edge_live_agree", agreeing)


_EXPORT_MANIFEST_CODES: Final[Mapping[int, str]] = {
    1: "absent",
    2: "unreadable",
    3: "not-regular",
    4: "too-large",
}


def fmt_demo_export_manifest(out: Out, results: Sequence[Raw]) -> None:
    """The newest export's manifest: its media count against the served tree of its tenant's
    content volume. Counts, a short hash of the tenant and the agreement; no name, path or file."""
    (raw,) = results
    if raw.code != 0:
        out.put("export_manifest_status", _EXPORT_MANIFEST_CODES.get(raw.code, "other"))
        return
    status = raw.lines[0] if raw.lines else "other"
    out.put("export_manifest_status", status)
    if status != "ok" or len(raw.lines) != 8:
        return
    _, tenant_hash, tree, carried, served_status, served, capped, left_out = raw.lines
    out.put("export_manifest_tenant", tenant_hash)
    out.put("export_manifest_tree_files", tree)
    out.put("export_manifest_carried", carried)
    out.put("export_manifest_served_status", served_status)
    out.put("export_manifest_served_files", served)
    out.put("export_manifest_served_capped", capped == "1")
    out.put("export_manifest_left_out", left_out)
    carried_agree = int(carried) == int(tree) - int(left_out)
    out.put("export_manifest_carried_agree", "yes" if carried_agree else "no")
    agree = served_status == "ok" and capped == "0" and int(tree) == int(served) and carried_agree
    out.put("export_manifest_agree", "yes" if agree else "no")


def fmt_resources(out: Out, results: Sequence[Raw]) -> None:
    """Memory, swap and the filesystems' totals and free MiB, read at the moment of the look."""
    _resources(out, results[0])


def _load_chain_checks() -> ModuleType | None:
    """The checks module the watch installs beside this file, loaded by its path; None when absent
    or not loadable (a host that is not an app host has no policy to check)."""
    loaded = sys.modules.get(CHAIN_MODULE_NAME)
    if loaded is not None:
        return loaded
    path = Path(CHAIN_MODULE_PATH)
    spec = importlib.util.spec_from_file_location(CHAIN_MODULE_NAME, path)
    if spec is None or spec.loader is None or not path.is_file():
        return None
    module = importlib.util.module_from_spec(spec)
    sys.modules[CHAIN_MODULE_NAME] = module
    try:
        spec.loader.exec_module(module)
    except Exception:  # noqa: BLE001 (any failure to load is "cannot check", never a traceback)
        sys.modules.pop(CHAIN_MODULE_NAME, None)
        return None
    return module


def _with_told_db_host(literals: object, checks: ModuleType) -> object:
    """The program's literals, with the database host its settings file names, when it names one.

    The program takes the file's value over its own literal, so the chain must carry that value.
    Absent, unreadable or not an address: the literal stands, as it does for the program. An empty
    file is no database accept, as it is for the program.
    """
    text = _read_small(POLICY_DB_HOST_FILE_PATH, POLICY_TEXT_LIMIT)
    if isinstance(text, Raw):
        return literals
    told = text.strip()
    if POLICY_DB_HOST_VALUE.fullmatch(told) is None:
        return literals
    fields = dict(vars(literals))
    fields["db_host"] = told
    return checks.Literals(**fields)


def _docker_user_verdict(listing: Raw) -> tuple[str, str, int, int]:
    """The verdict word, the variant that matched, and the policy and foreign rule counts of
    the DOCKER-USER chain, by the checks module's own `check_chain`. Only words and counts leave."""
    policy = _read_small(POLICY_PROGRAM_PATH, POLICY_TEXT_LIMIT)
    if isinstance(policy, Raw):
        return "not-installed", "none", 0, 0
    checks = _load_chain_checks()
    if listing.code != 0 or checks is None:
        return "cannot-check", "none", 0, 0
    try:
        literals = _with_told_db_host(checks.read_literals(policy), checks)
        table = checks.parse_listing("\n".join(listing.lines) + "\n")
    except Exception:  # noqa: BLE001 (a refusal of the read or the parse is "cannot check")
        return "cannot-check", "none", 0, 0
    verdicts: list[str] = []
    for variant in DOCKER_USER_VARIANTS:
        try:
            chain_policy = next(
                item
                for item in checks.policies(literals, variant)
                if item.family == "iptables" and item.chain == "DOCKER-USER"
            )
            found = checks.check_chain(chain_policy, table, variant, frozenset())
        except Exception as error:  # noqa: BLE001 (only the refusal's class name is kept)
            name = type(error).__name__
            verdicts.append("reopened" if name in REOPENED_ERRORS else "cannot-check")
            continue
        return "intact", variant, found.owned_rules, found.foreign_rules
    verdict = "reopened" if all(word == "reopened" for word in verdicts) else "cannot-check"
    return verdict, "none", 0, 0


def fmt_docker_user_chain(out: Out, results: Sequence[Raw]) -> None:
    """The DOCKER-USER chain's verdict word, the variant that matched and the rule counts."""
    (listing,) = results
    _exit(out, "docker_user_listing_exit", listing)
    verdict, variant, owned, foreign = _docker_user_verdict(listing)
    out.put("docker_user_chain", verdict)
    out.put("docker_user_variant", variant)
    out.put("docker_user_policy_rules", owned)
    out.put("docker_user_foreign_rules", foreign)


@dataclass(frozen=True)
class _Listing:
    """One `-S` listing read back: present with its rule lines, absent, or unreadable."""

    state: str
    rules: tuple[str, ...] = ()


def _read_listing(raw: Raw, chain: str) -> _Listing:
    """Parse one `iptables -S CHAIN` result. Only the rule lines are kept, and they are read in
    this process and never printed. A non-zero exit with the no-chain text is absent; any other
    non-zero exit, or output that is not a chain's listing, is unreadable."""
    if raw.code != 0:
        if DEMO_NO_CHAIN_TEXT in "\n".join(raw.lines):
            return _Listing("absent")
        return _Listing("unreadable")
    # Lines that do not start with a dash are warnings the tool prints, not rules.
    shaped = [line for line in raw.lines if line.startswith("-")]
    headers = [line for line in shaped if line.startswith(("-P ", "-N "))]
    rules = [line for line in shaped if line.startswith("-A ")]
    if len(headers) != 1 or len(headers) + len(rules) != len(shaped):
        return _Listing("unreadable")
    if any(not line.startswith(f"-A {chain} ") for line in rules):
        return _Listing("unreadable")
    return _Listing("present", tuple(rules))


@dataclass(frozen=True)
class _DemoFamily:
    """The fence's four listings in one family, read back: the two policy chains and the two
    built-in chains that hold the jumps."""

    exit_code: int
    egress: _Listing
    host: _Listing
    user: _Listing
    built_in_input: _Listing


def _demo_family(results: Sequence[Raw]) -> _DemoFamily:
    egress, host, user, input_chain = (
        _read_listing(raw, chain) for raw, chain in zip(results, DEMO_LISTED_CHAINS, strict=True)
    )
    exit_code = next(
        (
            raw.code
            for raw in results
            if raw.code != 0 and DEMO_NO_CHAIN_TEXT not in "\n".join(raw.lines)
        ),
        0,
    )
    return _DemoFamily(exit_code, egress, host, user, input_chain)


def _demo_assertions(family: _DemoFamily) -> bool:
    """The assertions molecule/default/verify.yml makes of one family, all of them true."""
    egress, host, user = family.egress, family.host, family.user
    if user.state != "present" or user.rules[:1] != (DEMO_JUMP_FIRST,):
        return False
    if _demo_jumps(family) != len(DEMO_INPUT_JUMPS):
        return False
    if not _demo_deny_last(host.rules, (DEMO_INPUT_DENY,)):
        return False
    if egress.state != "present" or not all(
        any(_is_deny(rule, deny) for rule in egress.rules) for deny in DEMO_DENY_RULES
    ):
        return False
    return _demo_deny_last(egress.rules, DEMO_DENY_RULES)


def _demo_jumps(family: _DemoFamily) -> int:
    """How many of the two INPUT jumps to the host chain are present."""
    return sum(rule in family.built_in_input.rules for rule in DEMO_INPUT_JUMPS)


def _is_deny(rule: str, deny: str) -> bool:
    """Whether a listed rule is the deny rule given. `iptables -S` prints the default reject type
    after a bare `-j REJECT` (`--reject-with icmp-port-unreachable` on IPv4, and
    `icmp6-port-unreachable` on IPv6), so the rule matches with that suffix or without it."""
    return rule == deny or rule.startswith(f"{deny} --reject-with ")


def _demo_deny_last(rules: tuple[str, ...], deny: tuple[str, ...]) -> bool:
    """Whether the chain's last rule is one of the deny rules given."""
    return bool(rules) and any(_is_deny(rules[-1], rule) for rule in deny)


def _demo_fence(families: Sequence[_DemoFamily]) -> str:
    """The fence's verdict word over both families, by the same assertions as verify.yml.

    `installed` does not check the forward chain's conntrack RETURN rule for established traffic,
    which the role's read-back does check. It is weaker than the role's read-back on that point."""
    listings = [
        listing
        for family in families
        for listing in (family.egress, family.host, family.user, family.built_in_input)
    ]
    if any(listing.state == "unreadable" for listing in listings):
        return "cannot-check"
    if all(
        family.egress.state == "absent" and family.host.state == "absent" for family in families
    ):
        return "not-installed"
    if all(_demo_assertions(family) for family in families):
        return "installed"
    return "incomplete"


def fmt_demo_egress_chain(out: Out, results: Sequence[Raw]) -> None:
    """The demo1 egress fence's verdict word, and per family the listing exit, the chains present,
    the jump position, the input jumps, the rule counts and the deny rules last. Words and counts
    only; no rule text is printed."""
    families = [
        _demo_family(results[index * 4 : index * 4 + 4]) for index in range(len(DEMO_FAMILY_WORDS))
    ]
    for word, family in zip(DEMO_FAMILY_WORDS, families, strict=True):
        if family.exit_code:
            out.put(f"demo_egress_{word}_listing_exit", family.exit_code)
        if family.egress.state != "unreadable":
            out.put(f"demo_egress_{word}_chain", family.egress.state)
        if family.host.state != "unreadable":
            out.put(f"demo_input_{word}_chain", family.host.state)
        out.put(
            f"demo_egress_{word}_jump_first",
            "yes" if family.user.rules[:1] == (DEMO_JUMP_FIRST,) else "no",
        )
        out.put(f"demo_input_{word}_jumps", _demo_jumps(family))
        out.put(f"demo_egress_{word}_rules", len(family.egress.rules))
        out.put(f"demo_input_{word}_rules", len(family.host.rules))
        out.put(
            f"demo_egress_{word}_deny_last",
            "yes" if _demo_deny_last(family.egress.rules, DEMO_DENY_RULES) else "no",
        )
        out.put(
            f"demo_input_{word}_deny_last",
            "yes" if _demo_deny_last(family.host.rules, (DEMO_INPUT_DENY,)) else "no",
        )
    out.put("demo_egress_fence", _demo_fence(families))


def fmt_controller_pass(out: Out, results: Sequence[Raw]) -> None:
    """The controller's runs by position and the counts of each journal that shows its pass."""
    unit, relay, entry, db_entry, ssh, tenant_ids, run_state, config, portal_db, owner_window = (
        results
    )
    _tenant_ids(out, tenant_ids)
    _run_state(out, run_state, Raw(0, tenant_ids.lines[:2]))
    _customer_stack(out, config)
    _controller(out, unit, run_state)
    _relay_results(out, relay)
    _entry_results(out, entry)
    _attested_lines(out, entry)
    _owner_lines(out, entry)
    _owner_created(out, owner_window)
    _db_entry_results(out, db_entry)
    _journal(out, "journal_controller", unit)
    _journal(out, "journal_relay", relay)
    _journal(out, "journal_entry", entry)
    _journal(out, "journal_db_entry", db_entry)
    _journal(out, "journal_ssh", ssh, ssh=True)
    fmt_portal_database(out, portal_db)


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
    """Owner, group and mode of each `FACT_FILES["owners"]` path, by `lstat`; never a digest."""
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


_CADDY_LINE: Final = re.compile(
    r"state=(\S+) image=(\S+)(?: mount=(expected|other):(rw|ro))?( file-mount)?"
    r"(?: started=\S+)?"
)


def fmt_caddy_config(out: Out, results: Sequence[Raw]) -> None:
    """The caddy container's state, image id, the mode of its directory mount, whether it has a
    single-file mount, and the digests of the Caddyfile it runs and the one on the host."""
    (raw,) = results
    _exit(out, "caddy_exit", raw)
    if raw.code != 0:
        return
    state_line, running, host = raw.lines[0], raw.lines[1], raw.lines[2]
    match = _CADDY_LINE.fullmatch(state_line)
    if match is None:
        out.put("caddy_state", "absent")
        out.put("caddy_image_id", "none")
        out.put("caddy_dir_mount", "none")
        out.put("caddy_dir_mode", "none")
        out.put("caddy_file_mount", "no")
    else:
        state, image, mount, mode, file_mount = match.groups()
        out.put("caddy_state", _pick(state, CONTAINER_STATE, OTHER))
        out.put("caddy_image_id", image if _CADDY_IMAGE.fullmatch(image) else "none")
        out.put("caddy_dir_mount", mount or "none")
        out.put("caddy_dir_mode", mode or "none")
        out.put("caddy_file_mount", "yes" if file_mount else "no")
    out.put("caddy_running_sha256", running if _CADDY_DIGEST.fullmatch(running) else "none")
    out.put("caddy_host_sha256", host if _CADDY_DIGEST.fullmatch(host) else "none")
    both = _SHA_HEX.fullmatch(running) is not None and _SHA_HEX.fullmatch(host) is not None
    same = "yes" if running == host else "no"
    out.put("caddy_running_matches_host", same if both else "unknown")
    run_count, run_media = _split_media(raw.lines[3])
    host_count, host_media = _split_media(raw.lines[4])
    out.put("caddy_media_count", run_count)
    out.put("caddy_media_sha256", run_media)
    out.put("caddy_media_host_count", host_count)
    out.put("caddy_media_host_sha256", host_media)
    known = (run_media == "absent" or _SHA_HEX.fullmatch(run_media) is not None) and (
        host_media == "absent" or _SHA_HEX.fullmatch(host_media) is not None
    )
    out.put(
        "caddy_media_matches_host",
        ("yes" if run_media == host_media else "no") if known else "unknown",
    )
    out.put("caddy_loaded", _pick(raw.lines[5], ("yes", "unknown"), "unknown"))


def _split_media(line: str) -> tuple[str, str]:
    """`COUNT DIGEST` as the check made it: a count of at most nine digits, and a digest word."""
    count, _, word = line.partition(" ")
    count = count if _INT.fullmatch(count) else "0"
    return count, word if _CADDY_DIGEST.fullmatch(word) else "none"


def _stat_word(name: str) -> str:
    """An owner or group name the schema allows, `other` for any other name, else as it is."""
    return name if name in (*STAT_OWNER_NAMES, "unknown", "none") else OTHER


def fmt_file_stat(out: Out, results: Sequence[Raw]) -> None:
    """For each allowed path: its state, kind, octal mode, owner and group names (a name outside
    `STAT_OWNER_NAMES` prints as `other`), and the SHA-256 of a file's content or `dir`."""
    for prefix, raw in zip(STAT_PATHS.values(), results, strict=True):
        state, kind, mode, owner, group, digest = raw.lines[0].split()
        out.put(f"{prefix}_state", state)
        out.put(f"{prefix}_kind", kind)
        out.put(f"{prefix}_mode", mode)
        out.put(f"{prefix}_owner", _stat_word(owner))
        out.put(f"{prefix}_group", _stat_word(group))
        out.put(f"{prefix}_sha256", digest)


_EDGE_SITE_LINE: Final = re.compile(r"site")
_EDGE_UPSTREAM_LINE: Final = re.compile(
    r"upstream (open|refused|timeout|error|skipped|not-ipv4|not-private|unparsed)"
)
_EDGE_STATES: Final[Mapping[int, str]] = {1: "absent", 3: "not-regular", 4: "too-large"}
_UPTIME_LINE: Final = re.compile(r"(\d{1,9})\|(\d{1,9})\|(\d{1,11}|none)")


def fmt_edge_upstreams(out: Out, results: Sequence[Raw]) -> None:
    """The edge's Caddyfile: its state, then counts over every site and upstream (reachable is a
    TCP connect that opened; unreachable is any other parsed upstream, including one not probed;
    unparsed is a token that is not host:port), then per upstream in file order its reachable
    yes or no and its TCP word. No label, host, address or port is printed. Only the first
    `EDGE_UPSTREAM_LIMIT` upstreams are listed; the rest are counted. A line the program did not
    write prints nothing of itself."""
    (raw,) = results
    if raw.code != 0:
        out.put("edget_caddy_state", _EDGE_STATES.get(raw.code, "unreadable"))
        return
    out.put("edget_caddy_state", "read")
    sites = 0
    words: list[str] = []
    for line in raw.lines:
        if _EDGE_SITE_LINE.fullmatch(line) is not None:
            sites += 1
            continue
        match = _EDGE_UPSTREAM_LINE.fullmatch(line)
        if match is not None:
            words.append(match[1])
    reachable = words.count("open")
    unparsed = words.count("unparsed")
    out.put("edget_caddy_sites", sites)
    out.put("edget_caddy_upstreams", len(words))
    out.put("edget_caddy_upstreams_reachable", reachable)
    out.put("edget_caddy_upstreams_unreachable", len(words) - reachable - unparsed)
    out.put("edget_caddy_upstreams_unparsed", unparsed)
    out.put("edget_caddy_upstreams_unlisted", max(0, len(words) - EDGE_UPSTREAM_LIMIT))
    for position, word in enumerate(words[:EDGE_UPSTREAM_LIMIT], start=1):
        out.put(f"edget_caddy_upstream_{position}_reachable", "yes" if word == "open" else "no")
        out.put(f"edget_caddy_upstream_{position}_tcp", word)


def fmt_uptime_independent(out: Out, results: Sequence[Raw]) -> None:
    """How many samples the independent collector recorded in the last day, how many endpoint
    files it keeps, and the newest sample's time (UTC). A missing or odd store prints its state
    word and nothing else. Endpoint names are read and never printed."""
    raw = results[0]
    if raw.code == 1:
        out.put("uptime_independent_state", "absent")
        return
    match = _UPTIME_LINE.fullmatch(raw.lines[0]) if raw.code == 0 and len(raw.lines) == 1 else None
    if match is None:
        out.put("uptime_independent_state", "unreadable")
        return
    recent, endpoints, newest = match.groups()
    out.put("uptime_independent_state", "read")
    out.put("uptime_independent_samples_24h", recent)
    out.put("uptime_independent_endpoints", endpoints)
    stamp = (
        "none"
        if newest == "none"
        else datetime.fromtimestamp(int(newest), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    out.put("uptime_independent_newest", stamp)


def fmt_mail_spool_queue(out: Out, results: Sequence[Raw]) -> None:
    """The mail spool's queue: the state word, and only when it is `ok` the count of recipients in
    each shim status, the count in any other status, the newest batch's age in whole minutes and
    the oldest undrained recipient's age in whole hours (each `none` when there is none). Any other
    state prints that word alone, so an unreadable queue never reads as zero or as all clear."""
    lines = results[0].lines
    state = lines[0] if lines else "unreadable"
    if state == "ok" and len(lines) != 1 + len(SPOOL_STATUSES) + 3:
        state = "unreadable"
    out.put("mail_spool_state", _pick(state, ("ok", "absent", "not-regular"), "unreadable"))
    if state != "ok":
        return
    *counts, other, newest, oldest = lines[1:]
    for status, count in zip(SPOOL_STATUSES, counts, strict=True):
        out.put(f"mail_spool_{status}", count)
    out.put("mail_spool_other", other)
    out.put("mail_spool_newest_batch_minutes", newest)
    out.put("mail_spool_oldest_undrained_hours", oldest)


_PORTAL_TRIAL_LINE: Final = re.compile(r"\d{1,9}(?:\|\d{1,9})*")
_EDGE_CERT_LINE: Final = re.compile(
    r"(served|unserved) ("
    + "|".join(re.escape(w) for w in _EDGE_CERT_WORDS + ("no-served-name", "no-descriptor-dir"))
    + r")"
)


def fmt_portal_trial_states(out: Out, results: Sequence[Raw]) -> None:
    """How many trials are in each demo state, then the count of any other state. A failed or odd
    answer prints `portal_trials_status: unreadable` and no count, so it never reads as a zero."""
    answer = _single_answer(results[0])
    counts = answer.split("|") if answer is not None else []
    if (
        answer is None
        or _PORTAL_TRIAL_LINE.fullmatch(answer) is None
        or (len(counts) != len(DEMO_STATES) + 1)
    ):
        out.put("portal_trials_status", "unreadable")
        return
    out.put("portal_trials_status", "read")
    for state, count in zip(DEMO_STATES, counts, strict=False):
        out.put(f"portal_trials_{state.lower()}", count)
    out.put("portal_trials_other_state", counts[-1])


def fmt_edge_cert_check(out: Out, results: Sequence[Raw]) -> None:
    """The ask endpoint's status word for the served name and for the unserved name. A check that
    could not be made, or an odd answer, prints `unreadable` for that line; a served name that could
    not be found prints `no-served-name`, never a status. The name itself is never printed."""
    (raw,) = results
    words: dict[str, str] = {}
    if raw.code == 0:
        for line in raw.lines:
            match = _EDGE_CERT_LINE.fullmatch(line)
            if match is not None:
                words[match[1]] = match[2]
    out.put("edget_cert_check_served", words.get("served", "unreadable"))
    out.put("edget_cert_check_unserved", words.get("unserved", "unreadable"))


def fmt_status_uptime(out: Out, results: Sequence[Raw]) -> None:
    """The 90-day report's state, window and the lowest and highest figures across its endpoints.

    Only numbers are printed: each endpoint's name is read and dropped. A file that is not `ok`,
    or that is not the report's shape, prints its state word (`malformed` for the shape) and nothing
    else. The coverage line is the lowest coverage, so a gap in recording shows.
    """
    state, text = results[0].lines
    out.put("status_uptime_state", _pick(state, READ_STATUS, "unreadable"))
    if state != "ok":
        return
    try:
        report = json.loads(text)
        endpoints = report["endpoints"]
        generated = report["generated_at"]
        window = report["window_days"]
        figures = [
            (
                int(item["samples"]),
                float(item["uptime_percent"]),
                float(item["coverage_percent"]),
            )
            for item in endpoints
        ]
    except (ValueError, KeyError, TypeError):
        out.put("status_uptime_state", "malformed")
        return
    out.put("status_uptime_generated", generated if _TS.fullmatch(str(generated)) else "none")
    out.put("status_uptime_window_days", window)
    out.put("status_uptime_endpoints", len(figures))
    if figures:
        out.put("status_uptime_min_samples", min(samples for samples, _, _ in figures))
        out.put("status_uptime_min_uptime_percent", f"{min(u for _, u, _ in figures):.4f}")
        out.put("status_uptime_max_uptime_percent", f"{max(u for _, u, _ in figures):.4f}")
        out.put("status_uptime_min_coverage_percent", f"{min(c for _, _, c in figures):.2f}")


FORMATTERS: Final[Mapping[str, Formatter]] = {
    "caddy-config": fmt_caddy_config,
    "file-stat": fmt_file_stat,
    "delivery": fmt_delivery,
    "units": fmt_units,
    "unit-status": fmt_unit_status,
    "tenant-routers": fmt_tenant_routers,
    "docker-user-chain": fmt_docker_user_chain,
    "demo-egress-chain": fmt_demo_egress_chain,
    "containers": fmt_containers,
    "container-health": fmt_container_health,
    "image-digests": fmt_image_digests,
    "files-sha256": fmt_files_sha256,
    "etc-branchleft": fmt_etc_branchleft,
    "listeners": fmt_listeners,
    "trial-broker-listen": fmt_trial_broker_listen,
    "ssh-effective": fmt_ssh_effective,
    "journal-docker": _journal_formatter("journal_docker"),
    "journal-ssh": _journal_formatter("journal_ssh", ssh=True),
    "journal-ssh-keys": fmt_journal_ssh_keys,
    "journal-broker": _journal_formatter("journal_broker"),
    "journal-egress-revert": _journal_formatter("journal_egress_revert"),
    "portal-accounts": fmt_portal_accounts,
    "ghost-services": fmt_ghost_services,
    "warmup-ledger": fmt_warmup_ledger,
    "prometheus-series": fmt_prometheus_series,
    "edge-nat-counter": fmt_edge_nat_counter,
    "grafana-health": fmt_grafana_health,
    "edge-entry-key": fmt_edge_entry_key,
    "journal-health": fmt_journal_health,
    "journal-ring": _journal_formatter("journal_ring"),
    "journal-relay": fmt_journal_relay,
    "journal-deploy": fmt_journal_deploy,
    "controller-pass": fmt_controller_pass,
    "backup-status": fmt_backup_status,
    "status-uptime": fmt_status_uptime,
    "edget-caddy-upstreams": fmt_edge_upstreams,
    "uptime-independent-count": fmt_uptime_independent,
    "mail-spool-queue": fmt_mail_spool_queue,
    "mail-collector-last-drain": fmt_mail_collector_last_drain,
    "mail-spool-running": fmt_mail_spool_running,
    "portal-settings": fmt_portal_settings,
    "portal-db-look": fmt_portal_db_look,
    "portal-billing": fmt_portal_billing,
    "portal-documents": fmt_portal_documents,
    "portal-controller-grants": fmt_portal_controller_grants,
    "portal-placement": fmt_portal_placement,
    "portal-trial-states": fmt_portal_trial_states,
    "edget-cert-check": fmt_edge_cert_check,
    "resources": fmt_resources,
    "identity-counts": fmt_identity_counts,
    "host-age-key": fmt_host_age_key,
    "approval-signing-key": fmt_approval_signing_key,
    "drain-token-hash": fmt_drain_token_hash,
    "spool-alias-block": fmt_spool_alias_block,
    "controller-release": fmt_controller_release,
    "database-login": fmt_database_login,
    "secret-file-mode": fmt_secret_file_mode,
    "edge-live-colour": fmt_edge_live_colour,
    "edge-rootfs-readonly": fmt_edge_rootfs,
    "container-egress": fmt_container_egress,
    "demo-export-manifest": fmt_demo_export_manifest,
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
